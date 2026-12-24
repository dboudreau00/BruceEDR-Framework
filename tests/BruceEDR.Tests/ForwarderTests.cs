using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.ForwarderExe;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>
/// The Forwarder companion (BruceEDR.Forwarder.exe): the syslog and webhook outputs, fed by the hub. Everything runs in this process:
/// a hub on a pipe with a random name, the companion through its own runner (<c>--console</c>), and loopback listeners for syslog and the
/// webhook. No exe is started, no service is installed and the product's own pipe is never opened.
/// </summary>
[Collection("forwarder notice")]
public sealed class ForwarderTests : IDisposable
{
    private const string Secret = "fwd-s3cr3t-T0KEN-never-in-a-log-5531";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-fwd-" + Guid.NewGuid().ToString("N"));
    private readonly List<IDisposable> _disposables = new();
    private readonly List<Rig> _rigs = new();

    public ForwarderTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var r in _rigs) { try { r.StopAsync().GetAwaiter().GetResult(); } catch { } }
        foreach (var d in _disposables) { try { d.Dispose(); } catch { } }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private T Track<T>(T d) where T : IDisposable { _disposables.Add(d); return d; }

    // ------------------------------------------------------------------ listeners

    /// <summary>A syslog-over-TCP server that keeps every line it was sent, over as many connections as the sink makes.</summary>
    private sealed class LineCatcher : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly List<string> _lines = new();

        public LineCatcher()
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(Loop);
        }

        public int Port { get; }
        public string[] Lines { get { lock (_lines) return _lines.ToArray(); } }
        private int _connections;
        public int Connections => Volatile.Read(ref _connections);

        private async Task Loop()
        {
            while (true)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(); } catch { return; }
                Interlocked.Increment(ref _connections);
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        try
                        {
                            using var reader = new StreamReader(client.GetStream(), Encoding.UTF8);
                            while (await reader.ReadLineAsync() is { } line) lock (_lines) _lines.Add(line);
                        }
                        catch { /* a torn-down connection is not a test failure */ }
                    }
                });
            }
        }

        public void Dispose() { try { _listener.Stop(); } catch { } }
    }

    // ------------------------------------------------------------------ config and rig

    private string WriteConfig(object telemetry, string name = "bruce.config.json")
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, JsonSerializer.Serialize(new { telemetry }));
        return path;
    }

    private static object Telemetry(string format = "native", LineCatcher? syslog = null, OutputsTests.HttpCatcher? webhook = null, bool secret = false)
        => new
        {
            format,
            syslog = new { enabled = syslog is not null, host = "127.0.0.1", port = syslog?.Port ?? 514, protocol = "tcp" },
            webhook = new
            {
                enabled = webhook is not null, url = webhook?.Url() ?? "",
                secretHeader = secret ? "Authorization" : "", secretPrefix = secret ? "Bearer " : "", secretEnv = secret ? "BRUCE_FWD_TEST_SECRET" : ""
            }
        };

    /// <summary>One run of the Forwarder against a hub: the companion's own runner in a task, a private companions folder, a fake core backend.</summary>
    private sealed class Rig
    {
        private readonly CancellationTokenSource _stop = new();
        private Task<int>? _run;
        private readonly ForwarderCompanion _companion;
        private readonly string _pipe;
        public readonly CompanionHub Hub;
        public readonly FakeBackend Backend;
        public readonly CompanionPaths Paths;
        public readonly StringWriter Out = new();
        public readonly string Config;
        /// <summary>Diagnostics only: the state of the companion's problem-log back-off, read by reflection.</summary>
        public string BackoffState()
        {
            var f = typeof(ForwarderCompanion).GetField("_problemLog", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)?.GetValue(_companion);
            if (f is null) return "n/a";
            string Get(string n) => f.GetType().GetField(n, System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)?.GetValue(f)?.ToString() ?? "null";
            return $"next={Get("_next")} wait={Get("_wait")} held={Get("_held")}";
        }

        /// <summary>
        /// True once the companion's health check has seen its outputs healthy and reset the problem-log back-off (read by
        /// reflection). The status file is no proof of that: the companion replaces it while the test reads it, a write can fail
        /// with an access error, and the file then still holds the state from before.
        /// </summary>
        public bool BackoffIsReset()
        {
            var f = typeof(ForwarderCompanion).GetField("_problemLog", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)?.GetValue(_companion);
            return f is not null && f.GetType().GetField("_next", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)?.GetValue(f) is null;
        }

        public Rig(CompanionHub hub, FakeBackend backend, string pipe, CompanionPaths paths, string config, ForwarderOptions options)
        {
            Hub = hub; Backend = backend; _pipe = pipe; Paths = paths; Config = config; _companion = new ForwarderCompanion(options);
        }

        public void Start()
        {
            var env = new CompanionRunnerEnvironment
            {
                Out = Out, Error = Out, In = TextReader.Null, Paths = Paths, PipeName = _pipe, VerifyServer = _ => null,
                IsElevated = () => true, RunningAsService = () => false, ConsoleStop = _stop.Token,
                StatusInterval = TimeSpan.FromMilliseconds(100), BaseDirectory = Path.GetDirectoryName(Config)!, Version = "9.9.9"
            };
            _run = Task.Run(() => CompanionRunner.Run(new[] { "--console", "--config", Config }, _companion, env));
        }

        public async Task<int> StopAsync()
        {
            if (_run is null) return 0;
            try { _stop.Cancel(); } catch { }
            var run = _run;
            _run = null;
            return await run.WaitAsync(TimeSpan.FromSeconds(30));
        }

        public CompanionStatusReading Status() => CompanionStatusFile.Read(Paths, CompanionNames.Forwarder);

        /// <summary>True once the Forwarder is connected to the hub and has subscribed, so what the hub logs next reaches it.</summary>
        public Task<bool> ReadyAsync()
            => WaitAsync(() => Hub.Status().Clients.Any(c => c.Name == "forwarder" && c.Subscribed) && Status().Status?.Hub == "connected", 10000);

        public long Counter(string name) => Status().Status?.Counters.GetValueOrDefault(name) ?? 0;
        public string LogText() { try { return File.ReadAllText(Paths.LogFile(CompanionNames.Forwarder)); } catch { return ""; } }
    }

    private Rig NewRig(string configPath, CompanionHub? hub = null, FakeBackend? backend = null, string? pipe = null,
        Func<string, string?>? writeRisk = null, TimeSpan? tick = null, string? secret = null, Func<long>? millis = null)
    {
        backend ??= new FakeBackend();
        string name = pipe ?? RandomPipe();
        hub ??= Track(NewHub(backend, name));
        var rig = new Rig(hub, backend, name, TempPaths(Path.Combine(_dir, "companions")), configPath, new ForwarderOptions
        {
            InstallDirectory = _dir, Tick = tick ?? TimeSpan.FromMilliseconds(100), ConfigWriteRisk = writeRisk ?? (_ => null),
            Environment = variable => variable == "BRUCE_FWD_TEST_SECRET" ? secret : null, SecretFileRisk = _ => null, Millis = millis
        });
        _rigs.Add(rig);
        return rig;
    }

    private static BruceEvent Event(int n, string level = "WARN") => new()
    {
        Level = level, Category = "detection", TimeUtc = new DateTime(2026, 3, 9, 14, 30, 5, 100 + n, DateTimeKind.Utc), Pid = 4000 + n,
        Process = "notepad.exe", Image = @"C:\Windows\notepad.exe", Score = 55, Trigger = "score 55 reached the warn threshold 50",
        Reasons = new[] { "reason one", "reason, two; with \"quotes\"" }, Message = $"event number {n} \u00e9\u00e8",
        IncidentId = $"inc-{n}", CommandLine = "notepad.exe C:\\x.txt", User = @"LAB\alice", Techniques = new[] { "T1059" }
    };

    // ------------------------------------------------------------------ delivery, end to end

    [Theory]
    [InlineData("native")]
    [InlineData("cef")]
    [InlineData("ecs")]
    public async Task Events_the_core_logs_reach_syslog_and_the_webhook_exactly_as_the_in_process_sinks_sent_them(string format)
    {
        using var syslog = new LineCatcher();
        using var web = new OutputsTests.HttpCatcher();
        var rig = NewRig(WriteConfig(Telemetry(format, syslog, web)));
        rig.Start();
        Assert.True(await rig.ReadyAsync(), "the Forwarder did not connect: " + rig.Out);

        var sent = Enumerable.Range(1, 3).Select(i => Event(i)).ToList();
        foreach (var e in sent) rig.Hub.Emit(e);

        Assert.True(await WaitAsync(() => syslog.Lines.Length == 3 && web.Requests.Length == 3, 10000),
            $"syslog {syslog.Lines.Length}, webhook {web.Requests.Length}\n{rig.LogText()}");

        var formatter = EventFormatters.Resolve(format);
        Func<BruceEvent, string> render = format == "native" ? Json.Event : formatter.Format;
        for (int i = 0; i < sent.Count; i++)
        {
            // The line is the one SyslogSink.Frame makes, and the body the one the webhook sink posts: an event that went through the hub
            // and back is the event the sinks used to be handed directly.
            Assert.Equal(SyslogSink.Frame(sent[i], Environment.MachineName, "BruceEDR", render), syslog.Lines[i]);
            string request = web.Requests[i];
            Assert.StartsWith("POST /hook HTTP/1.1", request);
            Assert.Equal(render(sent[i]), OutputsTests.HttpCatcher.Body(request));
        }
    }

    [Fact]
    public async Task The_webhook_secret_goes_in_its_header_and_nowhere_else_not_a_log_the_status_file_or_an_event()
    {
        using var web = new OutputsTests.HttpCatcher(r => r.Contains("Bearer " + Secret, StringComparison.Ordinal)
            ? (403, "Forbidden", "{\"text\":\"Invalid token: Bearer " + Secret + "\",\"code\":4}")
            : (200, "OK", "{}"));
        var backend = new FakeBackend();
        var rig = NewRig(WriteConfig(Telemetry(webhook: web, secret: true)), backend: backend, secret: Secret);
        rig.Start();
        Assert.True(await rig.ReadyAsync(), rig.Out.ToString());

        rig.Hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => web.Requests.Length >= 1, 10000));
        Assert.Equal("Bearer " + Secret, OutputsTests.HttpCatcher.Header(web.Requests[0], "Authorization"));

        // The server said no and echoed the secret: the Forwarder says so in its status, its log and an event, with the secret scrubbed.
        Assert.True(await WaitAsync(() => rig.Status().Status?.State == CompanionStates.Degraded && backend.EventCount > 0, 10000), rig.LogText());
        var status = rig.Status().Status!;
        Assert.Contains("403", status.LastProblem);
        string everything;
        lock (backend.Events)
            everything = rig.LogText() + LiveConfig.ReadLog(rig.Paths.StatusFile("forwarder")) + rig.Out + string.Join("\n", backend.Events.Select(e => e.Event.Message));
        Assert.DoesNotContain(Secret, everything);
        (string Companion, BruceEvent Event) failing;
        lock (backend.Events) failing = Assert.Single(backend.Events, e => e.Event.Level == "ERROR");
        Assert.Equal("forwarder", failing.Companion);
        Assert.Contains("is failing, so events are NOT reaching it", failing.Event.Message);
    }

    [Fact]
    public async Task A_destination_that_fails_is_reported_once_and_again_when_it_works_and_the_status_counts_it()
    {
        int answer = 500;
        using var web = new OutputsTests.HttpCatcher(_ => Volatile.Read(ref answer) == 200 ? (200, "OK", "{}") : (500, "Server Error", "broken"));
        var backend = new FakeBackend();
        var rig = NewRig(WriteConfig(Telemetry(webhook: web)), backend: backend);
        rig.Start();
        Assert.True(await rig.ReadyAsync());

        for (int i = 1; i <= 3; i++) rig.Hub.Emit(Event(i));
        Assert.True(await WaitAsync(() => rig.Counter("webhookFailed") == 3, 10000), rig.LogText());
        // The counter, the status file and the report on the pipe update independently.
        Assert.True(await WaitAsync(() => rig.Status().Status?.State == CompanionStates.Degraded &&
            backend.EventCount > 0, 10000), rig.LogText());
        lock (backend.Events) Assert.Single(backend.Events, e => e.Event.Level == "ERROR");               // three failures, one report

        Volatile.Write(ref answer, 200);
        rig.Hub.Emit(Event(4));
        Assert.True(await WaitAsync(() => rig.Counter("webhookSent") == 1, 10000));
        Assert.True(await WaitAsync(() => rig.Status().Status?.State == CompanionStates.Running, 10000));
        // The report is sent from a thread-pool thread and travels over the pipe, so it can land just after the status flips.
        Assert.True(await WaitAsync(() => { lock (backend.Events) return backend.Events.Any(e => e.Event.Level == "INFO" && e.Event.Message.EndsWith("is working again", StringComparison.Ordinal)); }, 10000));
        Assert.Equal(4, rig.Counter("received"));
        Assert.Equal(0, rig.Counter("queueDepth"));
        Assert.Equal(0, rig.Counter("webhookDropped"));
    }

    [Fact]
    public async Task An_output_that_keeps_failing_is_logged_at_once_then_with_a_growing_wait_while_the_status_follows_every_event()
    {
        // The 3.9.2 lab test: forwarder.log had a WARN every 2 seconds for as long as syslog was down.
        int answer = 500;
        long now = 0;
        using var web = new OutputsTests.HttpCatcher(_ => Volatile.Read(ref answer) == 200 ? (200, "OK", "{}") : (500, "Server Error", "broken"));
        var backend = new FakeBackend();
        var rig = NewRig(WriteConfig(Telemetry(webhook: web)), backend: backend, millis: () => Interlocked.Read(ref now));
        rig.Start();
        Assert.True(await rig.ReadyAsync());
        string[] Summaries() => rig.LogText().Split('\n').Where(l => l.Contains(" WARN ") && l.Contains("is failing since")).ToArray();

        for (int i = 1; i <= 6; i++)
        {
            rig.Hub.Emit(Event(i));
            int lost = i;
            Assert.True(await WaitAsync(() => rig.Status().Status?.LastProblem?.Contains($"({lost} event(s) lost)") == true, 10000), rig.LogText());
        }
        // The status took every change; the log said it once, and the once-only line and event are as before.
        Assert.Single(Summaries());
        Assert.Contains("repeated after 1 min at the earliest", Summaries()[0]);
        Assert.Single(rig.LogText().Split('\n'), l => l.Contains("is failing, so events are NOT reaching it"));
        lock (backend.Events) Assert.Single(backend.Events, e => e.Event.Level == "ERROR");

        // A minute later the next change is logged, and the wait doubles.
        Interlocked.Exchange(ref now, 61_000);
        // On a busy machine the check that logs can miss one event's change; one more lost event (never fewer than 7) makes the next change.
        int next = 7;
        for (int attempt = 0; attempt < 3 && Summaries().Length < 2; attempt++)
        {
            Interlocked.Exchange(ref now, 61_000L * (attempt + 1));   // every attempt is at least a minute past the last logged line
            rig.Hub.Emit(Event(next++));
            await WaitAsync(() => Summaries().Length == 2, 4000);
        }
        Assert.True(Summaries().Length == 2, rig.LogText() + $"\n[diag] received={rig.Counter("received")} webhookSent={rig.Counter("webhookSent")} webhookFailed={rig.Counter("webhookFailed")} queueDepth={rig.Counter("queueDepth")} problem={rig.Status().Status?.LastProblem} state={rig.Status().Status?.State} backoff[{rig.BackoffState()}] now={Interlocked.Read(ref now)}");
        Assert.Matches(@"\((7|8|9) event\(s\) lost\)", Summaries()[1]);
        // The wait grows (1 min, then 2): the exact doubling is covered with a fake clock in CompanionRunnerTests. Here a busy
        // machine may log the line a little later than the clock moved, which can double the wait once more, so any grown
        // wait counts, and a failure shows the whole line (the assertion messages cut it short).
        Assert.True(System.Text.RegularExpressions.Regex.IsMatch(Summaries()[1], @"repeated after (2|4|8) min at the earliest"),
                    "the second summary did not carry a grown wait: " + Summaries()[1]);

        // Working again, then failing again: a new failure is logged at once.
        Volatile.Write(ref answer, 200);
        rig.Hub.Emit(Event(8));
        Assert.True(await WaitAsync(() => rig.BackoffIsReset(), 10000), rig.LogText() + $"\n[diag] backoff[{rig.BackoffState()}]");
        Volatile.Write(ref answer, 500);
        rig.Hub.Emit(Event(9));
        Assert.True(await WaitAsync(() => Summaries().Length == 3, 10000), rig.LogText());
        Assert.Contains("repeated after 1 min at the earliest", Summaries()[2]);
    }

    [Fact]
    public async Task A_destination_that_never_answers_fills_the_queue_and_events_are_dropped_and_counted_while_the_stream_keeps_flowing()
    {
        // The old in-core sink had a bounded queue of 4096 and dropped, counting, what did not fit. So does the Forwarder.
        using var stuck = new TcpListener(IPAddress.Loopback, 0);
        stuck.Start();
        var held = new List<TcpClient>();
        _ = Task.Run(async () => { while (true) { try { var c = await stuck.AcceptTcpClientAsync(); lock (held) held.Add(c); } catch { return; } } });
        string url = $"http://127.0.0.1:{((IPEndPoint)stuck.LocalEndpoint).Port}/hook";
        string cfg = WriteConfig(new { webhook = new { enabled = true, url } });
        string pipe = RandomPipe();
        var backend = new FakeBackend();
        var rig = NewRig(cfg, Track(NewHub(backend, pipe, b => b.EventBuffer = 20000)), backend, pipe);
        rig.Start();
        Assert.True(await rig.ReadyAsync());

        const int total = 4096 + 600;
        for (int i = 0; i < total; i++) rig.Hub.Emit(new BruceEvent { Level = "INFO", Message = "x" + i });
        Assert.True(await WaitAsync(() => rig.Counter("received") >= total - 50, 30000), "received " + rig.Counter("received"));
        Assert.True(await WaitAsync(() => rig.Counter("webhookDropped") > 0, 10000), rig.LogText());
        Assert.True(rig.Counter("queueDepth") > 0);
        Assert.Contains("send queue is full", rig.Status().Status!.LastProblem);
        stuck.Stop();
        lock (held) foreach (var c in held) c.Dispose();
    }

    [Fact]
    public async Task An_output_that_has_events_it_could_not_confirm_when_the_Forwarder_stops_tells_the_core_so_the_incident_file_has_it()
    {
        using var stuck = new TcpListener(IPAddress.Loopback, 0);
        stuck.Start();
        var held = new List<TcpClient>();
        _ = Task.Run(async () => { while (true) { try { var c = await stuck.AcceptTcpClientAsync(); lock (held) held.Add(c); } catch { return; } } });
        string url = $"http://127.0.0.1:{((IPEndPoint)stuck.LocalEndpoint).Port}/hook";
        string cfg = WriteConfig(new { webhook = new { enabled = true, url } });
        string pipe = RandomPipe();
        var backend = new FakeBackend();
        var rig = NewRig(cfg, Track(NewHub(backend, pipe)), backend, pipe);
        rig.Start();
        Assert.True(await rig.ReadyAsync());

        for (int i = 0; i < 30; i++) rig.Hub.Emit(new BruceEvent { Level = "INFO", Message = "x" + i });
        Assert.True(await WaitAsync(() => rig.Counter("received") >= 30, 10000), rig.LogText());
        await rig.StopAsync();

        Assert.True(await WaitAsync(() => { lock (backend.Events) return backend.Events.Any(e => e.Companion == "forwarder" && e.Event.Trigger == "unconfirmed at shutdown"); }, 5000), rig.LogText());
        stuck.Stop();
        lock (held) foreach (var c in held) c.Dispose();
    }

    // ------------------------------------------------------------------ cursor, gap

    [Fact]
    public async Task A_restarted_Forwarder_resumes_after_its_saved_cursor_and_sends_what_it_missed_once()
    {
        using var syslog = new LineCatcher();
        string cfg = WriteConfig(Telemetry(syslog: syslog));
        var backend = new FakeBackend();
        string pipe = RandomPipe();
        var hub = Track(NewHub(backend, pipe));

        var first = NewRig(cfg, hub, backend, pipe);
        first.Start();
        Assert.True(await first.ReadyAsync());
        for (int i = 1; i <= 3; i++) hub.Emit(Event(i));
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 3, 10000));
        Assert.Equal(0, await first.StopAsync());
        Assert.True(File.Exists(first.Paths.CursorFile("forwarder")), "the cursor was not saved");

        for (int i = 4; i <= 6; i++) hub.Emit(Event(i));                  // logged while the Forwarder is away

        var second = NewRig(cfg, hub, backend, pipe);
        second.Start();
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 6, 10000), $"{syslog.Lines.Length} lines\n{second.LogText()}");

        var numbers = syslog.Lines.Select(l => int.Parse(Regex.Match(l, @"event number (\d+)").Groups[1].Value)).ToList();
        Assert.Equal(new[] { 1, 2, 3, 4, 5, 6 }, numbers);                // each once, in order, none twice
        Assert.Equal(0, second.Counter("gaps"));
    }

    [Fact]
    public async Task Events_the_ring_no_longer_holds_are_announced_as_a_gap_logged_as_an_event_and_counted()
    {
        using var syslog = new LineCatcher();
        string cfg = WriteConfig(Telemetry(syslog: syslog));
        var backend = new FakeBackend();
        string pipe = RandomPipe();
        var hub = Track(NewHub(backend, pipe, b => b.EventBuffer = 5));
        int ring = hub.Status().RingCapacity;                              // the hub keeps a minimum, so ask it
        Assert.InRange(ring, 5, 64);

        var first = NewRig(cfg, hub, backend, pipe);
        first.Start();
        Assert.True(await first.ReadyAsync());
        hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 1, 10000));
        await first.StopAsync();

        for (int i = 2; i <= ring + 11; i++) hub.Emit(Event(i));          // ten more events than the ring holds

        var second = NewRig(cfg, hub, backend, pipe);
        second.Start();
        Assert.True(await WaitAsync(() => second.Counter("gaps") == 1, 10000), second.LogText());
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 1 + ring, 10000), $"{syslog.Lines.Length}\n{second.LogText()}");

        (string Companion, BruceEvent Event) gap;
        lock (backend.Events) gap = Assert.Single(backend.Events, e => e.Event.Message.Contains("missed core events", StringComparison.Ordinal));
        Assert.Equal("forwarder", gap.Companion);
        Assert.Equal("WARN", gap.Event.Level);
        Assert.Contains("missed core events", second.LogText());
    }

    // ------------------------------------------------------------------ config

    [Fact]
    public async Task A_change_to_the_outputs_in_the_config_is_applied_without_a_restart()
    {
        using var syslog = new LineCatcher();
        using var web = new OutputsTests.HttpCatcher();
        string cfg = WriteConfig(Telemetry());                            // everything off
        var rig = NewRig(cfg);
        rig.Start();
        Assert.True(await rig.ReadyAsync());
        Assert.Contains("no output is switched on", rig.Status().Status!.Detail);

        rig.Hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => rig.Counter("received") == 1, 5000));
        Assert.Empty(syslog.Lines);

        WriteConfig(Telemetry(syslog: syslog, webhook: web));              // switch both on
        Assert.True(await WaitAsync(() => rig.Status().Status?.Detail?.Contains("syslog tcp") == true, 10000), rig.LogText());
        rig.Hub.Emit(Event(2));
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 1 && web.Requests.Length == 1, 10000), $"syslog {syslog.Lines.Length} webhook {web.Requests.Length}\n{rig.LogText()}\n{(rig.Status().Status is { } st ? string.Join(',', st.Counters) + " | " + st.LastProblem : "no status file at this moment")}");
        Assert.Contains("event number 2", syslog.Lines[0]);
        Assert.Contains("outputs rebuilt", rig.LogText());

        WriteConfig(Telemetry(webhook: web));                              // and syslog off again
        Assert.True(await WaitAsync(() => rig.Status().Status?.Detail?.Contains("syslog tcp") == false, 10000));
        rig.Hub.Emit(Event(3));
        Assert.True(await WaitAsync(() => web.Requests.Length == 2, 10000));
        await Task.Delay(300);
        Assert.Single(syslog.Lines);
        // What the old sinks had sent before the change still counts in the totals.
        Assert.True(await WaitAsync(() => rig.Counter("webhookSent") == 2 && rig.Counter("syslogSent") == 1, 5000));
    }

    [Fact]
    public async Task Only_the_output_whose_settings_changed_is_made_again()
    {
        using var syslog = new LineCatcher();
        using var web = new OutputsTests.HttpCatcher(_ => (503, "Busy", "later"));
        string path = WriteConfig(Telemetry(syslog: syslog, webhook: web));
        var rig = NewRig(path);
        rig.Start();
        Assert.True(await rig.ReadyAsync());
        rig.Hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 1, 30000));

        // A setting that has nothing to do with the outputs.
        File.WriteAllText(path, JsonSerializer.Serialize(new { telemetry = Telemetry(syslog: syslog, webhook: web), detection = new { warnThreshold = 41 } }));
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddMinutes(1));
        await Task.Delay(500);                                             // several looks at the file (every 100 ms)
        rig.Hub.Emit(Event(2));
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 2, 30000));
        Assert.Equal(1, syslog.Connections);
        Assert.DoesNotContain("outputs rebuilt", rig.LogText());

        // The webhook's settings: syslog keeps its connection.
        using var other = new OutputsTests.HttpCatcher();
        WriteConfig(Telemetry(syslog: syslog, webhook: other));
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddMinutes(2));
        Assert.True(await WaitAsync(() => rig.LogText().Contains("outputs rebuilt"), 30000));
        rig.Hub.Emit(Event(3));
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 3 && other.Requests.Length >= 1, 30000));
        Assert.Equal(1, syslog.Connections);
        Assert.DoesNotContain("unconfirmed", rig.LogText());
    }

    [Fact]
    public async Task Syslog_without_a_server_name_sends_nothing_and_says_so()
    {
        var rig = NewRig(WriteConfig(new { format = "native", syslog = new { enabled = true, host = "", port = 514, protocol = "udp" } }));
        rig.Start();
        Assert.True(await rig.ReadyAsync());
        rig.Hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => rig.Counter("received") == 1, 30000));
        Assert.True(await WaitAsync(() => rig.Status().Status?.LastProblem?.Contains("telemetry.syslog.host is empty") == true, 30000), rig.LogText());
        Assert.Equal(CompanionStates.Degraded, rig.Status().Status!.State);
        Assert.Equal(0, rig.Counter("syslogSent"));
    }

    [Fact]
    public async Task A_login_in_the_webhook_address_signs_in_and_is_shown_nowhere()
    {
        const string password = "S3cret" + "Pass%40w0rd";
        int answers = 0;
        using var web = new OutputsTests.HttpCatcher(_ => Interlocked.Increment(ref answers) == 1 ? (200, "OK", "{}") : (500, "Error", "bad"));
        string url = $"http://elastic:{password}@127.0.0.1:{web.Port}/bruce/_doc?api_key=q" + "ueryS3cret";
        string path = WriteConfig(new { format = "native", webhook = new { enabled = true, url } });
        var rig = NewRig(path);
        rig.Start();
        Assert.True(await rig.ReadyAsync());
        rig.Hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => web.Requests.Length == 1, 30000));
        Assert.Contains("Authorization: Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("elastic:S3cret" + "Pass@w0rd")), web.Requests[0]);
        Assert.Contains("api_key=q" + "ueryS3cret", web.Requests[0]);
        rig.Hub.Emit(Event(2));
        Assert.True(await WaitAsync(() => rig.Backend.Events.Any(e => e.Event.Message.Contains("is failing")), 30000));

        var report = new StringWriter();
        BruceEDR.Hosting.OutputsCommandLine.Test(path, report, _ => null, json: true, _dir);
        var doctor = new StringWriter();
        ForwarderDoctor.Run(doctor, path, _dir, _ => null, _ => null, rig.Paths, _ => null);
        string all = string.Join("\n", rig.Backend.Events.Select(e => JsonSerializer.Serialize(e.Event))) + rig.LogText() + rig.Out + report + doctor +
                     LiveConfig.ReadLog(rig.Paths.StatusFile("forwarder"));
        foreach (string hidden in new[] { "S3cret" + "Pass", "ueryS3cret", "elastic" }) Assert.DoesNotContain(hidden, all);
        Assert.Contains($"http://127.0.0.1:{web.Port}", all);
        Assert.Contains("secretHeader", doctor.ToString());               // and it says where a login belongs
    }

    [Fact]
    public async Task A_new_secret_makes_the_webhook_again_and_leaves_syslog_alone()
    {
        using var syslog = new LineCatcher();
        using var web = new OutputsTests.HttpCatcher();
        string file = Path.Combine(_dir, "webhook.secret"), first = "first-" + "value", second = "second-" + "value";
        File.WriteAllText(file, first);
        var rig = NewRig(WriteConfig(new
        {
            format = "native", syslog = new { enabled = true, host = "127.0.0.1", port = syslog.Port, protocol = "tcp" },
            webhook = new { enabled = true, url = web.Url(), secretHeader = "Authorization", secretPrefix = "Bearer ", secretFile = file }
        }));
        rig.Start();
        Assert.True(await rig.ReadyAsync());
        rig.Hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => web.Requests.Length == 1 && syslog.Lines.Length == 1, 30000), rig.LogText());
        File.WriteAllText(file, second);
        Assert.True(await WaitAsync(() => rig.LogText().Contains("outputs rebuilt"), 30000));
        rig.Hub.Emit(Event(2));
        Assert.True(await WaitAsync(() => web.Requests.Length == 2 && syslog.Lines.Length == 2, 30000));
        Assert.Contains("Bearer " + second, web.Requests[1]);
        Assert.Equal(1, syslog.Connections);
        Assert.DoesNotContain(first, rig.LogText());
        Assert.DoesNotContain(second, rig.LogText());
    }

    [Fact]
    public async Task A_config_a_standard_user_can_change_is_refused_and_nothing_is_sent_until_it_is_protected()
    {
        using var syslog = new LineCatcher();
        string cfg = WriteConfig(Telemetry(syslog: syslog));
        string? risk = @"BUILTIN\Users can modify it";
        var rig = NewRig(cfg, writeRisk: _ => Volatile.Read(ref risk));
        rig.Start();
        Assert.True(await rig.ReadyAsync());

        Assert.True(await WaitAsync(() => rig.Status().Status?.State == CompanionStates.Degraded, 5000));
        Assert.Contains("not admin-only", rig.Status().Status!.LastProblem);
        rig.Hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => rig.Counter("notSent") == 1, 5000));
        await Task.Delay(300);
        Assert.Empty(syslog.Lines);

        Volatile.Write(ref risk, null);                                    // the file is locked down
        Assert.True(await WaitAsync(() => rig.Status().Status?.State == CompanionStates.Running, 10000), rig.LogText());
        rig.Hub.Emit(Event(2));
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 1, 10000));
    }

    [Theory]
    [InlineData("typo")]
    [InlineData("missing")]
    public async Task A_config_with_a_mistake_or_none_for_a_moment_keeps_the_outputs_that_run(string what)
    {
        using var syslog = new LineCatcher();
        string cfg = WriteConfig(Telemetry(syslog: syslog));
        var rig = NewRig(cfg);
        rig.Start();
        Assert.True(await rig.ReadyAsync());

        if (what == "missing") File.Delete(cfg);
        else
        {
            string text = File.ReadAllText(cfg);
            Assert.Contains("\"tcp\"", text);
            File.WriteAllText(cfg, text.Replace("\"tcp\"", "\"tpc\""));               // read as at a start, that is plain UDP
        }
        Assert.True(await WaitAsync(() => rig.LogText().Contains("keeping the outputs as they are"), 30000), rig.LogText());
        rig.Hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 1, 30000), rig.LogText());
    }

    [Fact]
    public async Task A_config_that_becomes_unusable_keeps_the_outputs_that_run_and_says_so_once()
    {
        using var syslog = new LineCatcher();
        string cfg = WriteConfig(Telemetry(syslog: syslog));
        var backend = new FakeBackend();
        var rig = NewRig(cfg, backend: backend);
        rig.Start();
        Assert.True(await rig.ReadyAsync());

        File.WriteAllText(cfg, "{ this is not json");
        Assert.True(await WaitAsync(() => rig.Status().Status?.State == CompanionStates.Degraded, 10000), rig.LogText());
        rig.Hub.Emit(Event(1));
        Assert.True(await WaitAsync(() => syslog.Lines.Length == 1, 10000));      // the old settings still send
        await Task.Delay(500);
        lock (backend.Events) Assert.Single(backend.Events, e => e.Event.Message.StartsWith("The Forwarder kept its old settings", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ the commands

    [Fact]
    public async Task Test_outputs_with_json_gives_one_parseable_report_and_sends_one_marked_event()
    {
        using var web = new OutputsTests.HttpCatcher();
        string cfg = WriteConfig(new
        {
            jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log"),
            webhook = new { enabled = true, url = web.Url() }
        });
        var output = new StringWriter();
        var forwarder = new ForwarderCompanion(new ForwarderOptions { InstallDirectory = _dir });

        int? code = await forwarder.RunCommandAsync(new[] { "--test-outputs", "--json", "--config", cfg }, output, TextReader.Null, NewContext(cfg));

        // The real trust check may refuse a config in the temp folder on some PCs; the report then says so and nothing was sent.
        var report = OutputTest.FromJson(output.ToString());
        Assert.NotNull(report);
        if (report!.Refusal.Length > 0) { Assert.Equal(2, code); Assert.Empty(web.Requests); return; }
        Assert.Equal(0, code);
        Assert.StartsWith("bruce-output-test-", report.Marker);
        Assert.Contains(report.Results, r => r.Output == "webhook" && r.Status == OutputTestStatus.Ok);
        Assert.Contains(report.Results, r => r.Output == "syslog" && r.Status == OutputTestStatus.Off);
        string body = OutputsTests.HttpCatcher.Body(Assert.Single(web.Requests));
        Assert.Contains(report.Marker, body);
        Assert.Single(output.ToString().Trim().Split('\n'));              // one line of JSON, nothing else on stdout
    }

    [Fact]
    public void Test_outputs_json_on_a_config_users_can_change_sends_nothing_and_says_why()
    {
        using var web = new OutputsTests.HttpCatcher();
        string cfg = WriteConfig(new { webhook = new { enabled = true, url = web.Url() } });
        var output = new StringWriter();

        int code = OutputsCommandLine.Test(cfg, output, _ => @"BUILTIN\Users can modify it", json: true);

        Assert.Equal(2, code);
        var report = OutputTest.FromJson(output.ToString())!;
        Assert.Empty(report.Results);
        Assert.Contains("Users can modify it", report.Refusal);
        Assert.Empty(web.Requests);
    }

    [Fact]
    public void Test_outputs_json_with_a_working_webhook_reports_it_and_a_failing_one_exits_1()
    {
        using var web = new OutputsTests.HttpCatcher();
        string cfg = WriteConfig(new
        {
            jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log"),
            webhook = new { enabled = true, url = web.Url() }
        });
        var output = new StringWriter();
        Assert.Equal(0, OutputsCommandLine.Test(cfg, output, _ => null, json: true, baseDirectory: _dir));
        var ok = OutputTest.FromJson(output.ToString())!;
        Assert.Equal(OutputTestStatus.Ok, ok.Results.Single(r => r.Output == "webhook").Status);
        Assert.Contains(ok.Marker, OutputsTests.HttpCatcher.Body(Assert.Single(web.Requests)));

        using var broken = new OutputsTests.HttpCatcher(_ => (403, "Forbidden", "no"));
        string bad = WriteConfig(new { webhook = new { enabled = true, url = broken.Url() } }, "bad.config.json");
        output = new StringWriter();
        Assert.Equal(1, OutputsCommandLine.Test(bad, output, _ => null, json: true, baseDirectory: _dir));
        var failed = OutputTest.FromJson(output.ToString())!;
        var row = failed.Results.Single(r => r.Output == "webhook");
        Assert.Equal(OutputTestStatus.Failed, row.Status);
        Assert.Contains("403", row.Detail);
        Assert.NotEmpty(row.Advice);
    }

    [Fact]
    public void Without_the_Forwarder_installed_the_old_commands_and_the_apps_test_button_say_which_feature_to_add()
    {
        var options = new CompanionPassThroughOptions { BaseDirectory = Path.Combine(_dir, "nothing-here") };
        Directory.CreateDirectory(options.BaseDirectory!);

        var said = new StringWriter();
        int code = CompanionPassThrough.Run(CompanionNames.Forwarder, new[] { "--test-outputs" }, said, TextReader.Null, options);
        Assert.Equal(CompanionPassThrough.NotRun, code);
        Assert.Contains("Forwarder", said.ToString());
        Assert.Contains("not installed", said.ToString());

        var report = OutputTest.RunViaForwarder(Path.Combine(_dir, "bruce.config.json"), options);
        Assert.StartsWith("Needs the Forwarder:", report.Refusal);
        Assert.Contains("add the feature 'Forwarder'", report.Refusal);
        Assert.Empty(report.Results);
    }

    [Fact]
    public void The_core_runs_the_two_moved_commands_through_the_Forwarder_and_has_no_sink_or_output_test_of_its_own()
    {
        string program = File.ReadAllText(Path.Combine(TeachingFixtures.RepoRoot(), "Program.cs"));
        int at = program.IndexOf("LaunchMode.TestOutputs", StringComparison.Ordinal);
        Assert.True(at > 0);
        string block = program[at..program.IndexOf("ConvertReplay", at, StringComparison.Ordinal)];
        Assert.Contains("LaunchMode.SetWebhookSecret", block);
        Assert.Contains("CompanionPassThrough.Run(BruceEDR.Companions.CompanionNames.Forwarder", block);
        Assert.DoesNotContain("OutputsCommandLine", program);

        // The core assembly has no network sink, no output factory and no output test: those are the Forwarder's.
        var core = typeof(Composition).Assembly;
        var names = core.GetTypes().Select(t => t.Name).ToHashSet();
        foreach (var type in new[] { "SyslogSink", "WebhookSink", "OutputSinks", "OutputTester", "OutputsCommandLine", "SplunkHec", "SyslogTlsOptions", "WebhookOptions" })
            Assert.DoesNotContain(type, names);
        Assert.Equal("BruceEDR.Forwarder", typeof(SyslogSink).Assembly.GetName().Name);
        Assert.Equal("BruceEDR.Forwarder", typeof(WebhookSink).Assembly.GetName().Name);
    }

    [Fact]
    public void Set_webhook_secret_needs_an_elevated_console_and_two_equal_entries_and_never_echoes_the_secret()
    {
        var output = new StringWriter();
        var error = new StringWriter();
        Assert.Equal(1, OutputsCommandLine.SetWebhookSecret(output, error, new StringReader("a\na\n"), elevated: () => false));
        Assert.Contains("elevated console", error.ToString());

        output = new StringWriter(); error = new StringWriter();
        string target = Path.Combine(_dir, "nope.secret");
        Assert.Equal(1, OutputsCommandLine.SetWebhookSecret(output, error, new StringReader(Secret + "\nsomething-else\n"), elevated: () => true, secretPath: target));
        Assert.Contains("differ", error.ToString());
        Assert.False(File.Exists(target));
        Assert.DoesNotContain(Secret, output.ToString() + error);
    }

    // ------------------------------------------------------------------ the doctor and the paths

    [Fact]
    public void The_Forwarders_doctor_checks_the_config_and_the_secret_file_and_sends_nothing()
    {
        using var web = new OutputsTests.HttpCatcher();
        string secretFile = Path.Combine(_dir, "webhook.secret");
        File.WriteAllText(secretFile, Secret);
        string cfg = WriteConfig(new
        {
            webhook = new { enabled = true, url = "https://siem.example.test/hook?token=URL-TOKEN", secretHeader = "Authorization", secretFile }
        });

        var ok = new StringWriter();
        int rc = ForwarderDoctor.Run(ok, cfg, _dir, secretFileRisk: _ => null, configWriteRisk: _ => null, paths: TempPaths(Path.Combine(_dir, "c1")));
        Assert.Contains("can be read from the file", ok.ToString());
        Assert.DoesNotContain(Secret, ok.ToString());
        Assert.DoesNotContain("URL-TOKEN", ok.ToString());
        Assert.Equal(0, rc);                                               // the Forwarder itself not running is a note, not a failure
        Assert.DoesNotContain("[FAIL]", ok.ToString());

        var loose = new StringWriter();
        rc = ForwarderDoctor.Run(loose, cfg, _dir, secretFileRisk: _ => "it can be read by BUILTIN\\Users", configWriteRisk: _ => null, paths: TempPaths(Path.Combine(_dir, "c2")));
        Assert.Equal(2, rc);
        Assert.Contains("is not private", loose.ToString());

        var untrusted = new StringWriter();
        rc = ForwarderDoctor.Run(untrusted, cfg, _dir, configWriteRisk: _ => "BUILTIN\\Users can modify it", paths: TempPaths(Path.Combine(_dir, "c3")));
        Assert.Equal(2, rc);
        Assert.Contains("does not start on it", untrusted.ToString());
        Assert.Empty(web.Requests);
    }

    [Fact]
    public void A_relative_path_in_the_config_means_beside_the_agent_not_beside_the_Forwarder()
    {
        string agent = Path.Combine(_dir, "agent");
        string companions = Path.Combine(agent, "companions");
        Directory.CreateDirectory(companions);
        File.WriteAllText(Path.Combine(agent, "BruceEDR.exe"), "x");

        Assert.Equal(agent, ForwarderPaths.InstallDirectory(companions + Path.DirectorySeparatorChar).TrimEnd(Path.DirectorySeparatorChar));
        Assert.Equal(agent, ForwarderPaths.InstallDirectory(agent + Path.DirectorySeparatorChar).TrimEnd(Path.DirectorySeparatorChar));
        Assert.Equal(Path.Combine(agent, "incidents.jsonl"), ForwarderPaths.Resolve("incidents.jsonl", agent));
        Assert.Equal(@"C:\ProgramData\x.secret", ForwarderPaths.Resolve(@"C:\ProgramData\x.secret", agent));
        Assert.Equal(Path.Combine(agent, "webhook.secret"), WebhookSecret.ResolveFile("webhook.secret", agent));
    }

    // ------------------------------------------------------------------ the core without a Forwarder

    private static CompanionStatusReading Reading(CompanionFreshness f) => f == CompanionFreshness.Fresh
        ? new(f, new CompanionStatus { Name = "forwarder", WrittenUtc = DateTime.UtcNow }, null)
        : new(f, null, null);

    [Fact]
    public void The_core_names_the_missing_Forwarder_only_when_an_output_is_on_and_the_Forwarder_is_not_running()
    {
        var off = new TelemetryConfig();
        var syslogOn = new TelemetryConfig { Syslog = new SyslogConfig { Enabled = true, Host = "h" } };
        var webhookOn = new TelemetryConfig { Webhook = new WebhookConfig { Enabled = true, Url = "https://siem.example.test/x" } };
        var webhookNoUrl = new TelemetryConfig { Webhook = new WebhookConfig { Enabled = true } };

        Assert.Null(ForwarderNotice.Message(off, Reading(CompanionFreshness.Missing)));
        Assert.Null(ForwarderNotice.Message(webhookNoUrl, Reading(CompanionFreshness.Missing)));          // the old core built no sink for it either
        Assert.Null(ForwarderNotice.Message(syslogOn, Reading(CompanionFreshness.Fresh)));
        foreach (var f in new[] { CompanionFreshness.Missing, CompanionFreshness.Stale, CompanionFreshness.Damaged })
        {
            string m = ForwarderNotice.Message(syslogOn, Reading(f))!;
            // An installed one that stands still is to be started; "add the feature" is for a PC that does not have it.
            bool installed = f == CompanionFreshness.Stale;
            Assert.Contains("syslog (telemetry) is sent by the Forwarder companion, which is " + (installed ? "installed and " : "") + "not running", m);
            Assert.Contains(installed ? "sc start BruceEDRForwarder" : "BruceEDR.Forwarder.exe --install", m);
        }
        Assert.Contains("webhook (telemetry) is sent", ForwarderNotice.Message(webhookOn, Reading(CompanionFreshness.Missing))!);
        Assert.Contains("syslog and webhook (telemetry) are sent", ForwarderNotice.Message(
            new TelemetryConfig { Syslog = syslogOn.Syslog, Webhook = webhookOn.Webhook }, Reading(CompanionFreshness.Missing))!);

        var lines = new List<string>();
        ForwarderNotice.Start(() => syslogOn, lines.Add, () => throw new IOException("status folder gone"));      // a notice never stops the engine
        Assert.Empty(lines);
        ForwarderNotice.Start(() => syslogOn, lines.Add, () => Reading(CompanionFreshness.Missing));
        Assert.Single(lines);
    }

    private sealed class CaptureSink : IEventSink
    {
        private readonly object _gate = new();
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_gate) _events.Add(e); }
        public BruceEvent[] Snapshot() { lock (_gate) return _events.ToArray(); }
        public void Dispose() { }
    }

    [Fact]
    public async Task A_core_with_syslog_and_a_webhook_switched_on_builds_neither_and_says_so_once_when_it_starts()
    {
        using var syslog = new LineCatcher();
        using var web = new OutputsTests.HttpCatcher();
        string cfg = Path.Combine(_dir, "core.config.json");
        File.WriteAllText(cfg, JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["detection"] = new { enableRuleEngine = false },
            ["intel"] = new { enabled = false },
            ["response"] = new { mode = "monitor", useEncryptedVault = false, isolationAllowlist = Array.Empty<string>() },
            ["watchlist"] = new { enabled = false },
            ["telemetry"] = new
            {
                jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log"),
                syslog = new { enabled = true, host = "127.0.0.1", port = syslog.Port, protocol = "tcp" },
                webhook = new { enabled = true, url = web.Url() }
            }
        }));
        var sink = new CaptureSink();

        var previous = ForwarderNotice.StatusReader;
        ForwarderNotice.StatusReader = () => Reading(CompanionFreshness.Missing);
        try
        {
            using var comp = Composition.Build(cfg, sink);
            comp.Log.Info("a normal event");
            comp.Log.Warn("a warning");
            await Task.Delay(700);

            var notices = sink.Snapshot().Where(e => e.Message.Contains("sent by the Forwarder companion, which is not running", StringComparison.Ordinal)).ToList();
            Assert.Single(notices);
            Assert.Equal("INFO", notices[0].Level);
            Assert.Contains("syslog and webhook (telemetry) are sent by the Forwarder companion", notices[0].Message);
            // Nothing connected and nothing was posted: the core has no network sink of its own.
            Assert.Empty(syslog.Lines);
            Assert.Empty(web.Requests);
        }
        finally { ForwarderNotice.StatusReader = previous; }
    }

    [Fact]
    public void A_reload_that_switches_an_output_on_says_again_that_the_Forwarder_sends_it()
    {
        string cfg = Path.Combine(_dir, "core3.config.json");
        void Write(bool syslogOn) => LiveConfig.Save(cfg, JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["detection"] = new { enableRuleEngine = false },
            ["intel"] = new { enabled = false },
            ["response"] = new { mode = "monitor", useEncryptedVault = false, isolationAllowlist = Array.Empty<string>() },
            ["watchlist"] = new { enabled = false },
            ["telemetry"] = new
            {
                jsonlPath = Path.Combine(_dir, "incidents3.jsonl"), auditPath = Path.Combine(_dir, "audit3.log"),
                syslog = new { enabled = syslogOn, host = "127.0.0.1", port = 9, protocol = "tcp" }
            }
        }));
        Write(false);
        var sink = new CaptureSink();
        var previous = ForwarderNotice.StatusReader;
        ForwarderNotice.StatusReader = () => Reading(CompanionFreshness.Missing);
        try
        {
            using var comp = Composition.Build(cfg, sink);
            bool Notice(BruceEvent e) => e.Message.Contains("sent by the Forwarder companion, which is not running", StringComparison.Ordinal);
            Assert.DoesNotContain(sink.Snapshot(), Notice);               // nothing is on: nothing to say

            Write(true);
            comp.ReloadConfig();
            Assert.Single(sink.Snapshot(), Notice);
            comp.ReloadConfig();
            Assert.Equal(2, sink.Snapshot().Count(Notice));               // once for each reload that has an output on
        }
        finally { ForwarderNotice.StatusReader = previous; }
    }

    [Fact]
    public async Task A_core_whose_Forwarder_runs_stays_quiet_about_it()
    {
        using var syslog = new LineCatcher();
        string cfg = Path.Combine(_dir, "core2.config.json");
        File.WriteAllText(cfg, JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["detection"] = new { enableRuleEngine = false },
            ["intel"] = new { enabled = false },
            ["response"] = new { mode = "monitor", useEncryptedVault = false, isolationAllowlist = Array.Empty<string>() },
            ["watchlist"] = new { enabled = false },
            ["telemetry"] = new
            {
                jsonlPath = Path.Combine(_dir, "incidents2.jsonl"), auditPath = Path.Combine(_dir, "audit2.log"),
                syslog = new { enabled = true, host = "127.0.0.1", port = syslog.Port, protocol = "tcp" }
            }
        }));
        var sink = new CaptureSink();
        var previous = ForwarderNotice.StatusReader;
        ForwarderNotice.StatusReader = () => Reading(CompanionFreshness.Fresh);
        try
        {
            using var comp = Composition.Build(cfg, sink);
            await Task.Delay(200);
            Assert.DoesNotContain(sink.Snapshot(), e => e.Message.Contains("Forwarder", StringComparison.Ordinal));
        }
        finally { ForwarderNotice.StatusReader = previous; }
    }

    // ------------------------------------------------------------------ helper

    private CompanionContext NewContext(string configPath)
    {
        var client = Track(new CompanionClient(new CompanionClientOptions { Name = "forwarder", Version = "t", Subscribe = false, PipeName = RandomPipe() }));
        var descriptor = new ForwarderCompanion().Descriptor;
        return new CompanionContext(descriptor, client, TempPaths(Path.Combine(_dir, "ctx")), configPath, _ => { }, _ => { }, CancellationToken.None, "t");
    }
}
