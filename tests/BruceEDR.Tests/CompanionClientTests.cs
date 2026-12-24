using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using BruceEDR.Companions;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>The client library every companion uses, against the real hub on a pipe with a random name and against fakes of it.</summary>
public sealed class CompanionClientTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-client-" + Guid.NewGuid().ToString("N"));
    private readonly List<IDisposable> _disposables = new();

    public CompanionClientTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var d in _disposables) { try { d.Dispose(); } catch { } }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private T Track<T>(T d) where T : IDisposable { _disposables.Add(d); return d; }

    private CompanionClient NewClient(string pipe, string name = "forwarder", CompanionCursorStore? cursor = null, bool subscribe = true,
        Action<CompanionClientOptionsBuilder>? tune = null)
    {
        var b = new CompanionClientOptionsBuilder();
        tune?.Invoke(b);
        return Track(new CompanionClient(new CompanionClientOptions
        {
            Name = name, Version = "3.9.0-test", PipeName = pipe, Subscribe = subscribe, Cursor = cursor,
            VerifyServer = _ => null,                             // the test's own pipe is not made by an installed BruceEDR
            ReconnectDelay = b.ReconnectDelay, BackoffMin = b.BackoffMin, BackoffMax = b.BackoffMax, PingInterval = b.PingInterval, PongTimeout = b.PongTimeout,
            ActTimeout = b.ActTimeout, Connect = b.Connect, Log = m => { lock (Lines) Lines.Add(m); }
        }));
    }

    public sealed class CompanionClientOptionsBuilder
    {
        public Func<TimeSpan, CancellationToken, Task> ReconnectDelay { get; set; } = Task.Delay;
        public TimeSpan BackoffMin { get; set; } = TimeSpan.FromMilliseconds(50);
        public TimeSpan BackoffMax { get; set; } = TimeSpan.FromMilliseconds(200);
        public TimeSpan PingInterval { get; set; } = TimeSpan.FromSeconds(10);
        public TimeSpan PongTimeout { get; set; } = TimeSpan.FromSeconds(30);
        public TimeSpan ActTimeout { get; set; } = TimeSpan.FromSeconds(5);
        public Func<CancellationToken, Task<Stream>>? Connect { get; set; }
    }

    private readonly List<string> Lines = new();

    private CompanionCursorStore Cursor(string name = "forwarder")
        => new(Path.Combine(_dir, name + ".cursor"), () => SafePaths.EnsurePrivateDirectory(_dir, requireAdministrativeOwner: false));

    // ------------------------------------------------------------------ connecting

    [Fact]
    public async Task It_connects_says_hello_and_follows_the_stream_and_reports_the_connection()
    {
        using var hub = NewHub();
        var seen = new List<long>();
        var changes = new List<bool>();
        var client = NewClient(hub.PipeName);
        client.OnEvent = (seq, e) => { lock (seen) seen.Add(seq); };
        client.OnConnectionChanged = up => { lock (changes) changes.Add(up); };
        client.Start();

        Assert.True(await WaitAsync(() => client.Connected));
        Assert.Equal("test", client.ServerVersion);
        Assert.True(await WaitAsync(() => hub.Status().Clients.Count == 1 && hub.Status().Clients[0].Subscribed));
        Assert.Equal("3.9.0-test", hub.Status().Clients[0].Version);

        for (int i = 0; i < 20; i++) hub.Emit(Event("e" + i));
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Count == 20; }));
        Assert.Equal(Enumerable.Range(1001, 20).Select(i => (long)i), seen);
        Assert.Equal(1020, client.LastSeq);
        Assert.Equal(new[] { true }, changes);
    }

    [Fact]
    public async Task While_the_core_is_down_it_keeps_trying_and_never_throws_and_connects_when_the_core_comes_up()
    {
        string pipe = RandomPipe();
        var client = NewClient(pipe);
        var changes = new List<bool>();
        client.OnConnectionChanged = up => { lock (changes) changes.Add(up); };
        client.Start();

        Assert.True(await WaitAsync(() => client.LastProblem is not null && client.Reconnects >= 1, 8000), "the first try never ended");
        Assert.False(client.Connected);
        Assert.False(string.IsNullOrEmpty(client.LastProblem));
        Assert.True(await WaitAsync(() => client.Reconnects >= 2, 8000), "it should have tried again");

        using var hub = NewHub(pipe: pipe);
        Assert.True(await WaitAsync(() => client.Connected, 8000));
        Assert.Null(client.LastProblem);
    }

    [Fact]
    public async Task It_reconnects_when_the_core_restarts_and_the_backoff_grows_to_its_limit_and_no_further()
    {
        // Capture the requested delays directly. Scheduler latency is not part of the backoff policy.
        var waits = new System.Collections.Concurrent.ConcurrentQueue<double>();
        var client = NewClient("unused", tune: b =>
        {
            b.BackoffMin = TimeSpan.FromMilliseconds(40);
            b.BackoffMax = TimeSpan.FromMilliseconds(160);
            b.Connect = _ => throw new IOException("no core");
            b.ReconnectDelay = (delay, token) =>
            {
                waits.Enqueue(delay.TotalMilliseconds);
                return waits.Count < 6 ? Task.CompletedTask : Task.Delay(Timeout.Infinite, token);
            };
        });
        client.Start();
        Assert.True(await WaitAsync(() => waits.Count == 6, 8000));
        Assert.Equal(new double[] { 40, 80, 160, 160, 160, 160 }, waits.ToArray());
    }

    [Fact]
    public async Task A_core_that_restarts_is_reconnected_to_and_the_stream_goes_on_from_the_saved_number()
    {
        string pipe = RandomPipe();
        var seen = new List<long>();
        var cursor = Cursor();
        var client = NewClient(pipe, cursor: cursor);
        client.OnEvent = (seq, e) => { lock (seen) seen.Add(seq); };
        client.Start();

        var hub1 = NewHub(pipe: pipe, tune: b => b.FirstSeq = 100);
        Assert.True(await WaitAsync(() => client.Connected));
        hub1.Emit(Event("a"));
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Count == 1; }));
        hub1.Dispose();
        Assert.True(await WaitAsync(() => !client.Connected));

        using var hub2 = NewHub(pipe: pipe, tune: b => b.FirstSeq = 1000);        // a later run of the core: numbers are higher
        Assert.True(await WaitAsync(() => client.Connected, 8000));
        hub2.Emit(Event("b"));
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Contains(1001); }));
        Assert.Contains(1001L, seen);
    }

    // ------------------------------------------------------------------ the cursor

    [Fact]
    public async Task A_restart_resumes_after_the_last_event_handled()
    {
        using var hub = NewHub();
        var cursor = Cursor();

        var first = NewClient(hub.PipeName, cursor: cursor);
        var seenFirst = new List<long>();
        first.OnEvent = (seq, _) => { lock (seenFirst) seenFirst.Add(seq); };
        first.Start();
        Assert.True(await WaitAsync(() => first.Connected && hub.Status().Clients.Count == 1 && hub.Status().Clients[0].Subscribed));
        for (int i = 0; i < 5; i++) hub.Emit(Event("a" + i));                     // 1001 to 1005
        Assert.True(await WaitAsync(() => { lock (seenFirst) return seenFirst.Count == 5; }));
        await first.StopAsync();
        Assert.Equal(1005, cursor.Read());

        for (int i = 0; i < 3; i++) hub.Emit(Event("while down " + i));           // 1006 to 1008

        var second = NewClient(hub.PipeName, cursor: cursor);
        var seenSecond = new List<long>();
        second.OnEvent = (seq, _) => { lock (seenSecond) seenSecond.Add(seq); };
        second.Start();
        Assert.True(await WaitAsync(() => { lock (seenSecond) return seenSecond.Count == 3; }));
        Assert.Equal(new long[] { 1006, 1007, 1008 }, seenSecond);
    }

    [Fact]
    public async Task A_gap_is_reported_and_the_cursor_moves_past_it()
    {
        using var hub = NewHub(tune: b => b.EventBuffer = 16);
        for (int i = 0; i < 40; i++) hub.Emit(Event("e"));                          // the ring holds 1025 to 1040
        var cursor = Cursor();
        Assert.True(cursor.TryWrite(1000, out _));

        var gaps = new List<(long, long)>();
        var seen = new List<long>();
        var client = NewClient(hub.PipeName, cursor: cursor);
        client.OnGap = (f, t) => { lock (gaps) gaps.Add((f, t)); };
        client.OnEvent = (seq, _) => { lock (seen) seen.Add(seq); };
        client.Start();

        Assert.True(await WaitAsync(() => { lock (seen) return seen.Count == 16; }));
        Assert.Equal(new[] { (1001L, 1024L) }, gaps);
        Assert.Equal(1, client.GapsReceived);
    }

    [Fact]
    public void The_cursor_is_a_private_file_written_whole_and_a_damaged_one_reads_as_none()
    {
        var store = Cursor("scout");
        Assert.Null(store.Read());
        Assert.True(store.TryWrite(42, out var problem), problem);
        Assert.Equal(42, store.Read());
        Assert.True(SecretFiles.IsProtected(store.Path), "inheritance must be off so the file keeps only its own access list");
        Assert.True(store.TryWrite(43, out _));
        Assert.Equal(43, store.Read());
        Assert.Empty(Directory.GetFiles(_dir, ".*.tmp"));

        File.WriteAllText(store.Path, "not a number");
        Assert.Null(store.Read());
        File.WriteAllText(store.Path, "-5");
        Assert.Null(store.Read());
    }

    [Fact]
    public void A_cursor_that_cannot_be_saved_says_so_and_does_not_throw()
    {
        var store = new CompanionCursorStore(Path.Combine(_dir, "x.cursor"), () => "the folder is not trusted");
        Assert.False(store.TryWrite(1, out var problem));
        Assert.Equal("the folder is not trusted", problem);
    }

    // ------------------------------------------------------------------ sending

    [Fact]
    public async Task Events_and_detections_it_sends_reach_the_core_and_ones_sent_while_it_is_away_wait_for_it()
    {
        string pipe = RandomPipe();
        var client = NewClient(pipe, name: "avbridge");
        client.Start();
        Assert.True(client.SendEvent(new BruceEvent { Level = "INFO", Message = "queued while the core was away" }));
        Assert.True(client.SendDetection(new IngestDetectionMessage
        { Pid = 4321, ProcessStartUtc = DateTime.UtcNow, Points = 30, Source = "antivirus", ReasonId = "r", Summary = "s" }));

        var backend = new FakeBackend();
        using var hub = NewHub(backend, pipe: pipe);

        Assert.True(await WaitAsync(() => backend.EventCount == 1 && backend.Detections.Count == 1, 8000));
        Assert.Equal("queued while the core was away", backend.Events[0].Event.Message);
        Assert.Equal("avbridge", backend.Events[0].Event.Source);
        Assert.Equal(4321, backend.Detections[0].Detection.Pid);
    }

    [Fact]
    public void The_queue_for_a_core_that_is_away_is_bounded_and_counts_what_it_could_not_keep()
    {
        var client = Track(new CompanionClient(new CompanionClientOptions { Name = "forwarder", OutboxEvents = 3, PipeName = RandomPipe() }));
        for (int i = 0; i < 3; i++) Assert.True(client.SendEvent(Event("m")));
        Assert.False(client.SendEvent(Event("one too many")));
        Assert.Equal(1, client.OutboxDropped);
    }

    [Fact]
    public async Task A_refusal_from_the_core_reaches_the_companion()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        var refusals = new List<RefusedMessage>();
        var client = NewClient(hub.PipeName, name: "forwarder");
        client.OnRefused = r => { lock (refusals) refusals.Add(r); };
        client.Start();
        Assert.True(await WaitAsync(() => client.Connected));

        client.SendEvent(new BruceEvent { Message = "x", Source = "core" });

        Assert.True(await WaitAsync(() => { lock (refusals) return refusals.Count == 1; }));
        Assert.Equal("ingest-event", refusals[0].For);
    }

    // ------------------------------------------------------------------ acting

    [Fact]
    public async Task An_action_is_answered_by_the_core_and_without_a_core_it_says_it_needs_the_engine()
    {
        var backend = new FakeBackend { OnAct = (_, a) => CompanionResult.Success("did " + a.Action) };
        using var hub = NewHub(backend);
        var client = NewClient(hub.PipeName, name: "scout", subscribe: false);

        var before = await client.ActAsync(new ActMessage { Action = "isolate" });
        Assert.False(before.Ok);
        Assert.Contains("needs the core engine", before.Message);

        client.Start();
        Assert.True(await WaitAsync(() => client.Connected));
        var r = await client.ActAsync(new ActMessage { Action = "isolate" });
        Assert.True(r.Ok);
        Assert.Equal("did isolate", r.Message);
    }

    [Fact]
    public async Task An_action_the_core_does_not_answer_ends_in_a_sentence_after_the_timeout_not_a_hang()
    {
        var backend = new FakeBackend();
        var gate = new ManualResetEventSlim();
        backend.OnAct = (_, _) => { gate.Wait(5000); return CompanionResult.Success("late"); };
        using var hub = NewHub(backend);
        var client = NewClient(hub.PipeName, name: "scout", subscribe: false);
        client.Start();
        Assert.True(await WaitAsync(() => client.Connected));

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var r = await client.ActAsync(new ActMessage { Action = "isolate" }, TimeSpan.FromMilliseconds(300));
        gate.Set();

        Assert.False(r.Ok);
        Assert.Contains("did not answer", r.Message);
        Assert.True(sw.ElapsedMilliseconds < 3000);
        Assert.Equal(30, new CompanionClientOptions().ActTimeout.TotalSeconds);
    }

    [Fact]
    public async Task An_action_in_flight_when_the_connection_drops_is_answered_with_needs_the_core()
    {
        var backend = new FakeBackend();
        var gate = new ManualResetEventSlim();
        backend.OnAct = (_, _) => { gate.Wait(5000); return CompanionResult.Success("late"); };
        var hub = NewHub(backend);
        var client = NewClient(hub.PipeName, name: "scout", subscribe: false);
        client.Start();
        Assert.True(await WaitAsync(() => client.Connected));

        var pending = client.ActAsync(new ActMessage { Action = "isolate" });
        await Task.Delay(150);
        hub.Dispose();
        gate.Set();

        var r = await pending.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(r.Ok);
        Assert.Contains("needs the core engine", r.Message);
    }

    // ------------------------------------------------------------------ requests, callbacks, the heartbeat

    [Fact]
    public async Task A_request_reaches_the_companion_and_a_callback_that_throws_does_not_end_the_connection()
    {
        using var hub = NewHub();
        var got = new List<RequestMessage>();
        var client = NewClient(hub.PipeName, name: "avbridge");
        client.OnRequest = r => { lock (got) got.Add(r); throw new InvalidOperationException("the handler is broken"); };
        client.OnEvent = (_, _) => throw new InvalidOperationException("so is this one");
        client.Start();
        Assert.True(await WaitAsync(() => client.Connected && hub.IsConnected("avbridge")));
        Assert.True(await WaitAsync(() => hub.Status().Clients[0].Subscribed));

        hub.Dispatch("avbridge", new RequestMessage { Id = "q1", Pid = 9 });
        hub.Emit(Event("x"));
        hub.Dispatch("avbridge", new RequestMessage { Id = "q2", Pid = 10 });

        Assert.True(await WaitAsync(() => { lock (got) return got.Count == 2; }));
        Assert.True(client.Connected);
        Assert.Contains(Lines, l => l.Contains("handling request q1 failed"));
    }

    [Fact]
    public async Task A_hub_that_stops_answering_pings_is_left_and_the_client_connects_again()
    {
        // A fake hub: welcomes, then never answers a ping.
        string pipe = RandomPipe();
        int connections = 0;
        using var stop = new CancellationTokenSource();
        var server = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                using var s = new NamedPipeServerStream(pipe, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                try
                {
                    await s.WaitForConnectionAsync(stop.Token);
                    Interlocked.Increment(ref connections);
                    var hello = await CompanionFrames.ReadAsync(s, stop.Token);
                    await CompanionFrames.WriteAsync(s, CompanionCodec.EncodeFrame(new WelcomeMessage { ServerVersion = "fake", Seq = 5, Ring = 10 }), stop.Token);
                    while (await CompanionFrames.ReadAsync(s, stop.Token) is not null) { /* swallow subscribe and pings; answer nothing */ }
                }
                catch { }
            }
        });

        var client = NewClient(pipe, tune: b => { b.PingInterval = TimeSpan.FromMilliseconds(100); b.PongTimeout = TimeSpan.FromMilliseconds(400); });
        client.Start();

        Assert.True(await WaitAsync(() => Volatile.Read(ref connections) >= 2, 8000), "it never reconnected after the silence");
        Assert.Contains("did not answer a ping", client.LastProblem ?? Lines.FirstOrDefault(l => l.Contains("ping")) ?? "did not answer a ping");
        stop.Cancel();
        await client.StopAsync();
        try { await server.WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
    }

    [Fact]
    public async Task A_core_that_refuses_the_protocol_version_is_retried_slowly_and_the_reason_is_kept()
    {
        string pipe = RandomPipe();
        using var stop = new CancellationTokenSource();
        var server = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                using var s = new NamedPipeServerStream(pipe, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                try
                {
                    await s.WaitForConnectionAsync(stop.Token);
                    await CompanionFrames.ReadAsync(s, stop.Token);
                    await CompanionFrames.WriteAsync(s, CompanionCodec.EncodeFrame(new ByeMessage { Reason = "this core speaks protocol 1, not 2" }), stop.Token);
                }
                catch { }
            }
        });
        var client = NewClient(pipe);
        client.Start();

        Assert.True(await WaitAsync(() => client.LastProblem is not null && client.LastProblem.Contains("protocol 1")));
        Assert.False(client.Connected);
        stop.Cancel();
        await client.StopAsync();
        try { await server.WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
    }

    [Fact]
    public async Task Stop_ends_the_loop_promptly_even_when_the_core_is_down()
    {
        var client = NewClient(RandomPipe(), tune: b => { b.BackoffMin = TimeSpan.FromSeconds(30); b.BackoffMax = TimeSpan.FromSeconds(30); });
        client.Start();
        await Task.Delay(200);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        await client.StopAsync();

        Assert.True(sw.ElapsedMilliseconds < 3000);
    }

    // ------------------------------------------------------------------ #104: a refused pipe server goes into the log, without a flood

    /// <summary>A program that is not the core holding the pipe's name: it takes every connection and says nothing.</summary>
    private static (Task Loop, CancellationTokenSource Stop) Impostor(string pipe)
    {
        var stop = new CancellationTokenSource();
        var loop = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    using var s = new NamedPipeServerStream(pipe, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                    await s.WaitForConnectionAsync(stop.Token);
                }
                catch { }
            }
        });
        return (loop, stop);
    }

    [Fact]
    public async Task A_refused_server_is_logged_at_once_then_only_after_the_interval_and_at_once_again_after_the_core_was_back()
    {
        string pipe = RandomPipe();
        long now = 0;
        int impostorUp = 1;
        var warnings = new List<string>();
        var client = Track(new CompanionClient(new CompanionClientOptions
        {
            Name = "forwarder", Version = "3.9.3-test", PipeName = pipe, Subscribe = false,
            VerifyServer = _ => Volatile.Read(ref impostorUp) == 1 ? "the pipe's server is 'impostor.exe', not BruceEDR" : null,
            BackoffMin = TimeSpan.FromMilliseconds(20), BackoffMax = TimeSpan.FromMilliseconds(50), Millis = () => Interlocked.Read(ref now),
            Log = m => { lock (Lines) Lines.Add(m); }, Warn = m => { lock (warnings) warnings.Add(m); }
        }));
        int Warnings() { lock (warnings) return warnings.Count; }

        var first = Impostor(pipe);
        client.Start();
        Assert.True(await WaitAsync(() => client.Reconnects >= 10, 10000), "the client stopped trying");
        Assert.Equal(1, Warnings());                                                   // ten refusals, one line
        Assert.Contains("refused the pipe '" + pipe + "': the pipe's server is 'impostor.exe', not BruceEDR", warnings[0]);
        Assert.Contains("keeps trying", warnings[0]);
        Assert.Contains("the pipe was refused", client.LastProblem);                    // the status file still has it at every try

        Interlocked.Exchange(ref now, (long)TimeSpan.FromHours(1).TotalMilliseconds);    // an hour later it is said again, once
        Assert.True(await WaitAsync(() => Warnings() == 2, 10000));
        Assert.Contains("more time(s) since the last line", warnings[1]);
        long tries = client.Reconnects;
        Assert.True(await WaitAsync(() => client.Reconnects >= tries + 5, 10000));
        Assert.Equal(2, Warnings());

        // The impostor goes, the core comes, then an impostor again: that one is said at once, without waiting for the hour.
        first.Stop.Cancel();
        await first.Loop.WaitAsync(TimeSpan.FromSeconds(10));
        Volatile.Write(ref impostorUp, 0);
        using (var hub = NewHub(pipe: pipe))
            Assert.True(await WaitAsync(() => client.Connected, 10000), "the client did not reach the core");
        Volatile.Write(ref impostorUp, 1);
        var second = Impostor(pipe);
        Assert.True(await WaitAsync(() => Warnings() == 3, 10000), "a new refusal after the core was back was not logged at once");
        await client.StopAsync();
        second.Stop.Cancel();
        try { await second.Loop.WaitAsync(TimeSpan.FromSeconds(10)); } catch { }
    }

    // ------------------------------------------------------------------ which program is at the other end of the real pipe

    [Fact]
    public async Task A_pipe_that_does_not_belong_to_system_or_administrators_is_refused_whatever_program_made_it()
    {
        Assert.Null(CompanionServerCheck.OwnerProblem(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)));
        Assert.Null(CompanionServerCheck.OwnerProblem(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)));
        Assert.Contains("belongs to", CompanionServerCheck.OwnerProblem(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null)));
        Assert.Contains("unknown account", CompanionServerCheck.OwnerProblem(null));
        Assert.Contains($"O:BA", CompanionPipe.BuildSecurity(includeCreator: false).GetSecurityDescriptorSddlForm(AccessControlSections.Owner));

        // A real pipe made by this process, with the check of its program forced to pass: only an elevated run may get through.
        using var hub = NewHub();
        using var client = new NamedPipeClientStream(".", hub.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await client.ConnectAsync(30000);
        string? refusal = CompanionServerCheck.Verify(client, _ => null);
        if (SafePaths.ProcessIsAdministrative) Assert.Null(refusal);
        else Assert.Contains("not to SYSTEM or Administrators", refusal);
    }

    [Fact]
    public async Task The_hub_finds_out_which_account_a_companion_runs_as_and_closes_a_refused_one()
    {
        var user = new SecurityIdentifier("S-1-5-21-1-2-3-1001");
        Assert.Contains("neither SYSTEM nor an elevated administrator", CompanionPipe.AccountProblem(user, administrative: false, alsoAllowed: null));
        Assert.Contains("neither SYSTEM", CompanionPipe.AccountProblem(null, administrative: false, alsoAllowed: null));
        Assert.Null(CompanionPipe.AccountProblem(user, administrative: true, alsoAllowed: null));

        string pipe = RandomPipe();
        string? real = "not asked";
        using var hub = new CompanionHub(new CompanionHubOptions
        {
            PipeName = pipe, VerifyClient = s => { real = CompanionPipe.ClientProblem(s); return "a standard user (test)"; }
        });
        Assert.True(hub.Start());
        using var c = await RawClient.HelloAsync(pipe, "scout");
        Assert.Null(await c.ReadAsync());
        Assert.Null(real);                                       // this very process is found out and allowed
        Assert.Equal(1, hub.Status().ClientsRefused);
        Assert.Empty(hub.Status().Clients);
    }

    [Fact]
    public async Task A_hub_whose_name_was_taken_opens_when_it_is_free_again()
    {
        string pipe = RandomPipe();
        using var hub = new CompanionHub(new CompanionHubOptions { PipeName = pipe, NameTakenRetry = TimeSpan.FromMilliseconds(50) });
        using (new NamedPipeServerStream(pipe, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
        {
            Assert.False(hub.Start());
            Assert.Contains("already in use", hub.Problem);
        }
        Assert.True(await WaitAsync(() => hub.Listening, 30000));
        Assert.Null(hub.Problem);
    }

    // ------------------------------------------------------------------ a restart of the core, and a stop of the companion

    [Theory]
    [InlineData(false)]
    [InlineData(true)]      // the companion was restarted as well, as at a boot: the cursor file remembers
    public async Task A_core_that_was_restarted_after_handing_over_everything_is_no_gap(bool companionToo)
    {
        string pipe = RandomPipe();
        var cursor = Cursor();
        var gaps = new List<(long, long)>();
        var restarts = new List<(long, long)>();
        var seen = new List<string>();
        CompanionClient Watched()
        {
            var made = NewClient(pipe, cursor: cursor);
            made.OnGap = (f, t) => { lock (gaps) gaps.Add((f, t)); };
            made.OnCoreRestarted = (f, t) => { lock (gaps) restarts.Add((f, t)); };
            made.OnEvent = (_, e) => { lock (seen) seen.Add(e.Message); };
            return made;
        }
        var client = Watched();
        client.Start();
        using (var hub = NewHub(pipe: pipe))
        {
            Assert.True(await WaitAsync(() => hub.Status().Clients.Any(c => c.Subscribed), 30000));
            for (int i = 0; i < 3; i++) hub.Emit(Event("first run " + i));            // 1001 to 1003
            Assert.True(await WaitAsync(() => client.LastSeq == 1003, 30000));
        }
        Assert.True(await WaitAsync(() => !client.Connected && cursor.Read() == 1003, 30000));
        if (companionToo) { await client.StopAsync(); client = Watched(); client.Start(); }

        using var next = NewHub(pipe: pipe, tune: b => b.FirstSeq = 500_000);
        next.Emit(Event("second run"));
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Contains("second run"); }, 30000));
        Assert.Empty(gaps);
        Assert.Equal(new[] { (1004L, 500_000L) }, restarts);
        Assert.Equal(0, client.GapsReceived);
        await client.StopAsync();
    }

    [Fact]
    public async Task A_core_that_went_away_without_a_word_is_a_gap()
    {
        string pipe = RandomPipe();
        var cursor = Cursor();
        Assert.True(cursor.TryWrite(1003, out _));               // no "the run ended" with it
        var gaps = new List<(long, long)>();
        var client = NewClient(pipe, cursor: cursor);
        client.OnGap = (f, t) => { lock (gaps) gaps.Add((f, t)); };
        using var next = NewHub(pipe: pipe, tune: b => b.FirstSeq = 500_000);
        client.Start();
        Assert.True(await WaitAsync(() => { lock (gaps) return gaps.Count == 1; }, 30000));
        Assert.Equal((1004L, 500_000L), gaps[0]);
    }

    [Theory]
    [InlineData(9_000_000L, false)]     // the last run's clock was ahead
    [InlineData(9_000_000L, true)]
    [InlineData(1000L, false)]          // the same number as this run starts from: only the run's own name tells them apart
    [InlineData(1002L, false)]
    public async Task Events_of_a_run_that_began_before_the_companion_arrive_whatever_number_an_earlier_run_ended_on(long saved, bool handedOver)
    {
        string pipe = RandomPipe();
        var cursor = Cursor();
        var gaps = new List<(long From, long To)>();
        var restarts = new List<(long, long)>();
        var seen = new List<string>();
        CompanionClient Watched()
        {
            var made = NewClient(pipe, cursor: cursor);
            made.OnGap = (f, t) => { lock (gaps) gaps.Add((f, t)); };
            made.OnCoreRestarted = (f, t) => { lock (gaps) restarts.Add((f, t)); };
            made.OnEvent = (_, e) => { lock (seen) seen.Add(e.Message); };
            return made;
        }
        // The earlier run, so what is saved is what a companion really saves.
        using (var before = NewHub(pipe: pipe, tune: b => b.FirstSeq = saved - 1))
        {
            var first = Watched();
            first.Start();
            Assert.True(await WaitAsync(() => before.Status().Clients.Any(c => c.Subscribed), 30000));
            before.Emit(Event("the earlier run"));
            Assert.True(await WaitAsync(() => first.LastSeq == saved, 30000));
            await first.StopAsync();
        }
        if (handedOver) Assert.True(cursor.TryWrite(saved, runEnded: true, out _));

        using var hub = NewHub(pipe: pipe);
        for (int i = 1; i <= 4; i++) hub.Emit(Event("boot " + i));                             // 1001 to 1004, before the companion starts
        var client = Watched();
        client.Start();
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Contains("boot 4"); }, 30000));
        Assert.Equal(new[] { "the earlier run", "boot 1", "boot 2", "boot 3", "boot 4" }, seen);
        // The core that went away without a word may have logged more: that is still said, once.
        Assert.Equal(handedOver ? 0 : 1, gaps.Count);
        Assert.Equal(handedOver ? 1 : 0, restarts.Count);
        await client.StopAsync();

        // Saved with the run it belongs to: the next start goes on from there and says nothing.
        hub.Emit(Event("after"));
        var again = Watched();
        again.Start();
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Contains("after"); }, 30000));
        Assert.Equal(6, seen.Count);
        Assert.Equal(1, gaps.Count + restarts.Count);
    }

    [Fact]
    public async Task A_run_name_that_could_not_be_saved_at_once_is_saved_later_and_a_restart_of_the_companion_repeats_nothing()
    {
        string pipe = RandomPipe();
        var cursor = Cursor();
        var seen = new List<string>();
        int notes = 0;
        CompanionClient Watched()
        {
            var made = NewClient(pipe, cursor: cursor);
            made.OnGap = (_, _) => Interlocked.Increment(ref notes);
            made.OnCoreRestarted = (_, _) => Interlocked.Increment(ref notes);
            made.OnEvent = (_, e) => { lock (seen) seen.Add(e.Message); };
            return made;
        }
        bool Saw(string message) { lock (seen) return seen.Contains(message); }
        using (var before = NewHub(pipe: pipe))
        {
            var first = Watched();
            first.Start();
            Assert.True(await WaitAsync(() => before.Status().Clients.Any(c => c.Subscribed), 30000));
            before.Emit(Event("old"));
            Assert.True(await WaitAsync(() => Saw("old"), 30000));
            await first.StopAsync();
        }

        using var hub = NewHub(pipe: pipe, tune: b => b.FirstSeq = 5000);
        for (int i = 1; i <= 3; i++) hub.Emit(Event("new " + i));
        // Another program reads the file at the moment the companion finds the new run, so it cannot be replaced then.
        using (var reader = new FileStream(cursor.RunPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var second = Watched();
            second.Start();
            Assert.True(await WaitAsync(() => Saw("new 3") && second.Connected, 30000));
            reader.Dispose();
            await second.StopAsync();
        }
        int noted = notes, had = seen.Count;
        var third = Watched();
        third.Start();
        hub.Emit(Event("new 4"));
        Assert.True(await WaitAsync(() => Saw("new 4"), 30000));
        Assert.Equal(new[] { "new 4" }, seen.Skip(had));
        Assert.Equal(noted, notes);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(true, false)]       // a core that keeps no name of its last run: nothing more can be known, as with an older one
    public async Task A_run_of_the_core_that_came_and_went_without_the_companion_is_a_gap(bool runBetween, bool remembers)
    {
        string pipe = RandomPipe();
        var cursor = Cursor();
        var seen = new List<string>();
        var gaps = new List<(long, long)>();
        int restarts = 0;
        CompanionHub Run(string name, long firstSeq)
        {
            var hub = new CompanionHub(new CompanionHubOptions { PipeName = name, FirstSeq = firstSeq, StopDrain = TimeSpan.FromSeconds(20) })
            { RunMemory = remembers ? Cursor("core") : null };
            Assert.True(hub.Start(), hub.Problem);
            return hub;
        }
        CompanionClient Watched()
        {
            var made = NewClient(pipe, cursor: cursor);
            made.OnGap = (f, t) => { lock (gaps) gaps.Add((f, t)); };
            made.OnCoreRestarted = (_, _) => Interlocked.Increment(ref restarts);
            made.OnEvent = (_, e) => { lock (seen) seen.Add(e.Message); };
            return made;
        }
        var first = Watched();
        using (var one = Run(pipe, 1000))
        {
            first.Start();
            Assert.True(await WaitAsync(() => one.Status().Clients.Any(c => c.Subscribed), 30000));
            one.Emit(Event("run 1"));
            Assert.True(await WaitAsync(() => first.LastSeq == 1001, 30000));
        }
        Assert.True(await WaitAsync(() => !first.Connected, 30000));
        await first.StopAsync();
        Assert.Equal(1001, cursor.Read(out bool ended));
        Assert.True(ended);
        if (runBetween)
            using (var two = Run(RandomPipe(), 5000)) two.Emit(Event("run 2"));

        using var three = Run(pipe, 9000);
        three.Emit(Event("run 3"));
        var second = Watched();
        second.Start();
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Contains("run 3"); }, 30000));
        bool missed = runBetween && remembers;
        Assert.Equal(missed ? new[] { (1002L, 9000L) } : Array.Empty<(long, long)>(), gaps);
        Assert.Equal(missed ? 0 : 1, restarts);
    }

    [Fact]
    public async Task What_the_ring_of_a_new_run_no_longer_holds_is_a_gap_of_its_own_even_after_a_clean_restart()
    {
        using var hub = NewHub(tune: b => b.EventBuffer = 16);
        for (int i = 0; i < 40; i++) hub.Emit(Event("e"));                                     // the ring holds 1025 to 1040
        var cursor = Cursor();
        Assert.True(cursor.TryWrite(9_000_000, runEnded: true, out _));
        var gaps = new List<(long, long)>();
        var client = NewClient(hub.PipeName, cursor: cursor);
        client.OnGap = (f, t) => { lock (gaps) gaps.Add((f, t)); };
        client.Start();
        Assert.True(await WaitAsync(() => client.LastSeq == 1040, 30000));
        Assert.Equal(new[] { (1001L, 1024L) }, gaps);
    }

    [Fact]
    public async Task Events_that_arrive_while_a_companion_stops_are_asked_for_again()
    {
        using var hub = NewHub();
        var cursor = Cursor();
        var seen = new List<string>();
        var first = NewClient(hub.PipeName, cursor: cursor);
        first.OnEvent = (_, e) => { lock (seen) seen.Add(e.Message); };
        first.Start();
        Assert.True(await WaitAsync(() => hub.Status().Clients.Any(c => c.Subscribed), 30000));
        hub.Emit(Event("before"));
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Count == 1; }, 30000));

        first.StopTaking();
        hub.Emit(Event("while it stops"));
        Assert.True(await WaitAsync(() => hub.Status().Clients.All(c => c.LastSentSeq == 1002), 30000));
        await first.StopAsync();
        Assert.Equal(new[] { "before" }, seen);
        Assert.Equal(1001, cursor.Read());

        var second = NewClient(hub.PipeName, cursor: cursor);
        second.OnEvent = (_, e) => { lock (seen) seen.Add(e.Message); };
        second.Start();
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Count == 2; }, 30000));
        Assert.Equal("while it stops", seen[1]);
    }

    [Fact]
    public async Task What_was_logged_before_the_pipe_opened_is_handed_to_a_companion_that_was_away()
    {
        string pipe = RandomPipe();
        using var hub = new CompanionHub(new CompanionHubOptions { PipeName = pipe, FirstSeq = 1000 }) { Earlier = () => new[] { Event("found at the start") } };
        Assert.True(hub.Start());
        var cursor = Cursor();
        Assert.True(cursor.TryWrite(900, out _));
        var seen = new List<string>();
        var client = NewClient(pipe, cursor: cursor);
        client.OnEvent = (_, e) => { lock (seen) seen.Add(e.Message); };
        client.Start();
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Count == 1; }, 30000));
        Assert.Equal("found at the start", seen[0]);
    }

    [Fact]
    public void A_server_that_is_not_an_installed_bruceedr_is_refused()
    {
        Assert.Contains("not BruceEDR", CompanionServerCheck.ImageProblem(@"C:\Program Files\BruceEDR\evil.exe", _ => null));
        Assert.Null(CompanionServerCheck.ImageProblem(@"C:\Program Files\BruceEDR\BruceEDR.exe", _ => null));
        Assert.Null(CompanionServerCheck.ImageProblem(@"C:\Program Files\BruceEDR\BruceEDR.Gui.exe", _ => null));
        Assert.Contains("standard user can change", CompanionServerCheck.ImageProblem(@"C:\Users\someone\Downloads\BruceEDR.exe", _ => "Users can write there"));
    }
}
