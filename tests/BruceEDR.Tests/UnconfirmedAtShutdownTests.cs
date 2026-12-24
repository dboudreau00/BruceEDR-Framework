using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>
/// #90: what BruceEDR was still doing when it stopped. Containment waiting for the response worker or cut off while it ran, an
/// analyst's action still queued, and events the companion hub had not handed to the Forwarder each get one record with the
/// trigger "unconfirmed at shutdown" in the incident file, before the "shutdown complete" line that counts them. They used to
/// vanish with the process. Real hosts with no monitors: the pids are made up, the playbooks only collect triage through a
/// fake, and every suspend or end goes through a fake, so nothing on this PC is touched.
/// </summary>
public sealed class UnconfirmedAtShutdownTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    private readonly List<ManualResetEventSlim> _gates = new();
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-unconfirmed-" + Guid.NewGuid().ToString("N"));

    public UnconfirmedAtShutdownTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var gate in _gates) gate.Set();     // let go of any thread a test held
        foreach (var host in _hosts) { try { host.Dispose(); } catch { } }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private ManualResetEventSlim Gate()
    {
        var gate = new ManualResetEventSlim(false);
        _gates.Add(gate);
        return gate;
    }

    internal sealed class RecordingSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public List<BruceEvent> All() { lock (_events) return _events.ToList(); }
        public void Dispose() { }
    }

    /// <summary>Hangs on the first record about unfinished work until the test lets it go: an event log on a share that stopped answering.</summary>
    private sealed class HangingSink : IEventSink
    {
        private readonly ManualResetEventSlim _release;
        public HangingSink(ManualResetEventSlim release) => _release = release;
        public void Emit(BruceEvent e)
        {
            if (e.Trigger == BruceHost.UnconfirmedAtShutdownTrigger) _release.Wait(TimeSpan.FromSeconds(30));
        }
        public void Dispose() { }
    }

    private sealed class FailingSink : IEventSink
    {
        public void Emit(BruceEvent e) => throw new IOException("the disk is full");
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private BruceHost NewHost(IEventSink sink, Playbook? playbook = null, Action<PlaybookAction, ProfileSnapshot>? extended = null,
        Action<Signal>? observer = null, TimeSpan? writeBudget = null)
    {
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false);
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false,
            EnableExtendedMonitors = false,
            Playbook = playbook,
            ExtendedAction = extended,
            SignalObserver = observer,
            SuspendProcess = (pid, _) => ActionResult.Success($"pid {pid} suspended (a fake)"),
            KillProcess = (_, _) => ActionResult.Fail("never in a test"),
            OwnerStopWait = TimeSpan.FromMilliseconds(300),
            ResponseStopWait = TimeSpan.FromMilliseconds(300),
            ShutdownWriteBudget = writeBudget ?? TimeSpan.FromSeconds(5)
        });
        _hosts.Add(host);
        return host;
    }

    private static Signal Start(int pid, string name) => new()
    {
        Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = @"C:\Temp\" + name
    };

    /// <summary>A document opening an encoded, hidden PowerShell: the child crosses the contain score.</summary>
    private static void Flag(BruceHost host, int parent, int child)
    {
        host.Submit(Start(parent, "winword.exe"));
        host.Submit(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = child, ParentPid = parent, ProcessName = "powershell.exe",
            ImagePath = @"C:\Temp\powershell.exe", CommandLine = "-enc AAA -nop -w hidden"
        });
    }

    /// <summary>A host whose detection thread is held on the start of <paramref name="stuckPid"/>, so what is queued behind it stays queued.</summary>
    private BruceHost StuckHost(IEventSink sink, int stuckPid, TimeSpan? writeBudget = null)
    {
        var entered = Gate();
        var hold = Gate();
        var host = NewHost(sink, observer: s =>
        {
            if (s.Pid != stuckPid) return;
            entered.Set();
            hold.Wait(TimeSpan.FromSeconds(30));
        }, writeBudget: writeBudget);
        host.Start();
        host.Submit(Start(stuckPid, "stuck.exe"));
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10)), "the detection thread never took the first signal");
        return host;
    }

    private static bool WaitFor(Func<bool> condition, int millis = 10000)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < millis)
        {
            if (condition()) return true;
            Thread.Sleep(10);
        }
        return condition();
    }

    private static bool IsRecord(BruceEvent e) => e.Trigger == BruceHost.UnconfirmedAtShutdownTrigger;
    private static bool IsLastLine(BruceEvent e) => e.Message.StartsWith("shutdown complete.", StringComparison.Ordinal);

    // ------------------------------------------------------------------ containment on the response worker

    [Fact]
    public void Containment_still_running_or_waiting_at_the_stop_gets_one_record_each_and_the_last_line_counts_them()
    {
        var sink = new RecordingSink();
        var entered = Gate();
        var hold = Gate();
        int runs = 0;
        var playbook = new Playbook(new[]
        {
            new PlaybookRule { Name = "triage-only", MinScore = 70, Actions = new[] { PlaybookAction.CollectTriage } }
        });
        var host = NewHost(sink, playbook, (_, _) =>
        {
            Interlocked.Increment(ref runs);
            entered.Set();
            hold.Wait(TimeSpan.FromSeconds(30));
        });
        host.Start();

        Flag(host, 61001, 61002);
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10)), "the first containment never reached the response worker");
        Flag(host, 61003, 61004);
        Assert.True(WaitFor(() => host.Stats().Contains("responseQueued=1", StringComparison.Ordinal)), "the second containment was never queued");

        host.Stop();
        hold.Set();

        var events = sink.All();
        var records = events.Where(IsRecord).ToList();
        Assert.Equal(2, records.Count);
        var running = Assert.Single(records, e => e.Pid == 61002);
        Assert.Contains("CollectTriage", running.Message);
        Assert.Contains("was still running when BruceEDR stopped, so its result was not seen", running.Message);
        var waiting = Assert.Single(records, e => e.Pid == 61004);
        Assert.Contains("had not started when BruceEDR stopped and was not done", waiting.Message);
        Assert.Contains("not suspended", waiting.Message);
        Assert.All(records, e =>
        {
            Assert.Equal("WARN", e.Level);
            Assert.Equal("response", e.Category);
            Assert.Equal("powershell.exe", e.Process);
            Assert.NotEmpty(e.IncidentId);
            Assert.Contains(e.Reasons, r => r.StartsWith("queued at ", StringComparison.Ordinal));
        });

        int last = events.FindLastIndex(IsLastLine);
        Assert.True(last > events.FindLastIndex(IsRecord), "the records come before the last line of the run");
        Assert.Contains("unconfirmed=2", events[last].Message);

        // What was taken out of the queue never runs, even once the worker is free again.
        Thread.Sleep(300);
        Assert.Equal(1, Volatile.Read(ref runs));
    }

    [Fact]
    public void A_stop_with_nothing_unfinished_writes_no_record_and_says_so_in_its_last_line()
    {
        var sink = new RecordingSink();
        var host = NewHost(sink);
        host.Start();
        host.Submit(Start(61101, "notepad.exe"));
        Assert.True(WaitFor(() => host.SignalsProcessed >= 1));

        host.Stop();

        Assert.DoesNotContain(sink.All(), IsRecord);
        Assert.Contains("unconfirmed=0 signalsNotScored=0", Assert.Single(sink.All(), IsLastLine).Message);
    }

    // ------------------------------------------------------------------ the detection thread's queues

    [Fact]
    public async Task An_analyst_action_still_queued_at_the_stop_is_answered_at_once_and_recorded()
    {
        var sink = new RecordingSink();
        var host = StuckHost(sink, 62001);
        host.Submit(Start(62002, "later.exe"));                 // queued behind the stuck one: never looked at
        var end = Task.Run(() => host.Kill(62003));
        var suspend = Task.Run(() => host.Suspend(62004));
        Assert.True(WaitFor(() => host.ControlQueued == 2), "the analyst's actions were never queued");

        var clock = Stopwatch.StartNew();
        host.Stop();
        var ended = await end;
        var suspended = await suspend;
        clock.Stop();

        // Answered by the stop, not after the 10 s a caller waits for an engine that does not answer.
        Assert.True(clock.ElapsedMilliseconds < 8000, $"the callers waited {clock.ElapsedMilliseconds} ms");
        Assert.False(ended.Ok);
        Assert.Contains("stopped before it could do this; nothing was done", ended.Message);
        Assert.False(suspended.Ok);

        var records = sink.All().Where(IsRecord).ToList();
        Assert.Contains("the end an analyst asked for had not started", Assert.Single(records, e => e.Pid == 62003).Message);
        Assert.Contains("the suspend an analyst asked for had not started", Assert.Single(records, e => e.Pid == 62004).Message);
        Assert.All(records, e => Assert.Contains("Nothing was done to the process.", e.Message));
        Assert.Contains("unconfirmed=2 signalsNotScored=1", Assert.Single(sink.All(), IsLastLine).Message);
    }

    // ------------------------------------------------------------------ fail safe

    [Fact]
    public async Task A_sink_that_hangs_or_fails_on_the_last_records_does_not_hold_up_the_stop()
    {
        var recording = new RecordingSink();
        var release = Gate();
        var host = StuckHost(new CompositeSink(new IEventSink[] { recording, new FailingSink(), new HangingSink(release) }), 63001,
            writeBudget: TimeSpan.FromMilliseconds(2500));   // not tighter: a busy machine can take a second to start the writer
        var end = Task.Run(() => host.Kill(63002));
        Assert.True(WaitFor(() => host.ControlQueued == 1));

        var clock = Stopwatch.StartNew();
        host.Stop();
        clock.Stop();

        Assert.True(clock.ElapsedMilliseconds < 7000, $"the stop waited {clock.ElapsedMilliseconds} ms for a sink that hangs");
        Assert.False((await end).Ok);
        // The sink that fails did not stop the record from reaching the one before the hang.
        Assert.Single(recording.All(), e => IsRecord(e) && e.Pid == 63002);
        Assert.DoesNotContain(recording.All(), IsLastLine);

        // Once the hanging one answers, the rest is written after all.
        release.Set();
        Assert.True(WaitFor(() => recording.All().Any(IsLastLine)), "the last line never came");
    }

    [Fact]
    public void The_records_are_appended_to_the_incident_file_leaving_its_lines_and_permissions_as_they_were()
    {
        string path = Path.Combine(_dir, "incidents.jsonl");
        const string earlier = "{\"Level\":\"INFO\",\"Message\":\"an earlier line\"}\r\n{\"Level\":\"WARN\",\"Message\":\"another\"}\r\n";
        File.WriteAllText(path, earlier);
        Protect(path);
        string permissions = Sddl(path);

        var host = StuckHost(new JsonlSink(path), 64001);
        _ = Task.Run(() => host.Suspend(64002));
        Assert.True(WaitFor(() => host.ControlQueued == 1));
        host.Stop();

        string text = File.ReadAllText(path);
        Assert.StartsWith(earlier, text);
        var added = text[earlier.Length..].Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(line => JsonDocument.Parse(line).RootElement).ToList();
        Assert.Contains(added, e => e.GetProperty("Trigger").GetString() == "unconfirmed at shutdown" && e.GetProperty("Pid").GetInt32() == 64002
                                    && e.GetProperty("Level").GetString() == "WARN");
        Assert.StartsWith("shutdown complete.", added[^1].GetProperty("Message").GetString());
        Assert.Equal(permissions, Sddl(path));
    }

    [Fact]
    public void An_incident_file_that_cannot_be_written_at_the_stop_does_not_hold_it_up_and_keeps_what_it_had()
    {
        string path = Path.Combine(_dir, "incidents.jsonl");
        const string earlier = "{\"Level\":\"INFO\",\"Message\":\"an earlier line\"}\r\n";
        File.WriteAllText(path, earlier);
        var sink = new JsonlSink(path);
        var host = StuckHost(sink, 65001);
        _ = Task.Run(() => host.Suspend(65002));
        Assert.True(WaitFor(() => host.ControlQueued == 1));

        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var clock = Stopwatch.StartNew();
            host.Stop();
            clock.Stop();
            Assert.True(clock.ElapsedMilliseconds < 5000, $"the stop took {clock.ElapsedMilliseconds} ms");
            Assert.True(sink.Health.Failing, "the failed write was not reported");
        }
        Assert.Equal(earlier, File.ReadAllText(path));
    }

    /// <summary>SYSTEM, Administrators and the account running the test, nothing inherited: how an installed incident file is kept.</summary>
    private static void Protect(string path)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[]
                 {
                     new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                     new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                     WindowsIdentity.GetCurrent().User!
                 })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
    }

    private static string Sddl(string path)
        => new FileInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);

    // ------------------------------------------------------------------ the companion hub

    private Composition BuildComposition(IEventSink sink)
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["detection"] = new { enableRuleEngine = false },
            ["intel"] = new { enabled = false },
            ["response"] = new { mode = "monitor", useEncryptedVault = false, isolationAllowlist = Array.Empty<string>() },
            ["watchlist"] = new { enabled = false },
            ["telemetry"] = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") }
        }));
        return Composition.Build(config, sink);
    }

    private static CompanionClientStatus? Forwarder(Composition comp)
        => comp.CompanionHub!.Status().Clients.FirstOrDefault(c => c.Name == CompanionNames.Forwarder && c.Subscribed);

    [Fact]
    public async Task Events_the_hub_had_not_handed_to_the_Forwarder_when_the_core_stopped_get_a_record()
    {
        var sink = new RecordingSink();
        var comp = BuildComposition(sink);
        try
        {
            string pipe = RandomPipe();
            // The hub rightly disconnects a client that has not read for 10 seconds; on a busy PC that came before the end of this test.
            comp.CompanionHub!.WriteTimeout = TimeSpan.FromMinutes(5);
            Assert.True(comp.StartCompanionHub(pipe));
            using var forwarder = await RawClient.HelloAsync(pipe, CompanionNames.Forwarder);
            Assert.NotNull(await forwarder.ReadUntilAsync(CompanionMessageTypes.Welcome));
            await forwarder.SendAsync(new SubscribeMessage { Events = true });
            Assert.True(await WaitAsync(() => Forwarder(comp) is not null));

            // The Forwarder stops reading. Once the pipe's buffers are full the hub can hand it nothing more.
            string filler = new('x', 4000);
            for (int i = 0; i < 200; i++) comp.Log.Info($"filler {i} {filler}");
            long handed = 0;
            Assert.True(await WaitAsync(() =>
            {
                long before = Forwarder(comp)?.LastSentSeq ?? 0;
                Thread.Sleep(200);
                handed = Forwarder(comp)?.LastSentSeq ?? 0;
                return handed > 0 && handed == before && handed < comp.CompanionHub!.Status().Seq;
            }, 60000), "the hub never stopped handing events over");
            long last = comp.CompanionHub!.Status().Seq;

            comp.Dispose();

            var record = Assert.Single(sink.All(), IsRecord);
            Assert.Equal("WARN", record.Level);
            Assert.Equal("system", record.Category);
            Assert.Contains($"Events numbered {handed + 1} to {last} (up to {last - handed}) had not been handed to the Forwarder", record.Message);
            Assert.Contains("may not have reached the SIEM", record.Message);
            Assert.Contains("unconfirmed=1", Assert.Single(sink.All(), IsLastLine).Message);
            Assert.Contains("\"Trigger\":\"unconfirmed at shutdown\"", LiveConfig.ReadLog(Path.Combine(_dir, "incidents.jsonl")));
            // The run's last number and how far the Forwarder got, in the words a gap after the restart can be checked against.
            Assert.Contains(sink.All(), e => e.Level == "INFO" &&
                e.Message == $"companion hub stopped after event number {last}: the Forwarder had been handed events up to number {handed}");
        }
        finally { comp.Dispose(); }
    }

    [Fact]
    public async Task What_the_core_logged_while_it_was_built_reaches_a_Forwarder_that_was_away()
    {
        var comp = BuildComposition(new RecordingSink());
        try
        {
            comp.Log.Warn("found while starting");
            string pipe = RandomPipe();
            Assert.True(comp.StartCompanionHub(pipe));
            using var forwarder = await RawClient.HelloAsync(pipe, CompanionNames.Forwarder);
            Assert.NotNull(await forwarder.ReadUntilAsync(CompanionMessageTypes.Welcome));
            await forwarder.SendAsync(new SubscribeMessage { Events = true, SinceSeq = 5 });

            bool found = false;
            for (int i = 0; i < 100 && !found; i++)
            {
                var m = await forwarder.ReadUntilAsync(CompanionMessageTypes.Event);
                Assert.NotNull(m);
                found = m!.Value.GetProperty("event").GetProperty("Message").GetString() == "found while starting";
            }
            Assert.True(found);
        }
        finally { comp.Dispose(); }
    }

    [Fact]
    public async Task A_Forwarder_that_had_every_event_gets_no_record()
    {
        var sink = new RecordingSink();
        var comp = BuildComposition(sink);
        try
        {
            string pipe = RandomPipe();
            Assert.True(comp.StartCompanionHub(pipe));
            using var forwarder = await RawClient.HelloAsync(pipe, CompanionNames.Forwarder);
            Assert.NotNull(await forwarder.ReadUntilAsync(CompanionMessageTypes.Welcome));
            await forwarder.SendAsync(new SubscribeMessage { Events = true });
            Assert.True(await WaitAsync(() => Forwarder(comp) is not null));
            comp.Log.Info("the last event of the run");
            Assert.True(await WaitAsync(() => Forwarder(comp)?.LastSentSeq == comp.CompanionHub!.Status().Seq));
            long last = comp.CompanionHub!.Status().Seq;

            comp.Dispose();

            Assert.DoesNotContain(sink.All(), IsRecord);
            Assert.Contains("unconfirmed=0", Assert.Single(sink.All(), IsLastLine).Message);
            Assert.Contains(sink.All(), e => e.Message == $"companion hub stopped after event number {last}: the Forwarder had been handed every event");
        }
        finally { comp.Dispose(); }
    }

    // ------------------------------------------------------------------ reading a gap after a restart

    [Fact]
    public async Task The_first_number_of_a_run_is_in_the_incident_file_so_the_gap_a_companion_reports_after_a_restart_can_be_read()
    {
        var sink = new RecordingSink();
        var comp = BuildComposition(sink);
        try
        {
            string pipe = RandomPipe();
            Assert.True(comp.StartCompanionHub(pipe));
            // Written when the first companion connects, not at every start of a PC that has none (U14).
            Assert.DoesNotContain(sink.All(), e => e.Message.StartsWith("companion hub: the events of this run are numbered from ", StringComparison.Ordinal));
            using var fromTheStart = await RawClient.HelloAsync(pipe, CompanionNames.AvBridge);
            Assert.NotNull(await fromTheStart.ReadUntilAsync(CompanionMessageTypes.Welcome));
            var start = Assert.Single(sink.All(), e => e.Message.StartsWith("companion hub: the events of this run are numbered from ", StringComparison.Ordinal));
            long first = long.Parse(System.Text.RegularExpressions.Regex.Match(start.Message, @"numbered from (\d+)\.").Groups[1].Value);
            Assert.Contains($"reports a gap ending at {first - 1}", start.Message);
            Assert.Contains($"numbered from {first}.", LiveConfig.ReadLog(Path.Combine(_dir, "incidents.jsonl")));

            // The number is exact: the first event a companion can be handed in this run carries it.
            await fromTheStart.SendAsync(new SubscribeMessage { SinceSeq = first - 1 });
            var firstEvent = await fromTheStart.ReadUntilAsync(CompanionMessageTypes.Event);
            Assert.Equal(first, firstEvent!.Value.GetProperty("seq").GetInt64());

            // A Forwarder that last handled an event of the run before, as after a restart of the core: its gap ends where the line says.
            using var afterRestart = await RawClient.HelloAsync(pipe, CompanionNames.Forwarder);
            Assert.NotNull(await afterRestart.ReadUntilAsync(CompanionMessageTypes.Welcome));
            await afterRestart.SendAsync(new SubscribeMessage { SinceSeq = first - 100 });
            var gap = await afterRestart.ReadUntilAsync(CompanionMessageTypes.Gap);
            Assert.Equal(first - 99, gap!.Value.GetProperty("from").GetInt64());
            Assert.Equal(first - 1, gap.Value.GetProperty("to").GetInt64());
        }
        finally { comp.Dispose(); }
    }

    [Fact]
    public void The_stop_line_says_how_far_each_companion_that_follows_the_stream_was_handed_it()
    {
        static CompanionClientStatus Client(string name, bool subscribed, long lastSent)
            => new(name, "3.9.3", 4242, DateTime.UtcNow, subscribed, lastSent, 0, 0, 0, 0, 0, 0, 0, 0);
        var status = new CompanionHubStatus(true, "pipe", null, 2000, 10, 100, 3, 0, new[]
        {
            Client(CompanionNames.Forwarder, true, 2000),
            Client(CompanionNames.AvBridge, true, 1990),
            Client(CompanionNames.Scout, false, 0)                          // Scout does not follow the stream
        });

        Assert.Equal("companion hub stopped after event number 2000: the Forwarder had been handed every event; " +
                     "the antivirus bridge had been handed events up to number 1990",
            Composition.HubStopLine(status, 2000));
        var record = Assert.Single(Composition.UndeliveredAtStop(status, 2000));
        Assert.Contains("Events numbered 1991 to 2000 (up to 10) had not been handed to the antivirus bridge", record.Message);
        Assert.Contains("the verdicts among them may have had no antivirus second opinion", record.Message);

        var nobody = status with { Clients = new[] { Client(CompanionNames.Scout, false, 0) } };
        Assert.Equal("companion hub stopped after event number 2000: no companion was following the event stream",
            Composition.HubStopLine(nobody, 2000));
        Assert.Empty(Composition.UndeliveredAtStop(nobody, 2000));
    }
}

/// <summary>
/// #90, after a crash: a release (resume) an earlier run began and never wrote the result of is in the record of suspended
/// processes. The next engine writes one record for each such process at its start, and changes nothing. The record is a file
/// in a temp folder, never the machine's.
/// </summary>
[Collection("Exclusive suspension ledger")]
public sealed class UnconfirmedReleaseAtStartTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-unconfirmed-ledger-" + Guid.NewGuid().ToString("N"));
    private string Ledger => Path.Combine(_dir, "suspended.json");

    public UnconfirmedReleaseAtStartTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        SuspendLedger.Use(null);
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void A_release_an_earlier_run_left_half_done_gets_one_record_when_the_next_engine_starts()
    {
        long created = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
        var records = new[]
        {
            new SuspendRecord(910_001, created, "frozen.exe", 1, new DateTime(2026, 12, 1, 8, 5, 0, DateTimeKind.Utc)) { ReleasePending = true },
            new SuspendRecord(910_002, created + 1, "waiting.exe", 1, new DateTime(2026, 12, 1, 8, 6, 0, DateTimeKind.Utc))
        };
        File.WriteAllText(Ledger, JsonSerializer.Serialize(records, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
        byte[] before = File.ReadAllBytes(Ledger);
        SuspendLedger.Use(Ledger, _ => null);
        var sink = new UnconfirmedAtShutdownTests.RecordingSink();

        Composition.ReportInterruptedReleases(new Logger(sink));

        var record = Assert.Single(sink.All());
        Assert.Equal(BruceHost.UnconfirmedAtShutdownTrigger, record.Trigger);
        Assert.Equal("WARN", record.Level);
        Assert.Equal("response", record.Category);
        Assert.Equal(910_001, record.Pid);
        Assert.Equal("frozen.exe", record.Process);
        Assert.Equal(DateTime.FromFileTimeUtc(created), record.ProcessStartUtc);
        Assert.Contains("began to release (resume) this process and stopped before it wrote the result", record.Message);
        Assert.Contains("--cleanup leaves it alone", record.Message);
        Assert.Equal(before, File.ReadAllBytes(Ledger));            // nothing was resumed or rewritten
    }

    [Fact]
    public void Without_a_record_of_suspended_processes_nothing_is_written()
    {
        SuspendLedger.Use(null);
        var sink = new UnconfirmedAtShutdownTests.RecordingSink();
        Composition.ReportInterruptedReleases(new Logger(sink));
        Assert.Empty(sink.All());
    }
}
