using System.Diagnostics;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Scout;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What the engine does for a companion, run against a real host (no monitors, invented or own-child pids) so the answer is about
/// the engine and not only about the message. The children are the test's own ping.exe, as in the analyst-action tests.
/// </summary>
public sealed class CompanionBackendTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    private readonly List<Process> _children = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
        foreach (var c in _children)
        {
            try { ResponseManager.ResumeProcess(c.Id); } catch { }
            try { if (!c.HasExited) c.Kill(entireProcessTree: true); } catch { }
            c.Dispose();
        }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private sealed class Sink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public List<BruceEvent> All() { lock (_events) return _events.ToList(); }
        public void Dispose() { }
    }

    private Process StartChild()
    {
        var child = Process.Start(new ProcessStartInfo("ping.exe", "-n 120 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })
                    ?? throw new InvalidOperationException("could not start ping.exe");
        _children.Add(child);
        return child;
    }

    private static DateTime StartOf(int pid)
    {
        using var p = Process.GetProcessById(pid);
        return p.StartTime.ToUniversalTime();
    }

    private sealed class Rig
    {
        public required BruceHost Host { get; init; }
        public required Sink Sink { get; init; }
        public required CompanionBackend Backend { get; init; }
        public List<string> Calls { get; } = new();
        public ScoutMatch? LastMatch { get; set; }
        public BruceConfig Config { get; init; } = new();
    }

    private Rig NewRig(Action<BruceConfig>? tune = null, Action<Signal>? observer = null)
    {
        var sink = new Sink();
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, response, new NullScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true, SignalObserver = observer });
        _hosts.Add(host);
        host.Start();
        var config = new BruceConfig();
        tune?.Invoke(config);
        Rig? rig = null;
        rig = new Rig
        {
            Host = host, Sink = sink, Config = config,
            Backend = new CompanionBackend(new CompanionBackend.Parts
            {
                Log = log, Host = host, Config = () => config,
                Triage = m => { rig!.Calls.Add("triage"); rig.LastMatch = m; return ActionResult.Success("triage package written"); },
                MemoryDump = (m, max) => { rig!.Calls.Add("memory-dump " + max); rig.LastMatch = m; return ScoutActResult.Done("dumped"); },
                FirewallBlock = m => { rig!.Calls.Add("firewall-block"); rig.LastMatch = m; return ScoutActResult.Done("blocked"); },
                QuarantineImage = m => { rig!.Calls.Add("quarantine-image"); rig.LastMatch = m; return ScoutActResult.Done("vaulted"); },
                Isolate = allow => { rig!.Calls.Add("isolate " + string.Join(",", allow)); return ActionResult.Success("isolated"); },
                ReleaseIsolation = () => { rig!.Calls.Add("release"); return ActionResult.Success("released"); }
            })
        };
        return rig;
    }

    private static void Track(BruceHost host, int pid, string name, DateTime started)
    {
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = @"C:\t\" + name, TimestampUtc = started });
        var sw = Stopwatch.StartNew();
        while (!host.Info(pid).Ok && sw.ElapsedMilliseconds < 5000) Thread.Sleep(10);
        Assert.True(host.Info(pid).Ok, $"pid {pid} was never tracked");
    }

    private static int ScoreOf(BruceHost host, int pid)
    {
        var info = host.Info(pid);
        var m = System.Text.RegularExpressions.Regex.Match(info.Message, @"score=(-?\d+)");
        return info.Ok && m.Success ? int.Parse(m.Groups[1].Value) : -1;
    }

    private static bool Suspended(BruceHost host, int pid) => host.Info(pid).Message.Contains("suspended=True");

    private static IngestDetectionMessage Detection(int pid, DateTime start, string reason = "r1", int points = 30) => new()
    {
        Pid = pid, ProcessStartUtc = start, Points = points, Source = "antivirus", ReasonId = reason, Summary = "Test.Threat"
    };

    private static ActMessage Act(string action, int pid, DateTime? start, Dictionary<string, string>? args = null) => new()
    {
        Id = "a", Action = action, Pid = pid, ProcessStartUtc = start, RunId = "run-1", Args = args
    };

    // ------------------------------------------------------------------ events

    [Fact]
    public void An_event_from_a_companion_is_logged_through_the_core_with_its_source_and_its_own_level()
    {
        var rig = NewRig();
        var r = rig.Backend.IngestEvent("forwarder", new BruceEvent { Level = "ERROR", Category = "system", Message = "the webhook is failing", Source = "forwarder" });

        Assert.True(r.Ok);
        var e = Assert.Single(rig.Sink.All(), x => x.Message == "the webhook is failing");
        Assert.Equal("forwarder", e.Source);
        Assert.Equal("ERROR", e.Level);                     // the companion's level is kept: it is not turned into an ACTION line
    }

    // ------------------------------------------------------------------ detections

    [Fact]
    public void A_detection_with_the_right_pid_and_start_scores_the_process_once()
    {
        var rig = NewRig();
        var child = StartChild();
        var start = StartOf(child.Id);
        Track(rig.Host, child.Id, "PING.EXE", start);
        Assert.Equal(0, ScoreOf(rig.Host, child.Id));

        var first = rig.Backend.IngestDetection("avbridge", Detection(child.Id, start));
        Assert.True(first.Ok, first.Message);
        var sw = Stopwatch.StartNew();
        while (ScoreOf(rig.Host, child.Id) == 0 && sw.ElapsedMilliseconds < 5000) Thread.Sleep(10);
        int scored = ScoreOf(rig.Host, child.Id);
        Assert.True(scored > 0, "the detection added no points");

        // Reported again, for the same reason: refused, and the score does not move.
        var again = rig.Backend.IngestDetection("avbridge", Detection(child.Id, start));
        Assert.False(again.Ok);
        Assert.Contains("already scored", again.Message);
        Thread.Sleep(200);
        Assert.Equal(scored, ScoreOf(rig.Host, child.Id));

        // The reason line names the source and what it found.
        var info = rig.Host.Info(child.Id).Message;
        Assert.Contains("Antivirus", info);
        Assert.Contains("Test.Threat", info);
    }

    [Fact]
    public void A_detection_the_full_queue_could_not_take_is_said_as_dropped_and_can_be_sent_again()
    {
        using var hold = new ManualResetEventSlim(false);
        var rig = NewRig(observer: s => { if (s.Pid == 77001) hold.Wait(TimeSpan.FromMinutes(2)); });
        var child = StartChild();
        var start = StartOf(child.Id);
        Track(rig.Host, child.Id, "PING.EXE", start);
        try
        {
            // The detection thread stands still, and a burst fills its queue.
            for (int i = 0; i < 200_000 && rig.Host.StatsSnapshot().SignalsDropped == 0; i++)
                rig.Host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = 77001, ProcessName = "burst.exe", FilePath = @"C:\t\a.txt", TimestampUtc = DateTime.UtcNow });
            Assert.True(rig.Host.StatsSnapshot().SignalsDropped > 0);

            var dropped = rig.Backend.IngestDetection("avbridge", Detection(child.Id, start));
            Assert.False(dropped.Ok, dropped.Message);
            Assert.Contains("not scored", dropped.Message);
            Assert.Contains(rig.Sink.All(), e => e.Level == "WARN" && e.Message.Contains("could not be scored") && e.Message.Contains("r1"));
            Assert.DoesNotContain(rig.Sink.All(), e => e.Message.Contains("passed to the engine"));
        }
        finally { hold.Set(); }

        var clock = Stopwatch.StartNew();
        CompanionResult again;
        while (!(again = rig.Backend.IngestDetection("avbridge", Detection(child.Id, start))).Ok && clock.Elapsed < TimeSpan.FromSeconds(60)) Thread.Sleep(50);
        Assert.True(again.Ok, again.Message);
        while (ScoreOf(rig.Host, child.Id) <= 0 && clock.Elapsed < TimeSpan.FromSeconds(90)) Thread.Sleep(20);
        Assert.True(ScoreOf(rig.Host, child.Id) > 0);
    }

    [Fact]
    public void A_detection_for_a_pid_that_now_belongs_to_another_process_is_refused_and_scores_nothing()
    {
        var rig = NewRig();
        var child = StartChild();
        Track(rig.Host, child.Id, "PING.EXE", StartOf(child.Id));

        // The scan took long enough for the pid to change hands: the start time it names is not the one the pid has now.
        var r = rig.Backend.IngestDetection("avbridge", Detection(child.Id, StartOf(child.Id).AddMinutes(-10)));

        Assert.False(r.Ok);
        Assert.Contains("stale", r.Message);
        Thread.Sleep(200);
        Assert.Equal(0, ScoreOf(rig.Host, child.Id));
    }

    [Fact]
    public void A_detection_for_a_pid_that_does_not_exist_or_for_the_core_is_refused()
    {
        var rig = NewRig();
        var gone = rig.Backend.IngestDetection("avbridge", Detection(2_000_000_000, DateTime.UtcNow));
        Assert.False(gone.Ok);
        Assert.Contains("not running", gone.Message);

        Assert.False(rig.Backend.IngestDetection("avbridge", Detection(4, DateTime.UtcNow)).Ok);
        Assert.False(rig.Backend.IngestDetection("avbridge", Detection(Environment.ProcessId, StartOf(Environment.ProcessId))).Ok);
    }

    [Fact]
    public void A_different_reason_for_the_same_process_is_scored_separately()
    {
        var rig = NewRig();
        var child = StartChild();
        var start = StartOf(child.Id);
        Track(rig.Host, child.Id, "PING.EXE", start);

        Assert.True(rig.Backend.IngestDetection("avbridge", Detection(child.Id, start, "r1", points: 10)).Ok);
        Assert.True(rig.Backend.IngestDetection("avbridge", Detection(child.Id, start, "r2", points: 10)).Ok);
    }

    // ------------------------------------------------------------------ actions on a process

    [Fact]
    public void Kill_with_a_start_time_that_is_not_the_process_s_ends_nothing()
    {
        var rig = NewRig();
        var child = StartChild();
        Track(rig.Host, child.Id, "PING.EXE", StartOf(child.Id));

        var r = rig.Backend.Act(Act("kill", child.Id, StartOf(child.Id).AddMinutes(-30), new() { ["processName"] = "PING.EXE" }));

        Assert.False(r.Ok);
        Assert.False(child.WaitForExit(300), "the process was ended on a stale identity");
        Assert.Contains(rig.Sink.All(), e => e.Trigger == BruceHost.ScoutActionFailedTrigger);
    }

    [Fact]
    public void Suspend_then_resume_with_the_right_identity_does_both_and_writes_the_same_events_an_analyst_action_would()
    {
        var rig = NewRig();
        var child = StartChild();
        var start = StartOf(child.Id);
        Track(rig.Host, child.Id, "PING.EXE", start);
        var args = new Dictionary<string, string> { ["processName"] = "PING.EXE" };

        var suspended = rig.Backend.Act(Act("suspend", child.Id, start, args));
        Assert.True(suspended.Ok, suspended.Message);
        Assert.True(Suspended(rig.Host, child.Id));
        Assert.Contains(rig.Sink.All(), e => e.Trigger == BruceHost.ScoutActionTrigger && e.Pid == child.Id && e.Message.Contains("suspend"));

        // Resume is the analyst resume: it also lifts the firewall block of the program, which a test run without administrator rights cannot,
        // and then says so. The process itself is running again either way.
        var resumed = rig.Backend.Act(Act("resume", child.Id, start, args));
        Assert.True(resumed.Ok || resumed.Message.Contains("resumed"), resumed.Message);
        Assert.False(Suspended(rig.Host, child.Id));
    }

    [Fact]
    public void Kill_with_the_right_identity_ends_the_process_and_records_it()
    {
        var rig = NewRig();
        var child = StartChild();
        var start = StartOf(child.Id);
        Track(rig.Host, child.Id, "PING.EXE", start);

        var r = rig.Backend.Act(Act("kill", child.Id, start, new() { ["processName"] = "ping.exe" }));

        Assert.True(r.Ok, r.Message);
        Assert.True(child.WaitForExit(5000), "the process is still running");
        Assert.Contains(rig.Sink.All(), e => e.Trigger == BruceHost.ScoutActionTrigger && e.Pid == child.Id && e.Message.Contains("end"));
    }

    [Fact]
    public void Resume_of_a_process_the_engine_does_not_follow_is_refused_rather_than_sent_to_whatever_holds_the_pid()
    {
        var rig = NewRig();
        var child = StartChild();                                  // never tracked
        var r = rig.Backend.Act(Act("resume", child.Id, StartOf(child.Id)));

        Assert.False(r.Ok);
        Assert.Contains("does not follow", r.Message);
    }

    [Fact]
    public void Triage_checks_who_holds_the_pid_before_it_collects_anything()
    {
        var rig = NewRig();
        var child = StartChild();
        var start = StartOf(child.Id);

        var stale = rig.Backend.Act(Act("triage", child.Id, start.AddMinutes(-9)));
        Assert.False(stale.Ok);
        Assert.Contains("another process", stale.Message);
        Assert.DoesNotContain("triage", rig.Calls);

        var gone = rig.Backend.Act(Act("triage", 2_000_000_000, DateTime.UtcNow));
        Assert.False(gone.Ok);
        Assert.Contains("not running", gone.Message);

        var ok = rig.Backend.Act(Act("triage", child.Id, start));
        Assert.True(ok.Ok);
        Assert.Equal(new[] { "triage" }, rig.Calls);
        Assert.Equal(child.Id, rig.LastMatch!.Pid);
        Assert.Equal(start, rig.LastMatch.ProcessStartUtc);
    }

    [Fact]
    public void The_dump_the_firewall_block_and_the_vault_are_handed_the_identity_the_companion_named()
    {
        var rig = NewRig();
        var start = DateTime.UtcNow.AddMinutes(-2);
        var args = new Dictionary<string, string>
        {
            ["processName"] = "evil.exe", ["imagePath"] = @"C:\Users\x\evil.exe", ["ruleId"] = "rule-7", ["configuredName"] = "evil.exe", ["maxMegabytes"] = "64"
        };

        Assert.True(rig.Backend.Act(Act("memory-dump", 4242, start, args)).Ok);
        Assert.Equal("memory-dump 64", rig.Calls.Last());
        Assert.True(rig.Backend.Act(Act("firewall-block", 4242, start, args)).Ok);
        Assert.True(rig.Backend.Act(Act("quarantine-image", 4242, start, args)).Ok);

        Assert.Equal(new[] { "memory-dump 64", "firewall-block", "quarantine-image" }, rig.Calls);
        var m = rig.LastMatch!;
        Assert.Equal(4242, m.Pid);
        Assert.Equal("evil.exe", m.ProcessName);
        Assert.Equal(@"C:\Users\x\evil.exe", m.ImagePath);
        Assert.Equal("rule-7", m.RuleId);
        Assert.Equal("run-1", m.RunId);
        Assert.Equal(start, m.ProcessStartUtc);
        // Each is an ACTION event of the same kind the analyst and Scout actions write.
        Assert.Equal(3, rig.Sink.All().Count(e => e.Trigger == BruceHost.ScoutActionTrigger));
    }

    [Fact]
    public void A_dump_size_above_the_limit_is_pulled_back_to_it()
    {
        var rig = NewRig();
        rig.Backend.Act(Act("memory-dump", 4242, DateTime.UtcNow, new() { ["maxMegabytes"] = "100000" }));
        rig.Backend.Act(Act("memory-dump", 4242, DateTime.UtcNow, new() { ["maxMegabytes"] = "0" }));

        Assert.Equal($"memory-dump {ScoutLimits.MaxMegabytes.Max}", rig.Calls[0]);
        Assert.Equal($"memory-dump {ScoutLimits.MaxMegabytes.Min}", rig.Calls[1]);
    }

    [Fact]
    public void The_engine_refuses_the_core_pid_zero_and_four_whatever_the_hub_let_through()
    {
        var rig = NewRig();
        foreach (int pid in new[] { 0, 4, Environment.ProcessId })
            foreach (var action in CompanionActions.All.Where(CompanionActions.IsAboutProcess))
            {
                var r = rig.Backend.Act(Act(action, pid, DateTime.UtcNow));
                Assert.False(r.Ok, $"{action} on pid {pid}");
            }
        Assert.Empty(rig.Calls);
    }

    // ------------------------------------------------------------------ actions on the host

    [Fact]
    public void Isolation_uses_the_core_s_own_allowlist_and_is_refused_when_that_is_empty()
    {
        var rig = NewRig();
        var refused = rig.Backend.Act(Act("isolate", 0, null, new() { ["allow"] = "0.0.0.0/0" }));
        Assert.False(refused.Ok);
        Assert.Contains("isolationAllowlist is empty", refused.Message);
        Assert.Empty(rig.Calls);                                    // an allowlist from the pipe is never used

        var rig2 = NewRig(c => c.Response.IsolationAllowlist = new[] { "10.0.0.5" });
        var ok = rig2.Backend.Act(Act("isolate", 0, null, new() { ["allow"] = "0.0.0.0/0" }));
        Assert.True(ok.Ok);
        Assert.Equal(new[] { "isolate 10.0.0.5" }, rig2.Calls);

        Assert.True(rig2.Backend.Act(Act("release-isolation", 0, null)).Ok);
        Assert.Equal("release", rig2.Calls.Last());
    }

    [Fact]
    public void Nothing_in_a_message_can_change_the_config_the_mode_or_a_key()
    {
        var rig = NewRig();
        string before = System.Text.Json.JsonSerializer.Serialize(rig.Config);
        var hostile = new Dictionary<string, string>
        {
            ["response.mode"] = "enforce", ["mode"] = "enforce", ["config"] = "{}", ["key"] = "x", ["rules"] = "none", ["allow"] = "0.0.0.0/0"
        };

        foreach (var action in CompanionActions.All)
            rig.Backend.Act(Act(action, 2_000_000_000, DateTime.UtcNow, hostile));
        rig.Backend.IngestEvent("scout", new BruceEvent { Message = "response.mode=enforce", Source = "scout" });

        Assert.Equal(before, System.Text.Json.JsonSerializer.Serialize(rig.Config));
        Assert.True(rig.Host.MonitorOnly);
    }

    [Fact]
    public void An_unknown_action_and_one_that_throws_are_answers()
    {
        var rig = NewRig();
        Assert.False(rig.Backend.Act(Act("format-disk", 4242, DateTime.UtcNow)).Ok);

        var sink = new Sink();
        var log = new Logger(sink);
        var broken = new CompanionBackend(new CompanionBackend.Parts
        {
            Log = log, Host = rig.Host, Config = () => rig.Config,
            Triage = _ => throw new InvalidOperationException("boom"),
            MemoryDump = (_, _) => throw new InvalidOperationException("boom"),
            FirewallBlock = _ => throw new InvalidOperationException("boom"),
            QuarantineImage = _ => throw new InvalidOperationException("boom"),
            Isolate = _ => throw new InvalidOperationException("boom"),
            ReleaseIsolation = () => throw new InvalidOperationException("boom"),
            ProcessCreated = _ => DateTime.UtcNow
        });
        var r = broken.Act(Act("memory-dump", 4242, DateTime.UtcNow));
        Assert.False(r.Ok);
        Assert.Contains("InvalidOperationException", r.Message);
    }
}
