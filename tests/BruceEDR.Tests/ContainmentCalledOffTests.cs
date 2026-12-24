using System.Diagnostics;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Monitoring;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A verdict freezes the process at once and leaves the slower steps (triage, firewall, vault, end) to one worker. A release, or a
/// switch to monitor mode, that came in while they waited did not reach them: BruceEDR said "resumed" and then ended the program.
/// Real processes, all of them ping.exe children of this test.
/// </summary>
[Collection("Exclusive suspension ledger")]
public sealed class ContainmentCalledOffTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    private readonly List<Process> _children = new();
    private readonly ManualResetEventSlim _gate = new(false);
    private readonly ManualResetEventSlim _waiting = new(false);
    private readonly List<PlaybookAction> _ran = new();

    public void Dispose()
    {
        _gate.Set();
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
        foreach (var c in _children)
        {
            try { ResponseManager.ResumeProcess(c.Id); } catch { }
            try { if (!c.HasExited) c.Kill(); } catch { }
            c.Dispose();
        }
    }

    private sealed class Sink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private static bool Until(Func<bool> condition, int ms = 10_000) => SpinWait.SpinUntil(condition, ms);

    /// <summary>A host in enforce mode with a child it has just frozen, and its worker held at the triage step.</summary>
    private (BruceHost Host, Process Child, Sink Sink) Frozen(params PlaybookAction[] actions)
    {
        var child = Process.Start(new ProcessStartInfo("ping.exe", "-n 120 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        _children.Add(child);
        var sink = new Sink();
        var log = new Logger(sink, TextWriter.Null, null);
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = false, RefuseContainment = _ => null,
            Playbook = new Playbook(new[] { new PlaybookRule { Name = "t", MinScore = 70, Actions = actions } }),
            ExtendedAction = (a, _) =>
            {
                lock (_ran) _ran.Add(a);
                if (a != PlaybookAction.CollectTriage) return;
                _waiting.Set();
                _gate.Wait(20_000);
            }
        });
        _hosts.Add(host);
        host.Start();
        // No image path, so nothing here asks the firewall anything.
        var start = child.StartTime.ToUniversalTime();
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = child.Id, ProcessName = "PING.EXE", TimestampUtc = start });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = child.Id, TimestampUtc = start.AddSeconds(1), FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = child.Id, TimestampUtc = start.AddSeconds(2), FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });
        Assert.True(_waiting.Wait(10_000), "the containment never started: " + string.Join(" | ", sink.All().Select(e => e.Message)));
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == true), "the child was not frozen");
        return (host, child, sink);
    }

    [Fact]
    public void A_released_program_is_not_ended_by_what_was_still_queued_for_it()
    {
        var (host, child, sink) = Frozen(PlaybookAction.Suspend, PlaybookAction.CollectTriage, PlaybookAction.IsolateHost, PlaybookAction.Kill);

        var released = host.Resume(child.Id, host.ListProfiles(false).First(p => p.Pid == child.Id).Generation);
        Assert.True(released.Ok, released.Message);
        _gate.Set();

        Assert.True(Until(() => sink.All().Any(e => e.Message.Contains("it was released, so the rest of its containment was called off"))),
            string.Join(" | ", sink.All().Where(e => e.Level == "ACTION").Select(e => e.Message)));
        Assert.False(child.WaitForExit(700), "BruceEDR ended a program it had just released");
        Assert.DoesNotContain(sink.All(), e => e.Trigger == ResponseManager.ContainedTrigger);
        lock (_ran) Assert.DoesNotContain(PlaybookAction.IsolateHost, _ran);
    }

    [Fact]
    public void Switching_to_monitor_mode_calls_off_what_was_still_queued()
    {
        var (host, child, sink) = Frozen(PlaybookAction.Suspend, PlaybookAction.CollectTriage, PlaybookAction.Kill);

        host.SetMonitorOnly(true);
        _gate.Set();

        Assert.True(Until(() => sink.All().Any(e => e.Message.Contains("automatic response was switched off, so the rest of its containment was called off"))));
        Assert.False(child.WaitForExit(700), "BruceEDR ended a program with automatic response switched off");
    }

    [Fact]
    public void Nothing_is_called_off_when_nobody_released_it()
    {
        var (_, child, sink) = Frozen(PlaybookAction.Suspend, PlaybookAction.CollectTriage, PlaybookAction.Kill);

        _gate.Set();

        Assert.True(child.WaitForExit(10_000), "the playbook's Kill never ended the child");
        Assert.True(Until(() => sink.All().Any(e => e.Trigger == ResponseManager.ContainedTrigger)));
    }

    // ---------------------------------------------------------------- event times

    /// <summary>
    /// A start event more than two seconds off the start time Windows gives is taken for another process on a reused pid, and nothing
    /// is suspended or ended. An event's time comes from the performance counter, so it is put back in step whenever the clock moves.
    /// </summary>
    [Fact]
    public void A_moved_system_clock_is_noticed_once_for_each_move()
    {
        var utc = new DateTime(2026, 12, 2, 10, 0, 0, DateTimeKind.Utc);
        long ticks = 1_000_000;
        void Pass(double seconds, double clockMovesBy = 0)
        {
            ticks += (long)(seconds * Stopwatch.Frequency);
            utc = utc.AddSeconds(seconds + clockMovesBy);
        }
        var clock = new EventClock(() => (utc, ticks));

        Pass(3600);
        Assert.False(clock.Moved());
        Pass(5, clockMovesBy: -9.964);       // Windows Time set the clock back
        Assert.True(clock.Moved());
        Assert.False(clock.Moved());
        Pass(5, clockMovesBy: +2.979);
        Assert.True(clock.Moved());
        for (int i = 0; i < 3; i++) { Pass(600, clockMovesBy: 0.03); Assert.False(clock.Moved()); }   // 5 ms a minute, up to here 90 ms
        Pass(600, clockMovesBy: 0.03);
        Assert.True(clock.Moved());
    }

    [Theory]
    [InlineData("EtwMonitor.cs")]
    [InlineData("DnsMonitor.cs")]
    [InlineData("AmsiMonitor.cs")]
    [InlineData("RegistryMonitor.cs")]
    [InlineData("ProcessAccessMonitor.cs")]
    public void Every_event_session_is_kept_in_step(string monitor)
        => Assert.Contains("EtwSessionSupport.KeepInStep(_eventClock, _session);", File.ReadAllText(TeachingFixtures.RepoFile("Monitoring", monitor)));
}
