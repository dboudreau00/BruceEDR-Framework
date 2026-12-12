using System.Diagnostics;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;
using Xunit.Abstractions;

namespace BruceEDR.Tests;

/// <summary>
/// Containment must be reported as what the response really did. Host-level: every automatic
/// response here runs on an invented pid that cannot exist, so nothing real is suspended, and no
/// image path resolves, so no firewall rule is ever added. The suspend-count tests act only on
/// a ping.exe child the test starts and ends itself.
/// </summary>
public sealed class ContainmentHonestyTests : IDisposable
{
    private readonly ITestOutputHelper _out;
    private readonly List<BruceHost> _hosts = new();
    private readonly List<Process> _children = new();

    public ContainmentHonestyTests(ITestOutputHelper output) => _out = output;

    public void Dispose()
    {
        foreach (var h in _hosts) try { h.Dispose(); } catch { }
        foreach (var c in _children)
        {
            for (int i = 0; i < 4; i++) try { ResponseManager.ResumeProcess(c.Id); } catch { }
            try { if (!c.HasExited) c.Kill(entireProcessTree: true); } catch { }
            c.Dispose();
        }
    }

    private sealed class Sink : IEventSink
    {
        public readonly List<BruceEvent> Events = new();
        public void Emit(BruceEvent e) { lock (Events) Events.Add(e); }
        public void Dispose() { }
        public BruceEvent[] All() { lock (Events) return Events.ToArray(); }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private BruceHost NewHost(Playbook playbook, Sink sink, Func<int, ProcessIdentity, ActionResult>? suspend = null,
        Func<Watchlist>? watchlistProvider = null)
    {
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var deps = new EngineDependencies { ResolveProcessName = null };
        if (watchlistProvider is not null) deps = new EngineDependencies { ResolveProcessName = null, WatchlistProvider = watchlistProvider };
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 },
            _ => false, deps);
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = false, Playbook = playbook,
            RefuseContainment = _ => null, SuspendProcess = suspend
        });
        _hosts.Add(host);
        host.Start();
        return host;
    }

    private static void DriveEncodedPowerShell(BruceHost host, int parent, int child)
    {
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = parent, ProcessName = "winword.exe", ImagePath = @"C:\NoSuch\winword.exe" });
        host.Submit(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = child, ParentPid = parent, ProcessName = "powershell.exe",
            ImagePath = @"C:\NoSuch\powershell.exe", CommandLine = "-enc AAA -nop -w hidden"
        });
    }

    private static bool WaitFor(Func<bool> condition, int ms = 8000) => SpinWait.SpinUntil(condition, ms);

    private static Playbook OneRule(params PlaybookAction[] actions) => new(new[]
    {
        new PlaybookRule { Name = "test-rule", MinScore = 40, ProcessNameGlobs = new[] { "powershell.exe" }, Actions = actions }
    });

    [Fact]
    public void A_Firewall_Only_Response_Is_Not_Contained_And_Its_Skipped_Block_Is_An_Error()
    {
        // Was ErrorPathProbeTests.Probe_FirewallOnly_Playbook_Is_Shown_As_Contained.
        var sink = new Sink();
        var host = NewHost(OneRule(PlaybookAction.Log, PlaybookAction.FirewallBlock), sink);
        DriveEncodedPowerShell(host, 91001, 91002);

        Assert.True(WaitFor(() => sink.All().Any(e => e.Trigger == ResponseManager.NotContainedTrigger)),
            "the response did not close with what it did");
        Assert.True(WaitFor(() => host.StatsSnapshot().ResponsesRun >= 1));
        foreach (var e in sink.All()) _out.WriteLine($"[{e.Level}] {e.Message}");

        var s = host.ListProfiles(false).First(p => p.Pid == 91002);
        Assert.True(s.ContainmentSkipped, "a process nothing froze is still shown as contained");
        Assert.False(s.SuspendedByAnalyst);
        Assert.DoesNotContain(sink.All(), e => e.Message.Contains("awaiting analyst"));
        var closing = sink.All().Last(e => e.Trigger == ResponseManager.NotContainedTrigger);
        Assert.Contains("NOT frozen", closing.Message);
        Assert.Contains("outbound block NOT added", closing.Message);
        Assert.Equal(1, host.StatsSnapshot().ResponseErrors);
    }

    [Fact]
    public void A_Log_Only_Response_In_Enforce_Mode_Is_Not_Contained()
    {
        var sink = new Sink();
        var host = NewHost(OneRule(PlaybookAction.Log), sink);
        DriveEncodedPowerShell(host, 92001, 92002);

        Assert.True(WaitFor(() => sink.All().Any(e => e.Trigger == ResponseManager.NotContainedTrigger)));
        var s = host.ListProfiles(false).First(p => p.Pid == 92002);
        Assert.True(s.Contained && s.ContainmentSkipped);
        Assert.DoesNotContain(sink.All(), e => e.Trigger == ResponseManager.ContainedTrigger);
        Assert.Contains(sink.All(), e => e.Message.Contains("(no Suspend: the process is NOT frozen)"));
    }

    [Fact]
    public void A_Playbook_That_Selects_Nothing_Leaves_No_Contained_Row()
    {
        var sink = new Sink();
        var host = NewHost(new Playbook(Array.Empty<PlaybookRule>()), sink);
        DriveEncodedPowerShell(host, 94001, 94002);

        Assert.True(WaitFor(() => sink.All().Any(e => e.Message.Contains("selected no containment action"))));
        Assert.True(host.ListProfiles(false).First(p => p.Pid == 94002).ContainmentSkipped);
    }

    [Fact]
    public void A_Frozen_Process_Closes_With_Contained_And_Is_Suspended_Only_Once()
    {
        var sink = new Sink();
        int suspends = 0;
        var host = NewHost(OneRule(PlaybookAction.Suspend), sink, suspend: (pid, _) =>
        {
            Interlocked.Increment(ref suspends);
            return ActionResult.Success($"pid {pid} suspended");
        });
        DriveEncodedPowerShell(host, 95001, 95002);
        Assert.True(WaitFor(() => sink.All().Any(e => e.Trigger == ResponseManager.ContainedTrigger)));

        var snap = host.ListProfiles(false).First(p => p.Pid == 95002);
        Assert.True(snap.SuspendedByAnalyst);
        Assert.False(snap.ContainmentSkipped);
        Assert.Equal(1, suspends);
    }

    [Fact]
    public void A_Verdict_On_A_Process_That_Is_Already_Suspended_Does_Not_Suspend_It_Again()
    {
        // NtSuspendProcess is counted: a second suspend (one watchlist hit produced two verdicts
        // on a live install) needed a second resume, and Stop's "resume them" left it frozen.
        var current = Watchlist.Empty;
        var sink = new Sink();
        int suspends = 0;
        var host = NewHost(new Playbook(Array.Empty<PlaybookRule>()), sink, (pid, _) =>
        {
            Interlocked.Increment(ref suspends);
            return ActionResult.Success($"pid {pid} suspended");
        }, watchlistProvider: () => current);

        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = 96002, ProcessName = "fakeping.exe", ImagePath = @"C:\NoSuch\fakeping.exe" });
        Assert.True(WaitFor(() => host.Info(96002).Ok));
        Assert.True(host.Suspend(96002).Ok);   // the first suspend
        Assert.Equal(1, suspends);

        // The watchlist now names it: the engine re-evaluates and convicts the same process.
        current = Watchlist.Compile(new[] { new WatchlistEntryConfig { Value = "fakeping.exe", Match = "name", Action = "quarantine" } });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = 96002, FilePath = @"C:\NoSuch\x.txt" });
        Assert.True(WaitFor(() => sink.All().Any(e => e.Trigger == ResponseManager.ContainedTrigger)),
            "the watchlist conviction never reached the response");
        foreach (var e in sink.All()) _out.WriteLine($"[{e.Level}] {e.Message}");

        Assert.Equal(1, suspends);
        Assert.Contains(sink.All(), e => e.Message.Contains("already suspended by BruceEDR; not suspended again"));
    }

    private Process StartPing()
    {
        var child = Process.Start(new ProcessStartInfo("ping.exe", "-n 120 127.0.0.1")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
        }) ?? throw new InvalidOperationException("could not start ping.exe");
        _children.Add(child);
        return child;
    }

    [Fact]
    public void Resume_Gives_Back_Every_Suspend_So_The_Process_Really_Runs_Again()
    {
        var child = StartPing();
        Thread.Sleep(200);
        Assert.True(ResponseManager.SuspendProcess(child.Id).Ok);
        Assert.True(ResponseManager.SuspendProcess(child.Id).Ok);   // the double suspend of one watchlist hit
        Assert.True(WaitFor(() => ResponseManager.IsFrozen(child.Id) == true, 3000), "the child never froze");

        var r = ResponseManager.ResumeProcess(child.Id);

        Assert.True(r.Ok, r.Message);
        Assert.Equal(0, ResponseManager.SuspendsHeld(child.Id));
        Assert.True(WaitFor(() => ResponseManager.IsFrozen(child.Id) == false, 3000), "resume said resumed but the process stayed frozen");
    }

    [Fact]
    public void Release_leaves_an_independent_suspension_in_place()
    {
        var child = StartPing();
        Thread.Sleep(300);
        Assert.Equal(0, BruceEDR.Native.NativeMethods.NtSuspendProcess(child.Handle));
        try
        {
            Assert.True(ResponseManager.SuspendProcess(child.Id).Ok);
            Assert.True(WaitFor(() => ResponseManager.IsFrozen(child.Id) == true, 3000));
            Assert.False(ResponseManager.ResumeProcess(child.Id).Ok);
            Assert.Equal(0, ResponseManager.SuspendsHeld(child.Id));
            Assert.False(ResponseManager.ResumeProcess(child.Id).Ok);
            Assert.True(ResponseManager.IsFrozen(child.Id));
        }
        finally { BruceEDR.Native.NativeMethods.NtResumeProcess(child.Handle); }
    }

    [Fact]
    public void Resume_Of_A_Process_That_Was_Never_Suspended_Says_So()
    {
        var child = StartPing();
        Thread.Sleep(200);

        var r = ResponseManager.ResumeProcess(child.Id);

        Assert.True(r.Ok);
        Assert.Contains("was not suspended", r.Message);
    }

    [Fact]
    public void Actions_On_A_Pid_That_Is_Gone_Say_So_In_Plain_Words()
    {
        const int gone = 0x3FFFFFF0;
        Assert.Equal($"no process with pid {gone}", ResponseManager.SuspendProcess(gone).Message);
        Assert.Equal($"no process with pid {gone}", ResponseManager.KillProcess(gone).Message);
    }

    [Fact]
    public void Only_No_Rules_Match_Means_There_Was_No_Block_To_Remove()
    {
        Assert.True(ResponseManager.NoRuleMatched("No rules match the specified criteria."));
        Assert.False(ResponseManager.NoRuleMatched("The requested operation requires elevation (Run as administrator)."));
        Assert.False(ResponseManager.NoRuleMatched(""));
    }
}
