using System.Diagnostics;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Scout;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Scout through a real host with no monitors and invented pids that cannot exist: the process actions go through the
/// host's identity-checked entry point, and an armed rule acts while the engine is in monitor mode.
/// </summary>
public sealed class ScoutHostTests : IDisposable
{
    private readonly List<IDisposable> _owned = new();
    private readonly List<(int Pid, ProcessIdentity Identity)> _suspends = new();
    private readonly List<(int Pid, ProcessIdentity Identity)> _kills = new();
    private readonly List<BruceEvent> _events = new();

    public void Dispose() { foreach (var d in _owned) { try { d.Dispose(); } catch { } } }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private sealed class Sink : IEventSink
    {
        private readonly List<BruceEvent> _to;
        public Sink(List<BruceEvent> to) => _to = to;
        public void Emit(BruceEvent e) { lock (_to) _to.Add(e); }
        public void Dispose() { }
    }

    private BruceHost NewHost(Func<int, string?>? refuse = null, Action<Signal>? observer = null)
    {
        var log = new Logger(new Sink(_events));
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true,
            RefuseContainment = refuse ?? (_ => null),
            SignalObserver = observer,
            SuspendProcess = (pid, id) => { lock (_suspends) _suspends.Add((pid, id)); return ActionResult.Success($"pid {pid} suspended"); },
            KillProcess = (pid, id) => { lock (_kills) _kills.Add((pid, id)); return ActionResult.Success($"pid {pid} terminated"); }
        });
        _owned.Add(host);
        host.Start();
        return host;
    }

    private static void Track(BruceHost host, int pid, string name, DateTime started)
    {
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = @"C:\t\" + name, TimestampUtc = started });
        var sw = Stopwatch.StartNew();
        while (!host.Info(pid).Ok && sw.ElapsedMilliseconds < 5000) Thread.Sleep(10);
        Assert.True(host.Info(pid).Ok);
    }

    [Fact]
    public void Scout_suspend_goes_through_the_host_and_marks_the_generation_it_matched()
    {
        var host = NewHost();
        var started = DateTime.UtcNow.AddSeconds(-5);
        Track(host, 3_900_001, "mimikatz.exe", started);
        var r = host.ScoutAct(ScoutProcessAction.Suspend, 3_900_001, new ProcessIdentity("mimikatz.exe", started), "run-1");
        Assert.True(r.Ok, r.Message);
        var call = Assert.Single(_suspends);
        Assert.Equal(started, call.Identity.StartedUtc);   // the identity Scout captured, never the generation-0 path's
        Assert.Contains("suspended=True", host.Info(3_900_001).Message);
        lock (_events) Assert.Contains(_events, e => e.Trigger == BruceHost.ScoutActionTrigger && e.Reasons.Contains("run: run-1"));
    }

    [Fact]
    public void A_pid_now_owned_by_another_process_is_not_marked()
    {
        var host = NewHost();
        var started = DateTime.UtcNow.AddSeconds(-5);
        Track(host, 3_900_002, "a.exe", started);
        // Scout matched an earlier process on this pid; the engine now follows a newer one.
        var earlier = new ProcessIdentity("a.exe", started.AddMinutes(-10));
        host.ScoutAct(ScoutProcessAction.Suspend, 3_900_002, earlier, "run-2");
        Assert.Equal(earlier, Assert.Single(_suspends).Identity);   // the pinned check compares this identity and refuses
        Assert.Contains("suspended=False", host.Info(3_900_002).Message);
    }

    [Fact]
    public void A_protected_pid_is_refused_and_a_kill_marks_only_its_generation()
    {
        var host = NewHost(refuse: pid => pid == 3_900_003 ? "a protected Windows process" : null);
        var started = DateTime.UtcNow.AddSeconds(-5);
        Track(host, 3_900_003, "lsass.exe", started);
        var refused = host.ScoutAct(ScoutProcessAction.Kill, 3_900_003, new ProcessIdentity("lsass.exe", started), "run-3");
        Assert.False(refused.Ok);
        Assert.Contains("protected", refused.Message);
        Assert.Empty(_kills);
        lock (_events) Assert.Contains(_events, e => e.Trigger == BruceHost.ScoutActionFailedTrigger);

        Track(host, 3_900_004, "b.exe", started);
        var killed = host.ScoutAct(ScoutProcessAction.Kill, 3_900_004, new ProcessIdentity("b.exe", started), "run-4");
        Assert.True(killed.Ok, killed.Message);
        var sw = Stopwatch.StartNew();
        while (!host.Info(3_900_004).Message.Contains("terminated=True") && sw.ElapsedMilliseconds < 3000) Thread.Sleep(20);
        Assert.Contains("terminated=True", host.Info(3_900_004).Message);
    }

    [Fact]
    public void Without_a_captured_start_time_the_host_refuses()
    {
        var host = NewHost();
        var r = host.ScoutAct(ScoutProcessAction.Suspend, 3_900_005, new ProcessIdentity("a.exe", null), "run-5");
        Assert.False(r.Ok);
        Assert.Empty(_suspends);
    }

    [Fact]
    public void An_armed_rule_acts_through_the_host_while_the_engine_is_in_monitor_mode()
    {
        ScoutEngine? scout = null;
        BruceHost? hostRef = null;
        var act = new FakeScoutActuators();
        var host = NewHost(observer: s => scout?.Observe(s));
        hostRef = host;
        Assert.True(host.MonitorOnly);
        string dir = Links.NewDir();
        try
        {
            var paths = new ScoutPaths(Path.Combine(dir, "scout"), "Local\\t" + Guid.NewGuid().ToString("N"), p => { Directory.CreateDirectory(p); return null; });
            var bridged = new BridgedActuators(act, (k, pid, id, run) => hostRef.ScoutAct(k, pid, id, run));
            var rule = new ScoutRuleConfig { Id = "r1", Mode = ScoutModes.Armed, Names = new[] { "mimikatz.exe" },
                Steps = new[] { new ScoutStepConfig { Id = "s1", Action = "Suspend" } } };
            scout = new ScoutEngine(new ScoutEngineOptions { Actuators = bridged, Paths = paths, Emit = _ => { }, Background = false,
                Unlock = new PasswordUnlockFactor(paths, 1000) }, new ScoutConfig { Mode = ScoutModes.Armed, Rules = new[] { rule } }, new ResponseConfig());
            _owned.Add(scout);
            host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = 3_900_006, ProcessName = "mimikatz.exe", ImagePath = @"C:\t\mimikatz.exe",
                TimestampUtc = DateTime.UtcNow });
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < 5000) { lock (_suspends) if (_suspends.Count > 0) break; Thread.Sleep(20); }
            Assert.Equal(3_900_006, Assert.Single(_suspends).Pid);
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void Replay_never_wires_scout()
    {
        string source = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "ReplaySession.cs"));
        Assert.DoesNotContain("Scout", source);
        Assert.Contains("SignalObserver = activity.Observe,", source);
    }

    [Fact]
    public void One_failing_observer_does_not_silence_the_next()
    {
        var events = new List<BruceEvent>();
        var log = new Logger(new Sink(events));
        int second = 0;
        var chain = BruceEDR.Hosting.Composition.ObserverChain(log, _ => throw new InvalidOperationException("boom"), _ => second++);
        var s = new Signal { Kind = SignalKind.ProcessStart, Pid = 1 };
        chain(s); chain(s); chain(s);
        Assert.Equal(3, second);
        Assert.Single(events, e => e.Level == "ERROR");
    }

    /// <summary>The fake actuators, with Suspend and Kill sent to the host like the real ones.</summary>
    private sealed class BridgedActuators : IScoutActuators
    {
        private readonly FakeScoutActuators _f;
        private readonly Func<ScoutProcessAction, int, ProcessIdentity, string, ActionResult> _host;
        public BridgedActuators(FakeScoutActuators f, Func<ScoutProcessAction, int, ProcessIdentity, string, ActionResult> host) { _f = f; _host = host; }
        public string Account => _f.Account;
        public IScoutProcessLauncher Launcher => _f.Launcher;
        public ScoutActResult Suspend(ScoutMatch m) => ScoutActResult.From(_host(ScoutProcessAction.Suspend, m.Pid, m.Identity, m.RunId));
        public ScoutActResult Kill(ScoutMatch m) => ScoutActResult.From(_host(ScoutProcessAction.Kill, m.Pid, m.Identity, m.RunId));
        public ScoutActResult CollectTriage(ScoutMatch m) => _f.CollectTriage(m);
        public ScoutActResult MemoryDump(ScoutMatch m, int max) => _f.MemoryDump(m, max);
        public ScoutActResult FirewallBlock(ScoutMatch m) => _f.FirewallBlock(m);
        public ScoutActResult QuarantineImage(ScoutMatch m) => _f.QuarantineImage(m);
        public IReadOnlyList<int> ActiveSessions() => _f.ActiveSessions();
        public ScoutActResult MessageUser(int s, string t, string x) => _f.MessageUser(s, t, x);
        public ScoutActResult LockSession(int s) => _f.LockSession(s);
        public ScoutActResult LogOffUser(int s) => _f.LogOffUser(s);
        public ScoutActResult FlushDns(bool r, out IReadOnlyList<string> n) => _f.FlushDns(r, out n);
        public ScoutActResult PowerOff(string m, bool i) => _f.PowerOff(m, i);
        public TimeSpan Uptime() => _f.Uptime();
        public HypervisorFacts Hypervisor() => _f.Hypervisor();
        public string? ImageDebugger(string n, bool w) => _f.ImageDebugger(n, w);
        public void SetImageDebugger(string n, bool w, string v) => _f.SetImageDebugger(n, w, v);
        public void DeleteImageDebugger(string n, bool w) => _f.DeleteImageDebugger(n, w);
        public ScoutActResult Isolate(IReadOnlyList<string> a) => _f.Isolate(a);
        public ScoutActResult ReleaseIsolation() => _f.ReleaseIsolation();
        public bool? IsIsolated() => _f.IsIsolated();
        public IReadOnlyList<ScoutAdapter> Adapters() => _f.Adapters();
        public ScoutActResult DisableAdapter(ScoutAdapter a) => _f.DisableAdapter(a);
        public ScoutActResult EnableAdapter(Guid g, string a) => _f.EnableAdapter(g, a);
        public bool? AdapterDisabled(Guid g) => _f.AdapterDisabled(g);
        public int? ServiceStart(string s) => _f.ServiceStart(s);
        public void SetServiceStart(string s, int v) => _f.SetServiceStart(s, v);
        public IReadOnlyList<ScoutDevice> Devices() => _f.Devices();
        public ScoutActResult DisableDevice(string i, out bool r) => _f.DisableDevice(i, out r);
        public ScoutActResult EnableDevice(string i) => _f.EnableDevice(i);
        public bool? DeviceDisabled(string i) => _f.DeviceDisabled(i);
        public int? StoragePolicy(string c, string v) => _f.StoragePolicy(c, v);
        public void SetStoragePolicy(string c, string v, int? x) => _f.SetStoragePolicy(c, v, x);
        public bool? SystemDiskOnUsb(out string d) => _f.SystemDiskOnUsb(out d);
        public IDisposable? WatchDiskArrivals(Action a) => null;
        public IDisposable? WatchAdapterChanges(Action a) => null;
    }
}
