using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Monitoring;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A monitor that dies after start, or an engine that stops answering, must never be shown as
/// "Monitoring" / "All clear". No ETW session is opened here: the pump logic is driven with
/// stand-in delegates, and the host runs with StartMonitors=false.
/// </summary>
public sealed class MonitorHealthTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    public void Dispose() { foreach (var h in _hosts) try { h.Dispose(); } catch { } }

    private sealed class Sink : IEventSink
    {
        public readonly List<BruceEvent> Events = new();
        public void Emit(BruceEvent e) { lock (Events) Events.Add(e); }
        public void Dispose() { }
        public bool Any(string level, string text) { lock (Events) return Events.Any(e => e.Level == level && e.Message.Contains(text)); }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private sealed class FakeMonitor : IMonitorHealth
    {
        public MonitorHealth Health { get; set; } = new("fake", MonitorState.Running, "", null, Core: false);
    }

    private BruceHost NewHost(Sink sink)
    {
        var log = new Logger(sink);
        var host = new BruceHost(
            new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false),
            new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())),
            new NullScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true });
        _hosts.Add(host);
        return host;
    }

    [Fact]
    public void A_Pump_That_Returns_Normally_Is_A_Failure_And_Is_Restarted()
    {
        var sink = new Sink();
        var pump = new EtwPump("Kernel event session 'X'", new Logger(sink), core: true, sleep: _ => { });
        int restarts = 0;

        // Process() returning is what a session stopped from outside (logman stop) looks like.
        pump.Run(process: () => { }, disposed: () => false, restart: () => restarts++);

        Assert.Equal(1, restarts);
        Assert.True(sink.Any("ERROR", "Kernel event session 'X' stopped"), "a session that ended was not logged as an error");
        Assert.True(sink.Any("INFO", "restarted"));
        Assert.Equal(MonitorState.Running, pump.Health.State);
    }

    [Fact]
    public void A_Pump_That_Keeps_Stopping_Is_Reported_Down_With_The_Reason()
    {
        var sink = new Sink();
        var pump = new EtwPump("DNS event session 'Y'", new Logger(sink), maxRestarts: 2, sleep: _ => { });

        for (int i = 0; i < 3; i++)
            pump.Run(() => throw new InvalidOperationException("session gone"), () => false, () => { });

        Assert.Equal(MonitorState.Down, pump.Health.State);
        Assert.Contains("not restarted after 2 attempts", pump.Health.Problem);
        Assert.Contains("session gone", pump.Health.Problem);
        Assert.True(sink.Any("ERROR", "will NOT be restarted"));
    }

    [Fact]
    public void A_Restart_That_Fails_Leaves_The_Source_Down()
    {
        var pump = new EtwPump("Registry event session 'Z'", new Logger(), sleep: _ => { });

        pump.Run(() => { }, () => false, () => throw new UnauthorizedAccessException("access denied"));

        Assert.Equal(MonitorState.Down, pump.Health.State);
        Assert.Contains("could not be restarted (access denied)", pump.Health.Problem);
    }

    [Fact]
    public void A_Pump_Ended_By_Stop_Is_Not_Restarted_Or_Reported()
    {
        var sink = new Sink();
        var pump = new EtwPump("AMSI event session", new Logger(sink), sleep: _ => { });
        int restarts = 0;

        pump.Run(() => { }, disposed: () => true, restart: () => restarts++);

        Assert.Equal(0, restarts);
        Assert.Equal(MonitorState.Running, pump.Health.State);
        Assert.False(sink.Any("ERROR", "stopped"));
    }

    [Fact]
    public void A_Dead_Process_Source_Means_Not_Monitoring_And_Is_In_The_Stats()
    {
        var host = NewHost(new Sink());
        host.Start();
        var kernel = new FakeMonitor
        {
            Health = new MonitorHealth("Kernel event session", MonitorState.Down, "Kernel event session stopped at 10:00", DateTime.UtcNow, Core: true)
        };
        host.AddMonitorForHealth(kernel);

        var stats = host.StatsSnapshot();

        Assert.Equal("Kernel event session stopped at 10:00", host.NotMonitoringReason());
        Assert.Equal("Kernel event session stopped at 10:00", stats.NotMonitoringReason);
        Assert.Contains(stats.MonitorHealth, h => !h.Alive && h.Core);
        Assert.Contains("MONITOR DOWN: Kernel event session stopped at 10:00", host.Stats());
    }

    [Fact]
    public void A_Lost_Extended_Monitor_Is_Reported_But_Does_Not_Stop_The_Heartbeat()
    {
        var host = NewHost(new Sink());
        host.Start();
        host.AddMonitorForHealth(new FakeMonitor
        {
            Health = new MonitorHealth("DNS event session", MonitorState.Down, "DNS event session stopped", DateTime.UtcNow, Core: false)
        });
        host.AddMonitorForHealth(new FakeMonitor
        {
            Health = new MonitorHealth("Kernel event session", MonitorState.Running, "", null, Core: true)
        });

        Assert.Null(host.NotMonitoringReason());
        Assert.Contains(host.StatsSnapshot().MonitorHealth, h => h.Problem == "DNS event session stopped");
    }

    [Fact]
    public void An_Engine_That_Does_Not_Answer_Is_Not_An_Empty_List()
    {
        // Was ErrorPathProbeTests.Probe_ListProfiles_After_Stop_Looks_Like_All_Clear: the GUI
        // rendered the empty answer of a dead engine as "All clear".
        var host = NewHost(new Sink());
        host.Start();
        Assert.True(host.TryListProfiles(false, out _), "a live engine did not answer");
        Assert.True(host.EngineAlive);

        host.Stop();

        Assert.False(host.TryListProfiles(false, out var after));
        Assert.Empty(after);
        Assert.False(host.EngineAlive);
        Assert.False(host.StatsSnapshot().EngineAlive);
    }
}
