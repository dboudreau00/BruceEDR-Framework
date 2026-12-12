using BruceEDR.Core;
using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A service that the one-engine lock refused (the desktop app or a console agent was monitoring) exited with a
/// failure, its heartbeat stayed stale, and the watchdog started it again every heartbeat interval, each start refused
/// and logged as a critical event. The watchdog now asks who holds the engine before it restarts anything. These use
/// a Local lock name of their own, never the machine-wide one, and start nothing.
/// </summary>
public sealed class WatchdogStandDownTests : IDisposable
{
    private static readonly TimeSpan Stale = TimeSpan.FromSeconds(30);
    private readonly string _name = @"Local\BruceEDR-Test-" + Guid.NewGuid().ToString("N");
    private readonly List<IDisposable> _owned = new();

    public void Dispose()
    {
        foreach (var d in _owned) { try { d.Dispose(); } catch { } }
    }

    [Theory]
    [InlineData(EngineHolder.DesktopApp)]
    [InlineData(EngineHolder.Console)]
    public void A_stale_heartbeat_is_not_answered_with_a_restart_while_another_engine_monitors(EngineHolder holder)
    {
        Assert.Equal(Watchdog.WatchdogStep.StandDown, Watchdog.Decide(TimeSpan.FromMinutes(5), Stale, holder));
        Assert.Equal(Watchdog.WatchdogStep.StandDown, Watchdog.Decide(null, Stale, holder));   // no heartbeat file at all
    }

    [Fact]
    public void A_stale_heartbeat_still_restarts_a_hung_service_and_a_service_nobody_replaced()
    {
        Assert.Equal(Watchdog.WatchdogStep.Restart, Watchdog.Decide(TimeSpan.FromMinutes(5), Stale, null));
        Assert.Equal(Watchdog.WatchdogStep.Restart, Watchdog.Decide(null, Stale, null));
        // The service holds the engine and stopped writing its heartbeat: hung, so it is restarted as before.
        Assert.Equal(Watchdog.WatchdogStep.Restart, Watchdog.Decide(TimeSpan.FromMinutes(5), Stale, EngineHolder.Service));
    }

    [Fact]
    public void A_fresh_heartbeat_is_healthy_whoever_holds_the_engine()
    {
        Assert.Equal(Watchdog.WatchdogStep.Healthy, Watchdog.Decide(TimeSpan.FromSeconds(3), Stale, EngineHolder.Service));
        Assert.Equal(Watchdog.WatchdogStep.Healthy, Watchdog.Decide(Stale, Stale, null));
    }

    [Fact]
    public void The_watchdog_can_read_who_holds_the_engine_without_taking_it()
    {
        Assert.Null(EngineGuard.CurrentHolder(_name));
        Assert.False(EngineGuard.IsHeld(_name));

        var app = EngineGuard.TryAcquire(EngineHolder.DesktopApp, out _, _name);
        Assert.NotNull(app);
        _owned.Add(app!);
        Assert.Equal(EngineHolder.DesktopApp, EngineGuard.CurrentHolder(_name));
        Assert.True(EngineGuard.IsHeld(_name));
        Assert.Equal(Watchdog.WatchdogStep.StandDown, Watchdog.Decide(null, Stale, EngineGuard.CurrentHolder(_name)));

        // Asking took nothing: when the app stops, the lock is free and the service is started again.
        app!.Dispose();
        Assert.Null(EngineGuard.CurrentHolder(_name));
        Assert.Equal(Watchdog.WatchdogStep.Restart, Watchdog.Decide(null, Stale, EngineGuard.CurrentHolder(_name)));
        var service = EngineGuard.TryAcquire(EngineHolder.Service, out string refusal, _name);
        Assert.True(service is not null, refusal);
        _owned.Add(service!);
    }

    [Fact]
    public void The_stand_down_line_says_who_is_monitoring_and_what_happens_next()
    {
        string app = Watchdog.StandDownMessage("BruceEDR", EngineHolder.DesktopApp);
        Assert.Contains("desktop app is monitoring", app);
        Assert.Contains("not restarted", app);
        Assert.Contains("started again when that engine stops", app);
        Assert.Contains("--console", Watchdog.StandDownMessage("BruceEDR", EngineHolder.Console));
    }
}
