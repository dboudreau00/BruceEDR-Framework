using System.Text.Json;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// One engine per machine. A second engine (the desktop app beside the service, two app windows)
/// used to stop the first one's ETW sessions as "leaked" and write into the same audit chain.
/// These tests use a Local guard name of their own, never the machine-wide one, and start no
/// monitor: every composition here is built and disposed without Host.Start.
/// </summary>
public sealed class EngineGuardTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-guard-" + Guid.NewGuid().ToString("N"));
    private readonly string _name = @"Local\BruceEDR-Test-" + Guid.NewGuid().ToString("N");
    private readonly List<IDisposable> _owned = new();

    public EngineGuardTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var d in _owned) { try { d.Dispose(); } catch { } }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private sealed class NullSink : IEventSink
    {
        public void Emit(BruceEvent e) { }
        public void Dispose() { }
    }

    private string WriteConfig()
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new
            {
                jsonlPath = Path.Combine(_dir, "incidents.jsonl"),
                auditPath = Path.Combine(_dir, "audit.log"),
                saveSessions = false,
            },
        }));
        return path;
    }

    [Fact]
    public void Cleanup_excludes_monitoring_and_other_cleanups_for_both_steps()
    {
        int steps = 0;
        ActionResult Step()
        {
            Assert.Equal(EngineHolder.Cleanup, EngineGuard.CurrentHolder(_name));
            using var blocked = EngineGuard.TryAcquire(EngineHolder.Service, out string reason, _name);
            Assert.Null(blocked);
            Assert.Contains("cleanup", reason);
            steps++;
            return ActionResult.Success("ok");
        }
        using (var engine = EngineGuard.TryAcquire(EngineHolder.Console, out _, _name))
        {
            Assert.NotNull(engine);
            var refused = BruceEDR.Response.SuspendLedger.Cleanup(_name, Step, Step);
            Assert.False(refused.Firewall.Ok);
            Assert.False(refused.Resumed.Ok);
            Assert.Equal(0, steps);
            // The words of a clean-up, not of a second engine ("To monitor from here instead").
            Assert.Contains("console agent is monitoring", refused.Firewall.Message);
            Assert.Contains("run the clean-up again", refused.Firewall.Message);
            Assert.DoesNotContain("monitor from here", refused.Firewall.Message);
        }
        BruceEDR.Response.SuspendLedger.Cleanup(_name, Step, Step);
        Assert.Equal(2, steps);
        Assert.False(EngineGuard.IsHeld(_name));
    }

    [Fact]
    public void A_Second_Holder_Is_Refused_And_Told_Who_Holds_The_Engine()
    {
        var first = EngineGuard.TryAcquire(EngineHolder.Service, out string none, _name);
        Assert.NotNull(first);
        Assert.Equal("", none);
        _owned.Add(first!);

        var second = EngineGuard.TryAcquire(EngineHolder.DesktopApp, out string refusal, _name);

        Assert.Null(second);
        Assert.Contains("BruceEDR service is already monitoring this PC", refusal);
        Assert.Contains("sc stop BruceEDR", refusal);
        // The watchdog starts a stopped service again within its stale window, so stopping only the service is advice that fails.
        Assert.Contains("schtasks /End /TN BruceEDRWatchdog", refusal);
    }

    [Fact]
    public void Releasing_The_Guard_Lets_The_Next_Engine_Start()
    {
        var first = EngineGuard.TryAcquire(EngineHolder.DesktopApp, out _, _name);
        Assert.NotNull(first);
        first!.Dispose();

        var again = EngineGuard.TryAcquire(EngineHolder.Console, out string refusal, _name);
        Assert.NotNull(again);
        Assert.Equal("", refusal);
        _owned.Add(again!);
    }

    [Fact]
    public void Each_Holder_Kind_Gets_Advice_That_Fits_It()
    {
        Assert.Contains("Type quit", EngineGuard.HeldMessage(EngineHolder.Console));
        Assert.Contains("Stop monitoring in that window", EngineGuard.HeldMessage(EngineHolder.DesktopApp));
        Assert.Contains("Another BruceEDR engine", EngineGuard.HeldMessage(null));
    }

    [Fact]
    public void A_Second_Engine_Is_Refused_Before_It_Opens_The_Audit_Log()
    {
        string config = WriteConfig();
        var first = Composition.BuildForMonitoring(config, EngineHolder.Service, new NullSink(), _name, _ => null);
        _owned.Add(first);
        Assert.NotNull(first.Host.EngineGuard);
        long auditBefore = new FileInfo(Path.Combine(_dir, "audit.log")).Length;

        var refused = Assert.Throws<EngineStartRefusedException>(() =>
            Composition.BuildForMonitoring(config, EngineHolder.DesktopApp, new NullSink(), _name, _ => null));

        Assert.Contains("BruceEDR service is already monitoring this PC", refused.Message);
        // Two writers on one chain break it for good: the loser must not have written a line.
        Assert.Equal(auditBefore, new FileInfo(Path.Combine(_dir, "audit.log")).Length);
    }

    [Fact]
    public void Disposing_The_Engine_Releases_The_Guard()
    {
        string config = WriteConfig();
        var first = Composition.BuildForMonitoring(config, EngineHolder.DesktopApp, new NullSink(), _name, _ => null);
        first.Dispose();

        var second = Composition.BuildForMonitoring(config, EngineHolder.DesktopApp, new NullSink(), _name, _ => null);
        _owned.Add(second);
        Assert.NotNull(second.Host.EngineGuard);
    }

    [Fact]
    public void A_Config_A_Standard_User_Can_Change_Is_Refused_In_Every_Mode_With_Advice_That_Works()
    {
        string config = WriteConfig();
        foreach (var holder in new[] { EngineHolder.Service, EngineHolder.Console, EngineHolder.DesktopApp })
        {
            var refused = Assert.Throws<EngineStartRefusedException>(() =>
                Composition.BuildForMonitoring(config, holder, new NullSink(), _name,
                    p => $"config '{p}' is not admin-only: it can be changed by BUILTIN\\Users"));
            Assert.Contains("icacls", refused.Message);
            Assert.DoesNotContain("reinstall", refused.Message);
        }
        // The refusal released the guard on its way out.
        var after = EngineGuard.TryAcquire(EngineHolder.Console, out _, _name);
        Assert.NotNull(after);
        _owned.Add(after!);
    }
}
