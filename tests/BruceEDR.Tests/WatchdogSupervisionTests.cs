using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using Xunit;
using Step = BruceEDR.Hosting.Watchdog.WatchdogStep;

namespace BruceEDR.Tests;

/// <summary>
/// The watchdog runs since boot, and read its config once. After the heartbeat interval was made longer and the service restarted, it
/// still used the old limit and restarted a healthy service over and over. And one stale reading was enough, so the first pass after a
/// wake from sleep restarted the service. Also the reload's list of what waits for a restart. Temp files only.
/// </summary>
public sealed class WatchdogSupervisionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-watch-" + Guid.NewGuid().ToString("N"));
    private static readonly TimeSpan Stale = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Every = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan Long = TimeSpan.FromHours(1);

    public WatchdogSupervisionTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private static Watchdog.Supervision Watching(Func<Watchdog.Beat?>? changed = null)
        => new(new Watchdog.Beat("old", Stale, Every), changed ?? (() => null));

    private static Step Pass(Watchdog.Supervision watch, double age, string path = "old")
        => watch.Pass(p => p == path ? TimeSpan.FromSeconds(age) : null, EngineHolder.Service, Long);

    [Fact]
    public void Only_three_stale_passes_in_a_row_restart_the_service_and_a_fresh_one_starts_the_count_again()
    {
        var watch = Watching();
        Assert.Equal(Step.Doubtful, Pass(watch, 900));
        Assert.Equal(Step.Doubtful, Pass(watch, 900));
        Assert.Equal(Step.Healthy, Pass(watch, 1));
        Assert.Equal(Step.Doubtful, Pass(watch, 900));
        Assert.Equal(Step.Doubtful, Pass(watch, 900));
        Assert.Equal(Step.Restart, Pass(watch, 900));
        Assert.Equal(Step.Doubtful, Pass(watch, 900));
    }

    [Fact]
    public void A_longer_interval_written_after_the_start_does_not_restart_a_healthy_service()
    {
        Watchdog.Beat? next = null;
        var watch = Watching(() => next);
        Assert.Equal(Step.Healthy, Pass(watch, 3));
        next = new Watchdog.Beat("old", TimeSpan.FromSeconds(180), TimeSpan.FromSeconds(60));
        for (int i = 0; i < 5; i++) Assert.Equal(Step.Healthy, Pass(watch, 45));
    }

    [Fact]
    public void A_new_heartbeat_path_counts_while_the_service_still_writes_the_old_one_and_after_it_moved()
    {
        Watchdog.Beat? next = null;
        var watch = Watching(() => next);
        next = new Watchdog.Beat("new", Stale, Every);
        Assert.Equal(Step.Healthy, Pass(watch, 3, "old"));
        Assert.Equal(Step.Healthy, Pass(watch, 3, "new"));
    }

    [Fact]
    public void The_config_is_read_again_only_when_it_changed_and_one_that_cannot_be_used_changes_nothing()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        var written = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
        void Write(string json) { File.WriteAllText(config, json); written = written.AddMinutes(1); File.SetLastWriteTimeUtc(config, written); }
        Write("{ }");
        var warned = new List<string>();
        string? trust = null;
        var changed = Watchdog.ConfigChanges(config, warned.Add, _ => trust, p => p);
        Assert.Null(changed());

        Write("{ \"service\": { \"heartbeatIntervalSeconds\": 60 } }");
        var beat = changed();
        Assert.Equal(TimeSpan.FromSeconds(60), beat!.Interval);
        Assert.True(beat.Stale >= TimeSpan.FromSeconds(180));
        Assert.Null(changed());

        Write("{ \"service\": ");
        Assert.Null(changed());
        trust = "config is not admin-only";
        Write("{ }");
        Assert.Null(changed());
        File.Delete(config);
        Assert.Null(changed());
        Assert.Equal(2, warned.Count);
    }

    [Fact]
    public void The_reload_names_every_setting_that_is_only_read_at_the_start()
    {
        var old = new BruceConfig();
        var next = new BruceConfig();
        next.Detection.MassRenameMinFiles++;
        next.Detection.MassRenameWindowSeconds++;
        next.Detection.RansomNoteMinFolders++;
        next.Detection.RecoveryInhibitedWindowSeconds++;
        next.Response.SafeProcessesPath = "other";
        next.Integrations.SecurityProducts.Detect = false;
        next.Integrations.SecurityProducts.ProtectFromContainment = false;
        next.Integrations.SecurityProducts.VendorsPath = "other.json";
        next.Telemetry.SessionsPath = "elsewhere";
        next.Service.WatchdogStaleSeconds++;
        next.Intel.FeedPath = "other-feeds";      // the reload loads it at once
        old.Telemetry.SaveSessions = false;       // switching it on waits; off is honoured when the run is saved

        Assert.Equal(new[]
        {
            "detection.massRenameMinFiles", "detection.massRenameWindowSeconds", "detection.ransomNoteMinFolders",
            "detection.recoveryInhibitedWindowSeconds", "integrations.securityProducts.detect",
            "integrations.securityProducts.protectFromContainment", "integrations.securityProducts.vendorsPath",
            "response.safeProcessesPath", "service.watchdogStaleSeconds", "telemetry.saveSessions", "telemetry.sessionsPath",
        }, Composition.RestartRequiredChanges(old, next).Order(StringComparer.Ordinal).ToArray());
        Assert.DoesNotContain("telemetry.saveSessions", Composition.RestartRequiredChanges(next, old));
    }
}
