using BruceEDR.Configuration;
using BruceEDR.Detection;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A number outside its range is pulled to the nearest end and the loader says so, setting by setting. Nothing is
/// rewritten in silence, and nothing is left unbounded to quietly turn detection off or run it backwards.
/// </summary>
public sealed partial class StrictInputTests
{
    // ================================================================ thresholds

    // The issue that is ABOUT a setting (starts with its name), not one that merely mentions it.
    private static ConfigIssue Single(BruceConfig cfg, string setting)
        => Assert.Single(cfg.Issues, i => i.Message.StartsWith("'" + setting + "'"));

    [Fact]
    public void A_quarantine_threshold_not_above_warn_is_an_error_that_gives_both_numbers_and_what_is_used()
    {
        var cfg = Load("{\"detection\":{\"warnThreshold\":80,\"quarantineThreshold\":40}}");

        var issue = Single(cfg, "detection.quarantineThreshold");
        Assert.True(issue.IsError);
        Assert.Contains("(40)", issue.Message);
        Assert.Contains("(80)", issue.Message);
        Assert.Contains("using 81", issue.Message);
        Assert.Equal(81, cfg.Detection.QuarantineThreshold);
    }

    [Theory]
    [InlineData(60, 60)]
    [InlineData(40, 0)]
    [InlineData(40, -1)]
    public void A_quarantine_threshold_equal_to_or_under_warn_is_never_silently_fixed(int warn, int quarantine)
    {
        var cfg = Load($"{{\"detection\":{{\"warnThreshold\":{warn},\"quarantineThreshold\":{quarantine}}}}}");

        Assert.Contains(cfg.Issues, i => i.IsError && i.Message.Contains("'detection.quarantineThreshold'"));
        Assert.True(cfg.Detection.QuarantineThreshold > cfg.Detection.WarnThreshold);
    }

    [Theory]
    [InlineData(-5)]
    [InlineData(0)]
    public void A_warn_threshold_under_one_is_reported_and_raised_to_one(int warn)
    {
        var cfg = Load($"{{\"detection\":{{\"warnThreshold\":{warn}}}}}");

        Assert.Contains("using 1", Single(cfg, "detection.warnThreshold").Message);
        Assert.Equal(1, cfg.Detection.WarnThreshold);
    }

    [Fact]
    public void An_int_max_warn_threshold_no_longer_overflows_quarantine_to_below_warn()
    {
        var cfg = Load("{\"detection\":{\"warnThreshold\":2147483647,\"quarantineThreshold\":100}}");

        Assert.True(cfg.Detection.QuarantineThreshold > cfg.Detection.WarnThreshold,
            $"warn={cfg.Detection.WarnThreshold} quarantine={cfg.Detection.QuarantineThreshold}");
        Assert.Equal(ConfigLimits.WarnThreshold.Max, cfg.Detection.WarnThreshold);
        Assert.Contains("2147483647", Single(cfg, "detection.warnThreshold").Message);
    }

    [Fact]
    public void An_absurd_threshold_that_would_stop_anything_alerting_is_cut_to_the_top_of_its_range_and_reported()
    {
        var cfg = Load("{\"detection\":{\"warnThreshold\":100000,\"quarantineThreshold\":200000}}");

        Assert.Equal(999, cfg.Detection.WarnThreshold);
        Assert.Equal(1000, cfg.Detection.QuarantineThreshold);
        Assert.Contains("100000", Single(cfg, "detection.warnThreshold").Message);
        Assert.Contains("200000", Single(cfg, "detection.quarantineThreshold").Message);
    }

    [Theory]
    [InlineData("{\"intel\":{\"hitScore\":-100}}", "intel.hitScore", 0)]
    [InlineData("{\"detection\":{\"beaconScore\":-500}}", "detection.beaconScore", 0)]
    [InlineData("{\"detection\":{\"dgaScore\":-500}}", "detection.dgaScore", 0)]
    [InlineData("{\"detection\":{\"dgaScore\":5000}}", "detection.dgaScore", 100)]
    [InlineData("{\"detection\":{\"trustDiscount\":1000000}}", "detection.trustDiscount", 100)]
    [InlineData("{\"detection\":{\"trustDiscount\":-30}}", "detection.trustDiscount", 0)]
    [InlineData("{\"detection\":{\"scoreDecayPoints\":-5}}", "detection.scoreDecayPoints", 0)]
    [InlineData("{\"detection\":{\"scoreDecayIntervalSeconds\":3}}", "detection.scoreDecayIntervalSeconds", 10)]
    [InlineData("{\"detection\":{\"correlationWindowSeconds\":2147483647}}", "detection.correlationWindowSeconds", 86400)]
    [InlineData("{\"detection\":{\"beaconMinConnections\":1}}", "detection.beaconMinConnections", 3)]
    [InlineData("{\"detection\":{\"maxTrackedProcesses\":1}}", "detection.maxTrackedProcesses", 128)]
    [InlineData("{\"detection\":{\"massRenameMinFiles\":1}}", "detection.massRenameMinFiles", 3)]
    [InlineData("{\"detection\":{\"massRenameMinFiles\":100000}}", "detection.massRenameMinFiles", 500)]
    [InlineData("{\"detection\":{\"massRenameWindowSeconds\":0}}", "detection.massRenameWindowSeconds", 5)]
    [InlineData("{\"detection\":{\"ransomNoteMinFolders\":1}}", "detection.ransomNoteMinFolders", 2)]
    [InlineData("{\"detection\":{\"recoveryInhibitedWindowSeconds\":2147483647}}", "detection.recoveryInhibitedWindowSeconds", 86400)]
    [InlineData("{\"api\":{\"control\":{\"port\":80}}}", "api.control.port", 1024)]
    [InlineData("{\"api\":{\"control\":{\"port\":-1}}}", "api.control.port", 1024)]
    [InlineData("{\"api\":{\"control\":{\"port\":70000}}}", "api.control.port", 65535)]
    public void A_number_outside_its_range_is_an_error_naming_the_setting_and_the_value_used(string json, string setting, int expected)
    {
        var cfg = Load(json);

        var issue = Single(cfg, setting);
        Assert.True(issue.IsError);
        Assert.Contains($"using {expected}", issue.Message);
        Assert.Contains("supported range", issue.Message);
    }

    [Fact]
    public void A_correlation_window_that_is_not_a_window_is_reported_and_uses_the_default_of_thirty()
    {
        var cfg = Load("{\"detection\":{\"correlationWindowSeconds\":0}}");

        Assert.True(Single(cfg, "detection.correlationWindowSeconds").IsError);
        Assert.Equal(30, cfg.Detection.CorrelationWindowSeconds);
    }

    [Theory]
    [InlineData("{\"api\":{\"studio\":{\"maxRequestsPerSecond\":0}}}", "api.studio.maxRequestsPerSecond")]
    [InlineData("{\"api\":{\"studio\":{\"maxRequestsPerSecond\":5000}}}", "api.studio.maxRequestsPerSecond")]
    [InlineData("{\"api\":{\"studio\":{\"maxResponseBytes\":10}}}", "api.studio.maxResponseBytes")]
    public void The_api_studio_limits_report_when_they_are_pulled_into_range(string json, string setting)
        => Assert.True(Single(Load(json), setting).IsError);

    // ================================================================ heartbeat arithmetic

    [Fact]
    public void A_huge_heartbeat_interval_cannot_wrap_the_watchdog_window_to_below_it()
    {
        var cfg = Load("{\"service\":{\"heartbeatIntervalSeconds\":999999999}}");

        Assert.Equal(3600, cfg.Service.HeartbeatIntervalSeconds);
        Assert.True(cfg.Service.WatchdogStaleSeconds >= cfg.Service.HeartbeatIntervalSeconds * 3,
            $"stale={cfg.Service.WatchdogStaleSeconds} interval={cfg.Service.HeartbeatIntervalSeconds}");
        Assert.Contains("999999999", Single(cfg, "service.heartbeatIntervalSeconds").Message);
    }

    [Fact]
    public void A_stale_window_under_three_heartbeats_is_raised_and_reported_not_raised_in_silence()
    {
        var cfg = Load("{\"service\":{\"heartbeatIntervalSeconds\":10,\"watchdogStaleSeconds\":5}}");

        Assert.Equal(30, cfg.Service.WatchdogStaleSeconds);
        Assert.Contains("three heartbeats", Single(cfg, "service.watchdogStaleSeconds").Message);
    }

    // ================================================================ watchlist scores

    private static WatchlistEntry OnlyEntry(BruceConfig cfg)
        => Assert.Single(Watchlist.Compile(cfg.Watchlist.Entries).Entries);

    [Fact]
    public void A_score_entry_worth_zero_points_is_zero_points_not_fifty()
    {
        var cfg = Load("{\"watchlist\":{\"entries\":[{\"value\":\"curl.exe\",\"action\":\"score\",\"score\":0}]}}");

        Assert.Empty(cfg.Issues);
        Assert.Equal(0, OnlyEntry(cfg).Score);
    }

    [Fact]
    public void A_score_entry_with_no_score_key_keeps_the_documented_default_of_fifty()
    {
        var cfg = Load("{\"watchlist\":{\"entries\":[{\"value\":\"curl.exe\",\"action\":\"score\"}]}}");

        Assert.Empty(cfg.Issues);
        Assert.Equal(50, OnlyEntry(cfg).Score);
    }

    [Theory]
    [InlineData(-50, 0)]
    [InlineData(500, 100)]
    public void A_score_entry_out_of_range_is_clamped_and_the_entry_is_named(int written, int used)
    {
        var cfg = Load($"{{\"watchlist\":{{\"entries\":[{{\"value\":\"curl.exe\",\"action\":\"score\",\"score\":{written}}}]}}}}");

        var issue = Assert.Single(cfg.Issues);
        Assert.True(issue.IsError);
        Assert.Contains("'curl.exe'", issue.Message);
        Assert.Contains($"is {written}", issue.Message);
        Assert.Contains($"using {used}", issue.Message);
        Assert.Equal(used, OnlyEntry(cfg).Score);
    }

    [Fact]
    public void The_score_of_an_entry_that_does_not_use_one_is_not_a_finding()
    {
        // The editor writes a score on every row, whatever its action.
        var cfg = Load("{\"watchlist\":{\"entries\":[{\"value\":\"a.exe\",\"action\":\"warn\",\"score\":500}]}}");

        Assert.Empty(cfg.Issues);
    }

    // ================================================================ what a reload does

    [Fact]
    public void A_reload_whose_threshold_had_to_be_changed_is_refused()
    {
        string path = WriteConfig("{\"detection\":{\"warnThreshold\":80,\"quarantineThreshold\":40}}");
        var messages = new List<string>();

        Assert.False(ConfigLoader.TryLoad(path, out _, messages.Add));
        Assert.Contains(messages, m => m.Contains("'detection.quarantineThreshold'"));
    }

    [Fact]
    public void The_profile_presets_and_the_defaults_sit_inside_every_range()
    {
        var cfg = Load("{}");
        Assert.Empty(cfg.Issues);

        foreach (var preset in MonitoringProfiles.All)
        {
            var loaded = Load($"{{\"detection\":{{\"profile\":\"{preset.Id}\",\"warnThreshold\":{preset.WarnAt},\"quarantineThreshold\":{preset.ContainAt}}}}}");
            Assert.Empty(loaded.Issues);
        }
    }
}
