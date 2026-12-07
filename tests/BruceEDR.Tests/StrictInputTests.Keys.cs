using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>A mistyped setting is named, with the nearest spelling that exists. A word the agent does not know is an error.</summary>
public sealed partial class StrictInputTests
{
    // ================================================================ F-02: unknown keys

    [Theory]
    [InlineData("{\"detection\":{\"warnThreshhold\":5}}", "detection.warnThreshhold", "warnThreshold")]
    [InlineData("{\"response\":{\"mod\":\"enforce\"}}", "response.mod", "mode")]
    [InlineData("{\"detecton\":{\"warnThreshold\":5}}", "detecton", "detection")]
    [InlineData("{\"allowlist\":{\"publisher\":[\"Microsoft Windows\"]}}", "allowlist.publisher", "publishers")]
    [InlineData("{\"watchlist\":{\"entries\":[{\"value\":\"x.exe\",\"actoin\":\"warn\"}]}}", "watchlist.entries[0].actoin", "action")]
    [InlineData("{\"watchlist\":{\"entries\":[{\"value\":\"x.exe\",\"action\":\"warn\",\"mtach\":\"name\"}]}}", "watchlist.entries[0].mtach", "match")]
    [InlineData("{\"detection\":{\"kernelBlockin\":true}}", "detection.kernelBlockin", "kernelBlocking")]
    [InlineData("{\"detection\":{\"kernelTrustedImages\":[{\"imagee\":\"C:\\\\a.exe\"}]}}", "detection.kernelTrustedImages[0].imagee", "image")]
    [InlineData("{\"telemetry\":{\"syslog\":{\"prtocol\":\"tcp\"}}}", "telemetry.syslog.prtocol", "protocol")]
    public void A_mistyped_setting_is_reported_by_name_with_the_nearest_valid_spelling(string json, string typed, string suggestion)
    {
        var messages = new List<string>();
        var cfg = Load(json, messages);

        var issue = Assert.Single(cfg.Issues, i => i.Message.Contains("'" + typed + "'"));
        Assert.False(issue.IsError);
        Assert.Contains($"did you mean '{suggestion}'?", issue.Message);
        Assert.Contains(messages, m => m == issue.Message);   // the caller's callback hears it too
    }

    [Fact]
    public void A_setting_nothing_resembles_is_named_without_a_guess()
    {
        var cfg = Load("{\"detection\":{\"zzzzzzzz\":1}}");

        var issue = Assert.Single(cfg.Issues);
        Assert.Contains("'detection.zzzzzzzz'", issue.Message);
        Assert.DoesNotContain("did you mean", issue.Message);
    }

    [Fact]
    public void A_setting_that_is_written_twice_says_the_last_one_wins()
    {
        var cfg = Load("{\"response\":{\"mode\":\"enforce\",\"mode\":\"monitor\"}}");

        Assert.False(cfg.Response.IsEnforcing);
        Assert.Contains(cfg.Issues, i => i.Message.Contains("'response.mode'") && i.Message.Contains("more than once"));
    }

    [Fact]
    public void Keys_are_still_read_whatever_their_case_and_that_is_not_a_mistake()
    {
        var cfg = Load("{\"Detection\":{\"WARNTHRESHOLD\":55,\"quarantineThreshold\":90}}");

        Assert.Empty(cfg.Issues);
        Assert.Equal(55, cfg.Detection.WarnThreshold);
    }

    [Fact]
    public void The_shipped_config_loads_without_a_single_finding()
    {
        var cfg = ConfigLoader.Load(ShippedConfigPath());

        Assert.Empty(cfg.Issues);
    }

    [Fact]
    public void A_config_saved_by_the_loader_loads_back_without_a_finding()
    {
        // Save writes every property, so any property the loader does not know would show up here as a mistyped key.
        string path = WriteConfig("{}");
        ConfigLoader.Save(ConfigLoader.Load(path), path);

        Assert.Empty(ConfigLoader.Load(path).Issues);
    }

    [Fact]
    public void A_setting_an_older_version_used_still_loads_quietly_at_its_old_default_and_is_noted_otherwise()
    {
        // Removed over the years (git log -p -- Configuration/Config.cs bruce.config.json):
        // allowlist.requireValidChain (3.1.0), response.collectTriageOnContain and api.studio.workspacePath (2.0).
        var quiet = Load("{\"allowlist\":{\"requireValidChain\":true},\"response\":{\"collectTriageOnContain\":false}," +
                         "\"api\":{\"studio\":{\"workspacePath\":\"apistudio\"}}}");
        Assert.Empty(quiet.Issues);

        var noted = Load("{\"allowlist\":{\"requireValidChain\":false}}");
        var issue = Assert.Single(noted.Issues);
        Assert.Contains("'allowlist.requireValidChain'", issue.Message);
        Assert.Contains("older version", issue.Message);
        Assert.False(issue.IsError);
    }

    private static string ShippedConfigPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 12 && dir is not null; i++, dir = dir.Parent)
        {
            string probe = Path.Combine(dir.FullName, "bruce.config.json");
            if (File.Exists(probe) && File.Exists(Path.Combine(dir.FullName, "BruceEDR.sln"))) return probe;
        }
        throw new FileNotFoundException("bruce.config.json was not found next to BruceEDR.sln above " + AppContext.BaseDirectory);
    }

    // ================================================================ F-02: words outside a closed set

    [Theory]
    [InlineData("{\"response\":{\"mode\":\"enforse\"}}", "response.mode", "enforse", "enforce")]
    [InlineData("{\"response\":{\"mode\":\"monitoring\"}}", "response.mode", "monitoring", "monitor")]
    [InlineData("{\"detection\":{\"profile\":\"nuetral\"}}", "detection.profile", "nuetral", "neutral")]
    [InlineData("{\"detection\":{\"memoryScanEngine\":\"yar\"}}", "detection.memoryScanEngine", "yar", "yara")]
    [InlineData("{\"telemetry\":{\"format\":\"splunk\"}}", "telemetry.format", "splunk", null)]
    [InlineData("{\"telemetry\":{\"syslog\":{\"protocol\":\"tls\"}}}", "telemetry.syslog.protocol", "tls", null)]
    public void A_word_outside_the_allowed_set_is_an_error_that_names_the_setting_the_word_and_the_fallback(
        string json, string setting, string typed, string? suggestion)
    {
        var cfg = Load(json);

        var issue = Assert.Single(cfg.Issues, i => i.Message.Contains("'" + setting + "'"));
        Assert.True(issue.IsError);
        Assert.Contains($"'{typed}'", issue.Message);
        Assert.Contains("using '", issue.Message);
        if (suggestion is not null) Assert.Contains($"did you mean '{suggestion}'?", issue.Message);
    }

    [Fact]
    public void A_mistyped_response_mode_runs_in_monitor_mode_and_says_nothing_is_contained()
    {
        var cfg = Load("{\"response\":{\"mode\":\"enforse\"}}");

        Assert.False(cfg.Response.IsEnforcing);
        Assert.Equal(ResponseModes.Monitor, cfg.Response.Mode);
        Assert.Contains("nothing is suspended, blocked, quarantined or killed automatically", Assert.Single(cfg.Issues).Message);
    }

    [Theory]
    [InlineData("{\"response\":{\"mode\":\" ENFORCE \"}}")]
    [InlineData("{\"response\":{\"mode\":\"Monitor\"}}")]
    [InlineData("{\"detection\":{\"profile\":\"Neutral\",\"memoryScanEngine\":\"YARA\"}}")]
    [InlineData("{\"telemetry\":{\"format\":\"ECS\",\"syslog\":{\"protocol\":\"TCP\"}}}")]
    [InlineData("{\"telemetry\":{\"format\":\"elastic\"}}")]
    public void A_valid_word_in_any_case_is_not_a_finding(string json)
        => Assert.Empty(Load(json).Issues);

    [Theory]
    [InlineData("{\"response\":{\"mode\":\"\"}}", "response.mode")]
    [InlineData("{\"response\":{\"mode\":null}}", "response.mode")]
    [InlineData("{\"detection\":{\"profile\":\" \"}}", "detection.profile")]
    [InlineData("{\"telemetry\":{\"format\":\"\"}}", "telemetry.format")]
    public void A_blank_word_uses_the_default_and_is_a_warning_not_an_error(string json, string setting)
    {
        var cfg = Load(json);

        var issue = Assert.Single(cfg.Issues);
        Assert.False(issue.IsError);
        Assert.Contains("'" + setting + "'", issue.Message);
        Assert.Contains("is empty", issue.Message);
    }

    // ================================================================ F-02: what a reload does with them

    [Fact]
    public void A_reload_with_an_unusable_value_is_refused_so_a_running_agent_keeps_its_posture()
    {
        string path = WriteConfig("{\"response\":{\"mode\":\"enforse\"}}");
        var messages = new List<string>();

        bool ok = ConfigLoader.TryLoad(path, out _, messages.Add);

        Assert.False(ok);
        Assert.Contains(messages, m => m.Contains("'response.mode'") && m.Contains("enforse"));
        Assert.Contains(messages, m => m.Contains("refused") && m.Contains("keeping current config"));
    }

    [Fact]
    public void A_reload_with_only_warnings_still_applies_and_hands_them_over()
    {
        string path = WriteConfig("{\"detection\":{\"warnThreshhold\":5},\"response\":{\"mode\":\"enforce\"}}");
        var messages = new List<string>();

        bool ok = ConfigLoader.TryLoad(path, out var cfg, messages.Add);

        Assert.True(ok);
        Assert.True(cfg.Response.IsEnforcing);
        Assert.Contains(messages, m => m.Contains("warnThreshhold"));
        Assert.Contains(cfg.Issues, i => i.Message.Contains("warnThreshhold"));
    }

    private sealed class FeedSink : IEventSink
    {
        private readonly object _gate = new();
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_gate) _events.Add(e); }
        public BruceEvent[] Snapshot() { lock (_gate) return _events.ToArray(); }
        public void Dispose() { }
    }

    private Composition BuildComposition(FeedSink sink, string section)
    {
        string dir = TempDir();
        string path = Path.Combine(dir, "bruce.config.json");
        File.WriteAllText(path, ComposeConfig(dir, section));
        return Composition.Build(path, sink);
    }

    private static string ComposeConfig(string dir, string responseJson)
        => JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["detection"] = new { enableRuleEngine = false },
            ["intel"] = new { enabled = false },
            ["watchlist"] = new { enabled = false },
            ["telemetry"] = new { jsonlPath = Path.Combine(dir, "incidents.jsonl"), auditPath = Path.Combine(dir, "audit.log") },
            ["response"] = JsonDocument.Parse(responseJson).RootElement.Clone(),
        });

    [Fact]
    public void A_mistyped_setting_at_start_up_reaches_the_event_feed_as_a_warning_and_an_unusable_value_as_an_error()
    {
        var sink = new FeedSink();

        using var comp = BuildComposition(sink, "{\"mode\":\"enforse\",\"usEncryptedVault\":false,\"useEncryptedVault\":false}");

        var events = sink.Snapshot();
        Assert.Contains(events, e => e.Level == "ERROR" && e.Message.Contains("'response.mode'") && e.Message.Contains("enforse"));
        Assert.Contains(events, e => e.Level == "WARN" && e.Message.Contains("'response.usEncryptedVault'")
                                     && e.Message.Contains("useEncryptedVault"));
        Assert.False(comp.Config.Response.IsEnforcing);
        Assert.True(comp.Host.MonitorOnly);
    }

    [Fact]
    public void A_reload_that_mistypes_enforce_does_not_disarm_a_running_agent()
    {
        var sink = new FeedSink();
        string dir = TempDir();
        string path = Path.Combine(dir, "bruce.config.json");
        File.WriteAllText(path, ComposeConfig(dir, "{\"mode\":\"enforce\",\"useEncryptedVault\":false}"));
        using var comp = Composition.Build(path, sink);
        Assert.True(comp.Host.MonitorOnly == false && comp.Config.Response.IsEnforcing);

        File.WriteAllText(path, ComposeConfig(dir, "{\"mode\":\"enforse\",\"useEncryptedVault\":false}"));
        comp.ReloadConfig();

        Assert.True(comp.Config.Response.IsEnforcing, "the config on disk has a typo; the running posture must not change");
        Assert.False(comp.Host.MonitorOnly);
        Assert.Contains(sink.Snapshot(), e => e.Level == "WARN" && e.Message.Contains("refused"));
    }
}
