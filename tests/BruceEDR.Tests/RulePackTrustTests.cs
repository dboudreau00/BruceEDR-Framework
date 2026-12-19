using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Driver;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A rule pack is policy: a negative score is an allowlist, and in enforce mode enough points contain a process. The Sigma loader
/// refuses a file a standard user can change; the JSON packs were loaded from wherever <c>detection.rulesPath</c> pointed (#116).
/// A LIVE engine, one that will monitor, now does not load a pack file a standard user can change when it lives outside the
/// install folder (the install folder itself is already refused for monitoring), skips it and says why, in the Sigma loader's
/// words, with the same <see cref="KernelPolicy.WriteRisk"/> check. A replay, the detection lab, the self-test and the tests ask
/// nothing, so they read a source tree as before. Folders and permissions are fakes unless a test says it uses the real ones.
/// </summary>
public sealed class RulePackTrustTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-packtrust-" + Guid.NewGuid().ToString("N"));
    private readonly string _rules;
    private readonly string _guard = @"Local\BruceEDR-Test-" + Guid.NewGuid().ToString("N");
    private readonly List<IDisposable> _owned = new();

    public RulePackTrustTests()
    {
        _rules = Path.Combine(_dir, "rules", "detection");
        Directory.CreateDirectory(_rules);
        File.WriteAllText(Path.Combine(_rules, "10-a.json"), Pack("rule-a"));
        File.WriteAllText(Path.Combine(_rules, "20-b.json"), Pack("rule-b"));
    }

    public void Dispose()
    {
        foreach (var d in _owned) { try { d.Dispose(); } catch { } }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private static string Pack(string id) =>
        "{ \"rules\": [ { \"id\": \"" + id + "\", \"title\": \"t\", \"score\": 10, \"kinds\": [\"DnsQuery\"], " +
        "\"detection\": [ { \"all\": [ { \"field\": \"domain\", \"op\": \"equals\", \"value\": \"x.example\" } ] } ], " +
        "\"falsePositives\": [ \"none\" ] } ] }";

    private sealed class CaptureSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public BruceEvent[] Events { get { lock (_events) return _events.ToArray(); } }
    }

    private const string Users = "BUILTIN\\Users";
    private static string Risky(string path) => path + " can be changed by " + Users;

    private DetectionConfig Outside() => new() { EnableRuleEngine = true, RulesPath = _rules, SigmaRulesPath = "" };

    // ===================================================================== the loader

    [Fact]
    public void Without_a_check_the_loader_reads_every_file_as_before()
    {
        var set = RuleEngine.LoadDirectory(_rules);
        Assert.Equal(new[] { "rule-a", "rule-b" }, set.Rules.Select(r => r.Id).OrderBy(i => i, StringComparer.Ordinal));
        Assert.Empty(set.BlockingErrors);
    }

    [Fact]
    public void A_file_a_standard_user_can_change_is_left_out_with_the_reason_and_the_rest_load()
    {
        var set = RuleEngine.LoadDirectory(_rules, null, path => path.EndsWith("20-b.json", StringComparison.OrdinalIgnoreCase) ? Risky(path) : null);

        Assert.Equal(new[] { "rule-a" }, set.Rules.Select(r => r.Id));
        var refused = Assert.Single(set.BlockingErrors);
        Assert.Contains("20-b.json", refused.Message);
        Assert.Contains("can be changed by " + Users, refused.Message);
        Assert.Contains("only files administrators alone can change are loaded", refused.Message);   // the Sigma loader's words
        Assert.Equal(1, set.RejectedRules);
    }

    [Fact]
    public void A_check_that_cannot_read_the_permissions_refuses_the_file_it_fails_closed()
    {
        var set = RuleEngine.LoadDirectory(_rules, null, _ => throw new UnauthorizedAccessException("denied"));
        Assert.Empty(set.Rules);
        Assert.Equal(2, set.BlockingErrors.Count());
        Assert.All(set.BlockingErrors, e => Assert.Contains("could not be read", e.Message));
    }

    [Fact]
    public void The_check_is_asked_for_each_rule_file_and_not_for_the_files_the_loader_skips()
    {
        File.WriteAllText(Path.Combine(_rules, "_notes.json"), "not a pack");
        File.WriteAllText(Path.Combine(_rules, "x.schema.json"), "{}");
        var asked = new List<string>();
        RuleEngine.LoadDirectory(_rules, null, p => { asked.Add(Path.GetFileName(p)); return null; });
        Assert.Equal(new[] { "10-a.json", "20-b.json" }, asked.OrderBy(a => a, StringComparer.Ordinal));
    }

    // ===================================================================== the host

    [Fact]
    public void A_live_engine_does_not_load_packs_from_a_folder_a_standard_user_can_write_outside_the_install_folder()
    {
        var sink = new CaptureSink();
        var all = Composition.LoadRules(Outside(), new Logger(sink), out var packs, packWriteRisk: Risky);

        Assert.Empty(packs.Rules);
        Assert.Empty(all.Rules);
        Assert.Contains(sink.Events, e => e.Level == "WARN" && e.Message.Contains("can be changed by " + Users) &&
                                          e.Message.Contains("only files administrators alone can change are loaded"));
    }

    [Fact]
    public void The_same_folder_loads_when_only_administrators_can_change_it()
    {
        var all = Composition.LoadRules(Outside(), new Logger(new CaptureSink()), out var packs, packWriteRisk: _ => null);
        Assert.Equal(2, packs.Rules.Count);
        Assert.Equal(2, all.Rules.Count);
    }

    [Fact]
    public void A_replay_the_lab_and_the_tests_ask_nothing_so_they_read_a_source_tree_as_before()
    {
        // ReplaySession, the self-test and the tests call LoadRules without the check: the folder in Temp loads.
        var all = Composition.LoadRules(Outside(), new Logger(new CaptureSink()), out var packs);
        Assert.Equal(2, packs.Rules.Count);
    }

    [Fact]
    public void The_shipped_packs_under_the_install_folder_are_never_asked()
    {
        // detection.rulesPath as it ships: relative, resolved against the folder the program runs from. Whatever the check says
        // about that folder, the start checks have already refused monitoring from one a standard user can write.
        var sink = new CaptureSink();
        var d = new DetectionConfig { EnableRuleEngine = true, RulesPath = "rules/detection", SigmaRulesPath = "" };
        Assert.True(Directory.Exists(Path.Combine(AppContext.BaseDirectory, "rules", "detection")), "the test run has no shipped rules beside it");
        var all = Composition.LoadRules(d, new Logger(sink), out var packs, packWriteRisk: Risky);

        Assert.True(packs.Rules.Count > 50, $"{packs.Rules.Count} rules loaded");
        Assert.DoesNotContain(sink.Events, e => e.Message.Contains("can be changed by " + Users));
    }

    [Fact]
    public void With_the_real_permissions_a_folder_in_the_users_Temp_is_refused()
    {
        var sink = new CaptureSink();
        Composition.LoadRules(Outside(), new Logger(sink), out var packs, packWriteRisk: KernelPolicy.WriteRisk);

        Assert.Empty(packs.Rules);
        Assert.Contains(sink.Events, e => e.Level == "WARN" && e.Message.Contains("only files administrators alone can change are loaded"));
    }

    // ===================================================================== a composition that monitors

    private string WriteConfig()
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = true, rulesPath = _rules, sigmaRulesPath = "" },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log"), saveSessions = false },
        }));
        return path;
    }

    [Fact]
    public void A_composition_built_to_monitor_refuses_the_packs_and_one_built_for_anything_else_loads_them()
    {
        string config = WriteConfig();
        using (var plain = Composition.Build(config, new CaptureSink()))
            Assert.Equal(2, plain.Rules.Rules.Count);

        var sink = new CaptureSink();
        var live = Composition.BuildForMonitoring(config, EngineHolder.DesktopApp, sink, _guard, _ => null, packWriteRisk: Risky);
        _owned.Add(live);

        Assert.Empty(live.Rules.Rules);
        Assert.Contains(sink.Events, e => e.Level == "WARN" && e.Message.Contains("can be changed by " + Users));
        // And the line that says how many rules run is a warning, not a quiet "0 loaded".
        Assert.Contains(sink.Events, e => e.Level == "WARN" && e.Message.StartsWith("detection rules:", StringComparison.Ordinal));
    }

    [Fact]
    public void The_check_is_asked_again_at_every_reload_so_a_loosened_folder_does_not_let_a_pack_in()
    {
        string config = WriteConfig();
        bool loosened = false;
        var sink = new CaptureSink();
        var live = Composition.BuildForMonitoring(config, EngineHolder.DesktopApp, sink, _guard, _ => null,
            packWriteRisk: path => loosened ? Risky(path) : null);
        _owned.Add(live);
        Assert.Equal(2, live.Rules.Rules.Count);

        loosened = true;                                                  // an ACL that was admin-only now lets users write
        live.ReloadConfig();

        Assert.Empty(live.Rules.Rules);
        Assert.Contains(sink.Events, e => e.Level == "WARN" && e.Message.Contains("can be changed by " + Users));
    }

    [Fact]
    public void The_readme_says_where_the_running_agent_reads_rules_from()
    {
        string readme = System.Text.RegularExpressions.Regex.Replace(
            File.ReadAllText(TeachingFixtures.RepoFile("rules", "detection", "README.md")), @"\s+", " ");
        Assert.Contains("loads packs only from a place no standard user can write", readme);
        Assert.Contains("detection.rulesPath", readme);
        Assert.Contains("--doctor", readme);
        Assert.Contains("Replay, the Detection lab and `--selftest` read any folder you give them", readme);
    }

    [Fact]
    public void The_public_monitoring_entry_point_asks_the_real_check()
    {
        // The seam above takes a fake; the entry the service, the console and the desktop app use must hand the real one over.
        string hosting = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Hosting.cs"));
        int at = hosting.IndexOf("public static Composition BuildForMonitoring(", StringComparison.Ordinal);
        string entry = hosting[at..hosting.IndexOf("SuspendLedger.UseMachineFile();", at, StringComparison.Ordinal)];
        Assert.Contains("packWriteRisk: KernelPolicy.WriteRisk", entry);
    }
}
