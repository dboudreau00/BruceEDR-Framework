using System.Text.Json;
using System.Text.Json.Nodes;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Where Sigma rules come from and where they run: the rules/sigma folder and its trust check, the start-up and reload
/// lines, the merge with the JSON packs, --sigma-report, the self-test, the shipped examples, and the rules firing in
/// the real detection engine. No monitor is started and nothing on the machine is touched.
/// </summary>
public sealed class SigmaLoadingTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-sigma-" + Guid.NewGuid().ToString("N"));
    public SigmaLoadingTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private sealed class CaptureSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public void Dispose() { }
    }

    private string Folder(string name)
    {
        string p = Path.Combine(_dir, name);
        Directory.CreateDirectory(p);
        return p;
    }

    private static readonly string Good = SigmaText.Rule("process_creation",
        "sel:\n  Image|endswith: '\\vssadmin-like.exe'\n  CommandLine|contains: ' wipe '\ncondition: sel", id: "good-one");
    private static readonly string Untranslatable = SigmaText.Rule("process_creation",
        "sel:\n  OriginalFileName: 'x.exe'\ncondition: sel", id: "not-translatable");

    private static readonly Func<string, string?> AdminOnly = _ => null;

    // ------------------------------------------------------------------ the folder

    [Fact]
    public void A_folder_is_read_recursively_in_name_order_and_underscore_files_are_skipped()
    {
        string dir = Folder("rules");
        Directory.CreateDirectory(Path.Combine(dir, "windows"));
        File.WriteAllText(Path.Combine(dir, "windows", "b.yaml"), Good);
        File.WriteAllText(Path.Combine(dir, "a.yml"), Untranslatable);
        File.WriteAllText(Path.Combine(dir, "_draft.yml"), Good.Replace("good-one", "draft"));
        File.WriteAllText(Path.Combine(dir, "notes.txt"), "not a rule");

        var result = SigmaLoader.LoadDirectory(dir);

        Assert.Equal(new[] { "a.yml", Path.Combine("windows", "b.yaml") }, result.Outcomes.Select(o => o.File));
        Assert.Equal(1, result.LoadedCount);
        Assert.Equal(1, result.LeftOutCount);
        Assert.Equal("sigma-good-one", Assert.Single(result.Rules).Id);
    }

    [Fact]
    public void A_file_that_is_not_YAML_too_large_or_too_deep_cannot_be_read_and_the_rest_still_load()
    {
        string dir = Folder("rules");
        File.WriteAllText(Path.Combine(dir, "a.yml"), Good);
        File.WriteAllText(Path.Combine(dir, "broken.yml"), "title: x\ndetection: [unclosed\n");
        File.WriteAllText(Path.Combine(dir, "huge.yml"), "title: x\n#" + new string('a', SigmaLoader.MaxFileBytes) + "\n");
        File.WriteAllText(Path.Combine(dir, "deep.yml"), "x: " + new string('[', 100) + new string(']', 100) + "\n");
        File.WriteAllText(Path.Combine(dir, "empty.yml"), "   \n");

        var result = SigmaLoader.LoadDirectory(dir);

        Assert.Equal(1, result.LoadedCount);
        Assert.Equal(new[] { "broken.yml", "deep.yml", "empty.yml", "huge.yml" }, result.Unreadable.Select(u => u.File).OrderBy(f => f));
        Assert.Contains("not valid YAML (line", result.Unreadable.Single(u => u.File == "broken.yml").Reason);
        Assert.Contains("nests brackets", result.Unreadable.Single(u => u.File == "deep.yml").Reason);
    }

    [Fact]
    public void Two_rules_with_one_id_keep_the_first_in_file_order()
    {
        string dir = Folder("rules");
        File.WriteAllText(Path.Combine(dir, "a.yml"), Good);
        File.WriteAllText(Path.Combine(dir, "b.yml"), Good);

        var result = SigmaLoader.LoadDirectory(dir);

        Assert.Equal(1, result.LoadedCount);
        Assert.Contains("already used by the rule in a.yml", result.Outcomes.Single(o => o.File == "b.yml").Reason);
    }

    [Fact]
    public void Anchors_that_multiply_a_small_file_are_refused_not_expanded()
    {
        // Ten levels of nine aliases each would be 9^10 nodes if walked naively.
        var sb = new System.Text.StringBuilder("title: bomb\nid: bomb\nlevel: low\nlogsource:\n  category: process_creation\n  product: windows\n");
        sb.Append("a0: &a0 [x, x, x, x, x, x, x, x, x]\n");
        for (int i = 1; i < 10; i++) sb.Append($"a{i}: &a{i} [*a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}]\n");
        sb.Append("detection:\n  sel:\n    CommandLine: 'x'\n  condition: sel\n");

        var o = Assert.Single(SigmaLoader.Parse(sb.ToString(), "bomb.yml").Outcomes);
        Assert.False(o.Loaded);
        Assert.Contains("YAML nodes", o.Reason);
    }

    // ------------------------------------------------------------------ the trust check

    [Fact]
    public void A_file_a_standard_user_can_change_is_not_loaded()
    {
        string dir = Folder("rules");
        File.WriteAllText(Path.Combine(dir, "a.yml"), Good);
        File.WriteAllText(Path.Combine(dir, "b.yml"), Good.Replace("good-one", "good-two"));

        var result = SigmaLoader.LoadDirectory(dir, path => path.EndsWith("a.yml") ? "BUILTIN\\Users can write it" : null);

        Assert.Equal("sigma-good-two", Assert.Single(result.Rules).Id);
        var refused = Assert.Single(result.Untrusted);
        Assert.Equal("a.yml", refused.File);
        Assert.Contains("Users can write it", refused.Reason);
    }

    [Fact]
    public void Windows_the_real_check_refuses_a_folder_in_the_users_temp()
    {
        if (!OperatingSystem.IsWindows()) return;
        string dir = Folder("rules");
        File.WriteAllText(Path.Combine(dir, "a.yml"), Good);

        var result = SigmaLoader.LoadDirectory(dir, BruceEDR.Driver.KernelPolicy.WriteRisk);

        Assert.Empty(result.Rules);
        Assert.Single(result.Untrusted);
    }

    [Fact]
    public void At_start_up_a_Sigma_folder_a_standard_user_can_change_is_a_warning_and_nothing_from_it_runs()
    {
        // The host-level path: Composition.Build loads the Sigma folder with the real trust check, as the service does.
        string sigma = Folder("sigma");
        File.WriteAllText(Path.Combine(sigma, "a.yml"), Good);
        string config = WriteConfig(sigma);
        var sink = new CaptureSink();

        using var comp = Composition.Build(config, sink);

        Assert.DoesNotContain(comp.Rules.Rules, r => r.Id.StartsWith("sigma-", StringComparison.Ordinal));
        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("sigma rules: a.yml not loaded: a standard user can change it"));
        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("sigma rules: 0 loaded, 0 left out, 1 file(s) refused"));
        // The JSON packs are said on their own line, as before.
        Assert.Contains(sink.All(), e => e.Message.StartsWith("detection rules: ", StringComparison.Ordinal));
    }

    private string WriteConfig(string sigmaPath, bool enableRuleEngine = true)
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine, rulesPath = TeachingFixtures.RepoFile("rules", "detection"), sigmaRulesPath = sigmaPath },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = Path.Combine(_dir, "i.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
        }));
        return config;
    }

    [Fact]
    public void Loaded_beside_the_packs_the_log_says_how_many_loaded_and_how_many_were_left_out()
    {
        string sigma = Folder("sigma");
        File.WriteAllText(Path.Combine(sigma, "a.yml"), Good);
        File.WriteAllText(Path.Combine(sigma, "b.yml"), Untranslatable);
        var sink = new CaptureSink();
        var d = new DetectionConfig { RulesPath = TeachingFixtures.RepoFile("rules", "detection"), SigmaRulesPath = sigma };

        var merged = Composition.LoadRules(d, new Logger(sink), out var packs, AdminOnly);

        Assert.Equal(packs.Rules.Count + 1, merged.Rules.Count);
        Assert.Contains(merged.Rules, r => r.Id == "sigma-good-one");
        Assert.Equal(packs.RejectedRules, merged.RejectedRules);   // a rule left out is not a rejected pack rule
        Assert.Contains(sink.All(), e => e.Level == "INFO" && e.Message.StartsWith("sigma rules: 1 loaded, 1 left out", StringComparison.Ordinal)
                                         && e.Message.Contains("--sigma-report"));
        Assert.Contains(sink.All(), e => e.Level == "INFO" && e.Message.Contains("left out b.yml 'Test rule'") && e.Message.Contains("OriginalFileName"));
    }

    [Fact]
    public void A_blank_path_or_the_rule_engine_off_loads_no_Sigma_rule()
    {
        string sigma = Folder("sigma");
        File.WriteAllText(Path.Combine(sigma, "a.yml"), Good);
        var sink = new CaptureSink();

        var blank = Composition.LoadRules(new DetectionConfig { RulesPath = TeachingFixtures.RepoFile("rules", "detection"), SigmaRulesPath = "" },
            new Logger(sink), out _, AdminOnly);
        var off = Composition.LoadRules(new DetectionConfig { EnableRuleEngine = false, SigmaRulesPath = sigma }, new Logger(sink), out _, AdminOnly);

        Assert.DoesNotContain(blank.Rules, r => r.Id.StartsWith("sigma-", StringComparison.Ordinal));
        Assert.Empty(off.Rules);
        Assert.DoesNotContain(sink.All(), e => e.Message.StartsWith("sigma rules: ", StringComparison.Ordinal) && e.Message.Contains("loaded"));
    }

    [Fact]
    public void A_relative_Sigma_path_that_leaves_the_agent_folder_is_refused()
    {
        var sink = new CaptureSink();
        var set = Composition.LoadRules(new DetectionConfig { EnableRuleEngine = true, RulesPath = TeachingFixtures.RepoFile("rules", "detection"), SigmaRulesPath = "..\\..\\planted" },
            new Logger(sink), out _, AdminOnly);

        Assert.DoesNotContain(set.Rules, r => r.Id.StartsWith("sigma-", StringComparison.Ordinal));
        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("sigma rules: '..\\..\\planted' resolves outside the agent directory; refused"));
    }

    [Fact]
    public void A_Sigma_rule_whose_id_a_pack_already_uses_is_dropped_and_counted()
    {
        var pack = RuleSet.Of(new DetectionRule
        {
            Id = "sigma-good-one", Title = "x", Severity = "low", Score = 1,
            Detection = new[] { new RuleClause { All = new[] { new RuleCondition { Field = "processName", Op = MatchOp.Equals, Value = "a.exe" } } } }
        });
        var merged = SigmaLoader.Merge(pack, SigmaLoader.Parse(Good, "a.yml"));

        Assert.Single(merged.Rules);
        Assert.Equal(1, merged.RejectedRules);
        Assert.Contains(merged.BlockingErrors, e => e.Message.Contains("a JSON pack already defines it"));
    }

    [Fact]
    public void The_config_knows_the_Sigma_path_and_defaults_it_to_rules_sigma()
    {
        Assert.Equal(SigmaLoader.DefaultFolder, new DetectionConfig().SigmaRulesPath);
        Assert.Empty(ConfigKeyCheck.Inspect("{\"detection\":{\"sigmaRulesPath\":\"rules/sigma\"}}"));
    }

    // ------------------------------------------------------------------ the engine

    [Fact]
    public void A_Sigma_rule_set_fires_through_the_real_detection_engine_on_synthetic_signals()
    {
        var rules = SigmaLoader.Merge(RuleSet.Empty, SigmaLoader.Parse(
            SigmaText.Rule("process_creation", "sel:\n  ParentImage|endswith: '\\winword.exe'\n  Image|endswith: '\\cmd.exe'\ncondition: sel", "high", id: "office-shell") +
            "---\n" +
            SigmaText.Rule("dns_query", "sel:\n  QueryName|endswith: '.example'\nfilter:\n  Image|endswith: '\\chrome.exe'\ncondition: sel and not filter", "low", id: "dns-example"),
            "lab.yml"));
        Assert.Equal(2, rules.Rules.Count);

        string scenario = Path.Combine(_dir, "synthetic.jsonl");
        File.WriteAllLines(scenario, new[]
        {
            "{\"meta\":{\"name\":\"sigma-synthetic\",\"start\":\"2026-06-01T10:00:00Z\"}}",
            "{\"at\":0,\"kind\":\"ProcessStart\",\"pid\":3120,\"parentPid\":1044,\"processName\":\"WINWORD.EXE\",\"imagePath\":\"C:\\\\Office\\\\WINWORD.EXE\",\"commandLine\":\"winword\"}",
            "{\"at\":1000,\"kind\":\"ProcessStart\",\"pid\":4816,\"parentPid\":3120,\"processName\":\"cmd.exe\",\"imagePath\":\"cmd.exe\",\"commandLine\":\"cmd /c x\"}",
            "{\"at\":2000,\"kind\":\"DnsQuery\",\"pid\":4816,\"processName\":\"cmd.exe\",\"domain\":\"c2.example\"}",
            "{\"at\":3000,\"kind\":\"ProcessStart\",\"pid\":5000,\"parentPid\":1044,\"processName\":\"chrome.exe\",\"imagePath\":\"C:\\\\Chrome\\\\chrome.exe\",\"commandLine\":\"chrome\"}",
            "{\"at\":4000,\"kind\":\"DnsQuery\",\"pid\":5000,\"processName\":\"chrome.exe\",\"domain\":\"news.example\"}",
        });

        var replayed = TeachingFixtures.Replay(scenario, rules);
        var findings = SelfTest.FindingsOf(replayed.Engine);

        // The kernel names only cmd.exe (no path), and the rule still fires: Image|endswith a file name is a name test.
        Assert.Contains(findings, f => f.Pid == 4816 && f.RuleId == "sigma-office-shell" && f.Points == 45);
        Assert.Contains(findings, f => f.Pid == 4816 && f.RuleId == "sigma-dns-example" && f.Points == 15);
        Assert.DoesNotContain(findings, f => f.Pid == 5000);
        Assert.DoesNotContain(findings, f => f.Pid == 3120);
    }

    // ------------------------------------------------------------------ the shipped examples

    private static SigmaLoadResult Shipped() => SigmaLoader.LoadDirectory(TeachingFixtures.RepoFile("rules", "sigma"));

    [Fact]
    public void The_shipped_examples_all_load_and_are_marked_as_the_projects_own()
    {
        var result = Shipped();
        Assert.InRange(result.Outcomes.Count, 2, 3);
        Assert.All(result.Outcomes, o => Assert.True(o.Loaded, $"{o.File}: {o.Reason}"));
        Assert.Empty(result.Unreadable);
        foreach (var file in Directory.GetFiles(TeachingFixtures.RepoFile("rules", "sigma"), "*.yml"))
        {
            string text = File.ReadAllText(file);
            Assert.Contains("written for BruceEDR (not copied from SigmaHQ)", text);
            Assert.Contains("author: BruceEDR project", text);
            Assert.DoesNotContain('\u2013', text);
            Assert.DoesNotContain('\u2014', text);
        }
        Assert.All(result.Rules, r => Assert.NotEmpty(r.Techniques));
    }

    [Fact]
    public void Each_shipped_example_fires_on_what_it_describes_and_not_on_a_look_alike()
    {
        var rules = Shipped().ToRuleSet();
        var engine = new RuleEngine(rules);
        IEnumerable<string> Hits(Signal s, RuleContext? ctx = null) => engine.Evaluate(s, ctx ?? RuleContext.Empty).Select(m => m.Rule.Id);

        Assert.Single(Hits(SigmaText.Start(@"C:\Windows\System32\wevtutil.exe", "wevtutil cl Security")));
        Assert.Single(Hits(SigmaText.Start("wevtutil.exe", "wevtutil.exe clear-log System /q:true")));
        Assert.Empty(Hits(SigmaText.Start(@"C:\Windows\System32\wevtutil.exe", "wevtutil qe Security /c:5")));

        var metadata = new Signal { Kind = SignalKind.NetworkConnect, Pid = 9, RemoteAddress = "169.254.169.254", RemotePort = 80 };
        Assert.Single(Hits(metadata, new RuleContext { ProcessName = "python.exe" }));
        Assert.Empty(Hits(metadata, new RuleContext { ProcessName = "WindowsAzureGuestAgent.exe" }));
        Assert.Empty(Hits(metadata with { RemoteAddress = "169.254.169.253" }, new RuleContext { ProcessName = "python.exe" }));

        var lookup = new Signal { Kind = SignalKind.DnsQuery, Pid = 9, Domain = "api.ipify.org" };
        Assert.Single(Hits(lookup, new RuleContext { ProcessName = "svch0st.exe" }));
        Assert.Empty(Hits(lookup, new RuleContext { ProcessName = "chrome.exe" }));
    }

    // ------------------------------------------------------------------ --sigma-report

    [Fact]
    public void The_report_lists_each_rule_as_loaded_or_left_out_with_the_reason()
    {
        string dir = Folder("report");
        File.WriteAllText(Path.Combine(dir, "a.yml"), Good);
        File.WriteAllText(Path.Combine(dir, "b.yml"), Untranslatable);
        var w = new StringWriter();

        int exit = SigmaCommandLine.Report(dir, w, AdminOnly);

        string output = w.ToString();
        Assert.Equal(0, exit);
        Assert.Contains("loaded    sigma-good-one  'Test rule'  (process_creation, high, 45 points, 1 clause)", output);
        Assert.Contains("left out  'Test rule': 'sel' tests the field 'OriginalFileName'", output);
        Assert.Contains("1 loaded, 1 left out.", output);
        Assert.DoesNotContain("would not load", output);
    }

    [Fact]
    public void The_report_exits_non_zero_only_when_a_file_cannot_be_read()
    {
        string dir = Folder("report");
        File.WriteAllText(Path.Combine(dir, "b.yml"), Untranslatable);
        Assert.Equal(0, SigmaCommandLine.Report(dir, new StringWriter(), AdminOnly));

        File.WriteAllText(Path.Combine(dir, "c.yml"), "title: [broken\n");
        var w = new StringWriter();
        Assert.Equal(1, SigmaCommandLine.Report(dir, w, AdminOnly));
        Assert.Contains("NOT READ  it is not valid YAML", w.ToString());

        Assert.Equal(2, SigmaCommandLine.Report(Path.Combine(_dir, "nope"), new StringWriter(), AdminOnly));
    }

    [Fact]
    public void The_report_says_which_files_the_agent_would_refuse_without_failing()
    {
        string dir = Folder("report");
        File.WriteAllText(Path.Combine(dir, "a.yml"), Good);
        var w = new StringWriter();

        int exit = SigmaCommandLine.Report(dir, w, _ => "Users can write it");

        Assert.Equal(0, exit);
        Assert.Contains("The agent would not load these files", w.ToString());
        Assert.Contains("a.yml: Users can write it", w.ToString());
    }

    [Fact]
    public void The_command_line_knows_the_report_and_the_self_test_Sigma_option()
    {
        Assert.Equal(LaunchMode.SigmaReport, LaunchModes.Resolve(new[] { "--sigma-report", "rules\\sigma" }, runningAsService: false));
        Assert.Contains("--sigma-report <folder>", LaunchModes.Problem(new[] { "--sigma-report" }));
        Assert.Null(LaunchModes.Problem(new[] { "--selftest", "--sigma", "x" }));
        Assert.Equal(LaunchMode.Invalid, LaunchModes.Resolve(new[] { "--sigma-report", "x", "--selftest" }, runningAsService: false));
    }

    // ------------------------------------------------------------------ the self-test

    [Fact]
    public void The_self_test_lists_rules_left_out_and_fails_only_on_a_file_it_cannot_read()
    {
        string sigma = Folder("sigma");
        File.WriteAllText(Path.Combine(sigma, "a.yml"), Good);
        File.WriteAllText(Path.Combine(sigma, "b.yml"), Untranslatable);
        string scenarios = Folder("scen");
        File.Copy(TeachingFixtures.RepoFile("Replay", "scenarios", "benign-developer-day.jsonl"), Path.Combine(scenarios, "benign.jsonl"));

        var w = new StringWriter();
        int exit = SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), scenarios, w, sigmaPath: sigma,
            configPath: TeachingFixtures.RepoFile("bruce.config.json"), safeProcessesPath: TeachingFixtures.RepoFile("safe-processes"));
        string output = w.ToString();
        Assert.Contains("[2b] Sigma rules", output);
        Assert.Contains("rules     : 1 loaded, 1 left out", output);
        Assert.Contains("left out b.yml 'Test rule'", output);
        Assert.Equal(0, exit);

        File.WriteAllText(Path.Combine(sigma, "c.yml"), "title: [broken\n");
        var w2 = new StringWriter();
        Assert.NotEqual(0, SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), scenarios, w2, sigmaPath: sigma,
            configPath: TeachingFixtures.RepoFile("bruce.config.json"), safeProcessesPath: TeachingFixtures.RepoFile("safe-processes")));
        Assert.Contains("c.yml: it is not valid YAML", w2.ToString());

        Assert.NotEqual(0, SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), scenarios, new StringWriter(),
            sigmaPath: Path.Combine(_dir, "missing")));
    }
}

/// <summary>
/// Sigma rules firing on a shipped replay scenario, through the real self-test: the infostealer chain with
/// <c>rule:sigma-...</c> expectations passes with the Sigma rules and fails without them, so it is the Sigma rules that
/// fire. Run alone, as the other tests that check which rule scored (a regex has a wall-clock budget).
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class SigmaReplayTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-sigma-replay-" + Guid.NewGuid().ToString("N"));
    public SigmaReplayTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    // No ATT&CK tag on purpose: a rule that shares a technique with a built-in check's reading of the same signal is counted
    // with that check and the other rules that share it, once, by the heaviest (the macro-shell event is read by the built-in
    // unusual-parent check), so a tagged copy would take the place of a rule the scenario expects. Two rules with no built-in
    // check between them are not grouped, and both score (RuleTwinTests).
    private const string MacroShell = """
        title: Office document starting an encoded PowerShell
        id: lab-macro-shell
        level: high
        logsource:
          category: process_creation
          product: windows
        detection:
          selection_parent:
            ParentImage|endswith:
              - '\winword.exe'
              - '\excel.exe'
          selection_child:
            Image|endswith: '\powershell.exe'
            CommandLine|windash|contains: ' -enc '
          condition: all of selection_*
        falsepositives:
          - Add-ins that script PowerShell
        """;

    private const string DynamicDns = """
        title: Dynamic DNS name looked up by a script host
        id: lab-ddns
        level: medium
        logsource:
          category: dns_query
          product: windows
        detection:
          selection:
            QueryName|endswith: '.ddns.net'
            Image|endswith: '\powershell.exe'
          condition: selection
        falsepositives:
          - Home routers' own update scripts
        """;

    private string Scenario(params string[] expectations)
    {
        string dir = Path.Combine(_dir, "scen-" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(dir);
        var lines = File.ReadAllLines(TeachingFixtures.RepoFile("Replay", "scenarios", "infostealer-chain.jsonl")).ToList();
        int meta = lines.FindIndex(l => l.StartsWith("{\"meta\"", StringComparison.Ordinal));
        var node = JsonNode.Parse(lines[meta])!;
        var expect = node["meta"]!["expect"]!.AsArray();
        foreach (var e in expectations) expect.Add(e);
        lines[meta] = node.ToJsonString();
        File.WriteAllLines(Path.Combine(dir, "infostealer-chain.jsonl"), lines);
        return dir;
    }

    private string Sigma(bool withRules)
    {
        string dir = Path.Combine(_dir, "sigma-" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(dir);
        if (withRules)
        {
            File.WriteAllText(Path.Combine(dir, "macro-shell.yml"), MacroShell);
            File.WriteAllText(Path.Combine(dir, "ddns.yml"), DynamicDns);
        }
        return dir;
    }

    [Fact]
    public void Sigma_rules_fire_on_the_infostealer_replay_and_the_scenario_fails_without_them()
    {
        string scenarios = Scenario("rule:sigma-lab-macro-shell:pid=4816", "rule:sigma-lab-ddns:pid=4816");

        var with = new StringWriter();
        int exit = SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), scenarios, with, sigmaPath: Sigma(true), verbose: true,
            configPath: TeachingFixtures.RepoFile("bruce.config.json"), safeProcessesPath: TeachingFixtures.RepoFile("safe-processes"));
        Assert.True(exit == 0, with.ToString());
        Assert.Contains("sigma-lab-macro-shell", with.ToString());
        Assert.Contains("sigma-lab-ddns", with.ToString());

        var without = new StringWriter();
        Assert.NotEqual(0, SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), scenarios, without, sigmaPath: Sigma(false),
            configPath: TeachingFixtures.RepoFile("bruce.config.json"), safeProcessesPath: TeachingFixtures.RepoFile("safe-processes")));
        Assert.Contains("rule 'sigma-lab-macro-shell' scored nothing for pid 4816", without.ToString());
    }

    [Fact]
    public void The_shipped_examples_do_not_fire_on_any_shipped_scenario()
    {
        var rules = SigmaLoader.LoadDirectory(TeachingFixtures.RepoFile("rules", "sigma")).ToRuleSet();
        foreach (var file in Directory.GetFiles(TeachingFixtures.RepoFile("Replay", "scenarios"), "*.jsonl"))
        {
            var replayed = TeachingFixtures.Replay(file, rules);
            Assert.DoesNotContain(SelfTest.FindingsOf(replayed.Engine), f => f.RuleId.StartsWith("sigma-", StringComparison.Ordinal));
        }
    }
}
