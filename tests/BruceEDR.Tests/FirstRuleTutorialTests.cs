using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Runs docs/FIRST_RULE.md as written. The tutorial's first draft, like the README example before it, could have
/// "worked" while testing nothing: two shipped rules already scored the process, so every expectation held without the
/// rule. This takes the rule and the scenarios out of the document itself (not from copies in a test), runs them through
/// the real self-test beside the shipped rule packs, and checks that each step behaves the way the document says:
/// the scenario fails before the rule, passes with it, fails without it again, the look-alike trips it, and the
/// tightened rule passes both. The output the document quotes must be output the program really prints.
/// </summary>
public sealed class FirstRuleTutorialTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "bruce-firstrule-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static IReadOnlyList<DocsExampleTests.Fence> Fences => DocsExampleTests.Fences("docs/FIRST_RULE.md");

    private static string SavedAs(string fileName)
    {
        var fence = Fences.Single(f => f.Before.Contains("Save as `$work\\", StringComparison.Ordinal) && f.Before.Contains(fileName, StringComparison.Ordinal));
        return fence.Text + "\n";
    }

    private static string RuleV1 => SavedAs("90-my-first-rule.json");
    private static string Scenario => SavedAs("my-first-rule.jsonl").Replace("\r\n", "\n");
    private static string Benign => SavedAs("my-first-rule-benign.jsonl");

    /// <summary>The rule with the clause the document says to change it to: the first detection clause is replaced.</summary>
    private static string RuleV2()
    {
        var change = Fences.Single(f => f.Before.Contains("Change the clause", StringComparison.Ordinal));
        var rule = JsonNode.Parse(RuleV1)!;
        var clauses = rule["rules"]![0]!["detection"]!.AsArray();
        clauses[0] = JsonNode.Parse(change.Text);
        return rule.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
    }

    private string Folder(string name) { string p = Path.Combine(_root, name); Directory.CreateDirectory(p); return p; }

    /// <summary>Step 1 of the tutorial: a scratch folder with a copy of the shipped packs, plus whatever the step adds.</summary>
    private (int Exit, string Output) Run(string ruleFileName, string? ruleText, params (string File, string Text)[] scenarios)
    {
        string rules = Folder("rules-" + Guid.NewGuid().ToString("N")[..6]), scen = Folder("scen-" + Guid.NewGuid().ToString("N")[..6]);
        foreach (var f in Directory.GetFiles(TeachingFixtures.RepoFile("rules", "detection"), "*.json"))
            File.Copy(f, Path.Combine(rules, Path.GetFileName(f)));
        if (ruleText is not null) File.WriteAllText(Path.Combine(rules, ruleFileName), ruleText);
        foreach (var (file, text) in scenarios) File.WriteAllText(Path.Combine(scen, file), text);

        var w = new StringWriter();
        int exit = SelfTest.Run(rules, scen, w, allowEmpty: false, verbose: true);
        return (exit, w.ToString());
    }

    private static string Norm(string s) => Regex.Replace(s.Replace("\r\n", "\n"), @"\s+", " ").Trim();

    // ---------------------------------------------------------------- the steps

    [Fact]
    public void Step_2_Before_The_Rule_The_Scenario_Fails_And_Nothing_Scores_The_Process()
    {
        var (exit, output) = Run("90-my-first-rule.json", null, ("my-first-rule.jsonl", Scenario));

        Assert.NotEqual(0, exit);
        Assert.Contains("FAIL (3 signals, 0 verdict(s))", output);
        Assert.Contains("rule 'shadow-storage-shrunk' scored nothing for pid 4300 (rules that did score: none)", output);
        // The claim the whole tutorial rests on: no shipped rule or built-in check scores this command line.
        Assert.Contains("reasons: none scored any process", output);
    }

    [Fact]
    public void Step_3_With_The_Rule_The_Scenario_Passes_And_Only_The_Rule_Scored_The_Process()
    {
        var (exit, output) = Run("90-my-first-rule.json", RuleV1, ("my-first-rule.jsonl", Scenario));

        Assert.True(exit == 0, output);
        Assert.Contains("PASS (3 signals, 1 verdict(s))", output);
        Assert.Contains("pid 4300 vssadmin.exe  score 50", output);
        // Exactly one reason in the whole run: it is the rule's, and nothing else already covered the behaviour.
        Assert.Single(Regex.Matches(output, @"^\s+\|\s+[+-]\d+\s{2}", RegexOptions.Multiline));
        Assert.Single(Regex.Matches(output, @"\+50\s+shadow-storage-shrunk"));
    }

    [Fact]
    public void Step_4_Without_The_Rule_The_Rule_Expectation_Fails_Even_Though_The_File_Is_Still_There()
    {
        // The document says to rename the file to .off: only *.json is read.
        var (exit, output) = Run("90-my-first-rule.json.off", RuleV1, ("my-first-rule.jsonl", Scenario));

        Assert.NotEqual(0, exit);
        Assert.Contains("unmet: rule:shadow-storage-shrunk:pid=4300", output);
    }

    [Fact]
    public void Step_5_The_Look_Alike_Trips_The_First_Draft_And_The_Failure_Says_So()
    {
        var (exit, output) = Run("90-my-first-rule.json", RuleV1, ("my-first-rule.jsonl", Scenario), ("my-first-rule-benign.jsonl", Benign));

        Assert.NotEqual(0, exit);
        Assert.Contains("my-first-rule.jsonl              PASS", output);
        Assert.Contains("my-first-rule-benign.jsonl       FAIL", output);
        Assert.Contains("rule 'shadow-storage-shrunk' DID score for any process", output);
        Assert.Contains("vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=20%", output);
    }

    [Fact]
    public void Step_6_The_Tightened_Rule_Passes_Both_Scenarios()
    {
        var (exit, output) = Run("90-my-first-rule.json", RuleV2(), ("my-first-rule.jsonl", Scenario), ("my-first-rule-benign.jsonl", Benign));

        Assert.True(exit == 0, output);
        Assert.Contains("my-first-rule.jsonl              PASS", output);
        Assert.Contains("my-first-rule-benign.jsonl       PASS", output);
        Assert.Contains("self-test PASSED", output);
    }

    [Fact]
    public void The_Rule_Fits_The_Words_The_Document_Uses_About_It()
    {
        var set = RuleEngine.ParseJson(RuleV1, "FIRST_RULE.md");
        var rule = Assert.Single(set.Rules);

        Assert.Empty(set.BlockingErrors);
        Assert.Equal("shadow-storage-shrunk", rule.Id);
        Assert.Equal(new[] { "T1490" }, rule.Techniques);
        Assert.True(AttackCatalog.IsKnown("T1490"));
        // "50 is a warning on its own under either monitoring profile".
        Assert.True(rule.Score >= MonitoringProfiles.AggressivePreset.WarnAt);
        Assert.True(rule.Score >= MonitoringProfiles.NeutralPreset.WarnAt);
        // ...and "well short of the contain score".
        Assert.True(rule.Score < MonitoringProfiles.AggressivePreset.ContainAt);
        // Both fields the document says the app shows are written.
        Assert.True(rule.Description.Length > 100);
        Assert.True(rule.FalsePositives.Count >= 2);
    }

    [Fact]
    public void Every_Scenario_In_The_Tutorial_Parses_Without_A_Warning_And_Its_Expectations_Are_Well_Formed()
    {
        foreach (var text in new[] { Scenario, Benign })
        {
            var s = TraceFormat.Parse(text.Replace("\r\n", "\n").Split('\n'), "t", out var warnings);
            Assert.Empty(warnings);
            Assert.Equal(3, s.Events.Count);
            Assert.Contains("What to look at:", s.Description);
            foreach (var e in s.Expect) Assert.True(Expectation.IsWellFormed(e, out var err), e + ": " + err);
        }
    }

    [Fact]
    public void The_Output_The_Document_Quotes_Is_Output_The_Program_Really_Prints()
    {
        var all = new List<string>();
        all.Add(Run("90-my-first-rule.json", null, ("my-first-rule.jsonl", Scenario)).Output);
        all.Add(Run("90-my-first-rule.json", RuleV1, ("my-first-rule.jsonl", Scenario), ("my-first-rule-benign.jsonl", Benign)).Output);
        string real = Norm(string.Join("\n", all));

        var quoted = Fences.Where(f => f.Lang == "text").ToList();
        Assert.True(quoted.Count >= 3, "expected the three quoted outputs, found " + quoted.Count);
        foreach (var fence in quoted)
            foreach (var line in fence.Text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0))
                Assert.True(real.Contains(Norm(line), StringComparison.Ordinal),
                    $"FIRST_RULE.md:{fence.Line} quotes a line the program does not print:\n{line}");
    }

    [Fact]
    public void The_Scratch_Folder_Commands_And_The_File_Locations_Match_The_Program()
    {
        string doc = DocsExampleTests.Read("docs/FIRST_RULE.md");

        // Only *.json is read, in file-name order, so the .off rename and the 90- prefix work as described.
        string loader = File.ReadAllText(TeachingFixtures.RepoFile("Detection", "RuleEngine.cs"));
        Assert.Contains("\"*.json\"", loader);
        // The app lists scenarios once per run and reads rules each time a replay starts, as step 7 says.
        string setup = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "SetupViewModel.cs"));
        Assert.Contains("if (Scenarios.Count == 0) LoadScenarios();", setup);
        string replay = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "ReplaySession.cs"));
        Assert.Contains("Composition.LoadRules(cfg.Detection, log)", replay);
        // The flags the commands use are the program's own.
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        foreach (var flag in new[] { "--selftest", "--rules", "--scenarios", "--verbose" })
        {
            Assert.Contains(flag, doc);
            Assert.Contains(flag, program);
        }
        // "the kernel's rename event carries only the old name" is the comment in the monitor, quoted in step 8.
        Assert.Contains("carries no new name", File.ReadAllText(TeachingFixtures.RepoFile("Monitoring", "EtwMonitor.cs")));
        Assert.Contains("Monitoring/EtwMonitor.cs", doc);
    }
}
