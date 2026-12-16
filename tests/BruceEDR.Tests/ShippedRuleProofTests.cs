using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The shipped attack scenarios asserted verdicts, scores and techniques only. Several rules cover the same step, so a
/// shipped rule could stop matching (a typo in a path, a field renamed) and every scenario still passed: the gate
/// never proved a single rule did its work. Each attack scenario now names, with <c>rule:&lt;id&gt;:pid=</c>, the rules
/// that must score in it, so a dead shipped rule fails <c>--selftest</c> and the gate.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class ShippedRuleProofTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "bruce-ruleproof-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static readonly string[] AttackScenarios = { "infostealer-chain.jsonl", "melted-dropper.jsonl", "rat-beacon.jsonl" };

    private static IEnumerable<string> RuleExpectations(string scenarioFile)
    {
        var scenario = TraceFormat.Load(TeachingFixtures.RepoFile("Replay", "scenarios", scenarioFile), out _);
        return scenario.Expect.Where(e => e.StartsWith("rule:", StringComparison.OrdinalIgnoreCase));
    }

    private static string RuleId(string expectation)
    {
        string rest = expectation["rule:".Length..];
        int pid = rest.IndexOf(":pid=", StringComparison.OrdinalIgnoreCase);
        return pid < 0 ? rest : rest[..pid];
    }

    [Theory]
    [InlineData("infostealer-chain.jsonl")]
    [InlineData("melted-dropper.jsonl")]
    [InlineData("rat-beacon.jsonl")]
    public void Every_shipped_attack_scenario_names_rules_from_the_shipped_pack_and_the_process_they_score(string file)
    {
        var shipped = TeachingFixtures.ShippedRules().Rules.Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var expectations = RuleExpectations(file).ToList();

        Assert.NotEmpty(expectations);
        Assert.All(expectations, e => Assert.Contains(":pid=", e));
        // At least one names a rule from the JSON packs (not only a built-in check), and every non-built-in id exists.
        var packIds = expectations.Select(RuleId).Where(id => !id.StartsWith("builtin-", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.NotEmpty(packIds);
        Assert.All(packIds, id => Assert.Contains(id, shipped));
    }

    [Fact]
    public void The_shipped_scenarios_pass_with_the_shipped_rules()
    {
        var w = new StringWriter();
        int exit = SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), TeachingFixtures.RepoFile("Replay", "scenarios"), w, allowEmpty: true);
        Assert.True(exit == 0, w.ToString());
    }

    [Theory]
    [InlineData("10-credential-access.json", "browser-login-data-access", "infostealer-chain.jsonl")]
    [InlineData("10-credential-access.json", "browser-cookie-store-access", "melted-dropper.jsonl")]
    [InlineData("30-command-and-control.json", "dns-dynamic-dns-provider", "rat-beacon.jsonl")]
    [InlineData("00-core-lolbin.json", "recovery-shadow-copies-deleted", "10-ransomware-mass-rename.jsonl")]
    public void A_shipped_rule_that_stops_scoring_fails_the_self_test(string pack, string ruleId, string scenario)
    {
        // The shipped packs with one rule switched off: what a rule that no longer matches looks like to the replay.
        string rules = Path.Combine(_root, "rules");
        Directory.CreateDirectory(rules);
        foreach (var f in Directory.GetFiles(TeachingFixtures.RepoFile("rules", "detection"), "*.json"))
            File.Copy(f, Path.Combine(rules, Path.GetFileName(f)), overwrite: true);
        string packPath = Path.Combine(rules, pack);
        string text = File.ReadAllText(packPath);
        var enabledOfRule = new System.Text.RegularExpressions.Regex(
            "(\"id\": \"" + System.Text.RegularExpressions.Regex.Escape(ruleId) + "\",[\\s\\S]*?\"enabled\": )true");
        Assert.Matches(enabledOfRule, text);
        File.WriteAllText(packPath, enabledOfRule.Replace(text, "$1false", 1));

        var w = new StringWriter();
        int exit = SelfTest.Run(rules, TeachingFixtures.RepoFile("Replay", "scenarios"), w, allowEmpty: true);
        string output = w.ToString();

        Assert.True(exit == 1, output);
        Assert.Contains("rule:" + ruleId, output);
        Assert.Matches(@"(?m)^\s*" + System.Text.RegularExpressions.Regex.Escape(scenario) + @"\s+FAIL", output);
    }
}
