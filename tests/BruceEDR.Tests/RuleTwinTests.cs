using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What "counted once" means (#115). The engine groups a rule with a BUILT-IN check's reading of the same signal when they share
/// an ATT&amp;CK technique, and scores the group once, with its heaviest member. It does not group two rules with each other: a pack
/// rule and a Sigma copy of it that share a technique, with no built-in check between them, are two groups and both score, so a
/// pack rule at 40 and its Sigma twin at 45 reach 85, past the contain score of 70. docs/DETECTION_LAB.md said otherwise. These
/// tests replay one event through the real engine with both rules loaded, so that the documented behaviour cannot drift from the
/// real one again. In the replay-alone collection because the rule regexes have a wall-clock budget.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class RuleTwinTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-twin-" + Guid.NewGuid().ToString("N"));
    public RuleTwinTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private string Scenario(params string[] events)
    {
        string path = Path.Combine(_dir, "twin-" + Guid.NewGuid().ToString("N")[..6] + ".jsonl");
        File.WriteAllLines(path, new[] { "{\"meta\":{\"name\":\"twin\",\"start\":\"2026-12-18T10:00:00Z\",\"expect\":[]}}" }.Concat(events));
        return path;
    }

    private static int Points(ProfileSnapshot snap, string rule) => snap.ReasonLog.Where(r => r.RuleId == rule).Sum(r => r.Points);

    // ===================================================================== no built-in check between them: both score

    private const string FetcherPack = """
        { "rules": [ {
          "id": "pack-fetcher", "title": "fetcher.exe downloading", "score": 40, "techniques": ["T1105"], "kinds": ["ProcessStart"],
          "detection": [ { "all": [
            { "field": "processName", "op": "equals", "value": "fetcher.exe" },
            { "field": "commandLine", "op": "contains", "value": "--download" } ] } ],
          "falsePositives": [ "a developer trying the tool" ] } ] }
        """;

    private const string FetcherSigma = """
        title: fetcher.exe downloading
        id: twin-fetcher
        level: high
        tags:
          - attack.t1105
        logsource:
          category: process_creation
          product: windows
        detection:
          selection:
            Image|endswith: '\fetcher.exe'
            CommandLine|contains: '--download'
          condition: selection
        falsepositives:
          - a developer trying the tool
        """;

    private const string FetcherStart =
        "{\"at\":1000,\"kind\":\"ProcessStart\",\"pid\":100,\"parentPid\":4,\"processName\":\"fetcher.exe\"," +
        "\"imagePath\":\"C:\\\\Users\\\\alex\\\\AppData\\\\Local\\\\Tools\\\\fetcher.exe\",\"commandLine\":\"fetcher.exe --download https://example.test/a\"}";

    [Fact]
    public void A_pack_rule_and_its_Sigma_twin_that_share_a_technique_both_score_when_no_built_in_check_sits_between_them()
    {
        var pack = RuleEngine.ParseJson(FetcherPack, "pack.json");
        Assert.Empty(pack.BlockingErrors);
        var sigma = SigmaLoader.Parse(FetcherSigma, "twin.yml");
        var rules = SigmaLoader.Merge(pack, sigma);
        Assert.Contains(rules.Rules, r => r.Id == "sigma-twin-fetcher" && r.Techniques.Contains("T1105"));

        var replayed = TeachingFixtures.Replay(Scenario(FetcherStart), rules);
        var snap = replayed.Engine.SnapshotOne(100)!;

        Assert.Equal(40, Points(snap, "pack-fetcher"));
        Assert.Equal(45, Points(snap, "sigma-twin-fetcher"));
        Assert.Equal(85, snap.Score);                                    // added up, not the heavier of the two
        Assert.Contains(replayed.Verdicts, v => v.Snapshot.Pid == 100 && v.Verdict == Verdict.Quarantine);   // 85 is past the contain score
    }

    [Fact]
    public void Either_rule_alone_scores_its_own_points_so_the_sum_above_is_the_two_of_them()
    {
        var pack = RuleEngine.ParseJson(FetcherPack, "pack.json");
        var onlyPack = TeachingFixtures.Replay(Scenario(FetcherStart), pack).Engine.SnapshotOne(100)!;
        Assert.Equal(40, onlyPack.Score);

        var onlySigma = TeachingFixtures.Replay(Scenario(FetcherStart), SigmaLoader.Parse(FetcherSigma, "twin.yml").ToRuleSet()).Engine.SnapshotOne(100)!;
        Assert.Equal(45, onlySigma.Score);
    }

    // ===================================================================== a built-in check between them: one observation, the heaviest

    private const string OfficeChildPack = """
        { "rules": [ {
          "id": "pack-office-child", "title": "PowerShell started by Word", "score": 30, "techniques": ["T1059"], "kinds": ["ProcessStart"],
          "detection": [ { "all": [
            { "field": "parentName", "op": "equals", "value": "winword.exe" },
            { "field": "processName", "op": "equals", "value": "powershell.exe" } ] } ],
          "falsePositives": [ "an add-in that scripts PowerShell" ] } ] }
        """;

    private const string OfficeChildSigma = """
        title: PowerShell started by Word
        id: twin-office-child
        level: high
        tags:
          - attack.t1059
        logsource:
          category: process_creation
          product: windows
        detection:
          selection:
            ParentImage|endswith: '\winword.exe'
            Image|endswith: '\powershell.exe'
          condition: selection
        falsepositives:
          - an add-in that scripts PowerShell
        """;

    [Fact]
    public void Rules_that_share_a_technique_with_a_built_in_checks_reading_of_the_same_signal_are_counted_with_it_once()
    {
        // Word starting PowerShell is also what the built-in unusual-parent check reads (45, T1059 and T1204.002). The built-in
        // check, the pack rule (30) and the Sigma twin (45) are one group through it: only the heaviest scores, and a rule wins a tie.
        var rules = SigmaLoader.Merge(RuleEngine.ParseJson(OfficeChildPack, "pack.json"), SigmaLoader.Parse(OfficeChildSigma, "twin.yml"));
        var replayed = TeachingFixtures.Replay(Scenario(
            "{\"at\":500,\"kind\":\"ProcessStart\",\"pid\":90,\"parentPid\":4,\"processName\":\"winword.exe\",\"imagePath\":\"C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE\"}",
            "{\"at\":1000,\"kind\":\"ProcessStart\",\"pid\":100,\"parentPid\":90,\"processName\":\"powershell.exe\"," +
            "\"imagePath\":\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\",\"commandLine\":\"powershell.exe -File C:\\\\Users\\\\alex\\\\x.ps1\"}"), rules);
        var snap = replayed.Engine.SnapshotOne(100)!;

        Assert.Equal(45, snap.Score);
        Assert.Equal(45, Points(snap, "sigma-twin-office-child"));
        Assert.Equal(0, Points(snap, "pack-office-child"));
        Assert.Equal(0, Points(snap, "builtin-unusual-parent"));
    }

    [Fact]
    public void The_detection_lab_document_says_so()
    {
        // The words an operator reads: the grouping is through a built-in check, two rules are not grouped with each other, and the
        // advice is not to keep both a pack rule and its Sigma copy.
        string doc = System.Text.RegularExpressions.Regex.Replace(
            File.ReadAllText(TeachingFixtures.RepoFile("docs", "DETECTION_LAB.md")), @"\s+", " ");
        Assert.Contains("built-in", doc);
        Assert.Contains("both score", doc);
        Assert.Contains("do not keep both", doc);
        Assert.DoesNotContain("replaces it rather than doubling it", doc);
    }
}
