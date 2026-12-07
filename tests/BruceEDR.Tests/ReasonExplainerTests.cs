using System.Text.RegularExpressions;
using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Detection;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The rule library is the best teaching text in the project: every rule says why the behaviour is suspicious and what
/// a false positive looks like. The screens showed only the reason's name and points, so none of that reached the learner.
/// These pin that every reason on a screen can be explained from the check behind it, for the JSON rules and for the
/// checks compiled into the engine, whose text lives in <see cref="BuiltinRuleText"/>.
/// </summary>
public class ReasonExplainerTests
{
    private static readonly string[] Scenarios =
    {
        "infostealer-chain.jsonl", "melted-dropper.jsonl", "rat-beacon.jsonl", "benign-developer-day.jsonl"
    };

    [Fact]
    public void Every_Check_Compiled_Into_The_Engine_Has_Teaching_Text_And_No_Entry_Is_Stale()
    {
        string source = File.ReadAllText(TeachingFixtures.RepoFile("Detection", "DetectionEngine.cs"));
        var inEngine = Regex.Matches(source, "\"((?:builtin|intel)-[a-z0-9-]+)\"").Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        Assert.Contains("builtin-unusual-parent", inEngine);
        Assert.Contains("intel-hash", inEngine);

        var missing = inEngine.Where(id => BuiltinRuleText.For(id) is null).ToList();
        Assert.True(missing.Count == 0, "no teaching text for: " + string.Join(", ", missing));

        var stale = BuiltinRuleText.Ids.Where(id => !inEngine.Contains(id)).ToList();
        Assert.True(stale.Count == 0, "teaching text for a check the engine no longer has: " + string.Join(", ", stale));
    }

    [Fact]
    public void Every_Builtin_Text_Says_Why_And_Names_A_False_Positive()
    {
        foreach (var id in BuiltinRuleText.Ids)
        {
            var e = BuiltinRuleText.For(id)!;
            Assert.False(string.IsNullOrWhiteSpace(e.Title), id);
            Assert.True(e.Description.Length >= 60, $"{id}: the description is too thin to teach anything");
            Assert.NotEmpty(e.FalsePositives);
            Assert.All(e.FalsePositives, f => Assert.False(string.IsNullOrWhiteSpace(f), id));
            Assert.DoesNotContain(((char)0x2014).ToString(), e.Description + string.Concat(e.FalsePositives));   // no em dash anywhere
        }
    }

    [Fact]
    public void Every_Shipped_Rule_Explains_Itself_With_Its_Own_Description_And_False_Positives()
    {
        var rules = TeachingFixtures.ShippedRules();
        var explainer = new ReasonExplainer(rules);
        Assert.NotEmpty(rules.Rules);

        foreach (var rule in rules.Rules)
        {
            var d = explainer.Explain(rule.Id, rule.Score, "anything the engine wrote", rule.Techniques);
            Assert.Equal("rule", d.Source);
            Assert.Equal(rule.Description, d.Description);
            Assert.Equal(rule.FalsePositives, d.FalsePositives);
            Assert.True(d.HasExplanation, rule.Id);
        }
    }

    [Theory]
    [InlineData("infostealer-chain.jsonl")]
    [InlineData("melted-dropper.jsonl")]
    [InlineData("rat-beacon.jsonl")]
    [InlineData("benign-developer-day.jsonl")]
    public void Every_Reason_The_Shipped_Scenarios_Produce_Can_Be_Explained(string scenario)
    {
        var rules = TeachingFixtures.ShippedRules();
        var explainer = new ReasonExplainer(rules);
        var run = TeachingFixtures.Replay(TeachingFixtures.RepoFile("Replay", "scenarios", scenario), rules);

        int seen = 0;
        foreach (var pid in run.Engine.AllScores().Keys)
            foreach (var reason in run.Engine.SnapshotOne(pid)!.ReasonLog)
            {
                var d = explainer.Explain(reason);
                Assert.True(d.HasExplanation, $"{scenario}: pid {pid}: '{reason.Text}' (rule id '{reason.RuleId}') has no explanation");
                Assert.Equal(reason.Points, d.Points);
                seen++;
            }
        if (scenario != "benign-developer-day.jsonl") Assert.True(seen > 0);
    }

    [Fact]
    public void Where_The_Points_Came_From_Is_Named_So_A_Heuristic_Can_Be_Told_From_A_Rule()
    {
        var explainer = new ReasonExplainer(TeachingFixtures.ShippedRules());

        Assert.Equal("built-in", explainer.Explain("builtin-unusual-parent", 45, "x", Array.Empty<string>()).Source);
        Assert.Equal("rule", explainer.Explain("lolbin-office-parent", 45, "x", Array.Empty<string>()).Source);
        Assert.Equal("feed", explainer.Explain("intel-ip", 40, "x", Array.Empty<string>()).Source);
        var watch = explainer.Explain("watchlist:name:mimikatz", 0, "Watchlist entry", Array.Empty<string>());
        Assert.Equal("watchlist", watch.Source);
        Assert.Contains("quarantine", watch.Description);   // the config spelling is explained, not hidden
    }

    [Fact]
    public void A_Reason_Without_A_Known_Check_Is_Shown_As_It_Is_And_Says_So()
    {
        var explainer = new ReasonExplainer(RuleSet.Empty);

        var none = explainer.Explain("", 10, "an old entry", Array.Empty<string>());
        Assert.False(none.HasExplanation);
        Assert.Equal("", none.Source);

        // The rule was loaded when the reason was scored but the pack has been changed since.
        var gone = explainer.Explain("my-removed-rule", 25, "x", Array.Empty<string>());
        Assert.Equal("rule", gone.Source);
        Assert.False(gone.HasExplanation);

        Assert.Equal("+25", gone.PointsText);
        Assert.Equal("-30", explainer.Explain("builtin-trust-discount", -30, "x", Array.Empty<string>()).PointsText);
    }

    [Fact]
    public void A_Rule_In_The_Loaded_Pack_Wins_Over_A_Builtin_Text_With_The_Same_Id()
    {
        var mine = new DetectionRule
        {
            Id = "builtin-unusual-parent", Title = "mine", Description = "my own words", Score = 5,
            FalsePositives = new[] { "mine too" }
        };
        var d = new ReasonExplainer(RuleSet.Of(mine)).Explain("builtin-unusual-parent", 5, "x", Array.Empty<string>());

        Assert.Equal("my own words", d.Description);
        Assert.Equal("rule", d.Source);
    }

    [Fact]
    public void The_Process_Map_Model_Keeps_The_Rule_Ids_Of_The_Last_Reasons()
    {
        var rules = TeachingFixtures.ShippedRules();
        var run = TeachingFixtures.Replay(TeachingFixtures.RepoFile("Replay", "scenarios", "infostealer-chain.jsonl"), rules);
        var model = new ActivityModel(new ActivityModelOptions { Name = "t" });
        foreach (var step in run.Scenario.Events) model.Observe(step.Signal);

        var snap = run.Engine.SnapshotOne(4816)!;
        model.ApplyProfiles(new[] { snap }, containAt: 70);
        var proc = model.Snapshot().Processes.Single(p => p.Pid == 4816);

        Assert.Equal(Math.Min(8, snap.ReasonLog.Count), proc.ReasonLog.Count);
        Assert.Equal(proc.Reasons.Count, proc.ReasonLog.Count);
        Assert.Equal(snap.ReasonLog.TakeLast(8).Select(r => r.RuleId), proc.ReasonLog.Select(r => r.RuleId));
        Assert.All(proc.ReasonLog, r => Assert.NotEqual("", r.RuleId));
    }

    [Fact]
    public void The_Dashboard_And_The_Process_Map_Show_The_Explanation_Under_Why_It_Flagged()
    {
        string Gui(params string[] p) => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(p).ToArray()));

        Assert.Contains("<v:ReasonList Items=\"{Binding ReasonRows}\"/>", Gui("Views", "DashboardView.xaml"));
        Assert.Contains("<v:ReasonList Items=\"{Binding ReasonRows}\"/>", Gui("Views", "ProcessMapView.xaml"));

        string list = Gui("Views", "ReasonList.xaml");
        Assert.Contains("WHY IT IS SUSPICIOUS", list);
        Assert.Contains("WHAT A FALSE POSITIVE LOOKS LIKE", list);
        Assert.Contains("{Binding Description}", list);
        Assert.Contains("{Binding FalsePositives}", list);

        string rows = Gui("ViewModels", "Rows.cs");
        Assert.Contains("SyncReasonRows(s, explainer);", rows);
        Assert.Contains("public ObservableCollection<ReasonRow> ReasonRows", rows);
        // The main view model rebuilds the explainer whenever the rules load, so an edited rule shows its new text.
        Assert.Contains("_explainer = new ReasonExplainer(rules);", Gui("ViewModels", "MainViewModel.cs"));
    }
}
