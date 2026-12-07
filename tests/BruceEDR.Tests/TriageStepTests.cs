using System.Globalization;
using BruceEDR.Assistant;
using BruceEDR.Core;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Incident triage groups every reason scored in the same millisecond into one step. The step row used to show
/// the first reason's words next to the whole group's points ("Unusual parent/child +190"), so the screen taught
/// that a reason worth 45 was worth 190. These pin that every reason keeps its own line and points, that the lines
/// add up to the step, and that the screen binds them.
/// </summary>
public class TriageStepTests
{
    private static ProfileSnapshot Snapshot(IReadOnlyList<ReasonEntry> log) => new()
    {
        Pid = 4816,
        ProcessName = "powershell.exe",
        ImagePath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        Score = log.Sum(r => r.Points),
        Trusted = false,
        Contained = true,
        SuspendedByAnalyst = false,
        Terminated = false,
        Reasons = Array.Empty<string>(),
        StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = log[0].TimeUtc,
        LastUpdatedUtc = log[^1].TimeUtc,
        ReasonLog = log,
    };

    [Theory]
    [InlineData("infostealer-chain.jsonl")]
    [InlineData("melted-dropper.jsonl")]
    [InlineData("rat-beacon.jsonl")]
    public void Every_Step_Lists_Its_Own_Reasons_And_They_Add_Up_To_The_Step(string scenario)
    {
        var run = TeachingFixtures.Replay(TeachingFixtures.RepoFile("Replay", "scenarios", scenario), TeachingFixtures.ShippedRules());
        int checkedSteps = 0;
        foreach (var snap in run.Engine.Snapshot(onlyContained: false))
        {
            var c = IncidentCase.From(snap, "Replay", true, run.Scenario.StartUtc, containAt: 70, monitorOnly: true);
            foreach (var step in c.Steps.Where(s => !s.Title.EndsWith("further observations", StringComparison.Ordinal)))
            {
                var reasons = StepReason.Of(step);
                Assert.Equal(step.Evidence.Count, reasons.Count);
                Assert.All(reasons, r => Assert.NotEqual("", r.Points));
                Assert.Equal(step.Points, reasons.Sum(r => int.Parse(r.Points, CultureInfo.InvariantCulture)));
                checkedSteps++;
            }
        }
        Assert.True(checkedSteps > 0);
    }

    [Fact]
    public void The_First_Step_Of_The_Infostealer_Shows_Each_Reason_Not_One_Reason_With_Their_Total()
    {
        var run = TeachingFixtures.Replay(TeachingFixtures.RepoFile("Replay", "scenarios", "infostealer-chain.jsonl"), TeachingFixtures.ShippedRules());
        var c = IncidentCase.From(run.Engine.SnapshotOne(4816)!, "Replay", true, run.Scenario.StartUtc, containAt: 70, monitorOnly: true);

        var first = c.Steps[0];
        var reasons = StepReason.Of(first);

        Assert.True(reasons.Count > 1, "the first step is several reasons at once");
        Assert.Equal(first.Points, reasons.Sum(r => int.Parse(r.Points, CultureInfo.InvariantCulture)));
        // One observation scores once, so the Office parent is the rule's row (+45) and the encoded command is its own (+40).
        Assert.Contains(reasons, r => r.Points == "+45" && r.Text.StartsWith("LOLBin launched by an Office application", StringComparison.Ordinal));
        Assert.Contains(reasons, r => r.Points == "+40" && r.Text.StartsWith("PowerShell invoked with a base64 -EncodedCommand payload", StringComparison.Ordinal));
        // The old row would have said +45 for the step's first reason; the step is worth more than any one reason.
        Assert.True(first.Points > reasons.Max(r => int.Parse(r.Points, CultureInfo.InvariantCulture)));
    }

    [Fact]
    public void A_Reason_Line_Is_Split_Into_Signed_Points_And_Words()
    {
        Assert.Equal(new StepReason("+45", "Unusual parent/child: a -> b"), StepReason.Parse("+45 Unusual parent/child: a -> b"));
        Assert.Equal(new StepReason("-30", "Signed by a trusted publisher"), StepReason.Parse("-30 Signed by a trusted publisher"));
        Assert.Equal(new StepReason("+0", "Watchlist entry 'x'"), StepReason.Parse("+0 Watchlist entry 'x'"));
        Assert.Equal(new StepReason("", "no points here"), StepReason.Parse("no points here"));
    }

    [Fact]
    public void Only_The_First_Step_To_Reach_The_Contain_Score_Is_Marked()
    {
        var t0 = new DateTime(2026, 11, 13, 10, 0, 0, DateTimeKind.Utc);
        var snap = Snapshot(new[]
        {
            new ReasonEntry { Points = 30, Text = "one", TimeUtc = t0 },
            new ReasonEntry { Points = 30, Text = "two", TimeUtc = t0.AddSeconds(1) },
            new ReasonEntry { Points = 20, Text = "three", TimeUtc = t0.AddSeconds(2) },   // 80 >= 70: here
            new ReasonEntry { Points = 50, Text = "four", TimeUtc = t0.AddSeconds(3) },    // already over
        });

        var c = IncidentCase.From(snap, "Replay", true, t0, containAt: 70, monitorOnly: true);

        Assert.Equal(new[] { false, false, true, false }, c.Steps.Select(s => s.ReachesContainScore));
    }

    [Fact]
    public void No_Step_Is_Marked_When_The_Score_Never_Reaches_The_Contain_Score()
    {
        var t0 = new DateTime(2026, 11, 13, 10, 0, 0, DateTimeKind.Utc);
        var snap = Snapshot(new[] { new ReasonEntry { Points = 30, Text = "one", TimeUtc = t0 } });

        var c = IncidentCase.From(snap, "Replay", true, t0, containAt: 70, monitorOnly: true);

        Assert.DoesNotContain(c.Steps, s => s.ReachesContainScore);
    }

    [Fact]
    public void The_Triage_Screen_Binds_The_Per_Reason_List_And_The_Marker()
    {
        string xaml = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "TriageView.xaml"));
        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "TriageViewModel.cs"));

        // The step row binds its own reasons, not just the first reason's title.
        Assert.Contains("ItemsSource=\"{Binding Reasons}\"", xaml);
        Assert.Contains("{Binding Points}", xaml);
        Assert.Contains("Text=\"{Binding RowTitle}\"", xaml);
        Assert.Contains("Binding ReachesContainScore", xaml);

        Assert.Contains("IReadOnlyList<StepReason> Reasons", vm);
        Assert.Contains("StepReason.Of(s)", vm);
    }
}
