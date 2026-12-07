using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A replay is only a lesson if it says what to look at. The scenario's own description is shown in the replay banner,
/// and the melted-dropper description claims that most of its malicious processes go unflagged: that claim is checked
/// against the real engine here, so it cannot go stale without somebody noticing and updating the lesson.
/// </summary>
public class ReplayStoryTests
{
    private static string Path_(string file) => TeachingFixtures.RepoFile("Replay", "scenarios", file);

    public static TheoryData<string> All() => new()
    {
        "infostealer-chain.jsonl", "melted-dropper.jsonl", "rat-beacon.jsonl", "benign-developer-day.jsonl"
    };

    [Theory]
    [MemberData(nameof(All))]
    public void Every_Shipped_Scenario_Parses_Cleanly_And_Says_What_To_Look_At(string file)
    {
        var s = TraceFormat.Load(Path_(file), out var warnings);

        Assert.True(warnings.Count == 0, file + ": " + string.Join(" | ", warnings));
        Assert.Contains("What to look at:", s.Description);
        Assert.True(s.Description.Length < 1200, $"{file}: a banner paragraph, not a chapter");
        Assert.DoesNotContain(((char)0x2014).ToString(), s.Description);
    }

    [Fact]
    public void The_Melted_Dropper_Says_Which_Processes_Are_Not_Flagged_And_That_Is_True()
    {
        var s = TraceFormat.Load(Path_("melted-dropper.jsonl"), out _);
        Assert.Contains("What is not flagged:", s.Description);
        Assert.Contains("only the second program (syshelper.exe) is scored", s.Description);

        var run = TeachingFixtures.Replay(s, TeachingFixtures.ShippedRules());
        var scores = run.Engine.AllScores();

        // syshelper.exe is the one that is caught.
        Assert.True(scores[5300] >= 70, $"syshelper.exe scored {scores[5300]}");
        // The script host from the disk image, the dropper, the cmd.exe that removes it and the self-deleting updater are not.
        foreach (int pid in new[] { 5100, 5200, 5201, 5400 })
            Assert.True(scores[pid] < 40, $"pid {pid} is now scored {scores[pid]}: the melted-dropper description says it is not flagged, so update it");

        // The six renames to .locked are signals the engine sees and scores nothing for.
        var renames = s.Events.Where(e => e.Signal.Kind == SignalKind.FileRename).ToList();
        Assert.Equal(6, renames.Count);
        Assert.All(renames, r => Assert.EndsWith(".locked", r.Signal.Detail));
        var reasons = run.Engine.SnapshotOne(5300)!.ReasonLog;
        Assert.DoesNotContain(reasons, r => r.Text.Contains(".locked", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void The_Melted_Dropper_Now_Expects_The_One_Process_It_Catches_To_Be_Caught()
    {
        var s = TraceFormat.Load(Path_("melted-dropper.jsonl"), out _);
        Assert.Contains("score>=70:pid=5300", s.Expect);

        var run = TeachingFixtures.Replay(s, TeachingFixtures.ShippedRules());
        Assert.Null(Expectation.Check("score>=70:pid=5300", Array.Empty<ReplayVerdict>(), run.Engine.AllScores()));
    }

    [Fact]
    public void The_Benign_Scenario_Is_Quiet_On_Every_Process_Which_Is_The_Point_Its_Banner_Makes()
    {
        var s = TraceFormat.Load(Path_("benign-developer-day.jsonl"), out _);
        Assert.Contains("An empty screen is the result that matters", s.Description);

        var run = TeachingFixtures.Replay(s, TeachingFixtures.ShippedRules());
        Assert.All(run.Engine.AllScores(), kv => Assert.True(kv.Value < 40, $"pid {kv.Key} scored {kv.Value}"));
        Assert.Empty(run.Verdicts);
    }

    [Fact]
    public void The_Infostealer_Reads_Of_Credential_Stores_Are_Opens_Not_Creations_In_The_File_Map()
    {
        var s = TraceFormat.Load(Path_("infostealer-chain.jsonl"), out _);
        var reads = s.Events.Where(e => e.Signal.Kind == SignalKind.FileCreate &&
            new[] { "Login Data", "Local State", "logins.json", "key4.db" }.Any(n => (e.Signal.FilePath ?? "").EndsWith(n, StringComparison.OrdinalIgnoreCase))).ToList();
        Assert.Equal(4, reads.Count);
        Assert.All(reads, r => Assert.Equal("open", r.Signal.Detail));

        var model = new ActivityModel(new ActivityModelOptions { Name = "t" });
        foreach (var step in s.Events) model.Observe(step.Signal);
        var created = model.Snapshot().Files.Where(f => f.Created).Select(f => f.Name).ToList();

        Assert.DoesNotContain("Login Data", created);
        Assert.DoesNotContain("Local State", created);
        Assert.DoesNotContain("logins.json", created);
        Assert.DoesNotContain("key4.db", created);
        // What the stealer really made is still there.
        Assert.Contains("rpt-0304.zip", created);
    }

    [Fact]
    public void The_Replay_Banner_Shows_The_Scenario_Description()
    {
        string gui(params string[] p) => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(p).ToArray()));

        Assert.Contains("Binding ReplayDescription", gui("Views", "DashboardView.xaml"));
        Assert.Contains("ReplayDescription = pick.Description;", gui("ViewModels", "MainViewModel.cs"));
    }
}
