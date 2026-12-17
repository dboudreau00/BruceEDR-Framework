using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The replays that ship beside the agent, as the desktop app's set-up page lists them (#95).</summary>
public class ReplayShippedTests
{
    [Fact]
    public void The_Shipped_List_Has_The_Scenarios_Then_The_Education_Incidents_And_Nothing_Deeper()
    {
        string dir = Path.Combine(Path.GetTempPath(), "bruce-shipped-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "education"));
            Directory.CreateDirectory(Path.Combine(dir, "other"));
            foreach (var f in new[] { "b.jsonl", "a.jsonl", "notes.txt", @"education\02.jsonl", @"education\01.jsonl", @"other\x.jsonl" })
                File.WriteAllText(Path.Combine(dir, f), "{}");

            var names = ReplayLoader.FindShipped(dir).Select(f => Path.GetRelativePath(dir, f)).ToArray();
            Assert.Equal(new[] { "a.jsonl", "b.jsonl", @"education\01.jsonl", @"education\02.jsonl" }, names);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void A_Folder_Without_An_Education_Folder_Lists_Its_Own_Scenarios()
    {
        string dir = Path.Combine(Path.GetTempPath(), "bruce-shipped-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "a.jsonl"), "{}");
            Assert.Single(ReplayLoader.FindShipped(dir));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void The_Shipped_Folder_Has_The_Four_Scenarios_And_Every_Incident_And_The_Set_Up_Page_Lists_Them_All()
    {
        string shipped = TeachingFixtures.RepoFile("Replay", "scenarios");
        int incidents = Directory.GetFiles(Path.Combine(shipped, "education"), "*.jsonl").Length;
        Assert.True(incidents >= 10);
        Assert.Equal(4 + incidents, ReplayLoader.FindShipped(shipped).Length);   // the four scenarios and the incidents, as --selftest counts them

        string setup = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "SetupViewModel.cs"));
        Assert.Contains("ReplayLoader.FindShipped(dir)", setup);
        Assert.DoesNotContain("ReplayLoader.FindIn(dir)", setup);
    }
}
