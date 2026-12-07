using System.Text.RegularExpressions;
using BruceEDR.Core;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// docs/FIRST_HOUR.md walks a learner through the four shipped replays and says what each shows. These keep what it
/// says true: the scenarios it names exist and contain what it describes, the shortcuts it gives are the app's, and
/// the app links to the guides.
/// </summary>
public class FirstHourTests
{
    private static string Guide => DocsExampleTests.Read("docs/FIRST_HOUR.md");

    private static TraceScenario Load(string file) => TraceFormat.Load(TeachingFixtures.RepoFile("Replay", "scenarios", file), out _);

    [Fact]
    public void The_Guide_Names_The_Four_Scenarios_By_The_Titles_The_Set_Up_Screen_Shows()
    {
        // The set-up screen turns a scenario name into a title: dashes to spaces, first letter capitalised.
        foreach (var file in new[] { "infostealer-chain", "melted-dropper", "rat-beacon", "benign-developer-day" })
            Assert.True(File.Exists(TeachingFixtures.RepoFile("Replay", "scenarios", file + ".jsonl")), file);
        Assert.Contains("Stop 1: the infostealer chain", Guide);
        Assert.Contains("Stop 2: the melted dropper", Guide);
        Assert.Contains("Stop 3: the RAT and its beacon", Guide);
        Assert.Contains("Replay **Benign developer day**", Guide);
    }

    [Fact]
    public void What_The_Guide_Says_Happens_In_Each_Trace_Is_In_The_Trace()
    {
        var steal = Load("infostealer-chain.jsonl");
        var paths = steal.Events.Select(e => e.Signal.FilePath ?? "").ToList();
        foreach (var name in new[] { "Login Data", "Local State", "logins.json", "key4.db", "rpt-0304.zip" })
            Assert.Contains(paths, p => p.EndsWith(name, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(steal.Events, e => e.Signal.Kind == SignalKind.RegistryWrite && (e.Signal.RegistryKey ?? "").EndsWith(@"\Run", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(steal.Events, e => e.Signal.Kind == SignalKind.DnsQuery && (e.Signal.Domain ?? "").EndsWith(".ddns.net"));
        var zip = steal.Events.First(e => (e.Signal.FilePath ?? "").EndsWith("rpt-0304.zip")).At;
        var connect = steal.Events.First(e => e.Signal.Kind == SignalKind.NetworkConnect).At;
        Assert.InRange((connect - zip).TotalSeconds, 1.2, 1.6);   // "about a second and a half after the zip"

        var melt = Load("melted-dropper.jsonl");
        Assert.Contains(melt.Events, e => e.Signal.ProcessName == "kb5004.exe");
        Assert.Contains(melt.Events, e => e.Signal.ProcessName == "syshelper.exe");
        Assert.Equal(6, melt.Events.Count(e => e.Signal.Kind == SignalKind.FileRename && (e.Signal.Detail ?? "").EndsWith(".locked")));
        Assert.Contains(melt.Events, e => e.Signal.Kind == SignalKind.FileDelete && e.Signal.Detail == "on-close");

        var rat = Load("rat-beacon.jsonl");
        var beacons = rat.Events.Where(e => e.Signal.Kind == SignalKind.NetworkConnect).ToList();
        Assert.Equal(12, beacons.Count);
        Assert.Single(beacons.Select(b => b.Signal.RemoteAddress).Distinct());
        var gaps = beacons.Zip(beacons.Skip(1), (a, b) => (b.At - a.At).TotalSeconds).ToList();
        Assert.All(gaps, g => Assert.InRange(g, 29, 31));
        Assert.Contains(rat.Events, e => e.Signal.Kind == SignalKind.NamedPipe);
        Assert.Contains(rat.Events, e => (e.Signal.ImagePath ?? "").Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void The_Shortcuts_The_Guide_Gives_Are_The_Ones_The_Sidebar_Has()
    {
        string window = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "MainWindow.xaml"));
        var actual = Regex.Matches(window, @"Header=""([^""]+)""[^>]*ToolTip=""Ctrl\+([^""]+)""")
            .ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value);
        Assert.True(actual.Count >= 10, "read " + actual.Count + " sidebar entries");

        int checkedCount = 0;
        foreach (Match m in Regex.Matches(Guide, @"\*\*([A-Za-z ]+)\*\* \(`Ctrl\+([^`]+)`\)"))
        {
            checkedCount++;
            string screen = m.Groups[1].Value;
            Assert.True(actual.TryGetValue(screen, out var key), $"the guide names a screen '{screen}' the sidebar does not have");
            Assert.Equal(key, m.Groups[2].Value);
        }
        Assert.True(checkedCount >= 6, "the guide gives only " + checkedCount + " shortcuts");
    }

    [Fact]
    public void The_Screens_And_Buttons_The_Guide_Tells_You_To_Press_Exist()
    {
        string all = string.Concat(Directory.GetFiles(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui"), "*.xaml", SearchOption.AllDirectories).Select(File.ReadAllText));
        foreach (var label in new[] { "Replay selected scenario", "Replay a recorded attack", "Process verdicts", "WHY IT FLAGGED", "LINEAGE",
                                      "COMMAND LINE", "Play scene", "Use built-in explainer", "Only beaconing", "Nothing flagged", "End replay" })
        {
            // "End replay" is a string in a view model, the rest are in XAML.
            string haystack = label == "End replay" ? File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "MainViewModel.cs")) : all;
            Assert.Contains(label, haystack);
        }
        Assert.Contains("**Replay selected scenario**", Guide);
        Assert.Contains("**End replay**", Guide);
    }

    [Fact]
    public void The_Set_Up_Screen_Links_To_The_Guides()
    {
        string xaml = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "SetupView.xaml"));
        string code = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "SetupView.xaml.cs"));

        Assert.Contains("Click=\"OpenGuides_Click\"", xaml);
        Assert.Contains("Guides: a first hour with these replays", xaml);
        Assert.Contains("Path.Combine(AppContext.BaseDirectory, \"docs\")", code);
        // A build run from a source tree has no docs folder beside it: it opens the guides on GitHub, through the one place that opens a URL.
        Assert.Contains("vm.OpenUrlCommand.Execute(GuidesUrl)", code);
        Assert.Contains("const string GuidesUrl = \"https://", code);
        // publish-release.ps1 copies docs/ whole, so the folder the button opens is in the release.
        Assert.Contains("Copy-Item (Join-Path $root \"docs\")", File.ReadAllText(TeachingFixtures.RepoFile("publish-release.ps1")));
    }

    [Fact]
    public void The_Readme_Points_A_Newcomer_At_The_Guide()
    {
        string readme = DocsExampleTests.Read("README.md");
        Assert.Contains("docs/FIRST_HOUR.md", readme);
        Assert.Contains("docs/GLOSSARY.md", readme);
        Assert.Contains("docs/ARCHITECTURE.md", readme);
        Assert.True(readme.IndexOf("docs/FIRST_HOUR.md", StringComparison.Ordinal) < readme.IndexOf("## What's here", StringComparison.Ordinal),
            "the guide should be linked before the feature table, where a newcomer will see it");
    }
}
