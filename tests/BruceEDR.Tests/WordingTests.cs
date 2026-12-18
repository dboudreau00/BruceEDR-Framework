using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Words that taught a wrong lesson. "Unsigned" was used for "not from a publisher you trust" (a validly signed
/// program from anyone else is contained too), "confirmed threats" for a score over a threshold (a suspicion),
/// and QUARANTINE for the engine's contain verdict (a decision: in monitor mode nothing is quarantined, and the
/// quarantine vault is a different thing). The GUI is not referenced from the test project, so the screens are read
/// as text, as <see cref="GuiResourceTests"/> does; the label logic lives in the core library and is tested directly.
/// </summary>
public class WordingTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    // ------------------------------------------------------------ the event level label

    [Theory]
    [InlineData("QUARANTINE", "FileCreate", "CONTAIN VERDICT")]
    [InlineData("QUARANTINE", "ProcessStart", "CONTAIN VERDICT")]
    [InlineData("WARN", "ProcessStart", "WARN")]
    [InlineData("WARN", "FileCreate (incident update)", "UPDATE")]
    [InlineData("WARN", null, "WARN")]
    [InlineData("ACTION", "", "ACTION")]
    [InlineData("ERROR", "", "ERROR")]
    [InlineData("INFO", "", "INFO")]
    [InlineData("SOMETHING-NEW", "", "INFO")]
    public void The_Event_Label_Says_What_The_Level_Is(string level, string? trigger, string expected)
        => Assert.Equal(expected, EventLabels.Level(level, trigger));

    [Fact]
    public void The_Update_Label_Matches_What_The_Engine_Appends_To_A_Later_Verdict()
    {
        // The infostealer's first event is a contain verdict; everything the process does afterwards is evidence for
        // the same incident, which the engine reports as a WARN whose trigger ends "(incident update)".
        var run = TeachingFixtures.Replay(TeachingFixtures.RepoFile("Replay", "scenarios", "infostealer-chain.jsonl"), TeachingFixtures.ShippedRules());
        var later = run.Verdicts.Where(v => v.Trigger.EndsWith(EventLabels.IncidentUpdateSuffix, StringComparison.Ordinal)).ToList();

        Assert.NotEmpty(later);
        Assert.All(later, v => Assert.Equal("UPDATE", EventLabels.Level("WARN", v.Trigger)));
        Assert.Equal("CONTAIN VERDICT", EventLabels.Level("QUARANTINE", run.Verdicts[0].Trigger));
    }

    [Fact]
    public void The_Events_Screen_And_Chart_Do_Not_Call_The_Contain_Verdict_Quarantine()
    {
        Assert.Contains("EventLabels.Level(e.Level, e.Trigger)", Gui("ViewModels", "Rows.cs"));
        Assert.Contains("<TextBlock Text=\"Contain verdict\"/>", Gui("Views", "EventsView.xaml"));
        Assert.DoesNotContain("<TextBlock Text=\"Quarantine\"/>", Gui("Views", "EventsView.xaml"));
        // The Activity key says "Contain verdicts and warnings" for the second line (the first is every event).
        Assert.Contains("Text=\"Contain verdicts and warnings\"", Gui("Views", "DashboardView.xaml"));
        Assert.DoesNotContain("Text=\"quarantine\"", Gui("Views", "DashboardView.xaml"));
        Assert.Contains("contain verdict {b.Threat}", Gui("Views", "Charts.cs"));
    }

    // ------------------------------------------------------------ trusted, not "signed"

    [Fact]
    public void The_Set_Up_Screen_Says_Enforce_Acts_On_Programs_Not_From_A_Trusted_Publisher()
    {
        string setup = Gui("Views", "SetupView.xaml");

        Assert.DoesNotContain("high-scoring unsigned processes", setup);
        Assert.DoesNotContain("Unsigned tools you build", setup);
        Assert.Contains("is not from a publisher you trust", setup);
        // Since 3.7.0 the default playbook no longer firewall-blocks the shared program of a script host: it suspends one
        // only when it also read saved credentials, and the screen has to say that and not the old promise.
        Assert.Contains("A script host such as PowerShell is suspended only when it also read saved credentials; otherwise it is logged, and its network access is never blocked.", setup);
        Assert.DoesNotContain("lose network access at a lower score", setup);
        Assert.Contains("signed by a publisher you have not trusted", setup);
    }

    [Fact]
    public void The_Trust_Discount_Reason_Names_The_Trusted_Publisher_List()
    {
        string engine = File.ReadAllText(TeachingFixtures.RepoFile("Detection", "DetectionEngine.cs"));

        Assert.DoesNotContain("allowlisted publisher", engine);
        Assert.Contains("Signed by a trusted publisher", engine);
    }

    // ------------------------------------------------------------ a score is a suspicion

    [Fact]
    public void A_Score_Is_Not_Called_A_Confirmed_Threat()
    {
        string settings = Gui("Views", "SettingsView.xaml");

        Assert.DoesNotContain("confirmed threats", settings);
        Assert.Contains("Automatically end processes that reach the contain score", settings);
        Assert.Contains("A score is a suspicion, not a confirmation.", settings);
        // Off does not mean nothing is ever ended: a playbook rule can order it, and the screen must not promise otherwise.
        Assert.Contains("unless a playbook rule orders an end", settings);
    }

    [Fact]
    public void The_Coverage_Screen_Says_What_Covered_Means()
    {
        string coverage = Gui("Views", "CoverageView.xaml");

        Assert.Contains("A coloured cell means at least one rule cites that technique. It does not mean the technique is detected.", coverage);
        Assert.Contains("covered: a rule cites it", coverage);
        Assert.Contains("Cited by a rule", coverage, StringComparison.OrdinalIgnoreCase);   // sentence case in the 3.10 theme
    }

    // ------------------------------------------------------------ quarantine means the vault

    [Fact]
    public void The_Mode_Descriptions_Use_Vault_For_Files_And_Never_Quarantine_A_Process()
    {
        string setup = Gui("Views", "SetupView.xaml");
        string settings = Gui("Views", "SettingsView.xaml");

        Assert.DoesNotContain("blocks, quarantines or ends a process", setup);
        Assert.DoesNotContain("blocked, quarantined or ended", settings);
        Assert.Contains("moves a file to the vault", setup);
        Assert.Contains("no file is moved to the vault", settings);

        string confirm = Gui("ViewModels", "Exceptions", "EnforcePrompt.cs");   // the confirmation's words (3.11; SetupViewModel shows them)
        Assert.DoesNotContain("quarantine files", confirm);
        Assert.Contains("virtual machine with a snapshot", confirm);
    }
}
