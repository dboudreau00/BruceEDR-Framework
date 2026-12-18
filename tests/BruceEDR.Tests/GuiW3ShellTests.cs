using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>UI wave 3, the shell: the finder's Enter, the tray tooltip, the breadcrumb, the tags, the rail badges and the dimmed rail.</summary>
public sealed class GuiW3ShellTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static XElement Style(string file, string key, params string[] folder)
        => XDocument.Parse(Gui(folder.Concat(new[] { file }).ToArray())).Descendants(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == key);

    private static string? Setter(XElement style, string property)
        => (string?)style.Elements(Wpf + "Setter").SingleOrDefault(s => (string?)s.Attribute("Property") == property)?.Attribute("Value");

    // ------------------------------------------------------------------ Ctrl+K, then "settings" and Enter

    private static string[] RailTitles() => RailLayout.Entries.Select(e => e.Title).ToArray();

    [Fact]
    public void Enter_Opens_The_Line_The_Box_Text_Selects_Even_When_The_List_Still_Shows_An_Earlier_Answer()
    {
        // Typed fast, the Enter reached the finder before the filter had re-run: the list still highlighted another line (the lab
        // reported "Detection lab" for "settings", 7 times in 8). Enter reads the box, not the list.
        var titles = RailTitles();
        int detectionLab = Array.IndexOf(titles, "Detection lab");
        int settings = Array.IndexOf(titles, "Settings");
        Assert.True(detectionLab >= 0 && settings >= 0);

        Assert.Equal(settings, FinderChoice.Pick(titles, "settings", highlighted: detectionLab, chosenByHand: false));
        // Even a highlight the person did choose with the arrows does not win once the words in the box no longer match it.
        Assert.Equal(settings, FinderChoice.Pick(titles, "settings", highlighted: detectionLab, chosenByHand: true));
        // A line chosen with the arrow keys is kept while it still matches the box.
        int exercises = Array.IndexOf(titles, "Exercises");
        Assert.Equal(exercises, FinderChoice.Pick(titles, "e", highlighted: exercises, chosenByHand: true));
        // The highlight the filter put there is not a choice: the first match opens.
        Assert.Equal(Array.IndexOf(titles, "Live events"), FinderChoice.Pick(titles, "e", highlighted: exercises, chosenByHand: false));
        // The words match anywhere in a title, in any case, and spaces around them do not matter.
        Assert.Equal(detectionLab, FinderChoice.Pick(titles, "  DETECTION ", highlighted: -1, chosenByHand: false));
        // Nothing matches: nothing opens.
        Assert.Equal(-1, FinderChoice.Pick(titles, "zzz", highlighted: 0, chosenByHand: true));
        // An empty box lists everything, so the first line opens.
        Assert.Equal(0, FinderChoice.Pick(titles, "", highlighted: -1, chosenByHand: false));
    }

    [Fact]
    public void The_Finder_List_And_Enter_Use_The_Same_Rule()
    {
        var titles = RailTitles();
        foreach (var query in new[] { "s", "set", "settings", "lab", "map", "x" })
        {
            var shown = FinderChoice.Filter(titles, query);
            int pick = FinderChoice.Pick(titles, query, -1, false);
            if (shown.Count == 0) Assert.Equal(-1, pick);
            else Assert.Equal(shown[0], pick);
        }
    }

    // ------------------------------------------------------------------ the tray tooltip

    [Fact]
    public void The_Tray_Tooltip_Is_One_Sentence_From_The_Real_State_And_Starts_With_No_Claim()
    {
        Assert.Equal("BruceEDR", TrayTooltip.Starting);
        string service = ServiceWatch.Describe(true, TimeSpan.FromSeconds(1), new ServiceWatchSettings("BruceEDR", "", "", 30, "")).TrayLine;
        Assert.Equal("BruceEDR: the service is monitoring", service);

        // The app is open and the service is the engine: the tooltip says what is true and never "not monitoring".
        string line = TrayTooltip.Compose(isLive: false, monitorOnly: true, service, "Scout is NOT watching");
        Assert.Equal("BruceEDR: the service is monitoring; Scout is NOT watching", line);
        Assert.DoesNotContain("not monitoring", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain('\n', line);

        // Nothing runs anywhere: that is what it says.
        Assert.Equal("BruceEDR: not monitoring", TrayTooltip.Compose(false, true, ServiceWatchState.NotRunning.TrayLine, ""));
        // An engine in this app.
        Assert.Equal("BruceEDR: monitoring (enforcing)", TrayTooltip.Compose(true, false, service, ""));
        Assert.Equal("BruceEDR: monitoring (monitor only); Scout off", TrayTooltip.Compose(true, true, "", "Scout off"));
        // No words at all fall back to the name, never to an empty tooltip; the icon's own limit is respected.
        Assert.Equal("BruceEDR", TrayTooltip.Compose(false, true, "", ""));
        Assert.True(TrayTooltip.Compose(true, true, "", new string('x', 400)).Length <= TrayTooltip.MaxLength);

        // The icon is created with the name only, not with a claim the later text would contradict.
        string icon = Gui("Services", "TrayIcon.cs");
        Assert.DoesNotContain("Text = \"BruceEDR: not monitoring\"", icon);
        Assert.Contains("Text = ViewModels.TrayTooltip.Starting", icon);
    }

    // ------------------------------------------------------------------ the header breadcrumb

    [Fact]
    public void The_Header_Names_The_Place_Once_When_The_Page_Only_Repeats_Its_Group()
    {
        Assert.Equal("", RailLayout.Crumb("Learn", "Learn"));
        Assert.Equal("Dashboard", RailLayout.Crumb("Monitor", "Dashboard"));
        Assert.Equal("Detection lab", RailLayout.Crumb("Learn", "Detection lab"));
        foreach (var entry in RailLayout.Entries.Where(e => e.Title != e.Group))
            Assert.Equal(entry.Title, RailLayout.Crumb(entry.Group, entry.Title));
        // The window header is the one breadcrumb: it reads the crumb the rail gave the tab.
        Assert.Contains("SetCrumb(tab, RailLayout.Crumb(entry.Group, entry.Title));", Gui("Views", "Nav.cs"));
    }

    // ------------------------------------------------------------------ the lockdown banner never prints a default date (see ScoutGuiViewModelTests)

    // ------------------------------------------------------------------ tags, badges, dimmed rail, text

    [Fact]
    public void A_Tag_Is_A_Small_Filled_Chip_With_No_Outline_And_Medium_Sentence_Case_Text()
    {
        var pill = Style("Controls.xaml", "Pill", "Themes");
        Assert.Equal("0", Setter(pill, "BorderThickness"));
        Assert.Equal("{StaticResource Radius.Chip}", Setter(pill, "CornerRadius"));
        var text = Style("Controls.xaml", "Pill.Text", "Themes");
        Assert.Equal("{StaticResource Size.Tag}", Setter(text, "FontSize"));
        Assert.Equal("Medium", Setter(text, "FontWeight"));
        Assert.Equal("Medium", Setter(Style("Frame.xaml", "Tag.Text", "Themes"), "FontWeight"));

        // The header chips: the response mode is neutral while it is monitor only (not green), it reads in sentence case, and a replay
        // is shown once, by the status chip that says "Replay".
        string main = Gui("MainWindow.xaml");
        var mode = Style("MainWindow.xaml", "ModePill");
        Assert.Null(Setter(mode, "Background"));
        Assert.DoesNotContain("Brush.Safe", main[main.IndexOf("x:Key=\"ModePill\"", StringComparison.Ordinal)..main.IndexOf("x:Key=\"StatusDot\"", StringComparison.Ordinal)]);
        Assert.DoesNotContain("Text=\"REPLAY\"", main);
        Assert.Contains("Converter={StaticResource SentenceCase}", main);
        Assert.Contains("<Setter Property=\"Padding\" Value=\"8,4\"/>", Gui("Themes", "Controls.xaml"));
    }

    [Fact]
    public void Every_Rail_Badge_Is_The_Same_Small_Red_Badge_And_The_Group_Labels_Are_Letter_Spaced()
    {
        var item = Style("Controls.xaml", "Nav.Item", "Themes");
        var badge = item.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "badge");
        Assert.Equal("{StaticResource Brush.ThreatDim}", (string?)badge.Attribute("Background"));
        Assert.Null(badge.Attribute("BorderBrush"));
        Assert.Equal("{StaticResource Brush.Threat}", (string?)item.Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute(X + "Name") == "badgeText").Attribute("Foreground"));
        // No per-level colours any more: an amber badge and a red one used to share the rail.
        Assert.DoesNotContain(item.Descendants(Wpf + "Trigger"), t => ((string?)t.Attribute("Property") ?? "").EndsWith("BadgeLevel"));
        var section = item.Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute(X + "Name") == "section");
        Assert.Contains("Converter={StaticResource Nav.Spaced}", (string?)section.Attribute("Text"));
        Assert.Equal("SemiBold", (string?)section.Attribute("FontWeight"));
        Assert.Equal("10", (string?)section.Attribute("FontSize"));
    }

    [Fact]
    public void A_Dimmed_Rail_Draws_No_Page_As_Selected()
    {
        // While the set-up stage is open the rail is off. The selection wash, bar and bright icon belong to a rail you can use.
        var item = Style("Controls.xaml", "Nav.Item", "Themes");
        var triggers = item.Descendants(Wpf + "ControlTemplate.Triggers").Single().Elements(Wpf + "Trigger").ToList();
        var selected = triggers.Single(t => (string?)t.Attribute("Property") == "IsSelected");
        var off = triggers.Single(t => (string?)t.Attribute("Property") == "IsEnabled");
        Assert.True(triggers.IndexOf(off) > triggers.IndexOf(selected), "the disabled trigger comes after the selected one so it wins");
        foreach (var target in new[] { "bd", "bar" })
            Assert.Contains(off.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == target && (string?)s.Attribute("Value") == "Transparent");
        Assert.Contains(off.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "icon" && (string?)s.Attribute("Value") == "{StaticResource Brush.Faint}");
    }

    [Fact]
    public void Paragraph_Text_Is_Regular_Weight_And_Mist_And_Paper_Is_For_Titles_And_Values()
    {
        string palette = "Palette.xaml", frame = "Frame.xaml";
        foreach (var key in new[] { "Text.Body", "Text.Muted", "Text.Caption" })
            Assert.Equal("Normal", Setter(Style(palette, key, "Themes"), "FontWeight"));
        Assert.Equal("{StaticResource Brush.Mist}", Setter(Style(palette, "Text.Muted", "Themes"), "Foreground"));
        var notice = Style(frame, "Notice.Text", "Themes");
        Assert.Equal("Normal", Setter(notice, "FontWeight"));
        Assert.Equal("{StaticResource Brush.Mist}", Setter(notice, "Foreground"));
        Assert.Equal("{StaticResource Brush.Paper}", Setter(Style(palette, "Text.Title", "Themes"), "Foreground"));
    }

    [Fact]
    public void An_Answered_Dialog_Does_Not_Hand_The_Focus_Back_Because_That_Would_Undo_The_Page_It_Chose()
    {
        // 3.10 lab: Ctrl+K, Enter closed the finder but the page did not change. The host queued "focus the element that had it before";
        // focusing a tab item selects it, so the old page came back after the finder had selected the new one. Only Esc and the scrim return focus.
        string host = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "DialogHost.cs"));
        Assert.Contains("if (!result && back is UIElement { IsVisible: true } element)", host);
        string window = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "MainWindow.xaml.cs"));
        Assert.Contains("page.Focus();", window);   // the caller places the focus itself when a page was chosen
    }

    [Fact]
    public void Live_Events_Filter_Chips_And_Rows_Have_Names_A_Screen_Reader_Can_Say()
    {
        // 3.10 lab: nine buttons on Live events had no name, and the rows were announced by their type name.
        string xaml = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "EventsView.xaml"));
        foreach (var tag in new[] { "ALL", "QUARANTINE", "WARN", "ACTION", "INFO", "ERROR" })
            Assert.Matches("<Button Style=\"\\{StaticResource FilterChip\\}\" Tag=\"" + tag + "\" AutomationProperties.Name=\"[A-Za-z ]+\">", xaml);
        string rows = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "Rows.cs"));
        Assert.Contains("public override string ToString() => $\"{Time}, {LevelLabel}", rows);
        string host = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "DialogHost.cs"));
        Assert.Contains("++tries > 12", host);   // the card keeps taking the keyboard focus until it has it
    }

    [Theory]
    [InlineData("ViewModels/Rows.cs", "class ThreatRow")]
    [InlineData("ViewModels/TriageViewModel.cs", "class StepItem")]
    [InlineData("ViewModels/FileMapViewModel.cs", "class FateChip")]
    [InlineData("ViewModels/Learn/LearnHome.cs", "class LearnModuleCard")]
    [InlineData("ViewModels/WatchlistViewModel.cs", "class WatchRow")]
    [InlineData("ViewModels/Status/IntegrationsViewModel.cs", "class ScannerRow")]
    [InlineData("ViewModels/Status/IntegrationsViewModel.cs", "class SecurityProductRow")]
    [InlineData("ViewModels/Status/SampleActions.cs", "class SampleServiceRow")]
    [InlineData("Views/MapCanvas.cs", "record LegendItem")]
    [InlineData("ViewModels/SurfaceRows.cs", "class SurfaceRow")]
    [InlineData("ViewModels/SurfaceRows.cs", "class MatrixCell")]
    [InlineData("ViewModels/SurfaceRows.cs", "class TacticColumn")]
    [InlineData("ViewModels/Status/IntegrationsViewModel.cs", "class OutputStateRow")]
    [InlineData("ViewModels/InsightsViewModel.cs", "record ChartChoice")]
    [InlineData("ViewModels/InsightsViewModel.cs", "record StatCard")]
    public void A_Row_Type_Shown_In_A_List_Reads_As_Its_Content_Not_As_Its_Type_Name(string file, string declaration)
    {
        // 3.10 lab: a screen reader announced "BruceEDR.Gui.ViewModels.ThreatRow" and similar for rows that had no automation name.
        string src = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", file.Replace('/', Path.DirectorySeparatorChar)));
        int at = src.IndexOf("public sealed " + declaration, StringComparison.Ordinal);
        Assert.True(at >= 0, declaration);
        Assert.Contains("public override string ToString()", src[at..Math.Min(src.Length, at + 900)]);
    }
}
