using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// UI wave 3, the Monitor pages (Dashboard, Live events, Insights): the pages were rebuilt to the reference's composition and an
/// independent assessor had named what was still different. The window cannot be opened here, so each test reads the XAML or the
/// drawing code and pins the thing that was wrong: green on a flagged row, bars where the reference has a line chart, a level
/// column too narrow for its label, a tag look of the page's own, charts of Insights without the ranked list and the ring.
/// </summary>
public class GuiMonitorW3Tests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";
    private static readonly XNamespace V = "clr-namespace:BruceEDR.Gui.Views";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static XDocument View(string file) => XDocument.Parse(Gui("Views", file));

    private static string Body(string text, string startMarker, string endMarker)
    {
        int start = text.IndexOf(startMarker, StringComparison.Ordinal);
        Assert.True(start >= 0, "missing " + startMarker);
        int end = text.IndexOf(endMarker, start, StringComparison.Ordinal);
        Assert.True(end > start, "missing " + endMarker);
        return text[start..end];
    }

    // ------------------------------------------------------------------------------------------ Dashboard

    [Fact]
    public void A_Flagged_Row_Is_Never_Drawn_In_The_Colour_Of_Healthy()
    {
        // 25 in green with "Flagged" and "Suspended" tags in green: the row of a program a trusted publisher signed was "safe". Green is
        // the colour of what is healthy; a flagged or suspended row is red, amber or grey.
        string rows = Gui("ViewModels", "Status", "VerdictDisplay.cs");
        Assert.Contains(": SignatureCalmedIt(s) ? \"neutral\"", rows);          // grey, while a trusted publisher's signature calmed the whole verdict (GuiVerdictScoreTests)
        Assert.DoesNotContain("? \"safe\"", Body(rows, "public static string Severity(", "/// <summary>"));

        string xaml = Gui("Views", "DashboardView.xaml");
        foreach (var key in new[] { "SeverityFg", "SeverityFill", "ScoreMeter", "SeverityTile" })
        {
            string style = Body(xaml, $"<Style x:Key=\"{key}\"", "</Style>");
            Assert.DoesNotContain("Brush.Safe", style);
            Assert.DoesNotContain("Value=\"safe\"", style);
            Assert.Contains("Value=\"neutral\"", style);
        }
        string chip = Body(xaml, "<DataTemplate x:Key=\"VerdictChip\"", "</DataTemplate>");
        Assert.DoesNotContain("Tag.Safe", chip);
        Assert.DoesNotContain("Value=\"safe\"", chip);

        // The score ring in the detail draws "neutral" in grey as well.
        string ring = Gui("Views", "Charts.cs");
        Assert.Contains("\"neutral\" => ChartInk.Get(this, \"Brush.Mist\"", ring);
    }

    [Fact]
    public void A_Row_State_Is_One_Of_The_Shared_Tags_And_The_Page_Defines_No_Tag_Look_Of_Its_Own()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        string chip = Body(xaml, "<DataTemplate x:Key=\"VerdictChip\"", "</DataTemplate>");
        foreach (var shared in new[] { "Tag.Watch", "Tag.Threat", "Tag.Neutral", "Tag.Text" })
            Assert.Contains(shared, chip);
        Assert.DoesNotContain("RowBadge", xaml);
        Assert.DoesNotContain("Health.Tag", xaml);
        Assert.DoesNotContain("BasedOn=\"{StaticResource Pill}\"", xaml);
        string health = Body(xaml, "<DataTemplate x:Key=\"HealthChip\"", "</DataTemplate>");
        foreach (var shared in new[] { "Tag.Neutral", "Tag.Safe", "Tag.Watch", "Tag.Accent" })
            Assert.Contains(shared, health);

        // The same on Live events: the level is a template of the shared tags, not a Pill of its own.
        string events = Gui("Views", "EventsView.xaml");
        Assert.DoesNotContain("LevelPill", events);
        Assert.DoesNotContain("BasedOn=\"{StaticResource Pill}\"", events);
        string level = Body(events, "<DataTemplate x:Key=\"LevelChip\"", "</DataTemplate>");
        foreach (var shared in new[] { "Tag.Threat", "Tag.Watch", "Tag.Info", "Tag.Neutral" })
            Assert.Contains(shared, level);
    }

    [Fact]
    public void The_Four_Cards_Each_Have_A_Line_Of_History_From_Numbers_The_View_Model_Already_Keeps()
    {
        var doc = View("DashboardView.xaml");
        var lines = doc.Descendants(V + "Sparkline").Select(s => (string?)s.Attribute("Values")).ToList();
        Assert.Equal(new[] { "{Binding VerdictHistory}", "{Binding FlaggedHistory}", "{Binding EventHistory}", "{Binding RateHistory}" }, lines);

        // The two new lines are the same timeline slices the Activity chart draws, not figures of their own.
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("VerdictHistory = buckets.Skip(buckets.Length - 40).Select(b => (double)b.Threat).ToArray();", vm);
        Assert.Contains("FlaggedHistory = buckets.Skip(buckets.Length - 40).Select(b => (double)(b.Threat + b.Warn)).ToArray();", vm);
    }

    [Fact]
    public void Activity_Is_A_Line_Chart_With_An_Area_And_A_Legend_That_Names_Its_Two_Lines()
    {
        string charts = Gui("Views", "Charts.cs");
        string chart = Body(charts, "public sealed class TimelineChart", "public sealed class ScoreRing");
        Assert.DoesNotContain("DrawRoundedRectangle(lanes", chart);        // no stacked bars any more
        Assert.Contains("LinearGradientBrush", chart);                     // the area under the events line
        Assert.Contains("Line(b => b.Total)", chart);
        Assert.Contains("Line(b => b.Threat + b.Warn)", chart);
        Assert.Contains("DashStyle", chart);                               // dashed gridlines
        // The hover still says all four levels, in the product's words.
        Assert.Contains("contain verdict {b.Threat}   warn {b.Warn}   action {b.Action}   info {b.Info}", chart);

        string xaml = Gui("Views", "DashboardView.xaml");
        string card = Body(xaml, "<!-- Activity: what happened", "<!-- Threats table");
        Assert.Contains("Text=\"Events\"", card);
        Assert.Contains("Text=\"Contain verdicts and warnings\"", card);
        Assert.DoesNotContain("Text=\"info\"", card);                      // the four-level bar legend is gone
        Assert.Contains("Text=\"Activity\"", card);
    }

    [Fact]
    public void The_Replay_Banner_Is_One_Compact_Bar_And_The_List_May_Start_Higher_Up_The_Page()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        string banner = Body(xaml, "<!-- Replay banner:", "<!-- Stat cards:");
        // The trace's own description is one trimmed line (the whole text is its tooltip), not a paragraph that fills a small window.
        string description = Body(banner, "<TextBlock Text=\"{Binding ReplayDescription, Mode=OneWay}\"", "/>");
        Assert.Contains("TextTrimming=\"CharacterEllipsis\"", description);
        Assert.DoesNotContain("TextWrapping=\"Wrap\"", description);
        Assert.Contains("ToolTip=\"{Binding ReplayDescription, Mode=OneWay}\"", banner);
        Assert.Contains("Binding StopCommand", banner);

        // Chart, cards and the list's minimum height leave the verdict table and the detail in view at 1440 x 960.
        var doc = XDocument.Parse(xaml);
        var grid = doc.Descendants(Wpf + "DataGrid").Single();
        var card = grid.Ancestors(Wpf + "Border").First();
        Assert.True(double.Parse((string)card.Attribute("MinHeight")!, System.Globalization.CultureInfo.InvariantCulture) <= 340);
        var chart = doc.Descendants(V + "TimelineChart").Single();
        Assert.True(double.Parse((string)chart.Attribute("Height")!, System.Globalization.CultureInfo.InvariantCulture) <= 110);
    }

    [Fact]
    public void A_Row_Of_The_Verdict_List_Is_Named_By_Its_Content_And_The_Detail_Has_The_Reference_Sections()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        string row = Body(xaml, "<Style x:Key=\"VerdictRow\"", "</Style>");
        Assert.Contains("AutomationProperties.Name", row);
        foreach (var part in new[] { "Path=\"Name\"", "Path=\"Pid\"", "Path=\"State\"", "Path=\"Score\"" })
            Assert.Contains(part, row);
        Assert.Contains("RowStyle=\"{StaticResource VerdictRow}\"", xaml);

        // The detail is laid out as the reference's process page: label and value rows, why it flagged with its score, the
        // controls under their own label, and the file reputation actions full width.
        string detail = Body(xaml, "<!-- Details / actions", "</UserControl>");
        foreach (var label in new[] { "Text=\"Signature\"", "Text=\"Parent\"", "Text=\"Started\"", "Text=\"Response\"", "PROCESS CONTROLS", "WHY IT FLAGGED", "FILE REPUTATION" })
            Assert.Contains(label, detail);
        Assert.Contains("AutomationProperties.Name=\"{Binding Score, StringFormat='Score used for the verdict: {0}'}\"", detail);
    }

    // ------------------------------------------------------------------------------------------ Live events

    [Fact]
    public void The_Level_Column_Is_As_Wide_As_Its_Label_And_The_Label_Is_Not_In_Capitals()
    {
        // "CONTAIN VERDICT" was cut to "CONTAIN VERDIC" in a column fixed at 124 DIP and touched the process name. The column now takes
        // the width of the widest chip, shared by the label row and every row.
        string xaml = Gui("Views", "EventsView.xaml");
        Assert.DoesNotContain("Width=\"124\"", xaml);
        Assert.Equal(2, Regex.Matches(xaml, "SharedSizeGroup=\"Level\"").Count);
        Assert.Contains("Grid.IsSharedSizeScope=\"True\"", xaml);
        string level = Body(xaml, "<DataTemplate x:Key=\"LevelChip\"", "</DataTemplate>");
        Assert.Contains("Converter={StaticResource SentenceCase}", level);
        Assert.DoesNotContain("TextTrimming", level);                      // never cut the label
        Assert.DoesNotContain("MaxWidth", level);
    }

    [Fact]
    public void On_A_Short_Window_Live_Events_Gives_The_List_The_Room()
    {
        // 980 x 560 left one row: the sentence under the title took two lines, the chips wrapped and a detail ran to four lines.
        string xaml = Gui("Views", "EventsView.xaml");
        string detail = Body(xaml, "<TextBlock Grid.Column=\"3\" Text=\"{Binding Detail}\"", "/>");
        Assert.Contains("TextTrimming=\"CharacterEllipsis\"", detail);
        Assert.Contains("MaxHeight=\"38\"", detail);
        Assert.Contains("x:Name=\"PageTitle\"", xaml);
        string code = Gui("Views", "EventsView.xaml.cs");
        Assert.Contains("PageTitle.Tag = ActualHeight > 0 && ActualHeight < ShortWindow ? null : _sentence;", code);
        Assert.Contains("Text=\"Filter events\"", xaml);                   // the search box says what it filters
        var doc = XDocument.Parse(xaml);
        var search = doc.Descendants(Wpf + "TextBox").Single();
        Assert.True(double.Parse((string)search.Attribute("Width")!, System.Globalization.CultureInfo.InvariantCulture) <= 220);
    }

    // ------------------------------------------------------------------------------------------ Insights

    [Fact]
    public void Insights_Has_The_Ranked_List_And_The_Ring_Of_The_Reference_And_Still_Has_Every_Chart_And_Number()
    {
        string xaml = Gui("Views", "InsightsView.xaml");
        // Beside the chart: the top processes (by the chosen measure) and a ring of what became of the files.
        string row = Body(xaml, "<!-- Beside the chart", "<!-- Numbers for the whole session -->");
        Assert.Contains("<v:BarList Items=\"{Binding TopProcesses}\"", row);
        Assert.Contains("<v:DonutChart Slices=\"{Binding FileMix}\"", row);
        Assert.Contains("Binding MeasureTitle", row);
        Assert.Contains("Binding Chart}\" Value=\"Processes\"", row);      // the row steps aside where the same data is shown full size
        Assert.Contains("Binding Chart}\" Value=\"Files\"", row);

        // Nothing taken away: the earlier-session bar, the six charts, the six numbers.
        Assert.Contains("<v:SourceBar DataContext=\"{Binding Hub}\"", xaml);
        Assert.Contains("Binding Cards", xaml);
        foreach (var chart in new[] { "StackedTimeline", "HeatmapChart", "LifetimeChart", "BarList", "DonutChart" })
            Assert.Contains("<v:" + chart, xaml);
        // The chart picker comes before the chart, and the numbers close the page.
        Assert.True(xaml.IndexOf("AutomationProperties.Name=\"Charts\"", StringComparison.Ordinal) < xaml.IndexOf("<v:StackedTimeline", StringComparison.Ordinal));
        Assert.True(xaml.IndexOf("AutomationProperties.Name=\"Numbers for the whole session\"", StringComparison.Ordinal) > xaml.IndexOf("<v:DonutChart Slices=\"{Binding FileMix}\" Height=\"230\"", StringComparison.Ordinal));

        string vm = Gui("ViewModels", "InsightsViewModel.cs");
        Assert.Contains("public string MeasureTitle => Measures.FirstOrDefault(m => m.Key == MeasureKey)?.Title ?? \"\";", vm);
        Assert.Contains("OnPropertyChanged(nameof(MeasureTitle));", vm);
    }
}
