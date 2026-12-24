using BruceEDR.Gui.ViewModels;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The three pages of the Monitor group in the 3.10 desktop theme: Dashboard, Live events and Insights. The GUI is not referenced from
/// the test project (see GuiResourceTests), so the XAML is read as text and as XML. Each test pins something that can be proved
/// without opening a window: the page frame is used once, no hex colour of the old palette is left, every resource a view names
/// exists where that view can see it, controls have names a screen reader can say, the list keeps its virtualisation, and every
/// command and every member the pages bind still exists on its view model.
/// </summary>
public class GuiMonitorViewsTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";
    private static readonly string[] MonitorViews = { "DashboardView.xaml", "EventsView.xaml", "InsightsView.xaml" };

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static XDocument View(string file) => XDocument.Parse(Gui("Views", file));

    private static IEnumerable<string> ViewModelSources()
    {
        string dir = Path.GetDirectoryName(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "MainViewModel.cs"))!;
        foreach (var file in Directory.GetFiles(dir, "*.cs", SearchOption.AllDirectories))
            if (!file.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar)) yield return File.ReadAllText(file);
        // The activity hub's commands and the chart data are in the core library the view models read.
        string activity = TeachingFixtures.RepoFile("Activity");
        foreach (var file in Directory.GetFiles(activity, "*.cs")) yield return File.ReadAllText(file);
    }

    /// <summary>True when a member of that name is declared with a type in front of it: a property, a field or a record's parameter.</summary>
    /// <summary>A part of a page itself: not a style, a template or another resource of it.</summary>
    private static bool InPage(XElement e) => !e.Ancestors().Any(a => a.Name.LocalName.EndsWith(".Resources", StringComparison.Ordinal));

    private static XElement PageScroller(XDocument doc)
        => doc.Descendants(Wpf + "ScrollViewer").Single(s => (string?)s.Attribute(X + "Name") == "PageScroll");

    private static bool Declared(IReadOnlyList<string> sources, string name)
        => sources.Any(s => Regex.IsMatch(s, @"\b[\w<>?\[\]\.]+\s+" + Regex.Escape(name) + @"\b\s*(\{|=>|=|,|\)|;)"));

    // ------------------------------------------------------------------------------------------ the frame

    [Fact]
    public void Each_Page_Opens_With_One_Page_Header_And_The_Scrolling_Pages_Use_The_Page_Scroll()
    {
        foreach (var file in MonitorViews)
        {
            string xaml = Gui("Views", file);
            Assert.Single(Regex.Matches(xaml, @"Style=""\{StaticResource Page\.Header\}"""));
            Assert.DoesNotContain("Page.Heading", xaml);   // no title of its own beside the frame's
        }
        foreach (var file in new[] { "DashboardView.xaml", "InsightsView.xaml" })
        {
            var page = PageScroller(View(file));
            Assert.Equal("{StaticResource Page.Scroll}", (string?)page.Attribute("Style"));
            Assert.Equal("{StaticResource Page.Content}", (string?)page.Elements(Wpf + "StackPanel").Single().Attribute("Style"));
        }
        // The event list fills the window and scrolls inside itself, so it lays itself out on the page inset.
        var events = View("EventsView.xaml");
        Assert.Contains(events.Root!.Elements(Wpf + "Grid"), g => (string?)g.Attribute("Margin") == "{StaticResource Layout.PageInset}");
        Assert.DoesNotContain(events.Descendants(Wpf + "ScrollViewer"), s => (string?)s.Attribute("Style") == "{StaticResource Page.Scroll}");
    }

    [Fact]
    public void No_Hex_Colour_Of_The_Old_Palette_Is_Left_In_The_Three_Views()
    {
        foreach (var file in MonitorViews)
        {
            // &#xE72C; is an icon code and does not start with #, so a colour is the only thing this pattern can find.
            var hex = Regex.Matches(Gui("Views", file), @"(?<![&\w])#[0-9A-Fa-f]{6,8}\b").Select(m => m.Value).ToList();
            Assert.True(hex.Count == 0, $"{file} writes colours instead of naming a palette brush: {string.Join(", ", hex)}");
        }
    }

    [Fact]
    public void Every_Resource_A_View_Names_Exists_In_The_Theme_Or_In_That_View()
    {
        // A StaticResource is looked up at run time, in the dictionaries merged ahead of the view and in the view's own resources.
        // A key that only some other view defines compiles and throws when the page opens; GuiResourceTests only asks that the key
        // exists somewhere, so this asks that it is visible from here.
        var shared = new HashSet<string>(StringComparer.Ordinal);
        foreach (var dictionary in new[] { "Themes/Palette.xaml", "Themes/Art.xaml", "Themes/Controls.xaml", "Themes/Frame.xaml", "App.xaml" })
            foreach (var e in XDocument.Parse(Gui(dictionary.Split('/'))).Descendants())
                if ((string?)e.Attribute(X + "Key") is { } key) shared.Add(key);

        foreach (var file in MonitorViews)
        {
            string xaml = Gui("Views", file);
            var local = View(file).Descendants().Select(e => (string?)e.Attribute(X + "Key")).Where(k => k is not null).Select(k => k!).ToHashSet();
            var missing = Regex.Matches(xaml, @"\{StaticResource\s+([A-Za-z0-9_.]+)\s*\}").Select(m => m.Groups[1].Value)
                               .Where(k => !shared.Contains(k) && !local.Contains(k)).Distinct().ToList();
            Assert.True(missing.Count == 0, $"{file} names resources that are not defined for it: {string.Join(", ", missing)}");
        }
    }

    // ------------------------------------------------------------------------------------------ names

    [Fact]
    public void Controls_Are_Named_For_A_Screen_Reader_And_No_Name_Is_Used_Twice_On_A_Page()
    {
        var expected = new Dictionary<string, string[]>
        {
            ["DashboardView.xaml"] = new[] { "Refresh", "Show monitor health", "Process verdicts", "Filter process verdicts", "Open Live events", "Open Process map",
                                             "Explain in triage", "Show on process map", "More actions", "Process id", "Image path", "Sample lookup result" },
            ["EventsView.xaml"] = new[] { "Filter events", "Live events", "Show this process on the Dashboard", "Open Incident triage", "Activity over time" },
            ["InsightsView.xaml"] = new[] { "Numbers for the whole session", "Charts", "Measure" },
        };
        foreach (var file in MonitorViews)
        {
            var names = View(file).Descendants().Select(e => (string?)e.Attribute("AutomationProperties.Name"))
                                  .Where(n => n is not null && !n.StartsWith('{')).Select(n => n!).ToList();
            var twice = names.GroupBy(n => n).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
            Assert.True(twice.Count == 0, $"{file} gives two controls the same name: {string.Join(", ", twice)}");
            foreach (var name in expected[file]) Assert.Contains(name, names);
        }
        // The result line is named with what it says, not with a label alone.
        Assert.Contains(View("DashboardView.xaml").Descendants().Select(e => (string?)e.Attribute("AutomationProperties.Name")),
                        n => n == "{Binding ActionNoticeText, StringFormat='Result of the last action: {0}'}");
    }

    // ------------------------------------------------------------------------------------------ the list

    [Fact]
    public void The_Verdict_List_Is_A_Bounded_Data_Grid_That_Virtualises_Its_Rows()
    {
        var grid = View("DashboardView.xaml").Descendants(Wpf + "DataGrid").Single();
        Assert.Equal("{StaticResource Grid.Base}", (string?)grid.Attribute("Style"));
        foreach (var off in new[] { "EnableRowVirtualization", "EnableColumnVirtualization" })
            Assert.NotEqual("False", (string?)grid.Attribute(off));   // never switched off here
        Assert.Null(grid.Attribute("VirtualizingPanel.IsVirtualizing"));
        Assert.Null(grid.Attribute("ScrollViewer.CanContentScroll"));

        var controls = XDocument.Parse(Gui("Themes", "Controls.xaml"));
        var baseStyle = controls.Descendants(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Grid.Base");
        Assert.Contains(baseStyle.Elements(Wpf + "Setter"), s => (string?)s.Attribute("Property") == "EnableRowVirtualization" && (string?)s.Attribute("Value") == "True");

        // The card the list sits in has a height limit: inside the page's endless height a DataGrid would draw every row.
        var card = grid.Ancestors(Wpf + "Border").First();
        Assert.True(double.Parse((string)card.Attribute("MaxHeight")!, System.Globalization.CultureInfo.InvariantCulture) > 0);
    }

    [Fact]
    public void A_List_That_Scrolls_Inside_The_Page_Hands_The_Wheel_On_At_Its_End()
    {
        foreach (var file in new[] { "DashboardView.xaml", "InsightsView.xaml" })
        {
            var doc = View(file);
            var page = PageScroller(doc);
            var inner = doc.Descendants(Wpf + "ScrollViewer").Where(s => s != page && InPage(s)).ToList();
            Assert.NotEmpty(inner);
            Assert.All(inner, s => Assert.Equal("Inner_PreviewMouseWheel", (string?)s.Attribute("PreviewMouseWheel")));
            string code = Gui("Views", file + ".cs");
            Assert.Contains("WheelForward.Handle(sender, e, PageScroll)", code);
        }
        Assert.Equal("Inner_PreviewMouseWheel", (string?)View("DashboardView.xaml").Descendants(Wpf + "DataGrid").Single().Attribute("PreviewMouseWheel"));
        string helper = Gui("Views", "MonitorHelpers.cs");
        Assert.Contains("inner.VerticalOffset < inner.ScrollableHeight", helper);
        Assert.Contains("page.ScrollToVerticalOffset", helper);
    }

    // ------------------------------------------------------------------------------------------ commands and members

    [Fact]
    public void Every_Command_The_Three_Pages_Bind_Is_Declared_On_A_View_Model()
    {
        var sources = ViewModelSources().ToList();
        var missing = new List<string>();
        foreach (var file in MonitorViews)
            foreach (Match m in Regex.Matches(Gui("Views", file), @"(?:Command|Value)=""\{Binding\s+(?:Path=)?([\w.]+?)\s*[,}]"))
            {
                string name = m.Groups[1].Value.Split('.').Last();
                if (name.EndsWith("Command", StringComparison.Ordinal) && !sources.Any(s => Regex.IsMatch(s, @"\bICommand\s+" + name + @"\b")))
                    missing.Add($"{file} -> {name}");
            }
        // The right-click menus and the more-menu reach their commands through the placement target's Tag.
        foreach (var file in MonitorViews)
            foreach (Match m in Regex.Matches(Gui("Views", file), @"PlacementTarget\.Tag\.(\w+Command)"))
                if (!sources.Any(s => Regex.IsMatch(s, @"\bICommand\s+" + m.Groups[1].Value + @"\b")))
                    missing.Add($"{file} -> {m.Groups[1].Value}");
        Assert.True(missing.Count == 0, "commands that no view model declares:\n  " + string.Join("\n  ", missing.Distinct()));
    }

    [Fact]
    public void The_Dashboard_Still_Offers_Every_Process_Action_And_Every_Notice_It_Had()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        foreach (var command in new[]
                 {
                     "SuspendCommand", "ReleaseCommand", "EndCommand", "AllowCommand", "CopyReportCommand", "CopyPathCommand", "OpenLocationCommand",
                     "ExplainThreatCommand", "ShowThreatOnMapCommand", "LookUpHashCommand", "SubmitSampleCommand", "OpenUrlCommand", "ClearThreatSearchCommand",
                     "OpenServiceEventsCommand", "OpenSetupCommand", "RefreshCommand", "StopCommand",
                 })
            Assert.Contains(command, xaml);
        foreach (var bound in new[]
                 {
                     "ProblemText", "HasProblem", "DashboardHealth.RecoveryText", "DashboardHealth.ScanText", "DashboardHealth.RecoveryTip", "ActionNoticeText",
                     "ActionNoticeLevel", "HasActionNotice", "ReplayName", "ReplayDescription", "ReplayProgress", "ServiceWatch.Headline", "ServiceWatch.Detail",
                     "ShowStartPrompt", "ShowIdleDetail", "Samples.Progress", "Samples.SelectedResult", "Samples.Hint",
                 })
            Assert.Contains(bound, xaml);
        Assert.Contains("MoreButton_Click", xaml);
        Assert.Contains("Threats_SelectionChanged", xaml);

        // The reference's process response page puts the two file reputation actions in plain view: here they sit in the detail, beside the menu items.
        Assert.Contains("FILE REPUTATION", xaml);
        Assert.Contains("Content=\"Look up hash\"", xaml);
        Assert.Contains("Content=\"Submit sample...\"", xaml);
        Assert.Contains("DataContext.LookUpHashCommand", xaml);
        Assert.Contains("DataContext.SubmitSampleCommand", xaml);
    }

    [Fact]
    public void The_Verdict_List_Fits_At_The_Smallest_Window_Without_A_Sideways_Scroll()
    {
        // 980 DIP is the window's MinWidth. There the rail is the 68 DIP icon column, the page has its 30 DIP insets, the detail is the
        // 280 DIP compact inspector and 18 DIP separate it from the list. The columns that have a fixed width, and the least the
        // program column may take, must fit in what is left.
        var palette = XDocument.Parse(Gui("Themes", "Palette.xaml"));
        double Number(string key) => double.Parse(palette.Root!.Elements().Single(e => (string?)e.Attribute(X + "Key") == key).Value, System.Globalization.CultureInfo.InvariantCulture);
        double minWidth = double.Parse((string)XDocument.Parse(Gui("MainWindow.xaml")).Root!.Attribute("MinWidth")!, System.Globalization.CultureInfo.InvariantCulture);
        double list = minWidth - Number("Layout.RailCompact") - 2 * 30 - Number("Layout.SectionGap") - Number("Layout.InspectorCompact");

        var columns = View("DashboardView.xaml").Descendants(Wpf + "DataGridTemplateColumn").ToList();
        double used = 0;
        foreach (var c in columns)
        {
            string width = (string?)c.Attribute("Width") ?? "";
            used += width == "*" ? double.Parse((string)c.Attribute("MinWidth")!, System.Globalization.CultureInfo.InvariantCulture)
                                 : double.Parse(width, System.Globalization.CultureInfo.InvariantCulture);
        }
        // Below the width the columns need beside the detail, the detail goes under the list (DashboardSplit), and the list has the whole row.
        Assert.True(used <= DashboardSplit.TableNeeds, $"the list columns need {used} DIP, more than the {DashboardSplit.TableNeeds} DIP the split allows");
        double row = list + Number("Layout.SectionGap") + Number("Layout.InspectorCompact");
        bool stacked = DashboardSplit.ShouldStack(row, Number("Layout.InspectorCompact"), Number("Layout.SectionGap"));
        double room = stacked ? row : list;
        Assert.True(used <= room, $"the list columns need {used} DIP and the list is {room} DIP wide at {minWidth} DIP");
    }

    [Fact]
    public void The_Monitor_Health_List_Shows_Only_What_The_View_Model_Already_Says()
    {
        // The reference's "Monitor health" page lists eight event sources with their last event and a Windows error code. This view
        // model keeps none of that (one problem text, the list of started monitors, the service state, the antivirus queue and the
        // recovery records), so the list shows those and nothing else: every member it binds has to exist.
        var sources = ViewModelSources().ToList();
        string xaml = Gui("Views", "DashboardView.xaml");
        string card = xaml[xaml.IndexOf("Text=\"Monitor health\"", StringComparison.Ordinal)..];
        card = card[..card.IndexOf("Text=\"Select a process in the list", StringComparison.Ordinal)];
        foreach (var member in new[] { "RailStatus", "ModeText", "MonitorOnlyTooltip", "Monitors", "Short", "StatusBarText", "StatusLevel", "StatusTooltip", "IsLive", "IsRunning", "NeedsReview", "IsReplay", "Kind" })
            Assert.True(Declared(sources, member), member + " is not declared on a view model");
        foreach (var bound in new[] { "RailStatus", "ModeText", "Monitors", "ServiceWatch.Short", "Scout.StatusBarText" })
            Assert.Contains("Binding " + bound, xaml);

        // No figure of its own: the card holds no number, no time and no count written into the XAML.
        Assert.DoesNotMatch(@"Text=""\d", card);
    }

    [Fact]
    public void The_Dashboard_Clears_The_Selection_And_Brings_The_Health_List_Into_View_From_The_Notice()
    {
        string code = Gui("Views", "DashboardView.xaml.cs");
        string handler = code[code.IndexOf("private void ShowHealth_Click", StringComparison.Ordinal)..];
        handler = handler[..handler.IndexOf('}', StringComparison.Ordinal)];
        Assert.Contains("vm.SelectedThreat = null", handler);
        Assert.Contains("ShowSplitRow()", handler);
        Assert.Contains("SplitRow.BringIntoView()", code);
        Assert.Contains("Click=\"ShowHealth_Click\"", Gui("Views", "DashboardView.xaml"));
    }

    // ------------------------------------------------------------------------------------------ Live events

    [Fact]
    public void Live_Events_Keeps_Pause_Export_Clear_The_Filters_And_The_Jump_To_The_Process()
    {
        string xaml = Gui("Views", "EventsView.xaml");
        foreach (var command in new[] { "TogglePauseCommand", "ExportEventsCommand", "ClearEventsCommand", "SetEventFilterCommand", "ResetEventFilterCommand", "ShowProcessCommand", "CopyEventCommand" })
            Assert.Contains(command, xaml);
        foreach (var tag in new[] { "ALL", "QUARANTINE", "WARN", "ACTION", "INFO", "ERROR" })
            Assert.Contains($"Tag=\"{tag}\"", xaml);
        foreach (var bound in new[] { "PauseLabel", "EventSearch", "CountAll", "CountQuarantine", "CountWarn", "CountAction", "CountInfo", "CountError", "Events", "HasNoMatchingEvents", "EmptyListNote", "TimelineBuckets", "TotalEvents", "IsPaused" })
            Assert.Contains("Binding " + bound, xaml);
    }

    [Fact]
    public void The_Event_List_Columns_Line_Up_With_Their_Labels()
    {
        var doc = View("EventsView.xaml");
        string Widths(XElement grid) => string.Join(",", grid.Elements(Wpf + "Grid.ColumnDefinitions").Elements(Wpf + "ColumnDefinition").Select(c => (string?)c.Attribute("Width")));
        var header = doc.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute("Style") == "{StaticResource EventsHeader}").Element(Wpf + "Grid")!;
        var row = doc.Descendants(Wpf + "ItemsControl.ItemTemplate").Single().Descendants(Wpf + "Grid").First(g => g.Elements(Wpf + "Grid.ColumnDefinitions").Any() && g.Elements(Wpf + "Grid.ColumnDefinitions").Elements().Count() == 5);
        Assert.Equal(Widths(header), Widths(row));
        // The list's scroll bar takes 10 DIP the label row does not have; the label row gives it up while the bar shows.
        string xaml = Gui("Views", "EventsView.xaml");
        Assert.Contains("ComputedVerticalScrollBarVisibility, ElementName=EventScroll", xaml);
        Assert.Contains("Value=\"20,11,30,11\"", xaml);
    }

    // ------------------------------------------------------------------------------------------ Insights

    [Fact]
    public void Insights_Keeps_Earlier_Sessions_The_Process_Measures_And_Every_Chart()
    {
        string xaml = Gui("Views", "InsightsView.xaml");
        Assert.Contains("<v:SourceBar DataContext=\"{Binding Hub}\"", xaml);
        Assert.Contains("{x:Static vm:InsightsViewModel.Choices}", xaml);
        Assert.Contains("{x:Static vm:InsightsViewModel.Measures}", xaml);
        foreach (var chart in new[] { "StackedTimeline", "HeatmapChart", "LifetimeChart", "BarList", "DonutChart" })
            Assert.Contains("<v:" + chart, xaml);
        foreach (var bound in new[] { "Timeline", "Heatmap", "Lifetimes", "TopProcesses", "FileMix", "Extensions", "Destinations", "Domains", "Cards", "Blurb", "Hub.OpenFileCommand" })
            Assert.Contains("Binding " + bound, xaml);
        foreach (var command in new[] { "SetChartCommand", "SetMeasureCommand" })
            Assert.Contains(command, xaml);
        foreach (var chart in new[] { "Timeline", "Heatmap", "Lifetimes", "Processes", "Files", "Network" })
            Assert.Contains($"Binding Chart}}\" Value=\"{chart}\"", xaml);
    }

    [Fact]
    public void The_Chart_Ink_Is_Read_From_The_Theme_And_The_Lane_Colours_Are_Palette_Colours()
    {
        string charts = Gui("Views", "InsightCharts.cs");
        // No second copy of the old palette in the drawing code.
        foreach (var old in new[] { "0xE8, 0xEC, 0xF5", "0x99, 0xA2, 0xB8", "0x5C, 0x64, 0x79", "0x7C, 0x6C, 0xFF", "0x14, 0x19, 0x27", "0x23, 0x29, 0x38", "0x0B, 0x0E, 0x18" })
            Assert.DoesNotContain(old, charts);
        Assert.DoesNotContain("protected static readonly Brush PaperB", charts);
        foreach (var key in new[] { "Brush.Paper", "Brush.Mist", "Brush.Faint", "Brush.PanelHover", "Brush.Accent", "Brush.InkRaised", "Brush.Line", "Brush.ControlLine" })
            Assert.Contains($"ChartInk.Get(this, \"{key}\"", charts);

        var palette = XDocument.Parse(Gui("Themes", "Palette.xaml")).Root!.Elements(Wpf + "Color")
            .ToDictionary(c => (string)c.Attribute(X + "Key")!, c => c.Value.Trim().TrimStart('#').ToUpperInvariant());
        string Rgb(string name) => $"Color.FromRgb(0x{palette[name][..2]}, 0x{palette[name][2..4]}, 0x{palette[name][4..]})";
        // Each lane is a level, and each level a palette colour.
        var lanes = new Dictionary<string, (string Level, string Colour)>
        {
            ["Processes"] = ("info", "Info"), ["FileChanges"] = ("accent", "Accent"), ["FileOpens"] = ("opens", "ScrollThumbHover"),
            ["Network"] = ("watch", "Watch"),
        };
        foreach (var (lane, (level, colour)) in lanes)
        {
            Assert.Contains($"Lane.{lane} => Of(\"{level}\")", charts);
            if (level != "info") Assert.Contains($"\"{level}\" => {Rgb(colour)}", charts);
        }
        Assert.Contains("_ => Of(\"safe\")", charts);
        Assert.Contains($"_ => {Rgb("Info")}", charts);   // the default level, and so the Processes lane
        Assert.Contains($"\"safe\" => {Rgb("Safe")}", charts);
    }

    [Fact]
    public void The_Activity_Legend_Takes_Its_Swatches_From_The_Levels_The_Lanes_Use()
    {
        string charts = Gui("Views", "InsightCharts.cs");
        var laneLevels = Regex.Matches(charts, @"Lane\.\w+ => Of\(""(\w+)""\)").Select(m => m.Groups[1].Value)
                              .Concat(Regex.Matches(charts, @"_ => Of\(""(\w+)""\)").Select(m => m.Groups[1].Value)).ToHashSet();
        var legend = Regex.Matches(Gui("Views", "InsightsView.xaml"), @"Legend\.Swatch\}"" Background=""\{Binding Source=(\w+), Converter=\{StaticResource LevelBrush\}\}""")
                          .Select(m => m.Groups[1].Value).ToHashSet();
        Assert.Equal(5, legend.Count);
        Assert.Equal(laneLevels.OrderBy(l => l), legend.OrderBy(l => l));
    }
}
