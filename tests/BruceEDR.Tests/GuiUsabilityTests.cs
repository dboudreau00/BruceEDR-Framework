using System.Xml.Linq;
using BruceEDR.Activity;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The desktop app as a working screen: a sidebar that scrolls, a detail panel that keeps the reasons in view, and
/// an action that leaves a result behind. The GUI is not referenced from the test project (see GuiResourceTests), so
/// the screens are read as text and the logic that decides what they say lives in the core library and is tested
/// directly. A picture of each change, taken with the offscreen harness, is in the hand-back.
/// </summary>
public class GuiUsabilityTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";

    private static string After(string text, string marker, string from = "")
    {
        int start = from.Length == 0 ? 0 : text.IndexOf(from, StringComparison.Ordinal);
        Assert.True(start >= 0, "missing " + from);
        int i = text.IndexOf(marker, start, StringComparison.Ordinal);
        Assert.True(i >= 0, "missing " + marker);
        return text[i..];
    }

    // ------------------------------------------------------------ W1: the sidebar scrolls

    [Fact]
    public void The_Sidebars_Tabs_Sit_Inside_A_Scroll_Viewer()
    {
        var doc = XDocument.Parse(Gui("Themes", "Controls.xaml"));
        var rail = doc.Descendants(Wpf + "Style").First(s => (string?)s.Attribute("{http://schemas.microsoft.com/winfx/2006/xaml}Key") == "Nav.Rail");
        // The items host is the RailPanel (it stacks the TabItems in the rail's order, not the order of the tabs).
        var host = rail.Descendants().Single(p => (string?)p.Attribute("IsItemsHost") == "True");
        Assert.Equal("RailPanel", host.Name.LocalName);

        // Sixteen tabs and five headings are 700 px tall: a laptop window cuts the last ones off, Settings first.
        Assert.Equal("ScrollViewer", host.Parent!.Name.LocalName);
        Assert.Equal("Auto", (string?)host.Parent.Attribute("VerticalScrollBarVisibility"));
    }

    [Fact]
    public void On_A_Short_Rail_The_Status_Box_Gives_Its_Room_To_The_Tabs_And_The_List_Ends_At_A_Line()
    {
        // Issue 105: at 150 % on a 1600 x 900 screen the last tab that fit ("Detection lab") was cut in half right at the status
        // box and read as hidden behind it. The rail is about 510 to 545 px tall there and about 570 px in a 1000 x 634 window;
        // the default 1240 x 780 window (about 715) and a maximised 1366 x 768 laptop window (about 670) keep the full box.
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        var doc = XDocument.Parse(Gui("Themes", "Controls.xaml"));
        var styles = doc.Root!.Elements().ToList();
        var rail = styles.First(s => (string?)s.Attribute(x + "Key") == "Nav.Rail");
        var dock = rail.Descendants(Wpf + "DockPanel").First();

        var bottom = dock.Elements(Wpf + "Border").Single(b => (string?)b.Attribute("DockPanel.Dock") == "Bottom");
        Assert.Equal("0,1,0,0", (string?)bottom.Attribute("BorderThickness"));          // a line between the list and the box
        Assert.Equal("Grid", dock.Elements().Last().Name.LocalName);                     // the list takes what is left, and scrolls (a grid: the viewer and its edge fades)
        Assert.Equal("ScrollViewer", dock.Elements().Last().Elements().First().Name.LocalName);
        var texts = bottom.Descendants(Wpf + "TextBlock").ToList();
        // The card is the machine, its state and (on a tall rail) the detail line; the version is the card's tooltip, not a line.
        Assert.Equal("{StaticResource Nav.ShortHidden}", (string?)texts.Single(t => (string?)t.Attribute("Text") == "{Binding RailDetail}").Attribute("Style"));
        Assert.DoesNotContain(texts, t => (string?)t.Attribute("Text") == "{Binding AppVersion}");
        Assert.Null(texts.Single(t => (string?)t.Attribute("Text") == "{Binding RailStatus}").Attribute("Style"));   // the status itself stays
        Assert.Contains(bottom.Descendants(Wpf + "Setter"),                                                             // and the version is a hover away
            s => (string?)s.Attribute("Property") == "ToolTip" && (string?)s.Attribute("Value") == "{Binding AppVersion}");
        // Only the items scroll: the brand, the search box and the card are docked outside the scroll viewer and stay where they are,
        // and the viewer keeps the selected item in view when it is resized (a banner appears, the window gets shorter).
        Assert.Equal("{StaticResource Nav.Find}", (string?)dock.Elements(Wpf + "Button").Single().Attribute("Style"));
        Assert.Equal("True", (string?)dock.Elements(Wpf + "Grid").Last().Elements(Wpf + "ScrollViewer").Single().Attributes().Single(a => a.Name.LocalName == "Nav.KeepSelectedInView").Value);

        var hidden = styles.Single(s => (string?)s.Attribute(x + "Key") == "Nav.ShortHidden");
        var trigger = hidden.Descendants(Wpf + "DataTrigger").Single();
        Assert.Equal("{Binding ActualHeight, RelativeSource={RelativeSource AncestorType=DockPanel}, Converter={StaticResource Nav.Short}, ConverterParameter=620}",
            (string?)trigger.Attribute("Binding"));
        Assert.Equal("Collapsed", (string?)trigger.Element(Wpf + "Setter")!.Attribute("Value"));
        // The converter is declared in this dictionary, before anything uses it, so the template never looks for it elsewhere.
        int converter = styles.FindIndex(e => e.Name.LocalName == "LessThanConverter" && (string?)e.Attribute(x + "Key") == "Nav.Short");
        Assert.True(converter >= 0 && converter < styles.IndexOf(hidden) && converter < styles.IndexOf(rail));
    }

    [Fact]
    public void The_Selected_Tab_Scrolls_Itself_Into_View()
    {
        // Ctrl+, and the jumps from other screens select a tab the scroll area may have moved off screen.
        string nav = Gui("Views", "Nav.cs");
        Assert.Contains("Selector.SelectedEvent", nav);
        Assert.Contains("BringIntoView()", nav);
        // And again after the layout that follows, and whenever the list is resized (the rail gets shorter under a lockdown banner).
        Assert.Contains("DispatcherPriority.Loaded", nav);
        Assert.Contains("viewer.SizeChanged += OnRailMeasured;", nav);
    }

    // ------------------------------------------------------------ W2: the reasons stay in view

    [Fact]
    public void The_Detail_Shows_Why_It_Flagged_Before_The_Command_Line_And_Keeps_The_Process_Controls_And_Allow_Pinned()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        string detail = After(xaml, "<!-- Details / actions");

        int why = detail.IndexOf("WHY IT FLAGGED", StringComparison.Ordinal);
        int cmd = detail.IndexOf("COMMAND LINE", StringComparison.Ordinal);
        int techniques = detail.IndexOf("MITRE ATT", StringComparison.Ordinal);
        Assert.True(why > 0 && cmd > why && techniques > cmd, "the reasons come first, then the facts, then the techniques");

        // The pinned bottom bar holds Suspend, Release and End, and Allow in words beside them (3.11: a false positive is answered
        // where people look, not only behind "more"); everything else scrolls or is one click away in the menu.
        string pinned = After(detail, "<Border DockPanel.Dock=\"Bottom\"");
        pinned = pinned[..pinned.IndexOf("<ScrollViewer", StringComparison.Ordinal)];
        Assert.Contains("SuspendCommand", pinned);
        Assert.Contains("ReleaseCommand", pinned);
        Assert.Contains("EndCommand", pinned);
        Assert.Contains("AllowCommand", pinned);
        Assert.DoesNotContain("CopyReportCommand", pinned);
        Assert.DoesNotContain("OpenLocationCommand", pinned);

        // Nothing was lost: Allow, the report and the folder are in the menu behind the "more" button.
        Assert.Contains("PlacementTarget.Tag.AllowCommand", detail);
        Assert.Contains("PlacementTarget.Tag.CopyReportCommand", detail);
        Assert.Contains("PlacementTarget.Tag.OpenLocationCommand", detail);
        Assert.Contains("MoreButton_Click", detail);
        Assert.Contains("MoreButton_Click", Gui("Views", "DashboardView.xaml.cs"));
    }

    [Fact]
    public void On_A_Short_Window_The_Dashboard_Scrolls_As_A_Page_And_Its_List_And_Detail_Stay_Bounded()
    {
        // Before the 3.10 theme the four stat cards went below 700 px of height and the posture card and the chart below 640, so the
        // list and the detail kept their room. The page now scrolls as one (Page.Scroll) and drops nothing on a short window. What
        // stays bounded is what has to: the verdict list (a DataGrid that is not given the page's endless height would draw every
        // row, which is the virtualisation lost) and the detail (whose own scroller keeps the buttons pinned in view).
        string xaml = Gui("Views", "DashboardView.xaml");
        Assert.DoesNotContain("ConverterParameter=700", xaml);
        Assert.DoesNotContain("ConverterParameter=640", xaml);

        var doc = XDocument.Parse(xaml);
        var page = doc.Descendants(Wpf + "ScrollViewer").Single(s => (string?)s.Attribute("{http://schemas.microsoft.com/winfx/2006/xaml}Name") == "PageScroll");
        Assert.Equal("{StaticResource Page.Scroll}", (string?)page.Attribute("Style"));

        var grid = doc.Descendants(Wpf + "DataGrid").Single();
        var card = grid.Ancestors(Wpf + "Border").First();
        Assert.NotNull(card.Attribute("MaxHeight"));
        Assert.NotNull(card.Attribute("MinHeight"));
        var inspector = doc.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute("Style") == "{StaticResource Inspector.Panel}");
        Assert.NotNull(inspector.Attribute("MaxHeight"));
        Assert.Equal("Auto", (string?)inspector.Descendants(Wpf + "ScrollViewer").First(s => s.Descendants(Wpf + "StackPanel").Any()).Attribute("VerticalScrollBarVisibility"));
    }

    [Fact]
    public void A_Pid_A_Path_And_A_Command_Line_Can_Be_Selected_And_Copied()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        var doc = XDocument.Parse(xaml);
        var style = doc.Descendants(Wpf + "Style").Single(s => (string?)s.Attribute("{http://schemas.microsoft.com/winfx/2006/xaml}Key") == "SelectableText");
        Assert.Equal("TextBox", (string?)style.Attribute("TargetType"));
        Assert.Contains(style.Elements(Wpf + "Setter"), s => (string?)s.Attribute("Property") == "IsReadOnly" && (string?)s.Attribute("Value") == "True");

        var boxes = doc.Descendants(Wpf + "TextBox").Where(t => ((string?)t.Attribute("Style") ?? "").Contains("SelectableText")).Select(t => (string?)t.Attribute("Text") ?? "").ToList();
        foreach (var bound in new[] { "Pid", "Parent", "Started", "ImagePath", "CommandLine" })
            Assert.Contains(boxes, b => b.Contains("Binding " + bound + ",") && b.Contains("Mode=OneWay"));
    }

    [Fact]
    public void The_Pid_Is_Drawn_In_Mist_Not_Faint()
    {
        // Faint (#5C6479) on the panel is 3.1:1, under the 4.5:1 small text needs; Mist (#99A2B8) is 7.2:1.
        string xaml = Gui("Views", "DashboardView.xaml");
        string row = After(xaml, "<Run Text=\"{Binding Pid, Mode=OneWay}\"");
        row = row[..row.IndexOf("/>", StringComparison.Ordinal)];
        Assert.Contains("Brush.Mist", row);
        Assert.DoesNotContain("Brush.Faint", row);
        Assert.Contains("It names a process only while it runs", xaml);
    }

    [Fact]
    public void The_Dashboard_Row_Carries_Where_The_Process_Came_From_And_When()
    {
        string rows = Gui("ViewModels", "Rows.cs");
        Assert.Contains("Parent = s.Ancestry.Count > 0 ? s.Ancestry[0]", rows);
        Assert.Contains("Started = s.StartSeen ? StartedText(s.StartedUtc) : \"before monitoring\"", rows);
        // The flagged process shows its own pid in the lineage, like each ancestor does.
        Assert.Contains("Append($\"{s.ProcessName} ({s.Pid})\")", rows);
    }

    // ------------------------------------------------------------ D1: an action leaves a result behind

    [Theory]
    [InlineData(true, "pid 4400 suspended", NoticeLevel.Done)]
    [InlineData(true, "pid 4400 resumed", NoticeLevel.Done)]
    [InlineData(true, "pid 4400 was not suspended; nothing to resume", NoticeLevel.Done)]
    [InlineData(true, "pid 4400 resumed; WARNING: the outbound firewall block could not be removed, so this binary still has no network access", NoticeLevel.Warning)]
    [InlineData(true, "pid 4400 terminated; 2 child process(es) could not be ended and are still running", NoticeLevel.Warning)]
    [InlineData(false, "pid 4400 is now 'chrome.exe', not 'x.exe' (pid reused); refusing to act on it", NoticeLevel.Failed)]
    [InlineData(false, "Could not end pid 4400: Windows denied access (a protected or system process).", NoticeLevel.Failed)]
    public void A_Partial_Failure_Is_A_Warning_Not_A_Success(bool ok, string message, NoticeLevel expected)
        => Assert.Equal(expected, ActionNotice.Classify(ok, message));

    [Fact]
    public void The_Words_The_Notice_Looks_For_Are_The_Words_The_Host_Writes()
    {
        // The notice reads the host's sentence, so the sentence it reads has to stay in the host.
        string host = File.ReadAllText(TeachingFixtures.RepoFile("Core", "BruceHost.cs"));
        string response = File.ReadAllText(TeachingFixtures.RepoFile("Response", "ResponseManager.cs"));
        Assert.Contains("; WARNING: the outbound firewall block could not be", host);
        Assert.Contains("could not be ended and are still running", response);
    }

    [Fact]
    public void The_Line_Says_When_Which_Process_And_What_Happened()
    {
        var at = new DateTime(2026, 12, 7, 11, 42, 7);
        Assert.Equal("11:42:07  chrome.exe: pid 4400 suspended", ActionNotice.Line(at, "chrome.exe", "pid 4400 suspended"));
        Assert.Equal("11:42:07  pid 4400 suspended", ActionNotice.Line(at, "", "pid 4400 suspended"));
    }

    [Theory]
    [InlineData("Flagged", false, true, true)]
    [InlineData("Would contain", false, true, true)]
    [InlineData("Not contained", true, true, true)]    // a firewall block without a suspend still has to be liftable
    [InlineData("Contained", true, true, true)]
    [InlineData("Suspended", true, false, true)]
    [InlineData("Terminated", true, false, false)]     // the block on its path may outlive it
    [InlineData("Ended", true, false, false)]
    public void Release_Is_Offered_Wherever_BruceEDR_May_Hold_Something_And_Nothing_Suspends_Or_Ends_An_Ended_One(string state, bool release, bool suspend, bool end)
    {
        Assert.Equal(release, ActionNotice.CanRelease(state));
        Assert.Equal(suspend, ActionNotice.CanSuspend(state));
        Assert.Equal(end, ActionNotice.CanEnd(state));
    }

    [Fact]
    public void The_Buttons_Follow_The_Rows_State_And_The_Primary_One_Follows_It_Too()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("SelectedThreat!.CanRelease", vm);
        Assert.Contains("SelectedThreat!.CanSuspend", vm);
        Assert.Contains("SelectedThreat!.CanEnd", vm);

        string xaml = Gui("Views", "DashboardView.xaml");
        string pinned = After(xaml, "<Border DockPanel.Dock=\"Bottom\"");
        Assert.Contains("Style=\"{StaticResource Btn.Suspend}\"", pinned);
        Assert.Contains("Style=\"{StaticResource Btn.Release}\"", pinned);
        // Release turns primary only for a suspended process; before, it was the filled button on every row.
        string release = After(xaml, "<Style x:Key=\"Btn.Release\"");
        release = release[..release.IndexOf("</Style>", StringComparison.Ordinal)];
        Assert.Contains("Binding IsSuspended", release);
        Assert.Contains("Brush.Accent", release);
    }

    [Fact]
    public void The_Result_Stays_Beside_The_Buttons_And_Is_Not_A_Toast_Over_Them()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        string act = After(vm, "private void Act(Func<int, long, ActionResult> action)");
        act = act[..act.IndexOf("private void CopyReport", StringComparison.Ordinal)];
        Assert.Contains("ShowActionNotice(name, r.Ok, r.Message)", act);
        Assert.DoesNotContain("LastMessage = r.Ok", act);

        // Cleared with the run, not on a timer.
        Assert.DoesNotContain("_toastTimer", After(vm, "private void ShowActionNotice", "private void ShowActionNotice")[..400]);
        string reset = After(vm, "private void ResetLiveViews()");
        Assert.Contains("ActionNoticeText = \"\"", reset[..reset.IndexOf("catch", StringComparison.Ordinal)]);

        string xaml = Gui("Views", "DashboardView.xaml");
        string footer = After(xaml, "<Border DockPanel.Dock=\"Bottom\"");
        Assert.Contains("ActionNoticeLine", footer[..footer.IndexOf("SuspendCommand", StringComparison.Ordinal)]);
        // It is shown with no row selected too, so Allow (which removes the row) does not erase its own answer.
        string empty = After(xaml, "Select a process");
        Assert.Contains("ActionNoticeLine", empty[..400]);
    }

    [Fact]
    public void A_Warning_Is_Amber_And_A_Failure_Red_In_The_Notice()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        string template = After(xaml, "<DataTemplate x:Key=\"ActionNoticeLine\"");
        template = template[..template.IndexOf("</DataTemplate>", StringComparison.Ordinal)];
        Assert.Contains("Value=\"warning\"", template);
        Assert.Contains("Brush.WatchDim", template);
        Assert.Contains("Value=\"failed\"", template);
        Assert.Contains("Brush.ThreatDim", template);
    }

    [Fact]
    public void A_Process_That_Was_Ended_Is_Grey_Not_Green()
    {
        // The row's colour is decided in ViewModels/Status/VerdictDisplay.cs, which WouldContainHonestyTests runs.
        Assert.Contains("Severity = VerdictDisplay.Severity(s, containAt, trustDiscount);", Gui("ViewModels", "Rows.cs"));
        Assert.Contains("=> s.Terminated || s.Exited ? \"ended\"", Gui("ViewModels", "Status", "VerdictDisplay.cs"));
        string xaml = Gui("Views", "DashboardView.xaml");
        foreach (var style in new[] { "SeverityFg", "SeverityFill", "ScoreMeter" })
        {
            string body = After(xaml, $"<Style x:Key=\"{style}\"");
            body = body[..body.IndexOf("</Style>", StringComparison.Ordinal)];
            Assert.Contains("Value=\"ended\"", body);
        }
        // The state tag of a row is the shared Tag styles in a template (a local tag look would not follow them): grey when it ended.
        string chip = After(xaml, "<DataTemplate x:Key=\"VerdictChip\"");
        chip = chip[..chip.IndexOf("</DataTemplate>", StringComparison.Ordinal)];
        Assert.Contains("Value=\"ended\"", chip);
        Assert.Contains("Tag.Neutral", chip);
        Assert.Contains("\"ended\" =>", Gui("Views", "Charts.cs"));
    }

    // ------------------------------------------------------------ issue 105: the map's note never covers the map

    [Theory]
    [InlineData("FileMapView.xaml")]
    [InlineData("ProcessMapView.xaml")]
    public void The_Maps_Note_Sits_In_A_Row_Above_The_Map_Not_Over_It(string view)
    {
        // In a 1000 x 634 window the File map's centre node was drawn under the orange note ("No melted, deleted or renamed files
        // here"): the note lay over the map in the same cell. Above it, the map fits itself to the space that is left.
        XNamespace v = "clr-namespace:BruceEDR.Gui.Views";
        var doc = XDocument.Parse(Gui("Views", view));
        var map = doc.Descendants(v + "MapCanvas").Single();
        var note = doc.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute("Visibility") == "{Binding HasNote, Converter={StaticResource BoolToVis}}");
        var grid = map.Parent!;
        Assert.Same(grid, note.Parent);
        var rows = grid.Element(Wpf + "Grid.RowDefinitions")!.Elements(Wpf + "RowDefinition").Select(r => (string?)r.Attribute("Height") ?? "*").ToList();
        int Row(XElement e) => int.Parse((string?)e.Attribute("Grid.Row") ?? "0");
        Assert.True(Row(note) < Row(map), "the note's row is above the map's");
        Assert.Equal("Auto", rows[Row(note)]);                       // it takes no room when there is no note
        Assert.Equal("*", rows[Row(map)]);
        Assert.Null(map.Attribute("Grid.RowSpan"));
    }

    // ------------------------------------------------------------ issue 105: Ctrl+K takes fast typing

    [Fact]
    public void The_Page_Finder_Has_The_Box_Focused_From_The_First_Key_And_Enter_Opens_What_The_Box_Says()
    {
        // Once, with very fast typing, letters and the Enter were lost. Keys typed right after Ctrl+K reach the finder as soon as it
        // is active, which can be before Loaded, where the box used to get the focus.
        var window = XDocument.Parse(Gui("Views", "PageFinder.xaml")).Root!;
        Assert.Equal("OnText", (string?)window.Attribute("PreviewTextInput"));
        Assert.Equal("OnKey", (string?)window.Attribute("PreviewKeyDown"));
        Assert.Equal("Query", (string?)window.Descendants(Wpf + "TextBox").Single().Attribute(X + "Name"));

        string code = Gui("Views", "PageFinder.xaml.cs");
        // The finder is a card in the window's dialog layer now: it is shown with the box focused at once (DialogHost.ShowAsync), so keys typed
        // straight after Ctrl+K cannot go to a window that is not there yet.
        Assert.Contains("InitialFocus => Query", code);
        Assert.Contains("target.Focus();", Gui("Views", "DialogHost.cs"));

        // Text that lands anywhere else in the window goes into the box, after what is already there.
        string text = After(code, "private void OnText(");
        text = text[..text.IndexOf("\n    }", StringComparison.Ordinal)];
        Assert.Contains("if (Query.IsKeyboardFocusWithin", text);
        Assert.Contains("Query.AppendText(e.Text);", text);
        Assert.Contains("e.Handled = true;", text);

        // Enter opens the line the box text selects at the moment it is acted on (FinderChoice.Pick, tested below), after the input
        // already queued, then puts the list on that line, filtering again first when the list has not caught up.
        string enter = After(code, "private void OpenWhatTheBoxSays()");
        enter = enter[..enter.IndexOf("\n    }", StringComparison.Ordinal)];
        Assert.Contains("DispatcherPriority.Background", enter);
        Assert.Contains("FinderChoice.Pick(titles, Query.Text, highlighted, _chosenByHand)", enter);
        Assert.Contains("RefreshResults();", enter);
        Assert.True(enter.IndexOf("RefreshResults()", StringComparison.Ordinal) < enter.IndexOf("Done(true)", StringComparison.Ordinal));
        Assert.Contains("FinderChoice.Filter(titles, query)", code);   // one rule for the list and for Enter
    }

    // ------------------------------------------------------------ issue 105: what a screen reader can find

    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static IEnumerable<(string File, XDocument Doc)> Screens()
    {
        string views = Path.GetDirectoryName(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "DashboardView.xaml"))!;
        foreach (var path in Directory.GetFiles(views, "*.xaml").OrderBy(p => p, StringComparer.Ordinal))
            yield return (Path.GetFileName(path), XDocument.Parse(File.ReadAllText(path)));
        yield return ("MainWindow.xaml", XDocument.Parse(Gui("MainWindow.xaml")));
    }

    private static bool HasName(XElement e)
        => e.Attribute("AutomationProperties.Name") is not null || e.Element(Wpf + "AutomationProperties.Name") is not null;

    [Fact]
    public void Every_Page_Has_A_Heading_A_Screen_Reader_Can_Jump_To()
    {
        // The shared page title is a level 1 heading named after the page.
        var palette = XDocument.Parse(Gui("Themes", "Palette.xaml"));
        var heading = palette.Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Page.Heading");
        string? Setter(string property) => (string?)heading.Elements(Wpf + "Setter").SingleOrDefault(s => (string?)s.Attribute("Property") == property)?.Attribute("Value");
        Assert.Equal("Level1", Setter("AutomationProperties.HeadingLevel"));
        Assert.Equal("{Binding Content, RelativeSource={RelativeSource Self}}", Setter("AutomationProperties.Name"));

        // Every page of the rail carries it once: as the title label itself (Page.Heading), or as the page header of
        // the new page frame (Page.Header), whose template holds that same label.
        foreach (var view in new[] { "TriageView", "ProcessMapView", "FileMapView", "DashboardView", "EventsView", "InsightsView", "SurfaceView", "MapView",
                                     "LabView", "ExercisesView", "WatchlistView", "ScoutView", "CoverageView", "IntegrationsView", "SettingsView", "LearnView" })
            Assert.Single(System.Text.RegularExpressions.Regex.Matches(Gui("Views", view + ".xaml"), @"Style=""\{StaticResource Page\.(?:Heading|Header)\}"""));
        var frameHeader = XDocument.Parse(Gui("Themes", "Frame.xaml")).Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Page.Header");
        Assert.Equal("{StaticResource Page.Heading}", (string?)frameHeader.Descendants(Wpf + "Label").Single().Attribute("Style"));

        // The Dashboard's title is "Dashboard" like every other page's. What the window says about the PC (its headline, "All clear",
        // "Watching activity", "Not monitoring...") is the sentence under that title, and its two cards are level 2 headings.
        var dash = XDocument.Parse(Gui("Views", "DashboardView.xaml"));
        var dashHeader = dash.Descendants(Wpf + "HeaderedContentControl").Single(h => (string?)h.Attribute("Style") == "{StaticResource Page.Header}");
        Assert.Equal("Dashboard", (string?)dashHeader.Attribute("Header"));
        Assert.Equal("{Binding StatusText}", (string?)dashHeader.Attribute("Tag"));
        foreach (var card in new[] { "Activity", "Process verdicts" })
            Assert.Equal("Level2", (string?)dash.Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute("Text") == card).Attribute("AutomationProperties.HeadingLevel"));

        // The set-up stage has two pages (set-up, and the trusted publishers behind a button); each has the shared page header, a level 1
        // heading, and only one of them is ever shown, so a screen reader finds one title.
        var setup = XDocument.Parse(Gui("Views", "SetupView.xaml"));
        var setupTitles = setup.Descendants(Wpf + "HeaderedContentControl")
            .Where(h => (string?)h.Attribute("Style") == "{StaticResource Page.Header}").Select(h => (string?)h.Attribute("Header")).ToList();
        Assert.Equal(new[] { "Set up BruceEDR", "Trusted publishers" }, setupTitles);
        Assert.Equal("Level2", (string?)setup.Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute("Text") == "Start with observation").Attribute("AutomationProperties.HeadingLevel"));

        // Settings is the longest page: each of its panels is a level 2 heading (Section.Panel draws its title with Section.Title, a
        // level 2 heading), one or two panels under each row of the secondary menu.
        var settings = XDocument.Parse(Gui("Views", "SettingsView.xaml"));
        var panels = settings.Descendants(Wpf + "HeaderedContentControl")
            .Where(h => (string?)h.Attribute("Style") == "{StaticResource Section.Panel}").Select(h => (string?)h.Attribute("Header")).ToList();
        foreach (var panel in new[] { "Automatic response", "Recovery", "Scoring thresholds", "Containment and scanning", "Trusted publishers", "Syslog",
                     "Webhook (SIEM)", "What the config check says", "Kernel enforcement", "Interface", "Keyboard shortcuts", "Incident explanations", "Provider credentials" })
            Assert.Contains(panel, panels);
        var sectionTitle = XDocument.Parse(Gui("Themes", "Frame.xaml")).Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Section.Title");
        Assert.Equal("Level2", (string?)sectionTitle.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "AutomationProperties.HeadingLevel").Attribute("Value"));
        // The seven menu rows are named for a screen reader (the group they open).
        Assert.Equal(7, settings.Descendants(Wpf + "ListBoxItem").Count(i => i.Attribute("AutomationProperties.Name") is not null));
    }

    [Fact]
    public void Every_Button_Without_Words_And_Every_Text_Box_Has_A_Name_A_Screen_Reader_Can_Say()
    {
        // A style may name the button itself (the triage Play button says Play or Pause).
        var namingStyles = Screens().SelectMany(s => s.Doc.Descendants(Wpf + "Style"))
            .Where(st => st.Elements(Wpf + "Setter").Any(x => (string?)x.Attribute("Property") == "AutomationProperties.Name"))
            .Select(st => "{StaticResource " + (string?)st.Attribute(X + "Key") + "}").ToHashSet();
        static bool Glyph(string? text) => text is { Length: 1 } && text[0] >= '' && text[0] <= '';
        static bool Words(XElement button)
        {
            string? content = (string?)button.Attribute("Content");
            if (content is not null) return !Glyph(content);
            return button.Descendants(Wpf + "TextBlock").Any(t => t.Attribute("Text") is { } a && !Glyph(a.Value))
                || button.Descendants(Wpf + "Run").Any(r => r.Attribute("Text") is not null);
        }

        var missing = new List<string>();
        foreach (var (file, doc) in Screens())
        {
            foreach (var b in doc.Descendants().Where(e => e.Name == Wpf + "Button" || e.Name == Wpf + "ToggleButton" || e.Name == Wpf + "RepeatButton"))
                if (!HasName(b) && !namingStyles.Contains((string?)b.Attribute("Style") ?? "") && !Words(b))
                    missing.Add($"{file}: {b.Name.LocalName} {(string?)b.Attribute("Command") ?? (string?)b.Attribute("ToolTip")}");
            foreach (var box in doc.Descendants().Where(e => e.Name == Wpf + "TextBox" || e.Name == Wpf + "PasswordBox" || e.Name == Wpf + "ComboBox"))
                if (!HasName(box) && box.Attribute("AutomationProperties.LabeledBy") is null)
                    missing.Add($"{file}: {box.Name.LocalName} {(string?)box.Attribute("Text")}");
        }
        Assert.True(missing.Count == 0, "Controls a screen reader can only call \"button\" or \"edit\":\n  " + string.Join("\n  ", missing));

        // The rail's tabs say their shortcut as a shortcut, not only as help text.
        var nav = XDocument.Parse(Gui("Themes", "Controls.xaml")).Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Nav.Item");
        Assert.Equal("{Binding ToolTip, RelativeSource={RelativeSource Self}}",
            (string?)nav.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "AutomationProperties.AcceleratorKey").Attribute("Value"));
    }
}
