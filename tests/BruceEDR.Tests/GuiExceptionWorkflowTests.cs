using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Handling a false positive in the window: Allow where people look (the row's menu, beside the process controls, Live events),
/// stopping one rule for one program, marking a verdict reviewed, and where those entries are listed. The window cannot be
/// opened here, so the wiring is read from the XAML and the words are run from the plain view models.
/// </summary>
public class GuiExceptionWorkflowTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static XDocument Doc(params string[] parts) => XDocument.Parse(Gui(parts));

    /// <summary>The items of the Dashboard list's own right-click menu.</summary>
    private static List<XElement> RowMenu(XDocument dash)
        => dash.Descendants(Wpf + "DataGrid.ContextMenu").Single().Descendants(Wpf + "MenuItem").ToList();

    /// <summary>The items of the menu behind the inspector's "more" button.</summary>
    private static List<XElement> MoreMenu(XDocument dash)
        => dash.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute(X + "Name") == "MoreButton")
               .Descendants(Wpf + "MenuItem").ToList();

    private static XElement Item(IEnumerable<XElement> items, string header)
        => items.Single(i => (string?)i.Attribute("Header") == header);

    // ------------------------------------------------------------------ X1: Allow where people look

    [Fact]
    public void Allow_Is_On_The_Rows_Own_Menu_And_Says_Why_When_It_Is_Off()
    {
        var allow = Item(RowMenu(Doc("Views", "DashboardView.xaml")), "Allow this program...");
        Assert.Equal("{Binding AllowCommand}", (string?)allow.Attribute("Command"));
        Assert.Equal("{Binding AllowHint}", (string?)allow.Attribute("ToolTip"));
        Assert.Equal("True", (string?)allow.Attribute("ToolTipService.ShowOnDisabled"));
    }

    [Fact]
    public void Allow_Is_A_Labelled_Button_Beside_Suspend_Release_And_End_And_Stays_In_The_More_Menu()
    {
        var dash = Doc("Views", "DashboardView.xaml");
        var pinned = dash.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute("DockPanel.Dock") == "Bottom"
                                                                  && b.Descendants(Wpf + "TextBlock").Any(t => (string?)t.Attribute("Text") == "PROCESS CONTROLS"));
        var buttons = pinned.Descendants(Wpf + "Button").ToList();
        foreach (var command in new[] { "SuspendCommand", "ReleaseCommand", "EndCommand", "AllowCommand" })
            Assert.Contains(buttons, b => ((string?)b.Attribute("Command") ?? "").Contains("DataContext." + command + ","));

        var allow = buttons.Single(b => ((string?)b.Attribute("Command") ?? "").Contains("DataContext.AllowCommand,"));
        Assert.Equal("Allow this program", (string?)allow.Attribute("AutomationProperties.Name"));
        Assert.Contains(allow.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("Text") == "Allow this program...");
        Assert.Contains("DataContext.AllowHint", (string?)allow.Attribute("ToolTip"));
        Assert.Equal("True", (string?)allow.Attribute("ToolTipService.ShowOnDisabled"));

        var more = Item(MoreMenu(dash), "Allow this program...");
        Assert.Contains("PlacementTarget.Tag.AllowCommand", (string?)more.Attribute("Command"));
        Assert.Contains("PlacementTarget.Tag.AllowHint", (string?)more.Attribute("ToolTip"));
        Assert.Equal("True", (string?)more.Attribute("ToolTipService.ShowOnDisabled"));
    }

    [Fact]
    public void Allow_Is_On_A_Live_Events_Line_Too_With_The_Same_Dialog()
    {
        var events = Doc("Views", "EventsView.xaml");
        var allow = Item(events.Descendants(Wpf + "ContextMenu").Single().Descendants(Wpf + "MenuItem"), "Allow this program...");
        Assert.Contains("PlacementTarget.Tag.AllowEventCommand", (string?)allow.Attribute("Command"));
        Assert.Equal("{Binding}", (string?)allow.Attribute("CommandParameter"));
        Assert.Equal("{Binding AllowHint}", (string?)allow.Attribute("ToolTip"));
        Assert.Equal("True", (string?)allow.Attribute("ToolTipService.ShowOnDisabled"));

        // The line's own program file goes through the one Allow path the Dashboard uses.
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("AllowEventCommand = new RelayCommandP(p => { if (p is EventRow { CanAllow: true } r) AllowProgram(r.Raw.Image, r.Process, RowOf(r)); }", vm);
        Assert.Contains("private void AllowProgram(string imagePath, string name, ThreatRow? row)", vm);
        Assert.Contains("public bool CanAllow => HasProcess && System.IO.Path.IsPathFullyQualified(Raw.Image ?? \"\");", Gui("ViewModels", "Rows.cs"));
    }

    [Fact]
    public void Incident_Triage_Keeps_Its_Original_Layout_It_Has_No_Menu_To_Add_Allow_To()
    {
        // The owner's rule: triage keeps its original layout and gets actions only in menus it already has. It has none, so it is left
        // alone; its "Show on the Dashboard" button leads to the row, where Allow is.
        string triage = Gui("Views", "TriageView.xaml");
        Assert.DoesNotContain("ContextMenu", triage);
        Assert.DoesNotContain("Allow", triage);
    }

    // ------------------------------------------------------------------ X2: stop one rule, and a script host is never allowed

    [Fact]
    public void Stop_One_Rule_Is_On_The_Rows_Menu_And_The_More_Menu_With_Its_Reason_When_Off()
    {
        var dash = Doc("Views", "DashboardView.xaml");
        var row = Item(RowMenu(dash), "Stop one rule for this program...");
        Assert.Equal("{Binding StopRuleCommand}", (string?)row.Attribute("Command"));
        Assert.Equal("{Binding StopRuleHint}", (string?)row.Attribute("ToolTip"));
        Assert.Equal("True", (string?)row.Attribute("ToolTipService.ShowOnDisabled"));

        var more = Item(MoreMenu(dash), "Stop one rule for this program...");
        Assert.Contains("PlacementTarget.Tag.StopRuleCommand", (string?)more.Attribute("Command"));
        Assert.Contains("PlacementTarget.Tag.StopRuleHint", (string?)more.Attribute("ToolTip"));
    }

    [Fact]
    public void The_Stop_One_Rule_Card_Names_Every_Field_And_Saves_Only_Through_The_Editor()
    {
        var card = Doc("Views", "RuleExceptionDialog.xaml");
        Assert.Equal("Stop one rule for this program", (string?)card.Root!.Attribute("AutomationProperties.Name"));
        var picker = card.Descendants(Wpf + "ComboBox").Single();
        Assert.Equal("Rule to stop", (string?)picker.Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding Rules}", (string?)picker.Attribute("ItemsSource"));
        foreach (var box in card.Descendants(Wpf + "TextBox"))
            Assert.NotNull(box.Attribute("AutomationProperties.Name"));
        Assert.Contains(card.Descendants(Wpf + "TextBox"), b => ((string?)b.Attribute("Text") ?? "").StartsWith("{Binding Parent,"));
        Assert.Contains(card.Descendants(Wpf + "TextBox"), b => ((string?)b.Attribute("Text") ?? "").StartsWith("{Binding CommandLinePart,"));
        // The engine's words for a refusal are on the card, and the save button is off until the entry would be accepted.
        Assert.Contains(card.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("Text") == "{Binding Problem}");
        var save = card.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute("Content") == "Stop this rule");
        Assert.Equal("{Binding CanSave}", (string?)save.Attribute("IsEnabled"));

        string code = Gui("Views", "RuleExceptionDialog.xaml.cs");
        Assert.Contains("if (_editor.Save()) DialogHost.Close(this, true);", code);
        Assert.Contains("host.ShowAsync(card, card.CancelButton)", code);   // Cancel has the focus: Enter alone writes nothing
        Assert.Contains("if (host is null) return false;", code);
    }

    [Fact]
    public void Allow_On_A_Script_Host_Writes_Nothing_And_Offers_To_Stop_One_Rule_Instead()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int at = vm.IndexOf("private void AllowProgram(string imagePath, string name, ThreatRow? row)", StringComparison.Ordinal);
        Assert.True(at > 0);
        string method = vm[at..vm.IndexOf("private async Task StopRuleAsync", at, StringComparison.Ordinal)];
        int host = method.IndexOf("if (plan.IsHost)", StringComparison.Ordinal);
        int write = method.IndexOf("WatchlistEditor.AllowProgram(plan, name)", StringComparison.Ordinal);
        Assert.True(host > 0 && write > host, "the host refusal comes before anything is written");
        Assert.Contains("_ = StopRuleAsync(row);", method[host..write]);
        Assert.Contains("return;", method[host..write]);
    }

    [Fact]
    public void An_Exception_That_Takes_The_Row_Under_The_Warn_Score_Takes_It_Off_The_List_And_Out_Of_The_Header()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("if (editor.RemainingScore < WarnAt && Threats.Contains(row) && !row.CanRelease)", vm);
        Assert.Contains("ReviewedIncidents.Excepted", vm);
        // The refresh lists, counts and colours the header from what is not set aside; the library and the maps get every verdict.
        // Every source of Dashboard rows (this app's engine, the service's incident log) goes through MergeThreats, so the filter is there.
        int merge = vm.IndexOf("private IReadOnlyList<ProfileSnapshot> MergeThreats(IReadOnlyList<ProfileSnapshot> snaps)", StringComparison.Ordinal);
        Assert.True(merge > 0);
        string merged = vm[merge..vm.IndexOf("private void MergeSurface", merge, StringComparison.Ordinal)];
        int filter = merged.IndexOf("snaps = WithoutSetAside(snaps);", StringComparison.Ordinal);
        Assert.True(filter > 0 && filter < merged.IndexOf("foreach (var s in snaps)", StringComparison.Ordinal), "set-aside verdicts are left out before rows are made");
        Assert.Contains("return snaps;", merged);
        // The refresh counts and colours the header from what was listed; the library and the maps get every verdict.
        int refresh = vm.IndexOf("private async Task RefreshAsync()", StringComparison.Ordinal);
        string body = vm[refresh..vm.IndexOf("private string _lastHealthAlert", refresh, StringComparison.Ordinal)];
        int listed = body.IndexOf("snaps = MergeThreats(every);", StringComparison.Ordinal);
        Assert.True(listed > 0, "the refresh keeps what MergeThreats listed");
        Assert.True(body.IndexOf("ContainedCount = IsMonitorOnly ? VerdictDisplay.WouldContainCount(snaps) : contained;", StringComparison.Ordinal) > listed);
        Assert.True(body.IndexOf(": snaps.Count > 0 ? \"watch\"", StringComparison.Ordinal) > listed);
        Assert.Contains("CaptureIncidents(every);", body);
        Assert.Contains("FeedActivity(every);", body);
        Assert.Contains("if (!ReviewedIncidents.MayHold(s, IsMonitorOnly))", vm);
    }

    // ------------------------------------------------------------------ X5: mark reviewed

    [Fact]
    public void Mark_Reviewed_Is_On_The_Rows_Menu_And_The_More_Menu_With_Its_Reason_When_Off()
    {
        var dash = Doc("Views", "DashboardView.xaml");
        var row = Item(RowMenu(dash), "Mark reviewed (false positive)");
        Assert.Equal("{Binding MarkReviewedCommand}", (string?)row.Attribute("Command"));
        Assert.Equal("{Binding MarkReviewedHint}", (string?)row.Attribute("ToolTip"));
        Assert.Equal("True", (string?)row.Attribute("ToolTipService.ShowOnDisabled"));
        var more = Item(MoreMenu(dash), "Mark reviewed (false positive)");
        Assert.Contains("PlacementTarget.Tag.MarkReviewedCommand", (string?)more.Attribute("Command"));
        Assert.Contains("PlacementTarget.Tag.MarkReviewedHint", (string?)more.Attribute("ToolTip"));
    }

    [Fact]
    public void Mark_Reviewed_Sets_The_Verdict_Aside_Keeps_It_Across_A_Restart_And_Tags_The_Incident()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int at = vm.IndexOf("private void MarkSelectedReviewed()", StringComparison.Ordinal);
        Assert.True(at > 0);
        string method = vm[at..vm.IndexOf("\n    }", at, StringComparison.Ordinal)];
        Assert.Contains("ReviewedIncidents.FalsePositive", method);
        Assert.Contains("SaveSetAside();", method);
        Assert.Contains("Triage.SetDisposition(row.IncidentId, row.ImagePath, IncidentCase.FalsePositive)", method);
        Assert.Contains("Threats.Remove(row);", method);
        // A process BruceEDR holds is never set aside: Release must stay in reach.
        Assert.Contains("private static bool CanSetAside(ThreatRow row) => row.State is not (\"Suspended\" or \"Contained\" or \"Not contained\" or \"Terminated\");", vm);

        // Kept in the app's UI state, read back at start.
        Assert.Contains("_setAside = new ReviewedIncidents(ui?.ReviewedIncidents);", vm);
        Assert.Contains("_ui.ReviewedIncidents = _setAside.Saved.ToList();", vm);
        string ui = Gui("Services", "UiState.cs");
        Assert.Contains("public List<ViewModels.ReviewedIncident> ReviewedIncidents { get; set; } = new();", ui);
        Assert.Contains("state.ReviewedIncidents ??= new();", ui);

        // The library keeps the tag while the engine updates the incident, and drops it when the verdict comes back.
        Assert.Contains("with { Disposition = DispositionOf(s) }", vm);
        Assert.Contains("=> _setAside.ReasonFor(s.IncidentId, s.Generation) == ReviewedIncidents.FalsePositive ? IncidentCase.FalsePositive : \"\";", vm);
        string triage = Gui("ViewModels", "TriageViewModel.cs");
        Assert.Contains("|| existing.Case.State != c.State || existing.Case.Disposition != c.Disposition;", triage);
        Assert.Contains("public string State => IsFalsePositive ? \"False positive\" : Case.State;", triage);
    }

    // ------------------------------------------------------------------ X9: where exceptions live

    [Fact]
    public void The_Watchlist_Page_Says_It_Holds_The_Allowed_Programs_And_The_Exceptions()
    {
        var page = Doc("Views", "WatchlistView.xaml");
        var header = page.Descendants(Wpf + "HeaderedContentControl").Single(h => (string?)h.Attribute("Style") == "{StaticResource Page.Header}");
        Assert.Equal("Watchlist and exceptions", (string?)header.Attribute("Header"));
        Assert.Contains("the programs you allowed", (string?)header.Attribute("Tag"));
        // The empty list says where an allow comes from and how it is undone.
        Assert.Contains(page.Descendants(Wpf + "TextBlock"), t => ((string?)t.Attribute("Text") ?? "").Contains("To allow a program you trust, use Allow on its Dashboard row"));

        // The exceptions section: every entry, with what it names, and a named Remove.
        var list = page.Descendants(Wpf + "ItemsControl").Single(i => (string?)i.Attribute("ItemsSource") == "{Binding Exceptions.Rows}");
        foreach (var field in new[] { "{Binding Rule}", "{Binding Program}", "{Binding Narrowing}", "{Binding Note}", "{Binding Problem}" })
            Assert.Contains(list.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("Text") == field);
        var remove = list.Descendants(Wpf + "Button").Single();
        Assert.Equal("Remove exception", (string?)remove.Attribute("AutomationProperties.Name"));
        Assert.Contains("DataContext.Exceptions.RemoveCommand", (string?)remove.Attribute("Command"));
        Assert.Equal("{Binding}", (string?)remove.Attribute("CommandParameter"));

        // An exception added from the Dashboard shows here at once.
        Assert.Contains("WatchlistEditor.ReloadExceptions();", Gui("ViewModels", "MainViewModel.cs"));
        Assert.Contains("Exceptions.Load(c.Detection.Exceptions);", Gui("ViewModels", "WatchlistViewModel.cs"));
    }

    [Theory]
    [InlineData(false, false, @"C:\Program Files\Vendor\agent.exe", "agent.exe", "Select a process first.")]
    [InlineData(true, true, @"C:\Program Files\Vendor\agent.exe", "agent.exe", "Actions are off during a replay")]
    [InlineData(true, false, "agent.exe", "agent.exe", "BruceEDR knows agent.exe only by its name, and an allow entry needs the program's full path")]
    [InlineData(true, false, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe", "cannot be allowed as a whole. Stop one rule for it instead")]
    [InlineData(true, false, @"C:\Program Files\Vendor\agent.exe", "agent.exe", "Stop scoring this program and take it off the list")]
    public void The_Allow_Tooltip_Says_What_It_Does_Or_Why_It_Is_Off(bool selected, bool replay, string path, string name, string expected)
        => Assert.Contains(expected, ProgramAllow.Hint(selected, replay, path, name));
}
