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
        Assert.Contains("AllowEventCommand = new RelayCommandP(p => { if (p is EventRow { CanAllow: true } r) AllowProgram(r.Raw.Image, r.Process); }", vm);
        Assert.Contains("private void AllowProgram(string imagePath, string name)", vm);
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

    [Theory]
    [InlineData(false, false, @"C:\Program Files\Vendor\agent.exe", "agent.exe", "Select a process first.")]
    [InlineData(true, true, @"C:\Program Files\Vendor\agent.exe", "agent.exe", "Actions are off during a replay")]
    [InlineData(true, false, "agent.exe", "agent.exe", "BruceEDR knows agent.exe only by its name, and an allow entry needs the program's full path")]
    [InlineData(true, false, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe", "cannot be allowed as a whole. Stop one rule for it instead")]
    [InlineData(true, false, @"C:\Program Files\Vendor\agent.exe", "agent.exe", "Stop scoring this program and take it off the list")]
    public void The_Allow_Tooltip_Says_What_It_Does_Or_Why_It_Is_Off(bool selected, bool replay, string path, string name, string expected)
        => Assert.Contains(expected, ProgramAllow.Hint(selected, replay, path, name));
}
