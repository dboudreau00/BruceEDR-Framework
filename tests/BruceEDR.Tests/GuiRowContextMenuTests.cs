using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The 3.11.0 lab saw once that a right-click on an older row of the Dashboard showed no "Allow this program..." item while the button in
/// the detail worked. The row menu is the list's own menu, and every item in it acts on the selected row. A WPF data grid selects a row on
/// the left button only, so a right-click on a row that was not selected opened the menu for whichever row was selected before, and for
/// none after the row that had just been allowed left the list: every item was greyed out with "Select a process first." as its tooltip.
/// A right-click now chooses the row under the pointer first, as it does in a file list.
/// </summary>
public class GuiRowContextMenuTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_Lists_Own_Menu_Acts_On_The_Selected_Row_So_The_Right_Click_Has_To_Select_The_Row_Under_The_Pointer()
    {
        var doc = XDocument.Parse(Gui("Views", "DashboardView.xaml"));
        var grid = doc.Descendants(Wpf + "DataGrid").Single(g => (string?)g.Attribute("ItemsSource") == "{Binding Threats}");
        Assert.Equal("{Binding SelectedThreat, Mode=TwoWay}", (string?)grid.Attribute("SelectedItem"));
        Assert.Equal("Threats_PreviewMouseRightButtonDown", (string?)grid.Attribute("PreviewMouseRightButtonDown"));

        // The menu is the grid's, with the same items as the "more" menu of the detail, and they act on the selection.
        var menu = grid.Element(Wpf + "DataGrid.ContextMenu")!.Element(Wpf + "ContextMenu")!;
        var allow = menu.Descendants(Wpf + "MenuItem").Single(i => (string?)i.Attribute("Header") == "Allow this program...");
        Assert.Equal("{Binding AllowCommand}", (string?)allow.Attribute("Command"));
        Assert.Equal("{Binding AllowHint}", (string?)allow.Attribute("ToolTip"));
        Assert.Equal("True", (string?)allow.Attribute("ToolTipService.ShowOnDisabled"));
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("() => HasSelection && !IsReplay && Path.IsPathFullyQualified(SelectedThreat?.ImagePath ?? \"\"));", vm);
    }

    [Fact]
    public void The_Handler_Selects_The_Row_Under_The_Pointer_Whatever_Part_Of_The_Row_Was_Clicked_And_Leaves_The_Menu_To_Open()
    {
        string code = Gui("Views", "DashboardView.xaml.cs");
        int at = code.IndexOf("private void Threats_PreviewMouseRightButtonDown(object sender, MouseButtonEventArgs e)", StringComparison.Ordinal);
        Assert.True(at > 0, "the grid has a handler for the right button");
        string handler = code[at..code.IndexOf("\n    }", at, StringComparison.Ordinal)];
        Assert.Contains("if (sender is not DataGrid grid) return;", handler);
        Assert.Contains("RowAt(e.OriginalSource as DependencyObject)", handler);
        Assert.Contains("row?.Item is not ThreatRow item", handler);               // only a verdict row: the header and the empty part change nothing
        Assert.Contains("ReferenceEquals(grid.SelectedItem, item)", handler);      // the selected row stays as it is
        Assert.Contains("grid.SelectedItem = item;", handler);                      // two-way bound to SelectedThreat: the menu and the detail follow it
        Assert.DoesNotContain("e.Handled", handler);                                // the menu opens when the button comes up

        // A click on the words of a cell lands on a Run, which is not a Visual: the walk up goes by the logical tree there.
        int walk = code.IndexOf("private static DataGridRow? RowAt(DependencyObject? source)", StringComparison.Ordinal);
        Assert.True(walk > 0);
        string up = code[walk..code.IndexOf("\n    }", walk, StringComparison.Ordinal)];
        Assert.Contains("VisualTreeHelper.GetParent(source)", up);
        Assert.Contains("LogicalTreeHelper.GetParent(source)", up);
        Assert.Contains("not DataGridRow", up);                                       // up to the row, or to the top of the tree
    }

    [Fact]
    public void With_Nothing_Selected_The_Items_Say_Why_They_Are_Off_And_With_A_Row_Selected_Allow_Is_On_For_A_Full_Path()
    {
        // What a person saw before the fix: a right-click on an unselected row, nothing selected.
        Assert.Equal("Select a process first.", ProgramAllow.Hint(hasProcess: false, isReplay: false, @"", ""));
        // After it the row is selected: a program with a full path can be allowed ...
        Assert.StartsWith("Stop scoring this program", ProgramAllow.Hint(true, false, @"C:\Users\alex\AppData\Local\Vendor\app.exe", "app.exe"));
        // ... and one the engine knows only by name says that, instead of the item looking missing.
        Assert.StartsWith("Allow is off: BruceEDR knows app.exe only by its name", ProgramAllow.Hint(true, false, "app.exe", "app.exe"));
    }
}
