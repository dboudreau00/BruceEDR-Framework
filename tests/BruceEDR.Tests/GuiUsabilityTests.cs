using System.Xml.Linq;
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
        var host = rail.Descendants(Wpf + "StackPanel").Single(p => (string?)p.Attribute("IsItemsHost") == "True");

        // Eleven tabs and four headings are 535 px tall: a laptop window cuts the last ones off, Settings first.
        Assert.Equal("ScrollViewer", host.Parent!.Name.LocalName);
        Assert.Equal("Auto", (string?)host.Parent.Attribute("VerticalScrollBarVisibility"));
    }

    [Fact]
    public void The_Selected_Tab_Scrolls_Itself_Into_View()
    {
        // Ctrl+, and the jumps from other screens select a tab the scroll area may have moved off screen.
        string nav = Gui("Views", "Nav.cs");
        Assert.Contains("Selector.SelectedEvent", nav);
        Assert.Contains("BringIntoView()", nav);
    }
}
