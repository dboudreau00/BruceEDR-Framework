using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// UI wave 4, the Dashboard and the small leftovers of the second assessment: the empty state of the process list sat on top of the
/// column header line, the Telemetry sources list broke before a comma, Monitor health values were in capitals, a zero was drawn red,
/// the Watchlist note box was a third of the value box, and Set up said its first sentence twice. The window cannot be opened here, so
/// each test reads the XAML or the converter and pins the thing that was wrong.
/// </summary>
public class GuiW4DashTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_Empty_Process_List_Starts_Below_The_Column_Header_Line()
    {
        var doc = XDocument.Parse(Gui("Views", "DashboardView.xaml"));
        var block = doc.Descendants(Wpf + "StackPanel").Single(e => (string?)e.Attribute(X + "Name") == "EmptyBlock");
        double top = double.Parse(((string)block.Attribute("Margin")!).Split(',')[1], System.Globalization.CultureInfo.InvariantCulture);
        // The column header is 36 DIP tall (Grid.Header) with a hairline: a top margin under that drew the icon tile across PROCESS / SCORE / STATE.
        Assert.True(top >= 37, "the empty block must clear the 36 DIP header line, margin top was " + top);
        // It sits in the same cell as the list, after it, so the header stays and the block is centred below it.
        Assert.Equal("Center", (string?)block.Attribute("VerticalAlignment"));
        // No bottom clipping: nothing fixes the height of the card the block is in below the page's own MaxHeight.
        string xaml = Gui("Views", "DashboardView.xaml");
        Assert.DoesNotContain("Value=\"False\"/>\r\n                                        <Style.Triggers>\r\n                                            <DataTrigger Binding=\"{Binding Threats.Count}\"", xaml);
        Assert.DoesNotContain("IsHitTestVisible\" Value=\"False\"/>\r\n                                        <Style.Triggers>\r\n                                            <DataTrigger Binding=\"{Binding Threats.Count}\"", xaml);
    }

    [Fact]
    public void The_Header_Carries_The_Real_Actions_And_No_Time_Range()
    {
        // Owner's call: the product has no time range, so there is no range selector. The real actions are Refresh, and Set up and start
        // while nothing is started, beside the title, the primary one first.
        string xaml = Gui("Views", "DashboardView.xaml");
        string header = xaml[xaml.IndexOf("Style=\"{StaticResource Page.Header}\" Header=\"Dashboard\"", StringComparison.Ordinal)..];
        header = header[..header.IndexOf("</HeaderedContentControl>", StringComparison.Ordinal)];
        // The words come from the state: "Set up" only while another engine monitors this PC (GuiIdleStateTests).
        Assert.Contains("Content=\"{Binding Idle.SetUpLabel}\"", header);
        Assert.Contains("AutomationProperties.Name=\"Refresh\"", header);
        Assert.True(header.IndexOf("Idle.SetUpLabel", StringComparison.Ordinal) < header.IndexOf("Refresh", StringComparison.Ordinal));
        Assert.DoesNotContain("ComboBox", header);
        Assert.DoesNotContain("Last 30 minutes", xaml);
    }

    [Fact]
    public void Telemetry_Sources_Are_Listed_One_Per_Line_So_No_Line_Starts_With_A_Comma()
    {
        string split = SourceList.Lines("ETW(process,image,file,network), FileStaging, Registry, DNS, AMSI, ProcessAccess");
        Assert.Equal("ETW(process,image,file,network)\nFileStaging\nRegistry\nDNS\nAMSI\nProcessAccess", split);
        Assert.Equal("none", SourceList.Lines("none"));
        Assert.Equal("none (replay)", SourceList.Lines("none (replay)"));
        Assert.Equal("", SourceList.Lines(""));
        Assert.DoesNotContain(split.Split('\n'), l => l.StartsWith(','));

        string xaml = Gui("Views", "DashboardView.xaml");
        Assert.Contains("Text=\"{Binding Monitors, Converter={StaticResource SourceLines}}\"", xaml);
    }

    [Fact]
    public void Monitor_Health_Values_Are_Sentence_Case_Words()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        Assert.Contains("Text=\"{Binding ModeText, Converter={StaticResource SentenceCase}}\"", xaml);
        Assert.Contains("Text=\"{Binding Scout.StatusBarText, Converter={StaticResource SentenceCase}}\"", xaml);
    }

    [Fact]
    public void A_Zero_Contain_On_Sight_Count_Is_Not_Red()
    {
        string xaml = Gui("Views", "WatchlistView.xaml");
        int at = xaml.IndexOf("Text=\"{Binding ContainCount}\"", StringComparison.Ordinal);
        Assert.True(at > 0);
        string card = xaml[at..xaml.IndexOf("</TextBlock>", at, StringComparison.Ordinal)];
        Assert.Contains("Binding=\"{Binding ContainCount}\" Value=\"0\"", card);
        Assert.Contains("Brush.Paper", card);
    }

    [Fact]
    public void The_Watchlist_Note_Box_Is_As_Wide_As_The_Value_Box_In_Header_And_Rows()
    {
        string xaml = Gui("Views", "WatchlistView.xaml");
        // The same basis and growth in the header band and in each row, so the labels sit over their boxes; the note grows at least as much as the value.
        Assert.Contains("Text=\"VALUE\" Style=\"{StaticResource Table.HeaderText}\" v:FlowPanel.Basis=\"130\" v:FlowPanel.Grow=\"2\"", xaml);
        Assert.Contains("Text=\"NOTE\" Style=\"{StaticResource Table.HeaderText}\" v:FlowPanel.Basis=\"130\" v:FlowPanel.Grow=\"3\"", xaml);
        Assert.Contains("<StackPanel v:FlowPanel.Basis=\"130\" v:FlowPanel.Grow=\"2\">", xaml);
        Assert.Contains("<StackPanel v:FlowPanel.Basis=\"130\" v:FlowPanel.Grow=\"3\">", xaml);
    }

    [Fact]
    public void Set_Up_Does_Not_Say_The_Notice_Twice_And_Does_Not_Light_A_Start_That_Is_Refused()
    {
        string xaml = Gui("Views", "SetupView.xaml");
        int at = xaml.IndexOf("Text=\"{Binding Setup.SetupHeadline}\"", StringComparison.Ordinal);
        string headline = xaml[at..xaml.IndexOf("</TextBlock>", at, StringComparison.Ordinal)];
        Assert.Contains("Binding=\"{Binding Setup.HasServiceNotice}\" Value=\"True\"", headline);
        Assert.Contains("Collapsed", headline);

        string start = xaml[xaml.IndexOf("x:Name=\"StartButton\"", StringComparison.Ordinal)..];
        start = start[..start.IndexOf("Set up again", StringComparison.Ordinal)];
        Assert.Contains("Binding=\"{Binding Setup.HasServiceNotice}\" Value=\"True\"", start);
        Assert.Contains("Brush.Control", start);

        // The scenario tag is a word, not capitals.
        string vm = Gui("ViewModels", "SetupViewModel.cs");
        Assert.Contains("IsBenign ? \"Benign\" : \"Attack\"", vm);
    }

    [Fact]
    public void The_Touched_Views_Have_No_Hex_Colours()
    {
        foreach (var file in new[] { "DashboardView.xaml", "WatchlistView.xaml", "SetupView.xaml", "IntegrationsView.xaml" })
            Assert.DoesNotMatch(new Regex("\"#[0-9A-Fa-f]{3,8}\""), Gui("Views", file));
    }
}
