using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Wave 3 of the desktop UI: the investigation maps at the reference's scale, the zoom control, the card header and the dot map.</summary>
public class GuiMapsWave3Tests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static string View(string file) => File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", file));

    [Fact]
    public void The_Map_Draws_Names_At_The_Reference_Scale_And_Never_Frames_Smaller_Than_Reads()
    {
        string map = View("MapCanvas.cs");
        // The reference draws a name at 16 and its second line at 11; the automatic framing stops at 0.9 of that.
        Assert.Matches(@"double labelSize = n\.Kind is MapKind\.Root \? 16 : n\.Kind == MapKind\.Group \? 15 : n\.Kind == MapKind\.File \? 14 : 15;", map);
        Assert.Contains("v.Sub = Text(n.Sub, 11.5,", map);
        Assert.Contains("private const double ReadableScale = 0.9;", map);
        var nodeHeight = Regex.Match(map, @"_ => \(Math\.Max\(150, Math\.Min\(340, w\)\), (\d+)\)");
        Assert.True(nodeHeight.Success && int.Parse(nodeHeight.Groups[1].Value) >= 48, "a process node is at least 48 DIP tall");
        // Squared avatar and badge, as before.
        Assert.Contains("dc.DrawRoundedRectangle(ink.Disc, null, avatar, 5, 5);", map);
        Assert.DoesNotContain("dc.DrawEllipse(ink.Disc", map);
    }

    [Theory]
    [InlineData("ProcessMapView.xaml", "Process tree")]
    [InlineData("FileMapView.xaml", "File activity")]
    public void The_Card_Title_Is_On_The_Button_Row_And_The_Card_Has_Zoom_Buttons(string view, string title)
    {
        string xaml = View(view);
        var doc = XDocument.Parse(xaml);
        var heading = doc.Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute("Text") == title);
        // A MinHeight on the title put its text on the card's top edge; centred in the row it shares with the buttons it sits on their line.
        Assert.Null(heading.Attribute("MinHeight"));
        Assert.Equal("Center", (string?)heading.Attribute("VerticalAlignment"));
        var buttons = heading.Parent!.Elements(Wpf + "StackPanel").Single(p => (string?)p.Attribute("Grid.Row") == (string?)heading.Attribute("Grid.Row"));
        Assert.Equal("Center", (string?)buttons.Attribute("VerticalAlignment"));

        var zoomOut = buttons.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute("AutomationProperties.Name") == "Zoom out");
        var zoomIn = buttons.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute("AutomationProperties.Name") == "Zoom in");
        Assert.Equal("ZoomOut_Click", (string?)zoomOut.Attribute("Click"));
        Assert.Equal("ZoomIn_Click", (string?)zoomIn.Attribute("Click"));
        // Minus, plus, Fit: the reference's order.
        var order = buttons.Descendants(Wpf + "Button").ToList();
        Assert.True(order.IndexOf(zoomOut) < order.IndexOf(zoomIn));
        Assert.True(order.IndexOf(zoomIn) < order.FindIndex(b => (string?)b.Attribute("Command") == "{Binding FitCommand}"));

        string code = View(view.Replace(".xaml", ".xaml.cs"));
        Assert.Contains("Map.ZoomBy(0.8)", code);
        Assert.Contains("Map.ZoomBy(1.25)", code);
        Assert.Contains("Zoom=\"{Binding ZoomLabel, ElementName=Map}\"", xaml);
    }

    [Fact]
    public void The_Canvas_Publishes_Its_Zoom_For_The_Key()
    {
        string map = View("MapCanvas.cs");
        Assert.Contains("public string ZoomLabel =>", map);
        Assert.Contains("SetValue(ZoomLabelKey, zoom)", map);
        Assert.Contains("Binding Zoom, ElementName=Self", View("MapKey.xaml"));
        Assert.Contains("nameof(Zoom)", View("MapKey.xaml.cs"));
    }

    [Theory]
    [InlineData("ProcessMapView.xaml")]
    [InlineData("FileMapView.xaml")]
    [InlineData("MapView.xaml")]
    [InlineData("SurfaceView.xaml")]
    public void The_Page_Body_Fits_A_1240_By_780_Window_Without_Cutting_The_Card(string view)
    {
        // 780 less the title bar, the page header bar and the status bar leaves a 593 DIP viewport (the page inset is outside it).
        var body = XDocument.Parse(View(view)).Descendants(Wpf + "Grid").First(g => (string?)g.Attribute("Style") == "{StaticResource Page.Content}");
        Assert.InRange(double.Parse((string)body.Attribute("MinHeight")!, System.Globalization.CultureInfo.InvariantCulture), 400, 593);
    }

    [Fact]
    public void The_Process_Map_Toolbar_Fits_One_Row_Of_A_Narrow_Window_With_Named_Choices()
    {
        string xaml = View("ProcessMapView.xaml");
        Assert.DoesNotContain("Text=\"SHOW\"", xaml);
        Assert.DoesNotContain("Text=\"LAYOUT\"", xaml);
        Assert.Contains("AutomationProperties.Name=\"Show\"", xaml);
        Assert.Contains("AutomationProperties.Name=\"Layout\"", xaml);
    }

    [Fact]
    public void The_World_Land_Is_A_Dot_Map_At_Full_Strength_And_The_Empty_Note_Sits_On_A_Card()
    {
        string canvas = View("WorldMapCanvas.cs");
        Assert.Contains("LandDots", canvas);
        Assert.Contains("dc.DrawGeometry(LandDots, null, _land);", canvas);
        string xaml = View("MapView.xaml");
        Assert.DoesNotContain("Value=\"0.18\"", xaml);
        Assert.DoesNotContain("Property=\"Opacity\"", xaml);
        Assert.Contains("NOT ON THE MAP", xaml);   // the unplaced tray stays
    }

    [Fact]
    public void An_Api_Surface_Row_Centres_Its_Cells_And_Names_Its_Process_Link()
    {
        string xaml = View("SurfaceView.xaml");
        // An empty second line took room and pushed the endpoint to the top of its cell.
        Assert.Matches(@"Text=""\{Binding Detail\}""[^>]*\s+Visibility=""\{Binding Detail, Converter=\{StaticResource NonEmptyToVis\}\}""", xaml);
        Assert.Contains("AutomationProperties.Name=\"{Binding Process, StringFormat='Show {0} on the Dashboard'}\"", xaml);
        // The LOCATION column is wide enough for "Local or reserved" beside its code.
        Assert.DoesNotContain("MaxWidth=\"150\"", xaml);
    }
}
