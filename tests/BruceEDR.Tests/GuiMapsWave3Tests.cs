using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Activity;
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
        // The reference draws a name at 16 and its second line at 11. (Wave 4: the framing fits the whole map, so the old 0.9 floor is gone.)
        Assert.Matches(@"double labelSize = n\.Kind is MapKind\.Root \? 16 : n\.Kind == MapKind\.Group \? 15 : n\.Kind == MapKind\.File \? 14 : 15;", map);
        Assert.Contains("v.Sub = Text(n.Sub, 11.5,", map);
        Assert.DoesNotContain("ReadableScale", map);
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

    // ------------------------------------------------------------------ wave 4: the maps open fitted

    private static readonly MapBounds Content = new(-900, -300, 700, 300);   // 1600 x 600, the root at the left edge

    [Fact]
    public void Fit_Puts_The_Whole_Content_In_The_Viewport_With_The_Margin_And_Centres_It()
    {
        var cam = MapFit.Fit(Content, 800, 500, 40, 0.1, 1.0);
        // 720 / 1600 = 0.45 across, 420 / 600 = 0.7 down: the width decides.
        Assert.Equal(0.45, cam.Scale, 6);
        Assert.True(MapFit.IsInside(Content, cam, 800, 500));
        double left = Content.Left * cam.Scale + cam.Tx, right = Content.Right * cam.Scale + cam.Tx;
        Assert.True(left >= 40 - 1e-9 && right <= 760 + 1e-9, "the margin is kept on both sides");
        Assert.Equal(400, (left + right) / 2, 6);
        Assert.Equal(250, (Content.Top * cam.Scale + cam.Ty + Content.Bottom * cam.Scale + cam.Ty) / 2, 6);
    }

    [Fact]
    public void Fit_Never_Blows_A_Small_Map_Up_Past_The_Largest_Scale()
    {
        var tiny = new MapBounds(0, 0, 200, 60);
        var cam = MapFit.Fit(tiny, 1000, 700, 56, 0.12, 1.0);
        Assert.Equal(1.0, cam.Scale);
        Assert.True(MapFit.IsInside(tiny, cam, 1000, 700));
    }

    [Fact]
    public void Fit_Keeps_The_Root_In_View_When_The_Smallest_Scale_Stops_The_Map_Fitting()
    {
        var root = new MapBounds(-900, -30, -720, 30);
        var huge = new MapBounds(-900, -4000, 6000, 4000);
        var cam = MapFit.Fit(huge, 1000, 600, 40, 0.25, 1.0, root);
        Assert.Equal(0.25, cam.Scale);
        Assert.False(MapFit.IsInside(huge, cam, 1000, 600), "the map is too big at that scale");
        Assert.True(MapFit.IsInside(root, cam, 1000, 600), "but the root is on screen");
        Assert.True(root.Left * cam.Scale + cam.Tx >= 40 - 1e-9, "inside the margin");
    }

    [Theory]
    [InlineData(1440, 700)]
    [InlineData(700, 300)]
    [InlineData(300, 300)]
    public void Fit_Has_The_Root_Inside_At_Any_Card_Size(double w, double h)
    {
        var root = new MapBounds(-900, -31, -720, 31);
        var cam = MapFit.Fit(Content, w, h, Math.Min(56, Math.Min(w, h) * 0.1), 0.12, 1.0, root);
        Assert.True(MapFit.IsInside(root, cam, w, h));
        Assert.True(MapFit.IsInside(Content, cam, w, h));
    }

    [Fact]
    public void The_Canvas_Fits_On_Load_Layout_And_Resize_And_A_Manual_Zoom_Or_Pan_Turns_It_Off_Until_Fit()
    {
        string map = View("MapCanvas.cs");
        Assert.Contains("MapFit.Fit(_bounds, ActualWidth, ActualHeight, FitMargin,", map);
        // The first layout, a new map and a resize all fit while the person has not moved the camera.
        Assert.Contains("if (!_userMoved) Reframe(animate: !first", map);
        Assert.Contains("SizeChanged += (_, _) => { if (!_userMoved) Reframe(animate: false); };", map);
        // The camera never takes the focused window any more: no windowed framing is left to cut a node.
        Assert.DoesNotContain("windowed", map);
        Assert.DoesNotContain("FocusBoxes", map);

        string zoom = Slice(map, "private void ZoomAt(", "private Point ToWorld");
        Assert.Contains("_userMoved = true;", zoom);
        string drag = Slice(map, "if (_dragging)", "Cursor = Cursors.SizeAll;");
        Assert.Contains("_userMoved = true;", drag);
        // Fit and the layout choice turn it on again.
        Assert.Contains("_userMoved = false;", Slice(map, "private void Frame(bool animate)", "var cam = MapFit.Fit"));
        Assert.Contains("c._userMoved = false;", Slice(map, "private static void OnLayoutChanged", "private void Redraw"));
        Assert.Contains("public bool AutoFitting => !_userMoved;", map);
    }

    private static string Slice(string text, string from, string to)
    {
        int a = text.IndexOf(from, StringComparison.Ordinal);
        Assert.True(a >= 0, from);
        int b = text.IndexOf(to, a, StringComparison.Ordinal);
        Assert.True(b > a, to);
        return text[a..b];
    }

    [Fact]
    public void The_Process_Map_Opens_On_Flow_Like_The_Reference_And_Lists_Flow_First()
    {
        // Reference 05 draws Flow selected, Flow Outline Radial in that order; the product has all three layouts, so Flow is the default.
        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "ProcessMapViewModel.cs"));
        Assert.Contains("private MapShape _shape = MapShape.Flow;", vm);
        string file = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "FileMapViewModel.cs"));
        Assert.Contains("private MapShape _shape = MapShape.Flow;", file);
        foreach (string xaml in new[] { View("ProcessMapView.xaml"), View("FileMapView.xaml") })
            Assert.True(xaml.IndexOf("Tag=\"flow\"", StringComparison.Ordinal) < xaml.IndexOf("Tag=\"outline\"", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("ProcessMapView.xaml", 3)]
    [InlineData("FileMapView.xaml", 4)]
    public void A_Short_Window_Scrolls_The_Page_Instead_Of_Squeezing_The_Map(string view, int chromeRows)
    {
        string xaml = View(view);
        var body = XDocument.Parse(xaml).Descendants(Wpf + "Grid").First(g => (string?)g.Attribute("Style") == "{StaticResource Page.Content}");
        Assert.Equal("Body", (string?)body.Attribute(XName.Get("Name", "http://schemas.microsoft.com/winfx/2006/xaml")));
        Assert.Null(body.Attribute("Height"));   // the height is set in code from the rows above the map and the viewport
        Assert.Contains($"MapPage.Follow(Scroller, Body, {chromeRows});", View(view.Replace(".xaml", ".xaml.cs")));
        Assert.True(MapPageMin() >= 400, "the card keeps at least 400 DIP");

        // The key and (on the process map) the scrubber turn compact below 700 DIP of page height.
        Assert.Matches(@"Compact=""\{Binding ActualHeight, ElementName=Scroller, Converter=\{StaticResource LessThan\}, ConverterParameter=700\}""", xaml);
    }

    private static double MapPageMin()
    {
        var m = Regex.Match(View("MapCanvas.cs"), @"public const double MinMapHeight = (\d+);");
        Assert.True(m.Success);
        return double.Parse(m.Groups[1].Value);
    }

    [Fact]
    public void The_Page_Body_Height_Is_The_Viewport_Unless_The_Map_Would_Be_Squeezed()
    {
        // The rule MapPage.Follow applies, written out here because the control cannot run without a window.
        string map = View("MapCanvas.cs");
        Assert.Contains("Math.Max(viewportHeight, chromeHeight + MinMapHeight)", map);
    }

    [Theory]
    [InlineData("ProcessMapView.xaml")]
    [InlineData("FileMapView.xaml")]
    public void The_Toolbar_Is_One_Grid_Row_With_A_Search_Box_That_Shrinks(string view)
    {
        string xaml = View(view);
        Assert.DoesNotContain("Width=\"240\" Height=\"37\"", xaml);
        Assert.Contains("<ColumnDefinition Width=\"3*\" MinWidth=\"130\" MaxWidth=\"240\"/>", xaml);
        Assert.Contains("nameof(Compact)", View("MapKey.xaml.cs"));
        Assert.Contains("Binding Compact, ElementName=Self", View("MapKey.xaml"));
    }
}
