using Xunit;
using BruceEDR.Activity;

namespace BruceEDR.Tests;

/// <summary>Wave 5 of the maps: a compact Flow and an opening scale at which the names can be read.</summary>
public class GuiMapsWave5Tests
{
    private static string View(string file) => File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", file));

    private const double ViewW = 790, ViewH = 420, NameFont = 15;
    private static double Margin => Math.Min(56, Math.Min(ViewW, ViewH) * 0.1);   // the canvas's FitMargin: 42

    /// <summary>The worst case for width: every node's text is as long as a node can hold, so every node is NodeMaxWidth wide.</summary>
    private static (double, double) Widest(MapNode n) => (MapLayout.NodeWidth(n.Kind, 1000), MapLayout.NodeHeight);

    private static MapNode Node(string key, MapKind kind, MapNode? parent, string level = "info")
    {
        var n = new MapNode { Key = key, Kind = kind, Label = key, Level = level };
        parent?.Add(n);
        return n;
    }

    private static MapNode Chain(int count)
    {
        var root = Node("n0", MapKind.Root, null);
        var at = root;
        for (int i = 1; i < count; i++) at = Node("n" + i, MapKind.Process, at);
        return root;
    }

    /// <summary>1 + 4 + 15 = 20 nodes: a root, four children and fifteen grandchildren (the last child has three).</summary>
    private static MapNode Tree20(out MapNode flagged)
    {
        var root = Node("root", MapKind.Root, null);
        flagged = null!;
        int g = 0;
        for (int c = 0; c < 4; c++)
        {
            var child = Node("c" + c, MapKind.Process, root);
            for (int k = 0; k < (c < 3 ? 4 : 3); k++, g++)
            {
                var leaf = Node("g" + g, MapKind.Process, child, g == 14 ? "threat" : "info");
                if (g == 14) flagged = leaf;
            }
        }
        Assert.Equal(20, root.Count());
        return root;
    }

    private static MapBounds Box(MapNode n) => new(n.X - n.Width / 2, n.Y - n.Height / 2, n.X + n.Width / 2, n.Y + n.Height / 2);

    // ------------------------------------------------------------------ the compact layout

    [Fact]
    public void A_Node_Is_Compact_Between_The_Least_And_The_Most_Width_And_Never_Grows_For_Its_Text()
    {
        Assert.Equal(52, MapLayout.NodeHeight);
        foreach (var kind in new[] { MapKind.Root, MapKind.Process, MapKind.Group, MapKind.File })
        {
            Assert.Equal(MapLayout.NodeMinWidth, MapLayout.NodeWidth(kind, 0));
            Assert.Equal(MapLayout.NodeMaxWidth, MapLayout.NodeWidth(kind, 10_000));
            Assert.Equal(MapLayout.NodeMaxWidth, MapLayout.NodeWidth(kind, MapLayout.TextCap(kind)));
            Assert.True(MapLayout.TextCap(kind) >= 85, "a name of a dozen characters still has room");
        }
        Assert.True(MapLayout.NodeMaxWidth <= 140 && MapLayout.ColumnGap <= 24 && MapLayout.RowGap <= 8,
            "narrower and tighter than the 340 DIP, 64 and 12 DIP of the earlier layout");
    }

    [Fact]
    public void Six_Processes_In_A_Chain_Are_940_Dip_Wide_And_Fit_The_Card_With_Their_Names_At_Eleven_Pixels_Or_More()
    {
        var root = Chain(6);
        var bounds = MapLayout.Arrange(MapShape.Flow, root, Widest);
        // 6 x 140 + 5 x 20.
        Assert.Equal(6 * MapLayout.NodeMaxWidth + 5 * MapLayout.ColumnGap, bounds.Width, 6);
        Assert.Equal(940, bounds.Width, 6);
        Assert.Equal(MapLayout.NodeHeight, bounds.Height, 6);

        var cam = MapFit.Open(bounds, ViewW, ViewH, Margin, Box(root));
        Assert.True(MapFit.IsInside(bounds, cam, ViewW, ViewH), "the whole chain is on screen");
        // (790 - 84) / 940 = 0.751: a 15 DIP name is 11.27 px.
        Assert.Equal(706.0 / 940, cam.Scale, 6);
        Assert.True(cam.Scale * NameFont >= 11, $"{cam.Scale * NameFont} px");
        Assert.True(MapFit.NamesReadable(cam.Scale, NameFont));
        Assert.True(MapFit.SubReadable(cam.Scale, 11), "so is the second line");
    }

    [Fact]
    public void Twenty_Processes_Open_At_The_Readable_Scale_With_The_Root_And_The_Flagged_Branch_On_Screen_And_Names_At_Nine_Pixels()
    {
        var root = Tree20(out var flagged);
        var bounds = MapLayout.Arrange(MapShape.Flow, root, Widest);
        // 3 levels: 3 x 140 + 2 x 20 wide; fifteen leaf rows: 15 x 52 + 14 x 8 tall. All of it would need 0.377 across the height (336 / 892).
        Assert.Equal(3 * MapLayout.NodeMaxWidth + 2 * MapLayout.ColumnGap, bounds.Width, 6);
        Assert.Equal(15 * MapLayout.NodeHeight + 14 * MapLayout.RowGap, bounds.Height, 6);
        Assert.True(MapFit.Fit(bounds, ViewW, ViewH, Margin, 0.12, 1.0).Scale < MapFit.ReadableScale);

        var cam = MapFit.Open(bounds, ViewW, ViewH, Margin, Box(root), Box(flagged));
        Assert.Equal(MapFit.ReadableScale, cam.Scale);
        Assert.True(cam.Scale * NameFont >= 9 - 1e-9, $"{cam.Scale * NameFont} px");
        Assert.True(MapFit.NamesReadable(cam.Scale, NameFont));
        Assert.False(MapFit.IsInside(bounds, cam, ViewW, ViewH), "the rest of the map is a pan away");
        Assert.True(MapFit.IsInside(Box(root), cam, ViewW, ViewH), "the root is on screen");
        Assert.True(MapFit.IsInside(Box(flagged), cam, ViewW, ViewH), "and so is the flagged branch");
        // Three columns are narrower than the card at that scale, so they are centred across it; the height is what overflows.
        Assert.Equal(ViewW / 2, (bounds.Left + bounds.Right) / 2 * cam.Scale + cam.Tx, 6);
        // And the map is not cut off at one end while the other end is empty: the first or the last row touches a margin.
        double top = bounds.Top * cam.Scale + cam.Ty, bottom = bounds.Bottom * cam.Scale + cam.Ty;
        Assert.True(top <= Margin + 1e-9 && bottom >= ViewH - Margin - 1e-9);
    }

    [Fact]
    public void The_Root_Wins_Over_A_Flagged_Branch_That_Cannot_Share_The_Screen_With_It()
    {
        // A root at the top and a flagged node 3,000 DIP below it: at 0.6 they are 1,800 px apart in a 420 px card.
        var content = new MapBounds(0, 0, 900, 3100);
        var root = new MapBounds(0, 0, 140, 52);
        var flagged = new MapBounds(760, 3048, 900, 3100);
        var cam = MapFit.Open(content, ViewW, ViewH, Margin, root, flagged);
        Assert.Equal(0.6, cam.Scale);
        Assert.True(MapFit.IsInside(root, cam, ViewW, ViewH));
    }

    [Fact]
    public void A_Map_That_Fits_At_The_Readable_Scale_Is_Fitted_And_Centred_As_Before()
    {
        var content = new MapBounds(0, 0, 1000, 400);   // (706 / 1000 = 0.706 across, 336 / 400 = 0.84 down)
        var whole = MapFit.Fit(content, ViewW, ViewH, Margin, 0.12, 1.0, new MapBounds(0, 150, 140, 250));
        var open = MapFit.Open(content, ViewW, ViewH, Margin, new MapBounds(0, 150, 140, 250));
        Assert.Equal(whole, open);
        Assert.Equal(0.706, open.Scale, 3);
        Assert.True(MapFit.IsInside(content, open, ViewW, ViewH));
    }

    [Fact]
    public void A_Map_Just_Under_The_Readable_Scale_Opens_At_It_And_One_Just_Over_Is_Fitted()
    {
        var under = new MapBounds(0, 0, 706 / 0.59, 100);
        var over = new MapBounds(0, 0, 706 / 0.61, 100);
        Assert.Equal(0.6, MapFit.Open(under, ViewW, ViewH, Margin, new MapBounds(0, 0, 140, 52)).Scale);
        Assert.Equal(0.61, MapFit.Open(over, ViewW, ViewH, Margin, new MapBounds(0, 0, 140, 52)).Scale, 6);
    }

    [Fact]
    public void A_Narrow_Tall_Map_At_The_Readable_Scale_Is_Centred_Across_The_Card_And_The_Root_Stays_In_View()
    {
        var content = new MapBounds(0, 0, 300, 2000);
        var root = new MapBounds(80, 0, 220, 52);
        var cam = MapFit.Open(content, ViewW, ViewH, Margin, root);
        Assert.Equal(0.6, cam.Scale);
        Assert.Equal(ViewW / 2, 150 * cam.Scale + cam.Tx, 6);
        Assert.True(MapFit.IsInside(root, cam, ViewW, ViewH));
    }

    // ------------------------------------------------------------------ names, or a hint, never blocks without a word

    [Theory]
    [InlineData(0.6, 15, true)]
    [InlineData(0.599, 15, false)]
    [InlineData(1.0, 15, true)]
    [InlineData(0.34, 15, false)]   // the earlier threshold drew bare blocks at 34 percent
    [InlineData(0.12, 15, false)]
    public void Names_Are_Drawn_Whenever_They_Would_Be_At_Least_Nine_Pixels(double scale, double font, bool drawn)
        => Assert.Equal(drawn, MapFit.NamesReadable(scale, font));

    [Fact]
    public void The_Open_Policy_Never_Leaves_A_Map_Whose_Names_Are_Hidden_And_Fit_Can_Still_Reach_Twelve_Percent()
    {
        Assert.True(MapFit.NamesReadable(MapFit.ReadableScale, NameFont));
        var huge = new MapBounds(0, 0, 20000, 20000);
        Assert.Equal(0.12, MapFit.Fit(huge, ViewW, ViewH, Margin, 0.12, 1.0).Scale);
        Assert.Equal(MapFit.ReadableScale, MapFit.Open(huge, ViewW, ViewH, Margin, new MapBounds(0, 9990, 140, 10042)).Scale);
    }

    [Fact]
    public void The_Canvas_Footer_Says_To_Zoom_In_While_The_Names_Are_Hidden_On_Both_Maps()
    {
        string map = View("MapCanvas.cs");
        Assert.Contains("public string ZoomHint =>", map);
        Assert.Contains("MapFit.NamesReadable(_scale, LabelSize) ? MapFit.ZoomInHint : \"\"", map);
        Assert.Contains("bool detail = MapFit.NamesReadable(_scale, LabelSize);", map);
        Assert.Equal("Zoom in to read the names", MapFit.ZoomInHint);
        Assert.Contains("nameof(Hint)", View("MapKey.xaml.cs"));
        Assert.Contains("Binding Hint, ElementName=Self", View("MapKey.xaml"));
        foreach (string view in new[] { "ProcessMapView.xaml", "FileMapView.xaml" })
            Assert.Contains("Hint=\"{Binding ZoomHint, ElementName=Map}\"", View(view));
    }

    [Fact]
    public void The_Opening_Camera_Uses_The_Policy_And_The_Fit_Button_Still_Fits_Everything_Down_To_Twelve_Percent()
    {
        string map = View("MapCanvas.cs");
        Assert.Contains("cam = MapFit.Open(_bounds, ActualWidth, ActualHeight, FitMargin, rootBox, flagged);", map);
        Assert.Contains("private const double FitMinScale = 0.12;", map);
        Assert.DoesNotContain("AutoMinScale", map);
        // Triage keeps its own canvas, untouched by the map's compact layout.
        Assert.DoesNotContain("MapLayout", View("MindMapCanvas.cs"));
    }
}
