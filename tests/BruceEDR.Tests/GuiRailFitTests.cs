using System.Globalization;
using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The rail must fit: brand, search box, every item under its heading and the machine card come to well under the 900 DIP a 1440 x 960
/// window (about 930 DIP of client area) gives the rail, with no scroll bar. Below that the items scroll in whole rows. And only
/// two items carry a number badge; the others with a count show a dot, with the count in their name and tooltip. The XAML is read as text
/// (the GUI is not referenced from the test project); the row arithmetic and the count rule are plain C# in ViewModels/Shell.
/// </summary>
public class GuiRailFitTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";
    private static readonly XNamespace V = "clr-namespace:BruceEDR.Gui.Views";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static XDocument Controls() => XDocument.Parse(Gui("Themes", "Controls.xaml"));

    private static XElement Style(string key)
        => Controls().Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == key);

    private static double Number(string key)
        => double.Parse(Controls().Root!.Elements().Single(e => e.Name.LocalName == "Double" && (string?)e.Attribute(X + "Key") == key).Value.Trim(), CultureInfo.InvariantCulture);

    private static double[] Thickness(string key)
        => Controls().Root!.Elements().Single(e => e.Name.LocalName == "Thickness" && (string?)e.Attribute(X + "Key") == key).Value
            .Split(',').Select(p => double.Parse(p, CultureInfo.InvariantCulture)).ToArray();

    private static double[] Margin(string? text)
        => (text ?? "0").Split(',').Select(p => double.Parse(p, CultureInfo.InvariantCulture)).ToArray();

    private static double Vertical(double[] t) => t.Length switch { 1 => 2 * t[0], 2 => 2 * t[1], _ => t[1] + t[3] };

    private static string Resolve(string? value, string key)
        => value is not null && value.StartsWith("{StaticResource " + key + "}") ? key : "";

    private static XElement Named(string name)
        => Style("Nav.Rail").Descendants().Single(e => (string?)e.Attribute(X + "Name") == name);

    private static XElement ItemTemplate() => Style("Nav.Item").Descendants(Wpf + "ControlTemplate").Single();

    /// <summary>The rail's height in DIP from the style values, wide rail, every item and heading in place and nothing scrolled.</summary>
    private static double RailHeight(out double items, out double headings, out double fixedParts)
    {
        // Brand and search box: the heights the template gives them, and the search box's margin.
        var brand = Named("brandRow");
        Assert.Equal("{StaticResource Nav.BrandHeight}", (string?)brand.Attribute("Height"));
        var find = Named("find");
        Assert.Equal("{StaticResource Nav.FindHeight}", (string?)find.Attribute("Height"));
        double search = Number("Nav.FindHeight") + Vertical(Margin((string?)find.Attribute("Margin")));

        // The card: its least height is a style setter (a tall rail), the border is inside it. It grows when the state sentence wraps (#110),
        // which a 1440 x 960 window has room for: the fit below is the card at its least.
        var card = Named("card");
        var setter = card.Descendants(Wpf + "Setter").First(s => (string?)s.Attribute("Property") == "MinHeight");
        Assert.Equal("{StaticResource Nav.CardHeight}", (string?)setter.Attribute("Value"));
        double cardHeight = Number("Nav.CardHeight");

        // The list: the grid's top margin, then a row per item and a heading per group.
        var list = Named("railScroll").Parent!;
        double gap = Vertical(Margin((string?)list.Attribute("Margin")));

        // An item is the height of its border plus the margin around it (the template's own values).
        var bd = ItemTemplate().Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "bd");
        Assert.Equal("{StaticResource Nav.ItemHeight}", (string?)bd.Attribute("Height"));
        Assert.Equal("{StaticResource Nav.ItemMargin}", (string?)bd.Attribute("Margin"));
        double row = Number("Nav.ItemHeight") + Vertical(Thickness("Nav.ItemMargin"));

        // A heading is a fixed-height line plus the margin around it.
        var box = ItemTemplate().Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "sectionBox");
        Assert.Equal("{StaticResource Nav.HeadingMargin}", (string?)box.Attribute("Margin"));
        var line = ItemTemplate().Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute(X + "Name") == "section");
        Assert.Equal("{StaticResource Nav.HeadingLine}", (string?)line.Attribute("Height"));
        double heading = Number("Nav.HeadingLine") + Vertical(Thickness("Nav.HeadingMargin"));

        items = RailLayout.Entries.Count * row;
        headings = RailLayout.Groups.Count * heading;
        fixedParts = Number("Nav.BrandHeight") + search + cardHeight + gap;
        return items + headings + fixedParts;
    }

    [Fact]
    public void The_Whole_Rail_Fits_900_DIP_With_Room_To_Spare()
    {
        double total = RailHeight(out double items, out double headings, out double fixedParts);
        Assert.Equal(16, RailLayout.Entries.Count);
        Assert.Equal(5, RailLayout.Groups.Count);
        Assert.Equal(16 * 34, items);          // 32 DIP row and a DIP above and below
        Assert.Equal(5 * 27, headings);        // 13 DIP line, 10 above and 4 below
        Assert.Equal(73 + 40 + 74 + 2, fixedParts);
        Assert.Equal(868, total);
        // A 1440 x 960 window leaves about 930 DIP of client area at 100 %; the rail must fit 900 with a clear margin, so no scroll bar
        // and no half-cut row appear at that size.
        Assert.True(total <= 900 - 20, "the rail is " + total + " DIP tall");
        Assert.True(Number("Nav.ItemHeight") >= 32, "an item must stay a comfortable target");
    }

    [Fact]
    public void The_Tall_Card_Is_Never_Shorter_Than_Its_Three_Lines_And_The_Short_One_Is_Shorter_Than_The_Tall_One()
    {
        // Name 13, status 11.5, detail 10 and their gaps: about 49 DIP of text, in a card 74 DIP tall with 8 above and below plus the hairline.
        Assert.True(Number("Nav.CardHeight") - 1 - 16 >= 49);
        Assert.True(Number("Nav.CardHeightShort") < Number("Nav.CardHeight"));
        Assert.True(Number("Nav.CardHeightShort") - 1 - 12 >= 33);   // the short card keeps two lines
    }

    // ------------------------------------------------------------------ whole rows when it scrolls

    private static double[] Rows()
        => RailLayout.Entries.Select(e => Number("Nav.ItemHeight") + 2 * Thickness("Nav.ItemMargin")[1]
                                          + (RailLayout.StartsGroup(e.TabIndex) ? Number("Nav.HeadingLine") + Vertical(Thickness("Nav.HeadingMargin")) : 0)).ToArray();

    [Fact]
    public void A_Rail_That_Fits_Does_Not_Scroll()
    {
        var rows = Rows();
        var tops = RailSnap.Tops(rows);
        double extent = rows.Sum();
        Assert.Equal(16 * 34 + 5 * 27, extent);
        Assert.Equal(0, RailSnap.MaxOffset(tops, extent, extent));
        Assert.Equal(0, RailSnap.MaxOffset(tops, extent, extent + 100));
        Assert.Equal(0, RailSnap.Snap(37, tops, 0));
    }

    [Theory]
    [InlineData(300)]
    [InlineData(333.5)]
    [InlineData(420)]
    [InlineData(518)]
    [InlineData(641)]
    public void A_Short_Rail_Only_Rests_On_The_Top_Of_A_Row(double viewport)
    {
        var rows = Rows();
        var tops = RailSnap.Tops(rows);
        double extent = rows.Sum();
        double max = RailSnap.MaxOffset(tops, extent, viewport);
        Assert.Contains(max, tops);                          // the last position is a row top too
        Assert.True(max + viewport >= extent);               // and the last row is wholly in view there
        for (double wanted = -20; wanted <= extent + 20; wanted += 7.3)
        {
            double at = RailSnap.Snap(wanted, tops, max);
            Assert.Contains(at, tops);                       // never mid-row, never a sliced heading
            Assert.InRange(at, 0, max);
        }
        // The wheel, the arrows and the page keys all go from row top to row top, up and back again.
        double walk = 0;
        while (walk < max) { double next = RailSnap.Next(walk, tops, max); Assert.True(next > walk); Assert.Contains(next, tops); walk = next; }
        Assert.Equal(max, walk);
        while (walk > 0) { double prev = RailSnap.Previous(walk, tops); Assert.True(prev < walk); Assert.Contains(prev, tops); walk = prev; }
    }

    [Fact]
    public void Bringing_The_Selected_Item_Into_View_Never_Leaves_A_Cut_Row_At_The_Top()
    {
        var rows = Rows();
        var tops = RailSnap.Tops(rows);
        double extent = rows.Sum(), viewport = 420, max = RailSnap.MaxOffset(tops, extent, viewport);
        foreach (var offset in tops.Where(t => t <= max))
            for (int i = 0; i < rows.Length; i++)
            {
                double to = RailSnap.Reveal(tops[i], tops[i] + rows[i], offset, viewport, tops, max);
                Assert.Contains(to, tops);
                Assert.True(tops[i] >= to - 0.01 && tops[i] + rows[i] <= to + viewport + 0.01, "row " + i + " is whole in view from " + offset);
            }
    }

    [Fact]
    public void The_Panel_Scrolls_By_Rows_And_The_Rail_Marks_The_Cut_On_Purpose()
    {
        string panel = Gui("Views", "RailPanel.cs");
        Assert.Contains("class RailPanel : Panel, IScrollInfo", panel);
        Assert.Contains("RailSnap.Snap(", panel);
        Assert.Contains("RailSnap.Reveal(", panel);
        Assert.Contains("public void LineDown()", panel);

        var scroll = Named("railScroll");
        Assert.Equal("True", (string?)scroll.Attribute("CanContentScroll"));
        Assert.Equal("Auto", (string?)scroll.Attribute("VerticalScrollBarVisibility"));
        // A hairline and a short fade show at an edge that has more behind it, and only then.
        var rail = Style("Nav.Rail");
        foreach (var (fade, flag) in new[] { ("fadeTop", "(v:Nav.MoreAbove)"), ("fadeBottom", "(v:Nav.MoreBelow)") })
        {
            Assert.Equal("Collapsed", (string?)Named(fade).Attribute("Visibility"));
            var trigger = rail.Descendants(Wpf + "DataTrigger").Single(t => ((string?)t.Attribute("Binding"))!.Contains(flag));
            Assert.Contains("ElementName=railScroll", (string?)trigger.Attribute("Binding"));
            Assert.Equal(fade, (string?)trigger.Element(Wpf + "Setter")!.Attribute("TargetName"));
        }
        string nav = Gui("Views", "Nav.cs");
        Assert.Contains("viewer.ScrollChanged += OnRailScrolled;", nav);
    }

    // ------------------------------------------------------------------ a number on two items, a dot on the rest

    [Fact]
    public void Only_Incident_Triage_And_Live_Events_Carry_A_Number()
    {
        var numbered = RailLayout.Entries.Where(e => RailCounts.ShowsNumber(e.Title)).Select(e => e.Title).ToArray();
        Assert.Equal(new[] { "Live events", "Incident triage" }, numbered.OrderBy(t => RailLayout.Position(RailLayout.Entries.First(e => e.Title == t).TabIndex)));
        Assert.Equal(2, numbered.Length);

        // Every item that has a count in the window names what it counts, so the dot loses no information.
        var main = XDocument.Parse(Gui("MainWindow.xaml"));
        var counted = main.Descendants(Wpf + "TabItem").Where(t => t.Attributes().Any(a => a.Name == V + "Nav.Badge")).Select(t => (string)t.Attribute("Header")!).ToList();
        Assert.Equal(8, counted.Count);   // the same eight counts as before: nothing removed
        foreach (var title in counted) Assert.NotEqual("", RailCounts.Noun(title));
        foreach (var title in RailLayout.Entries.Select(e => e.Title).Except(counted)) Assert.Equal("", RailCounts.Noun(title));

        // Nav.ApplyRail marks the two, and the template reads it.
        Assert.Contains("SetNumbered(tab, RailCounts.ShowsNumber(entry.Title))", Gui("Views", "Nav.cs"));
        var triggers = ItemTemplate().Descendants(Wpf + "Trigger").ToList();
        var notNumbered = triggers.Single(t => (string?)t.Attribute("Property") == "v:Nav.Numbered" && (string?)t.Attribute("Value") == "False");
        Assert.Contains(notNumbered.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "badge" && (string?)s.Attribute("Value") == "Collapsed");
        Assert.Contains(notNumbered.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "quiet" && (string?)s.Attribute("Value") == "Visible");
        // No count, no dot: that trigger comes last of the three, so it wins.
        var order = ItemTemplate().Descendants(Wpf + "Trigger").Select(t => (string?)t.Attribute("Property")).ToList();
        Assert.True(order.IndexOf("v:Nav.Numbered") < order.IndexOf("v:Nav.Badge"));
        var none = triggers.Single(t => (string?)t.Attribute("Property") == "v:Nav.Badge");
        Assert.Contains(none.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "quiet" && (string?)s.Attribute("Value") == "Collapsed");
    }

    [Theory]
    [InlineData("Incident triage", 3, "Incident triage, incidents: 3")]
    [InlineData("Live events", 12, "Live events, unread alerts: 12")]
    [InlineData("Process map", 2, "Process map, flagged processes: 2")]
    [InlineData("File map", 5, "File map, melted files: 5")]
    [InlineData("Dashboard", 1, "Dashboard, flagged processes: 1")]
    [InlineData("API surface", 4, "API surface, beaconing endpoints: 4")]
    [InlineData("Watchlist", 6, "Watchlist, armed entries: 6")]
    [InlineData("Scout", 7, "Scout, armed rules: 7")]
    [InlineData("Scout", 0, "Scout")]
    [InlineData("Insights", 9, "Insights")]
    public void A_Count_Is_In_The_Items_Name_Whether_It_Shows_As_A_Number_Or_A_Dot(string title, int count, string name)
        => Assert.Equal(name, RailCounts.Describe(title, count));

    [Fact]
    public void Compact_Mode_Keeps_The_Icon_Rail_The_Dot_The_Names_And_The_Tooltip()
    {
        var compact = ItemTemplate().Descendants(Wpf + "Trigger").Single(t => (string?)t.Attribute("Property") == "v:Nav.Compact");
        Assert.Contains(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "titleBox" && (string?)s.Attribute("Value") == "Collapsed");
        Assert.Contains(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "dot" && (string?)s.Attribute("Value") == "Visible");
        Assert.Contains(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "quiet" && (string?)s.Attribute("Value") == "Collapsed");
        Assert.Contains(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "bd" && (string?)s.Attribute("Value") == "{StaticResource Nav.ItemMarginCompact}");
        // The row is the same height in compact mode, and the icon rail is still 68 DIP wide under 1080.
        Assert.Equal(1, Thickness("Nav.ItemMarginCompact")[1]);
        Assert.Equal(RailLayout.CompactWidth, 68);
        Assert.True(RailLayout.IsCompact(1079) && !RailLayout.IsCompact(1080));
        // The name is the same in compact mode (an icon alone says nothing to a screen reader), and the tooltip carries the count and the key.
        var item = Style("Nav.Item");
        Assert.Contains(item.Elements(Wpf + "Setter"), s => (string?)s.Attribute("Property") == "AutomationProperties.Name");
        Assert.Contains(ItemTemplate().Descendants(Wpf + "Border.ToolTip"), _ => true);
        Assert.True(RailHeight(out _, out _, out _) <= 900);
    }
}
