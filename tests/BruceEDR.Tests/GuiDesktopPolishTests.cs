using System.Globalization;
using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Scout;
using Xunit;
using Xunit.Abstractions;

namespace BruceEDR.Tests;

/// <summary>
/// #105, the desktop items, checked against the code as 3.10 rebuilt it (the 3.9.3 fixes were made on the old rail and pages). What each
/// item stands on is named in the tests that already cover it (see the hand-back); these two add what was missing: the exact 150 % case
/// the report came from, the structure that keeps the machine card from covering a rail row, and the time the Scout step of Stop takes.
/// </summary>
public class GuiDesktopPolishTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private readonly ITestOutputHelper _out;
    public GuiDesktopPolishTests(ITestOutputHelper output) => _out = output;

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static XDocument Controls() => XDocument.Parse(Gui("Themes", "Controls.xaml"));

    private static double Number(string key)
        => double.Parse(Controls().Root!.Elements().Single(e => e.Name.LocalName == "Double" && (string?)e.Attribute(X + "Key") == key).Value.Trim(), CultureInfo.InvariantCulture);

    private static double[] Thickness(string key)
        => Controls().Root!.Elements().Single(e => e.Name.LocalName == "Thickness" && (string?)e.Attribute(X + "Key") == key).Value
            .Split(',').Select(p => double.Parse(p, CultureInfo.InvariantCulture)).ToArray();

    private static double Vertical(double[] t) => t.Length switch { 1 => 2 * t[0], 2 => 2 * t[1], _ => t[1] + t[3] };

    private static double[] Margin(string? text)
        => (text ?? "0").Split(',').Select(p => double.Parse(p, CultureInfo.InvariantCulture)).ToArray();

    private static XElement Rail() => Controls().Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Nav.Rail");

    private static XElement Named(string name) => Rail().Descendants().Single(e => (string?)e.Attribute(X + "Name") == name);

    /// <summary>The height of each rail row in DIP, a group's heading included on its first row (the same arithmetic RailPanel measures with).</summary>
    private static double[] Rows()
        => RailLayout.Entries.Select(e => Number("Nav.ItemHeight") + 2 * Thickness("Nav.ItemMargin")[1]
                                          + (RailLayout.StartsGroup(e.TabIndex) ? Number("Nav.HeadingLine") + Vertical(Thickness("Nav.HeadingMargin")) : 0)).ToArray();

    // ------------------------------------------------------------------ item 1: the rail at 150 % on a 1600 x 900 screen

    [Fact]
    public void At_150_Percent_On_A_1600_By_900_Screen_Detection_Lab_And_Every_Other_Row_Can_Be_Shown_Whole_Above_The_Card()
    {
        // 900 px at 150 % is 600 DIP. A maximised window has that less the taskbar (48 px, 32 DIP), its own title bar (about 32 DIP) and the
        // window's status bar (the row of MainWindow.xaml that is 34 DIP high). The rail takes the whole of what is left.
        var statusBar = XDocument.Parse(Gui("MainWindow.xaml")).Descendants(Wpf + "Border")
            .Single(b => (string?)b.Attribute("Grid.Row") == "3" && b.Attribute("Height") is not null);
        double dock = 900 / 1.5 - 32 - 32 - double.Parse((string)statusBar.Attribute("Height")!, CultureInfo.InvariantCulture);
        Assert.True(dock < 620, "a rail this short takes the short card (Nav.Short, 620)");

        // Brand row, the search box with its margin, the card at the short measure, the gap above the list: what the rail keeps for itself.
        double kept = Number("Nav.BrandHeight") + Number("Nav.FindHeight") + Vertical(Margin((string?)Named("find").Attribute("Margin")))
                      + Number("Nav.CardHeightShort") + Vertical(Margin((string?)Named("railScroll").Parent!.Attribute("Margin")));
        double viewport = dock - kept;
        var rows = Rows();
        var tops = RailSnap.Tops(rows);
        double extent = rows.Sum();
        double max = RailSnap.MaxOffset(tops, extent, viewport);
        Assert.True(extent > viewport, $"the rail scrolls here ({extent} DIP of rows in {viewport})");
        Assert.Contains(max, tops);                                           // it ends on the top of a row ...
        Assert.True(max + viewport >= extent - 0.01);                         // ... with the last row whole above the card

        int lab = RailLayout.Entries.ToList().FindIndex(e => e.Title == "Detection lab");
        Assert.True(lab > 0 && lab < rows.Length - 1, "Detection lab is a middle row of the rail");
        foreach (double offset in tops.Where(t => t <= max))
            for (int i = 0; i < rows.Length; i++)
            {
                double to = RailSnap.Reveal(tops[i], tops[i] + rows[i], offset, viewport, tops, max);
                Assert.Contains(to, tops);                                    // never mid-row, so no row is cut at the top
                Assert.True(tops[i] >= to - 0.01 && tops[i] + rows[i] <= to + viewport + 0.01,
                    $"{RailLayout.Entries[i].Title} is not whole in view when it is chosen from offset {offset} (viewport {viewport})");
            }
        // Walking down the list with the wheel or the arrows reaches Detection lab on a row top, with the row whole.
        double walk = 0;
        bool seen = false;
        while (true)
        {
            if (tops[lab] >= walk - 0.01 && tops[lab] + rows[lab] <= walk + viewport + 0.01) seen = true;
            if (walk >= max) break;
            double next = RailSnap.Next(walk, tops, max);
            Assert.True(next > walk);
            walk = next;
        }
        Assert.True(seen, "scrolling a row at a time shows Detection lab whole at some step");
    }

    [Fact]
    public void The_Machine_Card_Is_Docked_Below_The_Scrolling_List_So_It_Cannot_Cover_A_Row()
    {
        // The report: "Detection lab is half hidden behind the status box". The card is not laid over the list: it is docked to the bottom of
        // the rail's own panel, and the list is the panel's last child with no dock of its own, so it takes only what the brand, the search
        // box and the card leave.
        var card = Named("card");
        var dock = card.Parent!;
        Assert.Equal(Wpf + "DockPanel", dock.Name);
        Assert.Equal("Bottom", (string?)card.Attribute("DockPanel.Dock"));
        var order = dock.Elements().ToList();
        var list = order.Last();
        Assert.Equal(Wpf + "Grid", list.Name);
        Assert.Null(list.Attribute("DockPanel.Dock"));
        Assert.Contains(list.Descendants(), e => (string?)e.Attribute(X + "Name") == "railScroll");
        Assert.True(order.IndexOf(card) < order.IndexOf(list), "the card is declared before the list, so the list gets what is left");
        Assert.Equal("Top", (string?)order.Single(e => (string?)e.Attribute(X + "Name") == "brandRow").Attribute("DockPanel.Dock"));
        Assert.Equal("Top", (string?)order.Single(e => (string?)e.Attribute(X + "Name") == "find").Attribute("DockPanel.Dock"));
        // Nothing is stacked over the others: no element of the rail lifts itself above its neighbours.
        Assert.DoesNotContain(dock.Descendants(), e => e.Attribute("Panel.ZIndex") is not null);
        // The card's text wraps and the card grows (MinHeight, not Height), and the list takes what that leaves: see GuiHeadlineWrapTests.
        Assert.DoesNotContain(card.Descendants(Wpf + "Setter"), s => (string?)s.Attribute("Property") == "Height");
    }

    // ------------------------------------------------------------------ item 5: the Scout step of Stop

    [Fact]
    public void The_Scout_Step_Of_Stop_Is_A_Few_Small_Reads_And_Takes_A_Fraction_Of_The_Half_Second_3_9_2_Measured()
    {
        // StopEngine hands the Scout tab the offline service (AttachScout(ScoutWiring.Offline(...)), the "scout" step of the stop timings in
        // the app log): ScoutService.Offline builds it and ScoutViewModel.AttachService reads the config again and asks it for its status.
        // The lab measured about 0.5 s in 3.9.2 and about 0.1 s later; here the same two calls run on the shipped config, in a temp folder,
        // and the best of seven runs is judged so that a busy machine cannot fail it. Nothing is written.
        string dir = Links.NewDir();
        try
        {
            string config = Path.Combine(dir, "bruce.config.json");
            File.Copy(TeachingFixtures.RepoFile("bruce.config.json"), config);
            var paths = new ScoutPaths(Path.Combine(dir, "scout"), "Local\\BruceEDR-Scout-Test-" + Guid.NewGuid().ToString("N"),
                p => { Directory.CreateDirectory(p); return null; });
            var view = new ScoutViewModel(config);
            view.AttachService(ScoutService.Offline(config, paths, null, null, "the desktop app"));   // the tab has been attached once, as in a window that ran

            var times = new List<double>();
            for (int run = 0; run < 7; run++)
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                var service = ScoutService.Offline(config, paths, null, null, "the desktop app");      // ScoutWiring.Offline
                view.AttachService(service);                                                            // MainViewModel.AttachScout
                times.Add(clock.Elapsed.TotalMilliseconds);
            }
            double best = times.Min();
            _out.WriteLine("Scout step of Stop, 7 runs in ms: " + string.Join(", ", times.Select(t => t.ToString("F1", CultureInfo.InvariantCulture)))
                           + $"; best {best.ToString("F1", CultureInfo.InvariantCulture)}");
            Assert.True(best < 500, $"the Scout step of Stop took {best:F0} ms at its best; 3.9.2 took about 500 ms in the lab");
            Assert.False(Directory.Exists(paths.Root), "reading Scout's state must never create its folder");
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void The_Stop_Timings_Name_The_Scout_Step_So_The_Lab_Can_Read_It_From_The_App_Log()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int stop = vm.IndexOf("private void StopEngine()", StringComparison.Ordinal);
        Assert.True(stop > 0);
        string body = vm[stop..vm.IndexOf("public IReadOnlyList<string> StopAfterFailure()", stop, StringComparison.Ordinal)];
        int scout = body.IndexOf("AttachScout(ScoutWiring.Offline(_configPath));", StringComparison.Ordinal);
        Assert.True(scout > 0 && body.IndexOf("Step(\"scout\");", scout, StringComparison.Ordinal) > scout);
        Assert.Contains("stop timings: {string.Join(\", \", stopSteps)}", body);
    }
}
