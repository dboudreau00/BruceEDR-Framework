using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The desktop app's tags are squared, not capsules: a small badge, tag or filter label with a corner radius of half its
/// height is the rounded "pill" look that generated interfaces overuse and that says nothing about what the label means.
/// The screens are read as text (the GUI is not referenced from the test project). A border with a large radius must be
/// a circle or tile (equal width and height), a card or banner (real vertical padding), the logo in its ring, or the
/// toggle switch track. Anything else is a tag and keeps the small radius of <c>Pill</c>: the shared tag radius
/// (<c>Radius.Chip</c>, 6 in the 3.10 theme; it was 3 before) that the owner's reference uses for every chip and tag.
/// </summary>
public class GuiShapeTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";
    private const double LargestTagRadius = 6;
    private const double CapsuleFrom = 9;

    private static IEnumerable<string> XamlFiles()
    {
        string root = TeachingFixtures.RepoFile("gui", "BruceEDR.Gui");
        return Directory.EnumerateFiles(root, "*.xaml", SearchOption.AllDirectories)
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar)
                     && !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar));
    }

    private static double[] Numbers(string? text)
        => (text ?? "").Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(p => double.TryParse(p, NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : double.NaN).ToArray();

    /// <summary>A radius written as a number, or as a <c>{StaticResource Radius.X}</c> that is looked up in the palette.</summary>
    private static double[] Radius(string? value)
    {
        var shared = System.Text.RegularExpressions.Regex.Match(value ?? "", @"^\{StaticResource (?<key>[\w.]+)\}$");
        if (!shared.Success) return Numbers(value);
        var palette = XDocument.Load(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Themes", "Palette.xaml"));
        var entry = palette.Descendants().Single(e => e.Name.LocalName == "CornerRadius" && (string?)e.Attribute(X + "Key") == shared.Groups["key"].Value);
        return Numbers(entry.Value);
    }

    private static double VerticalPadding(string? padding)
    {
        var n = Numbers(padding);
        return n.Length switch { 1 => n[0] * 2, 2 => n[1] * 2, 4 => n[1] + n[3], _ => 0 };
    }

    [Fact]
    public void The_Pill_Style_And_The_Rail_Badge_Are_Squared_Tags()
    {
        var themes = XDocument.Load(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Themes", "Controls.xaml"));
        var pill = themes.Descendants(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Pill");
        var radius = pill.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "CornerRadius");
        Assert.True(Radius((string?)radius.Attribute("Value")).Single() <= LargestTagRadius, "the Pill style is a squared tag");

        var badge = themes.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "badge");
        Assert.True(Numbers((string?)badge.Attribute("CornerRadius")).Single() <= LargestTagRadius, "the rail badge is a squared tag");
    }

    [Fact]
    public void Shared_Radii_Stay_Small()
    {
        var palette = XDocument.Load(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Themes", "Palette.xaml"));
        foreach (var key in new[] { "Radius.Control", "Radius.Chip" })
        {
            var r = palette.Descendants().Single(e => e.Name.LocalName == "CornerRadius" && (string?)e.Attribute(X + "Key") == key);
            Assert.True(Numbers(r.Value).Single() < CapsuleFrom, key + " is a small radius, not a capsule");
        }
    }

    [Fact]
    public void No_Border_Is_A_Capsule_Tag()
    {
        var offenders = new List<string>();
        foreach (var file in XamlFiles())
        {
            var doc = XDocument.Load(file, LoadOptions.SetLineInfo);
            foreach (var border in doc.Descendants(Wpf + "Border"))
            {
                // A shared radius ({StaticResource ...}) is checked once, in Shared_Radii_Stay_Small.
                var radii = Numbers((string?)border.Attribute("CornerRadius")).Where(r => !double.IsNaN(r)).ToArray();
                if (radii.Length == 0 || radii.Max() < CapsuleFrom) continue;

                double w = Numbers((string?)border.Attribute("Width")).FirstOrDefault(double.NaN);
                double h = Numbers((string?)border.Attribute("Height")).FirstOrDefault(double.NaN);
                bool circleOrTile = !double.IsNaN(w) && !double.IsNaN(h) && w == h;
                bool card = VerticalPadding((string?)border.Attribute("Padding")) >= 12;
                bool logo = border.Descendants(Wpf + "Image").Any();
                bool track = (string?)border.Attribute(X + "Name") == "track";
                if (circleOrTile || card || logo || track) continue;

                int line = ((IXmlLineInfo)border).LineNumber;
                offenders.Add($"{Path.GetRelativePath(TeachingFixtures.RepoFile("gui"), file)}:{line} CornerRadius={border.Attribute("CornerRadius")!.Value}");
            }
        }
        Assert.True(offenders.Count == 0, "capsule tags (use the Pill style or a radius of 4 or less): " + string.Join("; ", offenders));
    }

    [Fact]
    public void The_Drawn_Map_Nodes_And_Badges_Are_Not_Capsules()
    {
        // The maps are drawn in code, so the XAML test above cannot see them. Every rounded rectangle there keeps a small
        // radius, except the hover card, which is a card.
        string file = TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "MapCanvas.cs");
        var offenders = new List<string>();
        var call = new System.Text.RegularExpressions.Regex(@"DrawRoundedRectangle\(.*,\s*(?<rect>\w+),\s*(?<x>[\w.+ ]+),\s*(?<y>[\w.+ ]+)\);");
        var lines = File.ReadAllLines(file);
        for (int i = 0; i < lines.Length; i++)
        {
            var m = call.Match(lines[i]);
            if (!m.Success || m.Groups["rect"].Value == "card") continue;
            if (double.TryParse(m.Groups["x"].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var r) && r >= CapsuleFrom)
                offenders.Add($"MapCanvas.cs:{i + 1} radius {r}");
        }
        Assert.True(offenders.Count == 0, "capsule shapes on the map: " + string.Join("; ", offenders));

        string text = File.ReadAllText(file);
        var radius = System.Text.RegularExpressions.Regex.Match(text, @"double radius = n\.Kind == MapKind\.Root \? (\d+) : n\.Kind == MapKind\.Group \? (\d+) : (\d+);");
        Assert.True(radius.Success, "the node radius line moved: update this test");
        foreach (System.Text.RegularExpressions.Group g in radius.Groups.Values.Skip(1))
            Assert.True(double.Parse(g.Value, CultureInfo.InvariantCulture) < CapsuleFrom, "map node radius " + g.Value);
    }

    [Fact]
    public void No_Nav_Item_Carries_An_AI_Tag_And_The_Control_Replay_Is_Labelled_Benign()
    {
        string main = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "MainWindow.xaml"));
        Assert.DoesNotContain("Nav.Flag=\"AI\"", main);

        // The education false-positive control is a benign trace though its name does not say so: the set-up list tags it
        // BENIGN from the exercise file, not from the name.
        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "SetupViewModel.cs"));
        Assert.Contains("IsControl = IsEducationIncident(file) && ExerciseCatalog.Load(file, out _)?.Info.FalsePositive == true", vm);
        Assert.Contains("IsBenign => IsControl ||", vm);
    }
}
