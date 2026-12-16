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
/// toggle switch track. Anything else is a tag and keeps the small radius of <c>Pill</c>.
/// </summary>
public class GuiShapeTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";
    private const double LargestTagRadius = 4;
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
        Assert.True(Numbers((string?)radius.Attribute("Value")).Single() <= LargestTagRadius, "the Pill style is a squared tag");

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
}
