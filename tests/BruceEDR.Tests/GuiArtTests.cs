using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The logo and the page illustrations. The vector drawings in Themes/Art.xaml are read as text (the GUI is not referenced
/// from the test project, so nothing here can load WPF): the three public keys must exist, be frozen and draw something, every
/// StaticResource must point at a key defined earlier in the file (WPF resolves them in file order, at run time), and the
/// logo's path data must be the very geometry that tools/render-brand.py draws the icon files from.
/// </summary>
public class GuiArtTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";
    private static readonly XNamespace Mc = "http://schemas.openxmlformats.org/markup-compatibility/2006";
    private static readonly XNamespace Po = "http://schemas.microsoft.com/winfx/2006/xaml/presentation/options";

    private static readonly string[] PublicKeys = { "Art.Brand", "Art.Exercises", "Art.Setup" };

    private static string Gui(params string[] parts) => TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray());

    private static XDocument Art() => XDocument.Load(Gui("Themes", "Art.xaml"), LoadOptions.SetLineInfo);

    private static string? Key(XElement e) => (string?)e.Attribute(X + "Key");

    // ---------------------------------------------------------------------------------------------------- the drawings

    [Fact]
    public void Art_Defines_The_Three_Drawings_Frozen_And_Not_Empty()
    {
        var doc = Art();
        Assert.Equal(Wpf + "ResourceDictionary", doc.Root!.Name);

        // The app merges it after the palette and before the control styles: a StaticResource in Controls.xaml (the rail's
        // logo is drawn there) only finds dictionaries merged ahead of it, and Art.xaml needs nothing from the palette.
        string app = File.ReadAllText(Gui("App.xaml"));
        int palette = app.IndexOf("Themes/Palette.xaml", StringComparison.Ordinal);
        int art = app.IndexOf("Themes/Art.xaml", StringComparison.Ordinal);
        int controls = app.IndexOf("Themes/Controls.xaml", StringComparison.Ordinal);
        Assert.True(art > palette && palette >= 0, "App.xaml does not merge Themes/Art.xaml after the palette");
        Assert.True(art < controls, "App.xaml must merge Themes/Art.xaml before Themes/Controls.xaml");

        var byKey = doc.Root.Elements().Where(e => Key(e) is not null).ToDictionary(e => Key(e)!);
        foreach (var key in PublicKeys)
        {
            Assert.True(byKey.TryGetValue(key, out var image), key + " is not defined in Themes/Art.xaml");
            Assert.Equal(Wpf + "DrawingImage", image!.Name);
            Assert.True(IsFrozen(image), key + " is not marked po:Freeze=\"True\"");

            int drawn = CountDrawings(image, byKey, new HashSet<string>());
            Assert.True(drawn >= (key == "Art.Brand" ? 2 : 20), key + " draws only " + drawn + " shapes");

            // The image keeps the artwork's own box (the SVG viewBox) whatever the shapes touch.
            var group = image.Descendants(Wpf + "DrawingGroup").First();
            string clip = (string?)group.Attribute("ClipGeometry") ?? "";
            Assert.Equal(key == "Art.Brand" ? "M0,0 L40,0 L40,44 L0,44 Z" : "M0,0 L440,0 L440,220 L0,220 Z", clip);
        }
    }

    [Fact]
    public void Every_Resource_In_Art_Is_Frozen_And_The_Namespace_Is_Ignorable_For_Older_Readers()
    {
        var root = Art().Root!;
        var ignorable = ((string?)root.Attribute(Mc + "Ignorable") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains("po", ignorable);
        Assert.Equal(Po.NamespaceName, root.GetNamespaceOfPrefix("po")?.NamespaceName);

        var loose = root.Elements().Where(e => !IsFrozen(e)).Select(e => Key(e) ?? e.Name.LocalName).ToList();
        Assert.True(loose.Count == 0, "resources without po:Freeze: " + string.Join(", ", loose));
    }

    [Fact]
    public void Art_Only_Uses_A_Resource_After_It_Is_Defined()
    {
        var doc = Art();
        var order = new Dictionary<string, int>();
        int i = 0;
        foreach (var e in doc.Root!.Elements())
        {
            string? key = Key(e);
            Assert.True(key is not null, "every resource in Themes/Art.xaml needs an x:Key (line " + ((System.Xml.IXmlLineInfo)e).LineNumber + ")");
            Assert.True(order.TryAdd(key!, i), "duplicate key " + key);
            i++;
        }

        i = 0;
        foreach (var e in doc.Root.Elements())
        {
            foreach (var used in References(e))
            {
                Assert.True(order.TryGetValue(used, out int at), Key(e) + " uses " + used + ", which is not defined in Themes/Art.xaml");
                Assert.True(at < i, Key(e) + " uses " + used + " before it is defined; StaticResource is resolved in file order");
            }
            i++;
        }
    }

    [Fact]
    public void Every_Path_In_Art_Is_Valid_Path_Markup()
    {
        var doc = Art();
        int checkedPaths = 0;
        foreach (var e in doc.Descendants())
        {
            string? data = e.Name.LocalName switch
            {
                "StreamGeometry" => e.Value,
                "GeometryDrawing" => (string?)e.Attribute("Geometry"),
                "DrawingGroup" => (string?)e.Attribute("ClipGeometry"),
                _ => null,
            };
            if (data is null || data.StartsWith("{", StringComparison.Ordinal)) continue;
            var ex = Record.Exception(() => CanonicalPath(data, out _));
            Assert.True(ex is null, e.Name.LocalName + " at line " + ((System.Xml.IXmlLineInfo)e).LineNumber + ": " + ex?.Message);
            checkedPaths++;
        }
        Assert.True(checkedPaths >= 15, "expected to find the artwork's paths, found " + checkedPaths);
    }

    [Fact]
    public void The_Logo_Vector_Is_The_Geometry_The_Icon_Files_Are_Drawn_From()
    {
        string script = File.ReadAllText(TeachingFixtures.RepoFile("tools", "render-brand.py"));
        string shield = Regex.Match(script, "^SHIELD = \"([^\"]+)\"", RegexOptions.Multiline).Groups[1].Value;
        string glyph = Regex.Match(script, "^GLYPH = \"([^\"]+)\"", RegexOptions.Multiline).Groups[1].Value;
        Assert.NotEmpty(shield);
        Assert.NotEmpty(glyph);

        var brand = Art().Root!.Elements().Single(e => Key(e) == "Art.Brand");
        var drawings = brand.Descendants(Wpf + "GeometryDrawing").Where(d => (string?)d.Attribute("Brush") != "Transparent").ToList();
        Assert.Equal(2, drawings.Count);

        Assert.Equal(CanonicalPath(shield, out _), CanonicalPath((string)drawings[0].Attribute("Geometry")!, out _));

        // The glyph is cut with the even-odd rule in the script and in the drawing ("F0").
        var xamlGlyph = CanonicalPath((string)drawings[1].Attribute("Geometry")!, out string? rule);
        Assert.Equal("0", rule);
        Assert.Equal(CanonicalPath(glyph, out _), xamlGlyph);
    }

    private static bool IsFrozen(XElement e) => string.Equals((string?)e.Attribute(Po + "Freeze"), "True", StringComparison.Ordinal);

    /// <summary>The keys a resource refers to, as {StaticResource Key} in an attribute or as a StaticResource element.</summary>
    private static IEnumerable<string> References(XElement e)
    {
        var attr = new Regex(@"\{StaticResource\s+([A-Za-z0-9_.]+)\s*\}");
        foreach (var el in e.DescendantsAndSelf())
        {
            foreach (var a in el.Attributes())
                foreach (Match m in attr.Matches(a.Value))
                    yield return m.Groups[1].Value;
            if (el.Name == Wpf + "StaticResource" && (string?)el.Attribute("ResourceKey") is { } key)
                yield return key;
        }
    }

    /// <summary>How many shapes a drawing paints, following StaticResource elements into the building blocks it uses.</summary>
    private static int CountDrawings(XElement e, IReadOnlyDictionary<string, XElement> defined, HashSet<string> visiting)
    {
        int n = 0;
        foreach (var el in e.DescendantsAndSelf())
        {
            if (el.Name == Wpf + "GeometryDrawing" && (string?)el.Attribute("Brush") != "Transparent") n++;
            if (el.Name == Wpf + "StaticResource" && (string?)el.Attribute("ResourceKey") is { } key
                && defined.TryGetValue(key, out var part) && visiting.Add(key))
            {
                n += CountDrawings(part, defined, visiting);
                visiting.Remove(key);
            }
        }
        return n;
    }

    /// <summary>
    /// Path data (WPF path markup or SVG path data) as absolute segments, so two spellings of one outline compare equal.
    /// Understands M L H V Q Z in both cases and the F0 / F1 fill-rule prefix; throws on anything else or on a wrong argument count.
    /// </summary>
    private static List<string> CanonicalPath(string data, out string? fillRule)
    {
        fillRule = null;
        string text = data.Trim();
        var rule = Regex.Match(text, @"^F([01])\s*");
        if (rule.Success)
        {
            fillRule = rule.Groups[1].Value;
            text = text[rule.Length..];
        }

        var number = @"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?";
        var token = new Regex("[MmLlHhVvQqZz]|" + number);
        string leftover = token.Replace(text, "");
        if (leftover.Any(c => c != ',' && !char.IsWhiteSpace(c)))
            throw new FormatException("unsupported characters in path data: " + data);

        var toks = token.Matches(text).Select(m => m.Value).ToList();
        var result = new List<string>();
        int i = 0;
        char cmd = ' ';
        double x = 0, y = 0, startX = 0, startY = 0;
        bool open = false;

        double Num()
        {
            if (i >= toks.Count || char.IsLetter(toks[i][0])) throw new FormatException("missing number in path data: " + data);
            return double.Parse(toks[i++], CultureInfo.InvariantCulture);
        }
        string P(double a, double b) => a.ToString("0.####", CultureInfo.InvariantCulture) + "," + b.ToString("0.####", CultureInfo.InvariantCulture);

        while (i < toks.Count)
        {
            if (char.IsLetter(toks[i][0]))
            {
                cmd = toks[i++][0];
                if (cmd is 'Z' or 'z')
                {
                    if (!open) throw new FormatException("Z with no figure open: " + data);
                    result.Add("Z");
                    x = startX; y = startY; open = false;
                    continue;
                }
            }
            else if (cmd == ' ')
            {
                throw new FormatException("path data starts with a number: " + data);
            }
            else if (cmd is 'Z' or 'z')
            {
                throw new FormatException("a number after Z: " + data);
            }

            bool rel = char.IsLower(cmd);
            switch (char.ToUpperInvariant(cmd))
            {
                case 'M':
                {
                    double nx = Num(), ny = Num();
                    if (rel) { nx += x; ny += y; }
                    x = startX = nx; y = startY = ny; open = true;
                    result.Add("M" + P(x, y));
                    cmd = rel ? 'l' : 'L';   // further pairs after a move are line segments
                    break;
                }
                case 'L':
                {
                    double nx = Num(), ny = Num();
                    if (rel) { nx += x; ny += y; }
                    RequireOpen();
                    x = nx; y = ny;
                    result.Add("L" + P(x, y));
                    break;
                }
                case 'H':
                {
                    double nx = Num();
                    if (rel) nx += x;
                    RequireOpen();
                    x = nx;
                    result.Add("L" + P(x, y));
                    break;
                }
                case 'V':
                {
                    double ny = Num();
                    if (rel) ny += y;
                    RequireOpen();
                    y = ny;
                    result.Add("L" + P(x, y));
                    break;
                }
                case 'Q':
                {
                    double cx = Num(), cy = Num(), nx = Num(), ny = Num();
                    if (rel) { cx += x; cy += y; nx += x; ny += y; }
                    RequireOpen();
                    x = nx; y = ny;
                    result.Add("Q" + P(cx, cy) + " " + P(x, y));
                    break;
                }
                default:
                    throw new FormatException("unsupported path command " + cmd + ": " + data);
            }
        }
        if (result.Count == 0) throw new FormatException("empty path data");
        return result;

        void RequireOpen()
        {
            if (!open)
            {
                // a drawing command straight after Z starts a new figure at the start point
                result.Add("M" + P(x, y));
                startX = x; startY = y; open = true;
            }
        }
    }
}
