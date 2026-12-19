using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// #105, the installer's two cosmetic faults from the 3.9.2 lab. The wizard cannot be run here; these hold the package and the artwork to
/// what the lab screenshots showed, and the lab shows the dialogs.
/// </summary>
public class InstallerLookTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    private static XDocument Package() => XDocument.Load(TeachingFixtures.RepoFile("installer", "Package.wxs"));

    private static string Attr(XElement e, string name) => (string?)e.Attribute(name) ?? "";

    /// <summary>The pixels of a 24-bit uncompressed BMP, row 0 at the top.</summary>
    private static (int Width, int Height, Func<int, int, (byte R, byte G, byte B)> At) ReadBmp(string path)
    {
        byte[] b = File.ReadAllBytes(path);
        Assert.Equal((byte)'B', b[0]);
        Assert.Equal((byte)'M', b[1]);
        int offset = BitConverter.ToInt32(b, 10), width = BitConverter.ToInt32(b, 18), height = BitConverter.ToInt32(b, 22);
        Assert.Equal(24, BitConverter.ToInt16(b, 28));        // what Windows Installer dialogs take
        Assert.Equal(0, BitConverter.ToInt32(b, 30));         // uncompressed
        int stride = (width * 3 + 3) / 4 * 4;
        return (width, Math.Abs(height), (x, y) =>
        {
            int row = height > 0 ? height - 1 - y : y;        // bottom-up unless the height is negative
            int i = offset + row * stride + x * 3;
            return (b[i + 2], b[i + 1], b[i]);
        });
    }

    // ------------------------------------------------------------ the grey band behind the Finish tick box

    [Fact]
    public void The_Finish_Dialog_Tick_Box_Sits_On_The_Colour_Windows_Paints_Its_Controls_With()
    {
        // In the 3.11.0 lab the light area of the side panel was #FBFCFE and the tick box, a button control that cannot be transparent (the
        // Transparent attribute is for text controls), was painted #F0F0F0 (COLOR_BTNFACE) on it: a visible grey band. Both were measured
        // from the lab screenshot of the Finish dialog, and so is the footer beside the buttons, which is #F0F0F0 too.
        var (width, height, at) = ReadBmp(TeachingFixtures.RepoFile("installer", "art", "dialog.bmp"));
        Assert.Equal((986, 624), (width, height));            // 493 x 312 at 2x, as WixUI wants it
        for (int y = 0; y < height; y += 7)
            for (int x = 332; x < width; x += 5)               // everything right of the brand panel and its seam
                Assert.Equal(((byte)240, (byte)240, (byte)240), at(x, y));

        // The brand panel is still there: the whole picture was not blanked.
        var panel = at(10, 10);
        Assert.True(panel.R < 40 && panel.G < 40 && panel.B < 60, $"the brand panel is dark, not {panel}");
        Assert.NotEqual(((byte)240, (byte)240, (byte)240), at(82, 140));    // the shield

        // The source the bitmap is rendered from says the same, so the next render does not bring the band back.
        string html = File.ReadAllText(TeachingFixtures.RepoFile("installer", "art", "dialog.html"));
        Assert.Contains("overflow: hidden; background: #F0F0F0;", html);
        Assert.DoesNotContain("#FBFCFE", html);

        // And the tick box the band belonged to is still offered by the package.
        Assert.Contains(Package().Descendants(Wix + "Property"), p => Attr(p, "Id") == "WIXUI_EXITDIALOGOPTIONALCHECKBOXTEXT");
    }

    // ------------------------------------------------------------ the Companions node that said "installed" with nothing chosen

    [Fact]
    public void The_Three_Companions_Are_Features_Of_Their_Own_So_No_Group_Can_Say_Installed_While_None_Is_Chosen()
    {
        var doc = Package();
        var features = doc.Descendants(Wix + "Feature").ToList();
        Assert.DoesNotContain(features, f => Attr(f, "Id") == "Companions");
        Assert.DoesNotContain("\"Companions\"", File.ReadAllText(TeachingFixtures.RepoFile("installer", "Package.wxs")));   // nothing refers to the old group

        // The core stays hidden; the three companions are the tree, each its own node under the package, with the titles the lab uses.
        Assert.Equal(new[] { "Core", "Scout", "Forwarder", "AvBridge" }, features.Select(f => Attr(f, "Id")));
        Assert.All(features, f => Assert.Equal("Package", f.Parent!.Name.LocalName));
        Assert.Equal("hidden", Attr(features[0], "Display"));
        Assert.Equal(new[] { "Scout", "Forwarder", "AvBridge" }, features.Skip(1).Select(f => Attr(f, "Title")));

        // What a node decides is untouched: the bridge is selected on a fresh install, Scout and the Forwarder are not, and every
        // upgrade keeps what it had (the next two tests of InstallerUpgradeTests hold the rest).
        Assert.Equal(new[] { "2", "2", "1" }, features.Skip(1).Select(f => Attr(f, "Level")));
        Assert.Equal(new[] { 4, 4, 4 }, features.Skip(1).Select(f => f.Elements(Wix + "ComponentRef").Count()));
        Assert.All(features.Skip(1), f => Assert.Equal("SharedRuntime", Attr(f.Element(Wix + "ComponentGroupRef")!, "Id")));

        // The group's explanation moved into each description, which the tree shows beside the node.
        Assert.All(features.Skip(1), f =>
        {
            Assert.StartsWith("Companion service.", Attr(f, "Description"));
            Assert.EndsWith("Shares one runtime with the other companions.", Attr(f, "Description"));
        });
        Assert.DoesNotContain('\u2014', File.ReadAllText(TeachingFixtures.RepoFile("installer", "Package.wxs")));
    }
}
