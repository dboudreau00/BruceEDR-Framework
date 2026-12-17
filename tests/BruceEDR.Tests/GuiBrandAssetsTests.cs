using System.Buffers.Binary;
using System.Globalization;
using System.Text.RegularExpressions;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The logo's raster files, read as bytes. The .ico must hold every size as a 32 bit PNG (the window, the tray, the taskbar,
/// Explorer and the installer each pick the size that suits their scaling), the pictures keep the sizes the window and the
/// installer were laid out for, and the names the logo is loaded by (pack addresses, the project's resource list, the
/// installer's icon) still resolve to files that exist. tools/render-brand.py regenerates them.
/// </summary>
public class GuiBrandAssetsTests
{
    private static readonly string[] IconSizes = { "16", "20", "24", "32", "40", "48", "64", "128", "256" };

    private static string Gui(params string[] parts) => TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray());

    // ---------------------------------------------------------------------------------------------------- the icon and rasters

    [Fact]
    public void The_Icon_Holds_Every_Size_As_A_32_Bit_Png()
    {
        byte[] ico = File.ReadAllBytes(Gui("Assets", "bruce.ico"));
        Assert.Equal(0, BinaryPrimitives.ReadUInt16LittleEndian(ico.AsSpan(0)));    // reserved
        Assert.Equal(1, BinaryPrimitives.ReadUInt16LittleEndian(ico.AsSpan(2)));    // 1 = icon
        int count = BinaryPrimitives.ReadUInt16LittleEndian(ico.AsSpan(4));

        var sizes = new List<string>();
        for (int n = 0; n < count; n++)
        {
            var entry = ico.AsSpan(6 + 16 * n, 16);
            int w = entry[0] == 0 ? 256 : entry[0];
            int h = entry[1] == 0 ? 256 : entry[1];
            int bits = BinaryPrimitives.ReadUInt16LittleEndian(entry[6..]);
            int length = (int)BinaryPrimitives.ReadUInt32LittleEndian(entry[8..]);
            int offset = (int)BinaryPrimitives.ReadUInt32LittleEndian(entry[12..]);
            sizes.Add(w.ToString(CultureInfo.InvariantCulture));

            Assert.Equal(w, h);
            Assert.Equal(32, bits);
            Assert.True(offset + length <= ico.Length, w + " px entry runs past the end of the file");

            var png = ico.AsSpan(offset, length);
            Assert.True(png[..8].SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }), w + " px entry is not a PNG");
            Assert.Equal(w, (int)BinaryPrimitives.ReadUInt32BigEndian(png[16..]));   // IHDR width
            Assert.Equal(h, (int)BinaryPrimitives.ReadUInt32BigEndian(png[20..]));   // IHDR height
            Assert.Equal(8, png[24]);                                                 // 8 bits a channel
            Assert.Equal(6, png[25]);                                                 // truecolour with alpha
        }
        Assert.Equal(IconSizes, sizes);
    }

    [Fact]
    public void The_Logo_Pictures_Keep_The_Sizes_The_Window_And_The_Installer_Were_Laid_Out_For()
    {
        Assert.Equal((256, 256), PngSize(Gui("Assets", "bruce_256.png")));
        Assert.Equal((512, 512), PngSize(TeachingFixtures.RepoFile("docs", "bruce.png")));
        // The installer art: the shield picture the dialog and banner pages draw, and the two bitmaps WiX embeds (24 bit, drawn at 2x).
        Assert.Equal((335, 384), PngSize(TeachingFixtures.RepoFile("installer", "art", "shield.png")));
        Assert.Equal((986, 116, 24), BmpSize(TeachingFixtures.RepoFile("installer", "art", "banner.bmp")));
        Assert.Equal((986, 624, 24), BmpSize(TeachingFixtures.RepoFile("installer", "art", "dialog.bmp")));
    }

    [Fact]
    public void The_Names_The_Old_Logo_Was_Loaded_By_Still_Resolve()
    {
        string assets = Gui("Assets");
        Assert.True(File.Exists(Path.Combine(assets, "bruce.ico")));
        Assert.True(File.Exists(Path.Combine(assets, "bruce_256.png")));

        string project = File.ReadAllText(Gui("BruceEDR.Gui.csproj"));
        Assert.Contains("<ApplicationIcon>Assets\\bruce.ico</ApplicationIcon>", project);
        var declared = Regex.Matches(project, "<Resource Include=\"Assets\\\\([^\"]+)\"").Select(m => m.Groups[1].Value).ToHashSet();
        Assert.Contains("bruce.ico", declared);
        Assert.Contains("bruce_256.png", declared);

        // Whatever still names a logo file by its pack address finds it, and finds it declared as a resource of the assembly.
        var pack = new Regex(@"pack://application:,,,/BruceEDR\.Gui;component/Assets/([A-Za-z0-9_.\-]+)");
        var users = Directory.EnumerateFiles(Gui(), "*.*", SearchOption.AllDirectories)
            .Where(f => (f.EndsWith(".xaml", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase))
                     && !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar)
                     && !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar));
        foreach (var file in users)
            foreach (Match m in pack.Matches(File.ReadAllText(file)))
            {
                string name = m.Groups[1].Value;
                Assert.True(File.Exists(Path.Combine(assets, name)), Path.GetFileName(file) + " loads Assets/" + name + ", which does not exist");
                Assert.True(declared.Contains(name), "Assets/" + name + " is loaded by " + Path.GetFileName(file) + " but not declared as a Resource in the project");
            }

        // The installer and the companion programs take their icon from the same file.
        string wxs = File.ReadAllText(TeachingFixtures.RepoFile("installer", "Package.wxs"));
        Assert.Matches("<Icon Id=\"BruceIcon\" SourceFile=\"[^\"]*gui\\\\BruceEDR\\.Gui\\\\Assets\\\\bruce\\.ico\"", wxs);
        foreach (var csproj in Directory.EnumerateFiles(TeachingFixtures.RepoFile("Companions"), "*.csproj", SearchOption.AllDirectories))
        {
            var icon = Regex.Match(File.ReadAllText(csproj), "<ApplicationIcon>([^<]+)</ApplicationIcon>");
            if (!icon.Success) continue;
            string resolved = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(csproj)!, icon.Groups[1].Value));
            Assert.True(File.Exists(resolved), Path.GetFileName(csproj) + " points at " + icon.Groups[1].Value + ", which does not exist");
        }
    }

    // ---------------------------------------------------------------------------------------------------- helpers

    private static (int Width, int Height) PngSize(string path)
    {
        byte[] b = File.ReadAllBytes(path);
        Assert.True(b.AsSpan(0, 8).SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }), Path.GetFileName(path) + " is not a PNG");
        return ((int)BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(16)), (int)BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(20)));
    }

    private static (int Width, int Height, int Bits) BmpSize(string path)
    {
        byte[] b = File.ReadAllBytes(path);
        Assert.True(b[0] == (byte)'B' && b[1] == (byte)'M', Path.GetFileName(path) + " is not a bitmap");
        return (BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(18)), Math.Abs(BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(22))),
                BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(28)));
    }
}
