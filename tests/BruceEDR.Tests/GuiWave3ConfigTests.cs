using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// UI wave 3, the configuration pages (Settings, Watchlist, Integrations, Set up, Coverage, Scout) and the installer art.
/// The GUI cannot be run on the build machine, so these read the XAML and the art files: one tag per state on Settings, the
/// state tags resolve their source, a 37 DIP field leaves room for its text, Settings scrolls with one bar, every button has a
/// name a screen reader can say, Integrations does not paint sentences, the Set up cards sit side by side and the installer art
/// is violet.
/// </summary>
public class GuiWave3ConfigTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Gui(params string[] parts) => TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray());
    private static string Text(string view) => File.ReadAllText(Gui("Views", view + ".xaml"));
    private static XDocument Doc(string view) => XDocument.Parse(Text(view));

    private static readonly string[] Views = { "SettingsView", "WatchlistView", "IntegrationsView", "SetupView", "CoverageView", "ScoutView" };

    // ------------------------------------------------------------------------------------------------ Settings: the response tag

    [Fact]
    public void The_Response_Mode_Tag_Is_One_Element_That_Follows_Enforce()
    {
        string xaml = Text("SettingsView");
        // Before: two borders in one cell, each shown by its own DataContext.Enforce lookup through the panel's Tag; both drew.
        Assert.DoesNotContain("DataContext.Enforce", xaml);

        var doc = Doc("SettingsView");
        var tag = doc.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "ModeTag");
        string inner = tag.ToString();
        Assert.Contains("Monitor only", inner);
        Assert.Contains("Enforcing", inner);
        // Exactly one tag border carries the word for each state, and the state is read from the inherited view model (a plain binding,
        // like the switch beside it), never from a visibility pair.
        int triggers = Regex.Matches(inner, @"DataTrigger Binding=""\{Binding Enforce\}""").Count;
        Assert.Equal(2, triggers);
        int monitorWords = Regex.Matches(xaml, @"Value=""Monitor only""").Count;
        Assert.Equal(1, monitorWords);
        int enforcingWords = Regex.Matches(xaml, @"Value=""Enforcing""").Count;
        Assert.Equal(1, enforcingWords);
        Assert.Contains("IsChecked=\"{Binding Enforce}\"", xaml);
    }

    [Fact]
    public void Every_State_Tag_In_A_Panel_Title_Resolves_Its_Source_And_Its_Two_Halves_Are_Opposites()
    {
        string xaml = Text("SettingsView");
        string vm = File.ReadAllText(Gui("ViewModels", "SettingsViewModel.cs"));

        var doc = Doc("SettingsView");
        int pairs = 0;
        foreach (var tagHost in doc.Descendants(Wpf + "HeaderedContentControl.Tag"))
        {
            var borders = tagHost.Descendants(Wpf + "Border").Where(b => b.Attribute("Visibility") is not null).ToList();
            if (borders.Count == 0) continue;
            Assert.Equal(2, borders.Count);
            pairs++;
            var bindings = borders.Select(b => Regex.Match((string)b.Attribute("Visibility")!,
                @"Binding (DataContext\.[A-Za-z.]+),.*Converter=\{StaticResource (\w+)\}")).ToList();
            Assert.All(bindings, m => Assert.True(m.Success, "a state tag binds DataContext.X through the page and a converter"));
            Assert.Equal(bindings[0].Groups[1].Value, bindings[1].Groups[1].Value);                       // same source
            Assert.Equal(new[] { "BoolToVis", "NotToVis" }, bindings.Select(m => m.Groups[2].Value).OrderBy(s => s).ToArray());   // one shows, one hides
        }
        Assert.True(pairs >= 3, "Syslog, Webhook and Kernel keep their on/off tags");

        foreach (Match m in Regex.Matches(xaml, @"Binding DataContext\.([A-Za-z]+)(?:\.([A-Za-z]+))?"))
        {
            string first = m.Groups[1].Value;
            Assert.True(Regex.IsMatch(vm, @"public\s+[\w<>?]+\s+" + first + @"\b"), $"SettingsViewModel has no {first}");
            if (m.Groups[2].Success)
                Assert.NotNull(typeof(OutputsEditor).GetProperty(m.Groups[2].Value));
        }
    }

    [Fact]
    public void Settings_Has_One_Scroll_Bar_For_The_Menu_And_The_Group_Together()
    {
        var doc = Doc("SettingsView");
        var scrollers = doc.Descendants(Wpf + "ScrollViewer").ToList();
        // the strip of notices under the header (bounded) and the body: nothing nested in the body
        Assert.Equal(2, scrollers.Count);
        var body = scrollers.Single(s => (string?)s.Attribute("Grid.Row") == "2");
        Assert.Empty(body.Descendants(Wpf + "ScrollViewer"));
    }

    // ------------------------------------------------------------------------------------------------ fields leave room for text

    [Theory]
    [InlineData("WatchlistView", "CellInput")]
    [InlineData("SettingsView", "Field.Text")]
    [InlineData("SetupView", "Field.Number")]
    [InlineData("IntegrationsView", "NumberInput")]
    [InlineData("IntegrationsView", "KeyInput")]
    [InlineData("ScoutView", "FieldText")]
    [InlineData("ScoutView", "KeyBox")]
    public void A_37_Dip_Field_Style_Keeps_Its_Vertical_Padding_Small_Because_The_Input_Template_Applies_It_Twice(string view, string key)
    {
        // Controls.xaml's Input and Input.Password hand Padding to the content host AND use it as the host's Margin: a field
        // 37 DIP high with 6 DIP padding had an 11 DIP window for a 17 DIP line, and the text was cut in half.
        var style = Doc(view).Descendants(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == key);
        var padding = style.Elements(Wpf + "Setter").SingleOrDefault(s => (string?)s.Attribute("Property") == "Padding");
        Assert.NotNull(padding);
        double vertical = double.Parse(((string)padding!.Attribute("Value")!).Split(',')[1], System.Globalization.CultureInfo.InvariantCulture);
        Assert.InRange(vertical, 0, 4);
    }

    [Fact]
    public void A_Password_Box_At_37_Dip_Does_Not_Ask_For_9_Dip_Of_Padding()
    {
        string xaml = Text("SettingsView");
        Assert.DoesNotContain("Padding=\"10,9\"", xaml);
        Assert.Equal(2, Regex.Matches(xaml, @"Height=""37"" Padding=""10,3"" VerticalContentAlignment=""Center""").Count);
    }

    // ------------------------------------------------------------------------------------------------ names a screen reader can say

    [Fact]
    public void Every_Button_On_The_Configuration_Pages_Has_A_Name_Of_Its_Own()
    {
        var offenders = new List<string>();
        foreach (var view in Views)
        {
            var doc = XDocument.Parse(Text(view), LoadOptions.SetLineInfo);
            foreach (var e in doc.Descendants().Where(d => d.Name == Wpf + "Button" || d.Name == Wpf + "ToggleButton"))
            {
                bool named = e.Attributes().Any(a => a.Name.LocalName == "AutomationProperties.Name")
                             || e.Elements().Any(c => c.Name.LocalName.EndsWith("AutomationProperties.Name"))
                             || e.Descendants(Wpf + "Setter").Any(s => (string?)s.Attribute("Property") == "AutomationProperties.Name");
                if (!named) offenders.Add($"{view}:{((System.Xml.IXmlLineInfo)e).LineNumber}");
            }
        }
        Assert.True(offenders.Count == 0, "unnamed buttons: " + string.Join(", ", offenders));
    }

    [Fact]
    public void The_List_Rows_Of_Set_Up_Are_Named_By_Their_Content_Not_By_Their_Type()
    {
        string xaml = Text("SetupView");
        Assert.Contains("<Setter Property=\"AutomationProperties.Name\" Value=\"{Binding Title}\"/>", xaml);
        Assert.Contains("<Setter Property=\"AutomationProperties.Name\" Value=\"{Binding DisplayName}\"/>", xaml);
        Assert.Matches(@"AutomationProperties\.Name>\s*<MultiBinding[^>]*>\s*<Binding Path=""Title""", Text("ScoutView"));   // the rule cards
    }

    // ------------------------------------------------------------------------------------------------ Integrations

    [Fact]
    public void Integrations_Is_Icon_Rows_And_No_Sentence_Is_Painted_By_Its_State()
    {
        string xaml = Text("IntegrationsView");
        // Before: whole paragraphs took the colour of their level (green when healthy). Now a level colours a glyph only.
        foreach (Match m in Regex.Matches(xaml, @"<TextBlock\b[^>]*Foreground=""\{Binding \w+, Converter=\{StaticResource LevelBrush\}\}""[^>]*/?>"))
            Assert.True(m.Value.Contains("RowGlyph") || m.Value.Contains("StaticResource Icon"), "a level paints a glyph, not a sentence: " + m.Value);
        Assert.Contains("StateGlyph", xaml);
        Assert.True(Regex.Matches(xaml, @"Style=""\{StaticResource RowTile\}""").Count >= 12, "the page is rows with icon tiles");
        Assert.DoesNotContain("Style=\"{StaticResource Para}\" Margin=\"0,0,0,12\"", xaml);
        // a state is a squared tag with the word in it
        Assert.True(Regex.Matches(xaml, @"Style=""\{StaticResource StateTag\}""").Count >= 6);
    }

    [Fact]
    public void The_Level_Glyph_Pairs_Every_State_With_An_Icon_As_Well_As_A_Colour()
    {
        string code = File.ReadAllText(Gui("Views", "StateGlyphConverter.cs"));
        foreach (var level in new[] { "safe", "watch", "threat" })
            Assert.Contains($"\"{level}\" =>", code);
        Assert.Contains("_ =>", code);
    }

    // ------------------------------------------------------------------------------------------------ Set up

    [Fact]
    public void The_Response_Mode_Cards_Sit_In_A_Flow_Row_And_The_Service_Notice_Is_Two_Lines()
    {
        var doc = Doc("SetupView");
        var panel = doc.Descendants(Wpf + "HeaderedContentControl").Single(h => (string?)h.Attribute("Header") == "Response mode");
        var flow = panel.Descendants().First(e => e.Name.LocalName == "FlowPanel");
        Assert.Equal(2, flow.Elements(Wpf + "RadioButton").Count());
        Assert.Equal("300", (string?)flow.Attribute("DefaultBasis"));

        string xaml = Text("SetupView");
        // the long sentence with the stop-the-service steps is behind an expander, the notice itself is a title and one sentence
        int notice = xaml.IndexOf("Binding Setup.HasServiceNotice", StringComparison.Ordinal);
        int expander = xaml.IndexOf("<Expander Header=\"How to monitor from this app instead\"", notice, StringComparison.Ordinal);
        int bound = xaml.IndexOf("{Binding Setup.ServiceNotice}", notice, StringComparison.Ordinal);
        Assert.True(notice > 0 && expander > notice && bound > expander);
    }

    // ------------------------------------------------------------------------------------------------ Settings, Kernel

    [Fact]
    public void The_Kernel_Warning_Has_An_Icon_And_Is_Not_Only_Amber_Text()
    {
        string xaml = Text("SettingsView");
        int caption = xaml.IndexOf("Needs the signed BruceFilter driver.", StringComparison.Ordinal);
        Assert.True(caption > 0);
        Assert.DoesNotContain("Brush.Watch", xaml.Substring(caption, 140));          // the plain sentence is Mist
        int i = xaml.IndexOf("Refuses browser and wallet stores", StringComparison.Ordinal);
        Assert.True(i > 0);
        Assert.Contains("E7BA", xaml.Substring(Math.Max(0, i - 500), 500));
    }

    // ------------------------------------------------------------------------------------------------ installer art

    [Fact]
    public void The_Installer_Art_Sources_Use_The_Violet_Palette_Only()
    {
        string dir = Path.GetDirectoryName(TeachingFixtures.RepoFile("installer", "art", "render.py"))!;
        foreach (var f in new[] { "art.js", "dialog.html", "banner.html" })
        {
            string text = File.ReadAllText(Path.Combine(dir, f));
            foreach (var old in new[] { "#3FA9B8", "#5CC8D6", "63,169,184", "92,200,214", "tealGlow" })
                Assert.DoesNotContain(old, text, StringComparison.OrdinalIgnoreCase);
        }
        Assert.Contains("#9078FA", File.ReadAllText(Path.Combine(dir, "art.js")), StringComparison.OrdinalIgnoreCase);

        // the licence heading ("MIT License") was the old teal
        string rtf = File.ReadAllText(TeachingFixtures.RepoFile("installer", "License.rtf"));
        Assert.DoesNotContain("\\red47\\green143\\blue158", rtf);
    }

    [Theory]
    [InlineData("dialog.bmp")]
    [InlineData("banner.bmp")]
    public void The_Rendered_Bitmaps_Have_No_Teal_Pixels(string name)
    {
        byte[] bmp = File.ReadAllBytes(TeachingFixtures.RepoFile("installer", "art", name));
        int offset = BitConverter.ToInt32(bmp, 10), width = BitConverter.ToInt32(bmp, 18), height = Math.Abs(BitConverter.ToInt32(bmp, 22));
        int bits = BitConverter.ToInt16(bmp, 28);
        Assert.Equal(24, bits);
        int stride = (width * 3 + 3) & ~3;
        long teal = 0, violet = 0;
        for (int y = 0; y < height; y++)
            for (int x = 0; x < width; x++)
            {
                int p = offset + y * stride + x * 3;
                byte b = bmp[p], g = bmp[p + 1], r = bmp[p + 2];
                if (g > 120 && g > r + 80 && b > r + 80) teal++;   // saturated greenish blue: the old palette (text fringes are far less saturated)
                if (b > g + 40 && r > g + 20) violet++;        // blue and red over green: the new one
            }
        Assert.True(teal < width * height / 2000, $"{name} still has {teal} teal pixels");
        Assert.True(violet > 200, $"{name} should draw violet ({violet})");
    }
}
