using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// #110: the Dashboard's headline read "Service is monito..." at 1600 px (3.9.2 and 3.9.3). It was the state sentence in a title-sized
/// text block that trimmed. 3.10 rebuilt the page header (the title, then the sentence under it, which wraps) and the 3.10.1 review could
/// not reproduce it in the healthy state, so this pins the structure: a sentence that says the state of monitoring (the service is
/// monitoring, the service runs but is not confirmed, nothing is monitored, live, a replay) is shown in a block that wraps, never in
/// one that ends in an ellipsis, wherever the window shows it. A chip is a single line that takes the width of its words.
/// </summary>
public class GuiHeadlineWrapTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static XDocument Doc(params string[] parts) => XDocument.Parse(Gui(parts));

    private static XElement Style(XDocument doc, string key)
        => doc.Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == key);

    private static string? SetterValue(XElement style, string property)
        => style.Elements(Wpf + "Setter").FirstOrDefault(s => (string?)s.Attribute("Property") == property)?.Attribute("Value")?.Value;

    /// <summary>Every XAML file of the window: the shell, the pages and the shared styles.</summary>
    private static IEnumerable<(string Name, XDocument Doc)> AllXaml()
    {
        string root = TeachingFixtures.RepoFile("gui", "BruceEDR.Gui");
        foreach (var file in Directory.EnumerateFiles(root, "*.xaml", SearchOption.AllDirectories)
                     .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar) && !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar)))
            yield return (Path.GetRelativePath(root, file), XDocument.Parse(File.ReadAllText(file)));
    }

    /// <summary>The properties that carry what the window says about monitoring: the Dashboard sentence, the rail card, the service, the replay.</summary>
    private static readonly Regex StateBinding = new(
        @"\{Binding\s+(?:Path=)?(?:StatusText|RailStatus|RailDetail|RailStatusTip|ReplayScoringText|ReplayDetail|ServiceWatch\.(?:Headline|Detail|Short|IdleSentence))\b",
        RegexOptions.CultureInvariant);

    // ------------------------------------------------------------------ the page's headline

    [Fact]
    public void The_Dashboards_Headline_Is_The_State_As_A_Sentence_In_A_Block_That_Wraps()
    {
        var header = Doc("Views", "DashboardView.xaml").Descendants(Wpf + "HeaderedContentControl")
            .Single(h => (string?)h.Attribute("Style") == "{StaticResource Page.Header}");
        Assert.Equal("Dashboard", (string?)header.Attribute("Header"));
        Assert.Equal("{Binding StatusText}", (string?)header.Attribute("Tag"));

        // The sentence under the title: its own style wraps, and neither it nor the styles it builds on trim or cap its height.
        var frame = Doc("Themes", "Frame.xaml");
        var sentence = Style(frame, "Page.Header").Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute(X + "Name") == "sentence");
        Assert.Equal("{StaticResource Page.Subtitle}", (string?)sentence.Attribute("Style"));
        Assert.Equal("{TemplateBinding Tag}", (string?)sentence.Attribute("Text"));
        foreach (var attribute in new[] { "TextTrimming", "MaxHeight", "Height", "TextWrapping" })
            Assert.Null(sentence.Attribute(attribute));                      // the style decides, and it is checked below

        var subtitle = Style(frame, "Page.Subtitle");
        Assert.Equal("{StaticResource Text.Muted}", (string?)subtitle.Attribute("BasedOn"));
        var muted = Style(Doc("Themes", "Palette.xaml"), "Text.Muted");
        Assert.Equal("Wrap", SetterValue(muted, "TextWrapping"));
        foreach (var style in new[] { subtitle, muted, Style(Doc("Themes", "Palette.xaml"), "Text.Body") })
        {
            Assert.Null(SetterValue(style, "TextTrimming"));
            Assert.Null(SetterValue(style, "MaxHeight"));
        }
        // It takes the width the title block is given: the title block is measured at a finite width, so a long sentence goes to a second line.
        Assert.Contains("v:FlowPanel.Basis=\"240\" v:FlowPanel.Grow=\"1\"", Gui("Themes", "Frame.xaml"));
    }

    [Fact]
    public void Every_State_The_Dashboard_Can_Say_Reaches_The_Headline_Through_StatusText()
    {
        // Each state sets StatusText (the engine's own, the service's, nothing running), and the headline shows nothing else.
        string vm = Gui("ViewModels", "MainViewModel.cs");
        foreach (var state in new[]
                 {
                     "StatusText = \"Engine not responding\";", "StatusText = \"Not monitoring\";", "StatusText = \"Not monitoring: a telemetry source stopped\";",
                     "StatusText = StatusLevel == \"threat\"", "StatusText = _serviceWatch.Short;", "if (!_isLive) StatusText = value.Short;",
                 })
            Assert.Contains(state, vm);
        string watch = Gui("ViewModels", "Status", "ServiceWatch.cs");
        foreach (var words in new[] { "\"Service is monitoring\"", "\"Service running, monitoring not confirmed\"", "\"Not monitoring\"" })
            Assert.Contains(words, watch);
    }

    // ------------------------------------------------------------------ every other place the state is shown

    [Fact]
    public void No_Text_Block_That_Says_The_State_Of_Monitoring_Ends_In_An_Ellipsis()
    {
        var trimmed = new List<string>();
        int seen = 0;
        foreach (var (name, doc) in AllXaml())
            foreach (var block in doc.Descendants(Wpf + "TextBlock"))
            {
                // Bound directly (Text="{Binding RailStatus}"), or set by a style on the block (a Setter for Text).
                bool bound = StateBinding.IsMatch((string?)block.Attribute("Text") ?? "")
                             || block.Descendants(Wpf + "Setter").Any(s => (string?)s.Attribute("Property") == "Text" && StateBinding.IsMatch((string?)s.Attribute("Value") ?? ""));
                if (!bound) continue;
                seen++;
                string? trimming = (string?)block.Attribute("TextTrimming")
                                   ?? block.Descendants(Wpf + "Setter").FirstOrDefault(s => (string?)s.Attribute("Property") == "TextTrimming")?.Attribute("Value")?.Value;
                if (trimming is not null && trimming != "None") trimmed.Add($"{name}: {block.Attribute("Text")?.Value ?? "(set by a style)"} trims with {trimming}");
            }
        Assert.True(seen >= 9, "the scan found only " + seen + " blocks that say the state: the pattern no longer matches the XAML");
        Assert.True(trimmed.Count == 0, "state sentences that end in an ellipsis:\n  " + string.Join("\n  ", trimmed));
    }

    [Fact]
    public void The_Replay_Banners_Headline_Wraps_Instead_Of_Ending_In_An_Ellipsis()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        var headline = Doc("Views", "DashboardView.xaml").Descendants(Wpf + "TextBlock")
            .Single(t => t.Elements(Wpf + "Run").Any(r => (string?)r.Attribute("Text") == "Replaying"));
        Assert.Null(headline.Attribute("TextTrimming"));
        Assert.Equal("Wrap", (string?)headline.Attribute("TextWrapping"));
        Assert.Contains(headline.Elements(Wpf + "Run"), r => (string?)r.Attribute("Text") == "{Binding ReplayName, Mode=OneWay}");
        // The scenario's own paragraph keeps its one trimmed line (its whole text is the tooltip); it is not a state.
        int banner = xaml.IndexOf("<!-- Replay banner:", StringComparison.Ordinal);
        string bar = xaml[banner..xaml.IndexOf("<!-- Stat cards:", banner, StringComparison.Ordinal)];
        Assert.Contains("TextTrimming=\"CharacterEllipsis\"", bar[bar.IndexOf("{Binding ReplayDescription, Mode=OneWay}\" TextTrimming", StringComparison.Ordinal)..]);
    }

    [Fact]
    public void The_Rail_Card_Wraps_The_State_And_Grows_To_Hold_It_Instead_Of_Trimming_It()
    {
        var card = Style(Doc("Themes", "Controls.xaml"), "Nav.Rail").Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "card");
        var lines = card.Descendants(Wpf + "TextBlock").ToList();
        foreach (var binding in new[] { "{Binding RailStatus}", "{Binding RailDetail}" })
        {
            var line = lines.Single(t => (string?)t.Attribute("Text") == binding);
            Assert.Equal("Wrap", (string?)line.Attribute("TextWrapping"));
            Assert.Null(line.Attribute("TextTrimming"));
        }
        // The machine's name is a name, not a state: it keeps its one line.
        Assert.Equal("CharacterEllipsis", (string?)lines.Single(t => (string?)t.Attribute("Text") == "{Binding MachineName}").Attribute("TextTrimming"));

        // The card is as tall as its words need, and never shorter than it was: a fixed height would cut the second line of a sentence.
        var setters = card.Descendants(Wpf + "Setter").ToList();
        Assert.DoesNotContain(setters, s => (string?)s.Attribute("Property") == "Height");
        Assert.Equal(new[] { "{StaticResource Nav.CardHeight}", "{StaticResource Nav.CardHeightShort}" },
            setters.Where(s => (string?)s.Attribute("Property") == "MinHeight").Select(s => (string?)s.Attribute("Value")).ToArray());
        Assert.Null(card.Attribute("Height"));
        Assert.Null(card.Attribute("MaxHeight"));
    }

    [Fact]
    public void The_Header_Chip_Takes_The_Width_Of_Its_Words_And_Cuts_Nothing()
    {
        var chip = Doc("MainWindow.xaml").Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute("Text") == "{Binding RailStatus}");
        Assert.Null(chip.Attribute("TextTrimming"));
        Assert.Null(chip.Attribute("MaxWidth"));
        Assert.Null(chip.Attribute("Width"));
        // The chips sit in a column that is as wide as they are: the breadcrumb gives way first.
        var grid = chip.Ancestors(Wpf + "Grid").First();
        Assert.Equal(new[] { "*", "Auto" }, grid.Element(Wpf + "Grid.ColumnDefinitions")!.Elements(Wpf + "ColumnDefinition").Select(c => (string?)c.Attribute("Width")).ToArray());
    }
}
