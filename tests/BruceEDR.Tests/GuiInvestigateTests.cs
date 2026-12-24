using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Investigate pages in the 3.10 desktop theme: Incident triage (which keeps its original design on purpose), the Process map,
/// the File map, the API surface and the Network map, with the source bar, the map key and the reason list they share, and the
/// three canvases the maps are drawn on. The GUI is not referenced from the test project (see GuiResourceTests), so the screens are
/// read as text. What these tests fix: no hex colour of the old palette is left, every resource a page names is one it can find,
/// every control a screen reader meets has a name, every command a page binds is on its view model, the map pages keep one frame
/// (header, source bar, toolbar, map card and an inspector that scrolls inside itself), and Incident triage cannot be re-laid out
/// by a later port without one of these failing.
/// </summary>
public class GuiInvestigateTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";
    private static readonly XNamespace V = "clr-namespace:BruceEDR.Gui.Views";

    private static readonly string[] Pages = { "TriageView", "ProcessMapView", "FileMapView", "SurfaceView", "MapView" };
    private static readonly string[] Parts = { "SourceBar", "MapKey", "ReasonList" };
    private static readonly string[] Canvases = { "MapCanvas", "MindMapCanvas", "WorldMapCanvas" };

    public static IEnumerable<object[]> PageNames() => Pages.Select(p => new object[] { p });
    public static IEnumerable<object[]> ViewNames() => Pages.Concat(Parts).Select(p => new object[] { p });
    public static IEnumerable<object[]> MapPageNames() => new[] { "ProcessMapView", "FileMapView" }.Select(p => new object[] { p });

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static string View(string name) => Gui("Views", name + ".xaml");
    private static XDocument Doc(string name) => XDocument.Parse(View(name));
    private static XDocument Theme(string file) => XDocument.Parse(Gui("Themes", file));

    private static string? Attr(XElement e, string name) => (string?)e.Attribute(name);
    private static string? Key(XElement e) => (string?)e.Attribute(X + "Key");
    private static string? Name(XElement e) => (string?)e.Attribute(X + "Name");

    private static int Row(XElement e) => int.Parse(Attr(e, "Grid.Row") ?? "0", CultureInfo.InvariantCulture);

    /// <summary>The child controls of an element, not its property elements (Grid.RowDefinitions and the like).</summary>
    private static List<XElement> Kids(XElement e) => e.Elements().Where(c => !c.Name.LocalName.Contains('.')).ToList();
    private static string StyleOf(XElement e) => Attr(e, "Style") ?? "";

    private static IEnumerable<XElement> StyledWith(XDocument doc, string key)
        => doc.Descendants().Where(e => StyleOf(e) == "{StaticResource " + key + "}");

    // ------------------------------------------------------------------------------------------------ the old palette is gone

    [Theory]
    [MemberData(nameof(ViewNames))]
    public void No_Colour_Is_Written_As_A_Hex_Literal_In_A_View(string view)
    {
        // Every colour is a brush of the theme (Brush.WatchLine, Brush.ThreatLine, Brush.SafeLine, Brush.LineStrong, the *Dim fills).
        // The one literal left is a black opacity mask (the skeleton lines' shimmer): its colour never shows, only its alpha does.
        var literals = new List<string>();
        foreach (var e in XDocument.Parse(View(view), LoadOptions.SetLineInfo).Descendants())
            foreach (var a in e.Attributes())
                if (Regex.IsMatch(a.Value, @"^#(?:[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})$") && !(a.Value.Length == 9 && a.Value.EndsWith("000000", StringComparison.Ordinal)))
                    literals.Add($"{view} line {((System.Xml.IXmlLineInfo)e).LineNumber}: {a.Name.LocalName}=\"{a.Value}\"");
        Assert.True(literals.Count == 0, "hex colours in a view (use a brush of the palette):\n  " + string.Join("\n  ", literals));
    }

    private static string Rgb(string paletteKey)
    {
        var colour = Theme("Palette.xaml").Root!.Elements(Wpf + "Color").Single(c => Key(c) == paletteKey).Value.Trim().TrimStart('#');
        string rgb = colour[^6..];
        return $"0x{rgb[..2]}, 0x{rgb[2..4]}, 0x{rgb[4..]}";
    }

    [Fact]
    public void The_Canvases_Draw_In_The_Palette_Colours_Not_The_Old_Ones()
    {
        // A canvas draws in code, so it cannot name a brush; it carries the palette's values and this keeps them in step.
        string map = Gui("Views", "MapCanvas.cs"), mind = Gui("Views", "MindMapCanvas.cs"), world = Gui("Views", "WorldMapCanvas.cs");
        foreach (var key in new[] { "Paper", "Mist", "Faint", "Accent" }) Assert.Contains(Rgb(key), map);
        foreach (var (level, key) in new[] { ("threat", "Threat"), ("watch", "Watch"), ("safe", "Safe"), ("info", "Info"), ("ember", "Ember"), ("created", "Safe") })
            Assert.Contains($"[\"{level}\"] = new(Color.FromRgb({Rgb(key)}))", map);
        foreach (var key in new[] { "Paper", "Accent", "Mist", "Faint", "OnAccent", "Threat", "Watch", "Info" }) Assert.Contains(Rgb(key), mind);
        foreach (var key in new[] { "Safe", "Watch", "Threat", "Accent" }) Assert.Contains(Rgb(key), world);

        // The colours the old theme used for these: none may be left in any of the three.
        foreach (var (name, source) in new[] { ("MapCanvas", map), ("MindMapCanvas", mind), ("WorldMapCanvas", world) })
            foreach (var old in new[] { "0xF2, 0x55, 0x5A", "0xF2, 0xB3, 0x3D", "0x34, 0xD3, 0x99", "0x4C, 0x8D, 0xFF", "0x7C, 0x6C, 0xFF",
                                        "0xE8, 0xEC, 0xF5", "0x99, 0xA2, 0xB8", "0x5C, 0x64, 0x79", "0x0A, 0x0A, 0x16" })
                Assert.DoesNotContain(old, source);
        // The WorldMapCanvas writes its pens as Solid(r, g, b): the violet highlight must be the new one too.
        Assert.Contains("Solid(0x90, 0x78, 0xFA)", world);
    }

    [Fact]
    public void The_Map_Shapes_Stay_Squared_When_The_Canvases_Are_Recoloured()
    {
        // GuiShapeTests reads these lines; the recolour must not have moved them.
        string map = Gui("Views", "MapCanvas.cs");
        Assert.Contains("double radius = n.Kind == MapKind.Root ? 8 : n.Kind == MapKind.Group ? 6 : 5;", map);
        Assert.Contains("dc.DrawRoundedRectangle(fold ? FoldFill : ink.Disc, fold ? SelectPen : null, br, 3, 3);", map);
        Assert.Contains("dc.DrawRoundedRectangle(CardFill, InkOf(n.Level).Card, card, 9, 9);", map);
    }

    // ------------------------------------------------------------------------------------------------ resources and bindings resolve

    private static HashSet<string> AppKeys()
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in new[] { "Palette.xaml", "Art.xaml", "Controls.xaml", "Frame.xaml" })
            foreach (var e in Theme(file).Root!.Elements()) if (Key(e) is { } k) keys.Add(k);
        foreach (var e in XDocument.Parse(Gui("App.xaml")).Descendants()) if (Key(e) is { } k) keys.Add(k);
        return keys;
    }

    [Theory]
    [MemberData(nameof(ViewNames))]
    public void Every_Resource_A_View_Names_Is_In_Its_Own_Resources_Or_In_The_Theme_And_Is_Defined_Before_Use(string view)
    {
        var app = AppKeys();
        var doc = Doc(view);
        var resources = doc.Root!.Element(Wpf + "UserControl.Resources");
        var local = (resources?.Elements() ?? Enumerable.Empty<XElement>()).Select(Key).Where(k => k is not null).ToHashSet();
        var problems = new List<string>();

        // Anywhere in the file: the key exists somewhere the page can see.
        foreach (Match m in Regex.Matches(View(view), @"\{StaticResource\s+([A-Za-z0-9_.]+)\s*\}"))
            if (!local.Contains(m.Groups[1].Value) && !app.Contains(m.Groups[1].Value))
                problems.Add($"{view}: {m.Groups[1].Value} is defined nowhere the page can see");

        // Inside the page's own resources, outside a template: only keys defined above. (StaticResource is read once, in order.)
        var seen = new HashSet<string>();
        foreach (var entry in resources?.Elements() ?? Enumerable.Empty<XElement>())
        {
            Walk(entry, false);
            if (Key(entry) is { } k) seen.Add(k);

            void Walk(XElement e, bool inTemplate)
            {
                bool template = inTemplate || e.Name == Wpf + "ControlTemplate" || e.Name == Wpf + "DataTemplate" || e.Name == Wpf + "ItemsPanelTemplate";
                if (!template)
                    foreach (var a in e.Attributes())
                        foreach (Match m in Regex.Matches(a.Value, @"\{StaticResource\s+([A-Za-z0-9_.]+)\s*\}"))
                            if (local.Contains(m.Groups[1].Value) && m.Groups[1].Value != Key(entry) && !seen.Contains(m.Groups[1].Value))
                                problems.Add($"{view}: {Key(entry)} uses {m.Groups[1].Value}, which is defined further down");
                foreach (var c in e.Elements()) Walk(c, template);
            }
        }
        Assert.True(problems.Count == 0, string.Join("\n", problems));
    }

    private static readonly Regex PublicMember =
        new(@"public\s+(?:static\s+)?[A-Za-z0-9_<>\[\],\.\?\s]+?\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\{|=>)", RegexOptions.Compiled);

    private static HashSet<string> Members(params string[] viewModelFiles)
        => viewModelFiles.SelectMany(f => PublicMember.Matches(Gui(f.Split('/'))).Select(m => m.Groups[1].Value)).ToHashSet();

    /// <summary>The commands a page binds: the path of each <c>Command="{Binding ...}"</c>, and the object it is read from.</summary>
    private static IEnumerable<(string Path, bool OnWindow)> Commands(string xaml)
    {
        const string open = "Command=\"{Binding";
        for (int at = xaml.IndexOf(open, StringComparison.Ordinal); at >= 0; at = xaml.IndexOf(open, at + 1, StringComparison.Ordinal))
        {
            int depth = 0, end = -1;
            for (int i = at + "Command=\"".Length; i < xaml.Length; i++)
            {
                if (xaml[i] == '{') depth++;
                else if (xaml[i] == '}' && --depth == 0) { end = i; break; }
            }
            Assert.True(end > 0, "an unclosed binding");
            string body = xaml[(at + open.Length)..end].Trim();
            string path = body.Split(',')[0].Trim();
            if (path.StartsWith("DataContext.", StringComparison.Ordinal)) path = path["DataContext.".Length..];
            yield return (path, body.Contains("AncestorType=Window", StringComparison.Ordinal));
        }
    }

    [Theory]
    [InlineData("TriageView", "ViewModels/TriageViewModel.cs", 20)]
    [InlineData("ProcessMapView", "ViewModels/ProcessMapViewModel.cs", 10)]
    [InlineData("FileMapView", "ViewModels/FileMapViewModel.cs", 8)]
    [InlineData("SourceBar", "ViewModels/ActivityHub.cs", 6)]
    [InlineData("SurfaceView", "ViewModels/MainViewModel.cs", 3)]
    [InlineData("MapView", "ViewModels/MainViewModel.cs", 1)]
    [InlineData("ReasonList", "ViewModels/Rows.cs", 1)]
    public void Every_Command_A_View_Binds_Is_On_Its_View_Model_And_None_Was_Dropped(string view, string viewModel, int atLeast)
    {
        var own = Members(viewModel);
        var main = Members("ViewModels/MainViewModel.cs");
        var hub = Members("ViewModels/ActivityHub.cs");
        var commands = Commands(View(view)).ToList();
        Assert.True(commands.Count >= atLeast, $"{view} binds {commands.Count} commands; it bound at least {atLeast} before the port");

        var missing = new List<string>();
        foreach (var (path, onWindow) in commands)
        {
            var parts = path.Split('.');
            // The window's own commands (Go to set-up) come from the main view model; the sessions come from the hub; the rest from the page's.
            var first = onWindow ? main : own;
            if (!first.Contains(parts[0])) { missing.Add($"{view}: {path}"); continue; }
            if (parts.Length == 2 && parts[0] == "Hub" && !hub.Contains(parts[1])) missing.Add($"{view}: {path}");
        }
        Assert.True(missing.Count == 0, "commands that are not on their view model (the button would do nothing):\n  " + string.Join("\n  ", missing));
    }

    // ------------------------------------------------------------------------------------------------ headings and names

    [Theory]
    [MemberData(nameof(PageNames))]
    public void A_Page_Has_One_Level_One_Title_And_Its_Panel_Titles_Are_Level_Two(string view)
    {
        var doc = Doc(view);
        var heading = doc.Descendants().Where(e => StyleOf(e) is "{StaticResource Page.Header}" or "{StaticResource Page.Heading}").ToList();
        var title = Assert.Single(heading);
        if (view == "TriageView")
        {
            // Incident triage keeps its own header row: the bare heading, no sentence under it (its original layout).
            Assert.Equal("{StaticResource Page.Heading}", StyleOf(title));
            Assert.Equal("Incident triage", Attr(title, "Content"));
        }
        else
        {
            Assert.Equal("{StaticResource Page.Header}", StyleOf(title));
            Assert.False(string.IsNullOrWhiteSpace(Attr(title, "Header")));
            Assert.False(string.IsNullOrWhiteSpace(Attr(title, "Tag")), "the page header carries its one sentence");
        }
        // Panel titles use Section.Title (a level 2 heading); no page sets its own level 1 anywhere else.
        Assert.DoesNotContain("HeadingLevel=\"Level1\"", View(view));
    }

    [Theory]
    [MemberData(nameof(ViewNames))]
    public void Every_Control_A_Screen_Reader_Meets_Has_A_Name(string view)
    {
        var doc = Doc(view);
        // A style may name its controls (the reader picker, the play button).
        var naming = doc.Descendants(Wpf + "Style")
            .Where(s => s.Elements(Wpf + "Setter").Any(x => Attr(x, "Property") == "AutomationProperties.Name"))
            .Select(s => "{StaticResource " + Key(s) + "}").ToHashSet();
        static bool Glyph(string? t) => t is { Length: 1 } && t[0] >= '' && t[0] <= '';
        static bool Words(XElement b)
        {
            if (Attr(b, "Content") is { } c) return !Glyph(c);
            return b.Descendants(Wpf + "TextBlock").Any(t => t.Attribute("Text") is { } a && !Glyph(a.Value)) || b.Descendants(Wpf + "Run").Any(r => r.Attribute("Text") is not null);
        }
        static bool Named(XElement e) => e.Attribute("AutomationProperties.Name") is not null || e.Element(Wpf + "AutomationProperties.Name") is not null
                                         || e.Attribute("AutomationProperties.LabeledBy") is not null;

        var missing = new List<string>();
        foreach (var e in doc.Descendants())
        {
            string kind = e.Name.LocalName;
            bool needs = kind switch
            {
                "Button" or "RepeatButton" => !Words(e),
                "ToggleButton" => !Words(e) && Attr(e, "Content") is null,
                "TextBox" or "PasswordBox" or "ComboBox" or "Slider" or "MapCanvas" or "MindMapCanvas" or "WorldMapCanvas" => true,
                "ListBox" => true,
                _ => false
            };
            if (needs && !Named(e) && !naming.Contains(StyleOf(e)))
                missing.Add($"{view}: {kind} {Attr(e, "Command") ?? Attr(e, "ToolTip") ?? Attr(e, "ItemsSource") ?? Attr(e, "Text")}");
        }
        Assert.True(missing.Count == 0, "controls a screen reader can only call button, edit or list:\n  " + string.Join("\n  ", missing));
    }

    [Theory]
    [MemberData(nameof(ViewNames))]
    public void A_Fixed_Name_Is_Used_Once_On_A_Page(string view)
    {
        // Names written out (not bound) on controls outside templates and styles: two controls with the same name cannot be told apart.
        var doc = Doc(view);
        var names = doc.Descendants()
            .Where(e => !e.Ancestors().Any(a => a.Name.LocalName is "Style" or "ControlTemplate" or "DataTemplate" or "ItemsPanelTemplate"))
            .Select(e => Attr(e, "AutomationProperties.Name"))
            .Where(n => n is not null && !n.StartsWith('{'))
            .ToList();
        // The triage notice cards show one at a time; the same button says the same thing in each.
        var repeats = names.GroupBy(n => n).Where(g => g.Count() > 1).Select(g => g.Key!).Where(n => !(view == "TriageView" && n == "Use built-in explainer")).ToList();
        Assert.True(repeats.Count == 0, view + " names two controls alike: " + string.Join(", ", repeats));
    }

    [Theory]
    [InlineData("ProcessMapView")]
    [InlineData("FileMapView")]
    [InlineData("SurfaceView")]
    public void A_Search_Box_Is_A_37_DIP_Field(string view)
    {
        foreach (var box in StyledWith(Doc(view), "Input.Search"))
            Assert.Equal("37", Attr(box, "Height"));
    }

    // ------------------------------------------------------------------------------------------------ Incident triage keeps its design

    [Fact]
    public void Incident_Triage_Is_Not_Built_From_The_New_Page_Frame()
    {
        // The owner kept the original layout. A later port that reaches for the frame (a page header, a section panel, an inspector,
        // a figure card, an empty-state card, the table rows) has re-laid it out: it must change this test on purpose.
        string xaml = View("TriageView");
        foreach (var frame in new[] { "Page.Header", "Page.Scroll", "Page.Content", "Section.Panel", "Section.Card", "Inspector.Panel", "Kpi.Card",
                                      "Empty.State", "Table.Row", "Table.Header", "List.Item", "List.Plain", "Segmented", "Notice.", "Tag." })
            Assert.DoesNotContain("{StaticResource " + frame, xaml);
        Assert.DoesNotContain("<ScrollViewer Style=", xaml);
    }

    [Fact]
    public void Incident_Triage_Keeps_The_Library_The_Scene_And_Their_Columns()
    {
        var doc = Doc("TriageView");
        var root = doc.Root!;
        // One page frame: the page inset, then two pages of the same view, switched by the view model, each fading in.
        var body = Assert.Single(root.Elements(Wpf + "Grid"));
        Assert.Equal("{StaticResource Layout.PageInset}", Attr(body, "Margin"));
        var pages = body.Elements(Wpf + "Grid").ToList();
        Assert.Equal(2, pages.Count);
        Assert.All(pages, p => Assert.Equal("{StaticResource Page}", StyleOf(p)));
        Assert.Equal("{Binding IsLibraryOpen, Converter={StaticResource BoolToVis}}", Attr(pages[0], "Visibility"));
        Assert.Equal("{Binding IsSceneOpen, Converter={StaticResource BoolToVis}}", Attr(pages[1], "Visibility"));
        foreach (var page in pages)
            Assert.Equal(new[] { "Auto", "*" }, page.Element(Wpf + "Grid.RowDefinitions")!.Elements(Wpf + "RowDefinition").Select(r => Attr(r, "Height")).ToArray());

        // Library: the title and the reader picker in one row, then the empty card or the two columns.
        var library = pages[0];
        var head = Kids(library).Single(e => Row(e) == 0);
        Assert.Equal("{StaticResource Page.Heading}", StyleOf(head.Elements(Wpf + "Label").Single()));
        Assert.Contains(head.Descendants(Wpf + "TextBlock"), t => Attr(t, "Text") == "READER");
        var reader = head.Descendants(Wpf + "ListBox").Single();
        Assert.Equal("{StaticResource Reader.List}", StyleOf(reader));
        Assert.Equal("{Binding SelectedPersona, Mode=TwoWay}", Attr(reader, "SelectedItem"));

        var columns = Kids(library).Single(g => g.Name == Wpf + "Grid" && Row(g) == 1);
        var libraryColumns = columns.Element(Wpf + "Grid.ColumnDefinitions")!.Elements(Wpf + "ColumnDefinition").ToList();
        Assert.Equal(2, libraryColumns.Count);
        Assert.Equal(("0.5*", "270", "330"), (Attr(libraryColumns[0], "Width"), Attr(libraryColumns[0], "MinWidth"), Attr(libraryColumns[0], "MaxWidth")));
        Assert.Equal("*", Attr(libraryColumns[1], "Width"));
        var cards = columns.Elements(Wpf + "Border").ToList();
        Assert.Equal(2, cards.Count);
        Assert.All(cards, c => { Assert.Equal("{StaticResource Card}", StyleOf(c)); Assert.Equal("0", Attr(c, "Padding")); });
        Assert.Contains(cards[0].Descendants(Wpf + "TextBlock"), t => Attr(t, "Text") == "DETECTIONS");
        var detections = cards[0].Descendants(Wpf + "ListBox").Single();
        Assert.Equal("{Binding Incidents}", Attr(detections, "ItemsSource"));
        Assert.Equal("{StaticResource Incident.Item}", Attr(detections, "ItemContainerStyle"));
        Assert.Equal("Incidents_MouseDoubleClick", Attr(detections, "MouseDoubleClick"));
        Assert.Equal("Detections", Attr(detections, "AutomationProperties.Name"));
        Assert.Contains(cards[1].Descendants(Wpf + "TextBlock"), t => Attr(t, "Text") == "SCORE");
        Assert.Contains(cards[1].Descendants(Wpf + "Button"), b => Attr(b, "AutomationProperties.Name") == "Play scene");
        Assert.Contains(cards[1].Descendants(Wpf + "ItemsControl"), i => Attr(i, "AutomationProperties.Name") == "Logs");

        // Scene: the back row, then the map card (1.85 parts) beside the narration card (1 part, never under 268).
        var scene = pages[1];
        var back = Kids(scene).Single(d => d.Name == Wpf + "DockPanel" && Row(d) == 0);
        Assert.Equal("Back to detections", Attr(back.Elements(Wpf + "Button").First(), "AutomationProperties.Name"));
        Assert.Equal("{StaticResource Reader.List}", StyleOf(back.Elements(Wpf + "ListBox").Single()));
        var sceneColumns = Kids(scene).Single(g => g.Name == Wpf + "Grid" && Row(g) == 1);
        var defs = sceneColumns.Element(Wpf + "Grid.ColumnDefinitions")!.Elements(Wpf + "ColumnDefinition").ToList();
        Assert.Equal(("1.85*", "*", "268"), (Attr(defs[0], "Width"), Attr(defs[1], "Width"), Attr(defs[1], "MinWidth")));
        var sceneCards = sceneColumns.Elements(Wpf + "Border").ToList();
        Assert.Equal(2, sceneCards.Count);
        var map = Assert.Single(sceneCards[0].Descendants(V + "MindMapCanvas"));
        Assert.Equal("Map", Name(map));
        Assert.Equal("Attack mind map", Attr(map, "AutomationProperties.Name"));
        Assert.Equal(4, sceneCards[0].Descendants(Wpf + "Button").Count(b => StyleOf(b) == "{StaticResource Speed.Chip}"));
        Assert.Contains(sceneCards[1].Descendants(Wpf + "ScrollViewer"), s => Name(s) == "NarrationScroll");
        Assert.Contains(sceneCards[1].Descendants(Wpf + "ItemsControl"), i => Name(i) == "StepList");
    }

    [Fact]
    public void Incident_Triage_Still_Defines_Its_Own_Look_And_Binds_Its_Own_Commands()
    {
        var doc = Doc("TriageView");
        var own = doc.Root!.Element(Wpf + "UserControl.Resources")!.Elements().Select(Key).ToHashSet();
        foreach (var key in new[] { "Page", "Eyebrow", "Mono", "Sev.Text", "Sev.Tile", "Sev.Bar", "Sev.Spark", "Source.Pill", "State.Pill", "Reader.Item", "Reader.List",
                                    "Incident.Item", "Row.Btn", "Narr.Row", "Narr.Text", "Seg", "Speed.Chip", "Play.Btn", "Caret", "Busy.Dot", "Skeleton", "Skeleton.Line", "Notice" })
            Assert.Contains(key, own);

        string xaml = View("TriageView");
        foreach (var binding in new[] { "ClearHistoryCommand", "PlaySceneCommand", "DeleteIncidentCommand", "OpenLogCommand", "BackCommand", "ShowOnDashboardCommand",
                                        "ShowOnMapCommand", "PrevStepCommand", "PlayPauseCommand", "NextStepCommand", "RestartCommand", "JumpToStepCommand",
                                        "SetSpeedCommand", "RefreshCommand", "CopyAnswerCommand", "UseBuiltInExplainerCommand" })
            Assert.Contains("Binding " + binding, xaml.Replace("Binding DataContext.", "Binding "));
        // The score tile and the pills read the theme's lines, and the tile is a control-radius square, not a capsule.
        string tile = xaml[xaml.IndexOf("<Style x:Key=\"Sev.Tile\"", StringComparison.Ordinal)..];
        tile = tile[..tile.IndexOf("</Style>", StringComparison.Ordinal)];
        Assert.Contains("{StaticResource Radius.Control}", tile);
        Assert.Contains("Brush.ThreatLine", tile);
        Assert.Contains("Brush.WatchLine", tile);
        Assert.Contains("Brush.InfoLine", tile);
    }

    [Fact]
    public void Incident_Triage_Wraps_The_Line_That_The_Larger_Body_Text_Would_Have_Cut_Off()
    {
        // Size.Body grew from 12.5 to 14: in the narration card (268 DIP at the least) this one line has no room left unwrapped.
        var line = Doc("TriageView").Descendants(Wpf + "TextBlock").Single(t => Attr(t, "Text") == "Settings, Assistant, or explain locally offline");
        Assert.Equal("Wrap", Attr(line, "TextWrapping"));
        // The reader's name sits in a 120 DIP slot beside a count: it keeps the 14 DIP it had before the panel title grew to 16.
        var name = Doc("TriageView").Descendants(Wpf + "TextBlock").Single(t => Attr(t, "Text") == "{Binding SelectedPersona.Label}");
        Assert.Equal("14", Attr(name, "FontSize"));
    }

    // ------------------------------------------------------------------------------------------------ the map pages

    [Theory]
    [MemberData(nameof(MapPageNames))]
    public void A_Map_Page_Is_A_Header_A_Source_Bar_A_Toolbar_And_A_Map_Beside_An_Inspector(string view)
    {
        var doc = Doc(view);
        var scroller = doc.Root!.Elements(Wpf + "ScrollViewer").Single();
        Assert.Equal("Scroller", Name(scroller));
        Assert.Equal("{StaticResource Page.Scroll}", StyleOf(scroller));

        // As tall as the window, never shorter than the map needs: a short window scrolls the page, not the inspector.
        var body = scroller.Elements(Wpf + "Grid").Single();
        Assert.Equal("{StaticResource Page.Content}", StyleOf(body));
        // Wave 4: the height is set in code (MapPage.Follow) from the viewport and the rows above the map, so the map card keeps 440 DIP
        // and the page scrolls on a short window; the XAML no longer binds Height to the viewport.
        Assert.Null(Attr(body, "Height"));
        Assert.Equal("Body", Name(body));
        // Wave 3: the body must also fit a 1240 x 780 window (a 593 DIP viewport) without cutting the card, so the floor is 540, not 600.
        double minHeight = double.Parse(Attr(body, "MinHeight")!, CultureInfo.InvariantCulture);
        Assert.InRange(minHeight, 540, 593);

        var rows = body.Element(Wpf + "Grid.RowDefinitions")!.Elements(Wpf + "RowDefinition").Select(r => Attr(r, "Height") ?? "*").ToList();
        Assert.Equal("*", rows[^1]);
        Assert.All(rows.Take(rows.Count - 1), r => Assert.Equal("Auto", r));
        Assert.Equal("{StaticResource Page.Header}", StyleOf(Kids(body).Single(e => Row(e) == 0)));
        var bar = body.Elements(V + "SourceBar").Single();
        Assert.Equal("{Binding Hub}", Attr(bar, "DataContext"));
        Assert.Equal(1, Row(bar));

        // The map card, a gap and the inspector, which scrolls inside itself.
        var split = Kids(body).Single(g => g.Name == Wpf + "Grid" && Row(g) == rows.Count - 1);
        Assert.Equal(new[] { "*", "{StaticResource Layout.GapColumn}", "Auto" },
            split.Element(Wpf + "Grid.ColumnDefinitions")!.Elements(Wpf + "ColumnDefinition").Select(c => Attr(c, "Width")).ToArray());
        var inspector = split.Elements(Wpf + "Border").Single(b => Attr(b, "Grid.Column") == "2");
        Assert.Equal("{StaticResource Inspector.Panel}", StyleOf(inspector));
        Assert.Contains(inspector.Descendants(Wpf + "ScrollViewer"), s => Attr(s, "VerticalScrollBarVisibility") == "Auto");
        var card = split.Elements(Wpf + "Border").Single(b => Attr(b, "Grid.Column") == "0");
        Assert.Equal("{StaticResource Card}", StyleOf(card));
        Assert.Single(card.Descendants(V + "MapCanvas"));
        Assert.Single(card.Descendants(V + "MapKey"));
    }

    [Theory]
    [MemberData(nameof(MapPageNames))]
    public void The_Choices_Are_Segmented_Wells_Of_Chips_That_Keep_Their_Keys_And_Commands(string view)
    {
        var doc = Doc(view);
        var wells = StyledWith(doc, "SegWell").ToList();
        Assert.Equal(2, wells.Count);   // the filter or the grouping, and the layout
        Assert.All(wells, w => Assert.Equal(3, w.Descendants(Wpf + "Button").Count()));
        // The layout chip names a shape the canvas can draw; the other chips name their key the same way.
        var layout = doc.Descendants(Wpf + "Button").Where(b => StyleOf(b) == "{StaticResource LayoutChip}").Select(b => Attr(b, "Tag")).ToArray();
        Assert.Equal(3, layout.Length);
        var chosen = doc.Descendants(Wpf + "Style").Where(s => (Key(s) ?? "").EndsWith("Chip", StringComparison.Ordinal) && Key(s) != "Chip").ToList();
        Assert.NotEmpty(chosen);
        // The chosen chip is the theme's chosen look: the violet wash, its hairline and its text.
        Assert.All(chosen, s =>
        {
            string text = s.ToString();
            Assert.Contains("Brush.Selection", text);
            Assert.Contains("Brush.AccentLine", text);
            Assert.Contains("Brush.SelectionText", text);
        });
    }

    [Fact]
    public void The_Process_Map_Keeps_Every_Section_Of_Its_Detail_And_Its_Time_Scrubber()
    {
        string xaml = View("ProcessMapView");
        foreach (var label in new[] { "WHEN", "LINEAGE", "PROGRAM", "SIGNATURE", "COMMAND LINE", "WHY IT IS FLAGGED", "ATT&amp;CK", "WHAT IT DID", "FILES" })
            Assert.Contains($"Text=\"{label}\"", xaml);
        foreach (var binding in new[] { "{Binding ScrubValue, Mode=TwoWay}", "{Binding ScrubLabel}", "Binding PlayCommand", "Binding NowCommand", "Binding CanScrub",
                                        "Binding FitCommand", "Binding ExpandAllCommand", "Binding CollapseAllCommand", "Binding ScoreNote", "Binding HasNote", "Binding IsEmpty" })
            Assert.Contains(binding, xaml);
        Assert.Contains("Content=\"Show on Dashboard\"", xaml);
        Assert.Contains("Content=\"Show these files on the file map\"", xaml);
        Assert.Contains("<v:ReasonList Items=\"{Binding ReasonRows}\"/>", xaml);
        // The state of a process is a squared tag whose colour follows its level, with the words in it.
        Assert.Contains("{StaticResource LevelTag}", xaml);
        Assert.DoesNotContain("StaticResource Pill}", xaml);
    }

    [Fact]
    public void The_Process_Map_S_Time_Label_Follows_The_Run_And_The_Chosen_Moment_Stays()
    {
        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "ProcessMapViewModel.cs"));
        string onChanged = vm[vm.IndexOf("private void OnHubChanged()", StringComparison.Ordinal)..];
        onChanged = onChanged[..onChanged.IndexOf("private bool _viewActive", StringComparison.Ordinal)];

        // Raised at every refresh, not only when the slider is put back: the run grows under it.
        Assert.Contains("        OnPropertyChanged(nameof(ScrubLabel));\r\n        if (!_viewActive)", onChanged.ReplaceLineEndings("\r\n"));
        Assert.Contains("else if (!AtNow && _moment is { } held)", onChanged);
    }

    [Fact]
    public void The_Activity_Chart_Counts_Again_After_The_Clock_Is_Set_Back()
    {
        var chart = new BruceEDR.Gui.ViewModels.ActivityTimeline();
        var corrected = new DateTime(2026, 12, 24, 13, 30, 0, DateTimeKind.Utc);
        chart.Record("INFO", corrected.AddHours(4));

        chart.Snapshot(corrected);
        for (int i = 0; i < 50; i++) chart.Record("QUARANTINE", corrected.AddSeconds(i * 0.01));
        var buckets = chart.Snapshot(corrected.AddSeconds(1));

        Assert.Equal(50, buckets.Sum(b => b.Total));
        Assert.True(buckets[^1].StartLocal.ToUniversalTime() <= corrected.AddSeconds(1));
    }

    [Fact]
    public void The_File_Map_Keeps_Its_Filters_Its_Melted_Banner_And_Its_Path_Actions()
    {
        string xaml = View("FileMapView");
        foreach (var binding in new[] { "Binding Chips", "Binding NoiseLabel", "Binding ShowNoise, Mode=TwoWay", "Binding HasFocus", "Binding ClearFocusCommand", "Binding HasMelted",
                                        "Binding MeltedBanner", "Binding ShowCreatedCommand", "Binding CanShowCreated", "Binding Story", "Binding MeltNote", "ShowProcessCommand",
                                        "CopyPathCommand", "Binding FitCommand" })
            Assert.Contains(binding, xaml);
        Assert.Contains("Text=\"GROUP BY\"", xaml);
        Assert.Contains("Text=\"SHOW\"", xaml);
        Assert.Contains("Text=\"PATH\"", xaml);
        Assert.Contains("Text=\"WHAT HAPPENED TO IT\"", xaml);
        Assert.Contains("Content=\"Copy path\"", xaml);
        // The melted colour is the theme's Ember, not a literal.
        Assert.Contains("Brush.EmberLine", xaml);
    }

    [Fact]
    public void The_Source_Bar_Key_And_Reason_List_Keep_Their_Interfaces()
    {
        string bar = View("SourceBar"), key = View("MapKey"), reasons = View("ReasonList");
        Assert.Contains("x:Name=\"Picker\"", bar);
        Assert.Contains("x:Name=\"Menu\"", bar);
        Assert.Contains("x:Name=\"MenuBody\"", bar);
        Assert.Contains("Binding SaveNowCommand", bar);
        Assert.Contains("Binding UseLiveCommand", bar);
        Assert.Contains("Binding OpenFileCommand", bar);
        Assert.Contains("Binding HasMessage", bar);
        Assert.Contains("This is a recording, not what is happening now.", bar);
        Assert.Contains("Binding Items, ElementName=Self", key);
        Assert.Contains("Binding Items, ElementName=Self", reasons);
        Assert.Contains("Binding ToggleCommand", reasons);
        Assert.Contains("WHY IT IS SUSPICIOUS", reasons);
        // The code-behind still declares the properties the maps bind (Items), and the source bar still closes its menu on a click.
        Assert.Contains("nameof(Items)", Gui("Views", "MapKey.xaml.cs"));
        Assert.Contains("nameof(Items)", Gui("Views", "ReasonList.xaml.cs"));
        Assert.Contains("Picker.IsChecked = false", Gui("Views", "SourceBar.xaml.cs"));
    }

    // ------------------------------------------------------------------------------------------------ API surface and Network map

    [Fact]
    public void The_Api_Surface_Keeps_Search_Filter_Export_Process_Links_And_Cadence()
    {
        var doc = Doc("SurfaceView");
        string xaml = View("SurfaceView");
        var header = Assert.Single(StyledWith(doc, "Page.Header"));
        Assert.Equal("API surface", Attr(header, "Header"));
        Assert.Contains("Binding ExportSurfaceCommand", xaml);
        // The new link to the Network map is the window's own tab command, with the map's tab number.
        var link = header.Descendants(Wpf + "Button").Single(b => Attr(b, "Command") == "{Binding SelectTabCommand}");
        Assert.Equal("7", Attr(link, "CommandParameter"));
        Assert.Equal(4, StyledWith(doc, "Kpi.Card").Count());
        Assert.Contains("Binding SurfaceSearch, UpdateSourceTrigger=PropertyChanged", xaml);
        Assert.Contains("Binding OnlyBeaconing", xaml);
        Assert.Contains("Binding ResetSurfaceFilterCommand", xaml);
        Assert.Contains("Binding HasNoMatchingSurface", xaml);
        foreach (var column in new[] { "PID", "PROCESS", "ENDPOINT", "LOCATION", "PORT", "CONNECTIONS", "CADENCE" })
            Assert.Contains($"Text=\"{column}\"", xaml);
        // Process attribution is a link to the Dashboard row; cadence is the beacon tag, shown only for a beaconing endpoint.
        Assert.Contains("DataContext.ShowProcessCommand", xaml);
        Assert.Contains("CommandParameter=\"{Binding Pid}\"", xaml);
        var beacon = doc.Descendants(Wpf + "Border").Single(b => StyleOf(b) == "{StaticResource Tag.Watch}");
        Assert.Equal("{Binding Beaconing, Converter={StaticResource BoolToVis}}", Attr(beacon, "Visibility"));
        // The table is the page frame's table, inside a card that scrolls itself; the list is capped by the view model, not drawn per row.
        Assert.Single(StyledWith(doc, "Table.Header"));
        Assert.NotEmpty(StyledWith(doc, "Table.Row"));
        Assert.Contains("ScrollViewer VerticalScrollBarVisibility=\"Auto\"", xaml);
        // The preview's cadence panel has no data in the product: it is not drawn, and no sample interval is shown.
        Assert.DoesNotContain("Connection cadence", xaml);
        Assert.DoesNotContain("30 s", xaml);
    }

    [Fact]
    public void The_Network_Map_Keeps_The_Unplaced_Addresses_And_The_Registration_Caveat()
    {
        var doc = Doc("MapView");
        string xaml = View("MapView");
        var header = Assert.Single(StyledWith(doc, "Page.Header"));
        Assert.Equal("Network map", Attr(header, "Header"));
        var link = header.Descendants(Wpf + "Button").Single(b => Attr(b, "Command") == "{Binding SelectTabCommand}");
        Assert.Equal("6", Attr(link, "CommandParameter"));

        // Addresses that cannot be drawn are counted where the list is, never dropped from the picture without a word.
        Assert.Contains("NOT ON THE MAP", xaml);
        Assert.Contains("Binding Unplaced.HasAny", xaml);
        Assert.Contains("Binding Unplaced.LocalCount", xaml);
        Assert.Contains("Binding Unplaced.UnknownCount", xaml);
        Assert.Contains("Binding HiddenEndpointCount", xaml);
        Assert.Contains("Binding GeoMissing", xaml);
        // The caveat is an inline notice under both cards, in the words the map has always used.
        var notice = Assert.Single(StyledWith(doc, "Notice.Info"));
        Assert.Equal(2, Row(notice));
        string caveat = string.Concat(notice.DescendantsAndSelf().Select(e => Attr(e, "Text")));
        Assert.Contains("Markers show where address blocks are registered.", caveat);
        Assert.Contains("CDN or anycast", caveat);
        Assert.Contains("Verify its location separately.", caveat);
        Assert.Contains("Registration data comes from the offline address table.", xaml);

        // The destinations are a ListBox (virtualised by default) that the canvas hover and the keyboard both drive.
        var list = doc.Descendants(Wpf + "ListBox").Single();
        Assert.Equal("{Binding Markers}", Attr(list, "ItemsSource"));
        Assert.StartsWith("Destinations.", Attr(list, "AutomationProperties.Name"));
        Assert.Contains("Handler=\"DestinationFocused\"", xaml);
        Assert.Contains("Handler=\"DestinationBlurred\"", xaml);
        Assert.Contains("MouseEnter=\"Marker_MouseEnter\"", xaml);
        Assert.Contains("MouseLeave=\"Marker_MouseLeave\"", xaml);
        Assert.Single(doc.Descendants(V + "WorldMapCanvas"));
        Assert.Contains("Markers=\"{Binding Markers}\"", xaml);
    }

    [Theory]
    [MemberData(nameof(ViewNames))]
    public void Rows_Stay_Virtualised_And_Scrolling_Stays_Bounded(string view)
    {
        string xaml = View(view);
        Assert.DoesNotContain("IsVirtualizing=\"False\"", xaml);
        Assert.DoesNotContain("CanContentScroll=\"False\"", xaml);
        Assert.DoesNotContain("VirtualizationMode=\"Standard\"", xaml.Replace("Recycling", ""));
        // No page of these draws its rows in a panel that would build them all: the two lists with a template of their own keep the
        // default items panel (a virtualising stack), and the one ItemsControl list (the API surface) is capped by the view model.
        foreach (var list in Doc(view).Descendants(Wpf + "ListBox").Where(l => l.Elements(Wpf + "ListBox.ItemsPanel").Any()))
            Assert.Contains("Reader.List", StyleOf(list));   // only the reader picker, five fixed glyphs
        if (view == "SurfaceView")
            Assert.Contains("public const int SurfaceDisplayCap = 300;", Gui("ViewModels", "MainViewModel.cs"));
    }

    [Theory]
    [MemberData(nameof(ViewNames))]
    public void A_View_Carries_No_Em_Dash_Or_En_Dash(string view)
    {
        string xaml = View(view);
        Assert.DoesNotContain('—', xaml);
        Assert.DoesNotContain('–', xaml);
    }

    [Fact]
    public void The_Canvases_Carry_No_Em_Dash_Or_En_Dash()
    {
        foreach (var canvas in Canvases)
        {
            string code = Gui("Views", canvas + ".cs");
            Assert.DoesNotContain('—', code);
            Assert.DoesNotContain('–', code);
        }
    }
}
