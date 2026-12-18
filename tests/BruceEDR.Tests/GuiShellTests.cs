using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The 3.10 desktop shell: the theme values, the rail (its groups, its order, its compact mode and the names it gives automation),
/// the saved tab, and the page frame the other pages are built from. The GUI is not referenced from the test project (see
/// GuiResourceTests), so the XAML is read as text; the rail's list and the saved-tab rule are plain C# (ViewModels/Shell) that this
/// project compiles and runs. Nothing here starts the app.
/// </summary>
public class GuiShellTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";
    private static readonly XNamespace V = "clr-namespace:BruceEDR.Gui.Views";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static XDocument Doc(params string[] parts) => XDocument.Parse(Gui(parts));

    private static XElement Style(XDocument doc, string key)
        => doc.Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == key);

    private static string? Setter(XElement style, string property)
        => (string?)style.Elements(Wpf + "Setter").SingleOrDefault(s => (string?)s.Attribute("Property") == property)?.Attribute("Value");

    private static XElement Tabs(out List<XElement> items)
    {
        var tabControl = Doc("MainWindow.xaml").Descendants(Wpf + "TabControl").Single();
        items = tabControl.Elements(Wpf + "TabItem").ToList();
        return tabControl;
    }

    private static string Header(XElement tab) => (string?)tab.Attribute("Header") ?? "";

    // -------------------------------------------------------------------- the palette is the owner's reference

    private static Dictionary<string, string> PaletteColours()
    {
        var palette = Doc("Themes", "Palette.xaml");
        return palette.Root!.Elements(Wpf + "Color").ToDictionary(c => (string)c.Attribute(X + "Key")!, c => c.Value.Trim().TrimStart('#').ToUpperInvariant());
    }

    [Fact]
    public void The_Palette_Holds_The_Reference_Values_Under_The_Same_Key_Names()
    {
        // Handoff\PreviewTokens.xaml of the owner's reference, key for key.
        var tokens = new Dictionary<string, string>
        {
            ["Ink"] = "0C0E15", ["InkRaised"] = "10121C", ["Panel"] = "141721", ["PanelHover"] = "1D2130", ["Line"] = "292D3B", ["LineSoft"] = "222632",
            ["Paper"] = "F1F2FB", ["Mist"] = "A4ACC2", ["Faint"] = "919BB4", ["Safe"] = "58DFB0", ["Watch"] = "F5BD6A", ["Threat"] = "FF7B89",
            ["Info"] = "75B5FF", ["Accent"] = "9078FA", ["AccentHover"] = "B3A2FF", ["OnAccent"] = "110E22",
        };
        var colours = PaletteColours();
        foreach (var (key, value) in tokens) Assert.Equal(value, colours[key]);

        var palette = Doc("Themes", "Palette.xaml");
        Assert.Equal("E3DDFF", ((string)palette.Root!.Elements(Wpf + "SolidColorBrush").Single(b => (string?)b.Attribute(X + "Key") == "Brush.SelectionText").Attribute("Color")!).TrimStart('#'));
        var selection = palette.Root.Elements(Wpf + "LinearGradientBrush").Single(b => (string?)b.Attribute(X + "Key") == "Brush.Selection");
        Assert.Equal(new[] { "#332B59", "#26233E" }, selection.Elements(Wpf + "GradientStop").Select(s => (string)s.Attribute("Color")!).ToArray());
        var surface = palette.Root.Elements(Wpf + "LinearGradientBrush").Single(b => (string?)b.Attribute(X + "Key") == "Brush.Surface");
        Assert.Equal(new[] { "#171A25", "{StaticResource Panel}" }, surface.Elements(Wpf + "GradientStop").Select(s => (string)s.Attribute("Color")!).ToArray());

        // Shapes and sizes.
        double Number(string tag, string key) => double.Parse(palette.Root.Elements().Single(e => e.Name.LocalName == tag && (string?)e.Attribute(X + "Key") == key).Value, CultureInfo.InvariantCulture);
        Assert.Equal(14, Number("CornerRadius", "Radius.Card"));
        Assert.Equal(8, Number("CornerRadius", "Radius.Control"));
        Assert.Equal(6, Number("CornerRadius", "Radius.Chip"));
        Assert.Equal(30, Number("Double", "Size.Display"));
        Assert.Equal(16, Number("Double", "Size.Title"));
        Assert.Equal(14, Number("Double", "Size.Body"));
        Assert.Equal(11, Number("Double", "Size.Label"));
        Assert.Equal(12, Number("Double", "Size.Data"));
        Assert.Equal(11, Number("Double", "Size.DataSmall"));
    }

    [Fact]
    public void The_Font_Stacks_Are_System_Fallbacks_Only()
    {
        var palette = Doc("Themes", "Palette.xaml");
        string Stack(string key) => palette.Root!.Elements(Wpf + "FontFamily").Single(f => (string?)f.Attribute(X + "Key") == key).Value.Trim();
        Assert.Equal("Segoe UI Variable Text, Segoe UI", Stack("Font.Ui"));
        Assert.StartsWith("Cascadia Mono, Consolas", Stack("Font.Data"));
        foreach (var notBundled in new[] { "Geist", "Inter", "IBM Plex", "JetBrains" })
        {
            Assert.DoesNotContain(notBundled, Stack("Font.Ui"));
            Assert.DoesNotContain(notBundled, Stack("Font.Data"));
        }
    }

    [Theory]
    [InlineData("Safe", 0x1F, 0x4D)]
    [InlineData("Watch", 0x1F, 0x4D)]
    [InlineData("Threat", 0x1F, 0x66)]
    [InlineData("Ember", 0x1F, 0x66)]
    [InlineData("Info", 0x1F, 0x4D)]
    [InlineData("Accent", 0x24, 0x66)]
    public void The_Dim_Fill_And_The_Line_Of_A_Colour_Are_That_Colour_At_Its_Own_Strength(string name, int dimAlpha, int lineAlpha)
    {
        var colours = PaletteColours();
        string rgb = colours[name];
        Assert.Equal(6, rgb.Length);
        Assert.Equal(dimAlpha.ToString("X2") + rgb, colours[name + "Dim"]);
        Assert.Equal(lineAlpha.ToString("X2") + rgb, colours[name + "Line"]);
    }

    [Fact]
    public void Every_Brush_Is_Made_From_A_Colour_Of_The_Same_Name_And_Nothing_Is_Defined_Twice()
    {
        var palette = Doc("Themes", "Palette.xaml");
        var colours = PaletteColours().Keys.ToHashSet();
        foreach (var brush in palette.Root!.Elements(Wpf + "SolidColorBrush"))
        {
            string key = (string)brush.Attribute(X + "Key")!;
            var reference = Regex.Match((string?)brush.Attribute("Color") ?? "", @"^\{StaticResource (?<c>[\w.]+)\}$");
            if (!reference.Success) continue;   // a literal colour (Brush.SelectionText)
            Assert.True(colours.Contains(reference.Groups["c"].Value), $"{key} names a colour that does not exist");
            Assert.Equal("Brush." + reference.Groups["c"].Value, key);
        }
        var keys = palette.Root.Elements().Select(e => (string?)e.Attribute(X + "Key")).Where(k => k is not null).ToList();
        Assert.Equal(keys.Count, keys.Distinct().Count());
    }

    [Fact]
    public void Every_Palette_Key_The_Controls_The_Frame_And_The_Window_Use_Is_Defined_In_The_Palette()
    {
        var palette = Doc("Themes", "Palette.xaml");
        var defined = palette.Root!.Elements().Select(e => (string?)e.Attribute(X + "Key")).Where(k => k is not null).Select(k => k!).ToHashSet();
        var missing = new List<string>();
        foreach (var file in new[] { new[] { "Themes", "Controls.xaml" }, new[] { "Themes", "Frame.xaml" }, new[] { "MainWindow.xaml" }, new[] { "Views", "LearnView.xaml" } })
            foreach (Match m in Regex.Matches(Gui(file), @"\{StaticResource\s+((?:Brush|Radius|Size|Layout|Font)\.[A-Za-z0-9_.]+)\s*\}"))
                if (!defined.Contains(m.Groups[1].Value)) missing.Add($"{file[^1]} -> {m.Groups[1].Value}");
        Assert.True(missing.Count == 0, "palette keys that are used and not defined:\n  " + string.Join("\n  ", missing.Distinct()));
    }

    [Fact]
    public void The_Window_Title_Bar_And_The_Level_Colours_Mirror_The_Palette()
    {
        var colours = PaletteColours();
        string title = Gui("Services", "TitleBar.cs");
        string Rgb(string name) => $"ColorRef(0x{colours[name][..2]}, 0x{colours[name][2..4]}, 0x{colours[name][4..]})";
        Assert.Contains("Caption = " + Rgb("InkRaised"), title);
        Assert.Contains("Text = " + Rgb("Paper"), title);
        Assert.Contains("Border = " + Rgb("Line"), title);

        string levels = Gui("Views", "InsightCharts.cs");
        string Colour(string name) => $"Color.FromRgb(0x{colours[name][..2]}, 0x{colours[name][2..4]}, 0x{colours[name][4..]})";
        foreach (var (level, name) in new[] { ("threat", "Threat"), ("watch", "Watch"), ("safe", "Safe"), ("accent", "Accent") })
            Assert.Contains($"\"{level}\" => {Colour(name)}", levels);
    }

    // -------------------------------------------------------------------- the rail: groups, order, identity

    private static readonly string[] OriginalTabs =
    {
        "Incident triage", "Process map", "File map", "Dashboard", "Live events", "Insights", "API surface", "Network map",
        "Detection lab", "Exercises", "Watchlist", "Scout", "Coverage", "Integrations", "Settings",
    };

    [Fact]
    public void The_Fifteen_Tabs_Of_3_9_3_Keep_Their_Positions_And_Learn_Is_Appended_As_Sixteen()
    {
        Tabs(out var tabs);
        var headers = tabs.Select(Header).ToList();
        Assert.Equal(OriginalTabs, headers.Take(15).ToArray());   // what a saved tab, a shortcut and a badge name
        Assert.Equal("Learn", headers[15]);
        Assert.Equal(16, headers.Count);

        string vm = Gui("ViewModels", "MainViewModel.cs");
        int Const(string name) => int.Parse(Regex.Match(vm, $@"public const int {name} = (\d+);").Groups[1].Value);
        Assert.Equal(16, Const("TabCount"));
        Assert.Equal(15, Const("LearnTabIndex"));
        Assert.Equal(6, Const("TabLayoutVersion"));
        foreach (var (name, header) in new[] { ("TriageTabIndex", "Incident triage"), ("ProcessMapTabIndex", "Process map"), ("FileMapTabIndex", "File map"),
                     ("DashboardTabIndex", "Dashboard"), ("EventsTabIndex", "Live events"), ("InsightsTabIndex", "Insights"), ("LabTabIndex", "Detection lab"),
                     ("ExercisesTabIndex", "Exercises"), ("ScoutTabIndex", "Scout"), ("IntegrationsTabIndex", "Integrations"), ("SettingsTabIndex", "Settings") })
            Assert.Equal(headers.IndexOf(header), Const(name));

        // The shortcuts of 3.9.3 still name the same tabs; Learn took a free one.
        var main = Gui("MainWindow.xaml");
        string Shortcut(string key, string modifiers) => Regex.Match(main,
            $@"Key=""{key}"" Modifiers=""{Regex.Escape(modifiers)}"" Command=""\{{Binding SelectTabCommand\}}"" CommandParameter=""(\d+)""").Groups[1].Value;
        for (int i = 1; i <= 8; i++) Assert.Equal((i - 1).ToString(), Shortcut("D" + i, "Control"));
        Assert.Equal("10", Shortcut("D9", "Control"));
        Assert.Equal("12", Shortcut("D0", "Control"));
        Assert.Equal("14", Shortcut("OemComma", "Control"));
        Assert.Equal("8", Shortcut("L", "Control+Shift"));
        Assert.Equal("9", Shortcut("E", "Control+Shift"));
        Assert.Equal("11", Shortcut("S", "Control+Shift"));
        Assert.Equal("13", Shortcut("I", "Control+Shift"));
        Assert.Equal("15", Shortcut("H", "Control+Shift"));
        var bindings = Regex.Matches(main, @"<KeyBinding Key=""(\w+)"" Modifiers=""([\w+]+)""").Select(m => m.Groups[1].Value + "|" + m.Groups[2].Value).ToList();
        Assert.Equal(bindings.Count, bindings.Distinct().Count());   // no two shortcuts are the same key
    }

    [Fact]
    public void The_Rail_Groups_And_Orders_The_Pages_As_The_Reference_Does()
    {
        var byGroup = RailLayout.Groups.ToDictionary(g => g, g => RailLayout.Members(g).Select(m => m.Title).ToArray());
        Assert.Equal(new[] { "Monitor", "Investigate", "Network", "Learn", "Configure" }, RailLayout.Groups);
        Assert.Equal(new[] { "Dashboard", "Live events", "Insights" }, byGroup["Monitor"]);
        Assert.Equal(new[] { "Incident triage", "Process map", "File map" }, byGroup["Investigate"]);
        Assert.Equal(new[] { "API surface", "Network map" }, byGroup["Network"]);
        Assert.Equal(new[] { "Learn", "Detection lab", "Exercises" }, byGroup["Learn"]);
        Assert.Equal(new[] { "Watchlist", "Scout", "Coverage", "Integrations", "Settings" }, byGroup["Configure"]);

        // The list is in group order, and its headings are the group names in capitals.
        Assert.Equal(RailLayout.Entries.Select(e => e.Group).Distinct(), RailLayout.Groups);
        Assert.Equal("MONITOR", RailLayout.Heading("Monitor"));
        Assert.Equal("CONFIGURE", RailLayout.Heading("Configure"));
    }

    [Fact]
    public void Every_Tab_Is_In_The_Rail_List_Once_Under_Its_Own_Title_And_Number()
    {
        Tabs(out var tabs);
        Assert.Equal(tabs.Count, RailLayout.Entries.Count);
        for (int i = 0; i < tabs.Count; i++)
        {
            var entry = RailLayout.Find(i);
            Assert.NotNull(entry);
            Assert.Equal(Header(tabs[i]), entry!.Title);
            Assert.Equal(i, entry.TabIndex);
        }
        Assert.Equal(RailLayout.Entries.Count, RailLayout.Entries.Select(e => e.TabIndex).Distinct().Count());
        Assert.Equal(RailLayout.Entries.Count, RailLayout.Entries.Select(e => e.Title).Distinct().Count());
        Assert.Equal(int.MaxValue, RailLayout.Position(99));   // a page nobody listed goes last, not first
    }

    [Fact]
    public void A_Heading_Is_Drawn_On_The_First_Page_Of_Each_Group_Only()
    {
        var starters = RailLayout.Entries.Where(e => RailLayout.StartsGroup(e.TabIndex)).Select(e => e.Title).ToArray();
        Assert.Equal(new[] { "Dashboard", "Incident triage", "API surface", "Learn", "Watchlist" }, starters);
        Assert.False(RailLayout.StartsGroup(99));
        for (int i = 0; i < RailLayout.Entries.Count; i++) Assert.Equal(i, RailLayout.Position(RailLayout.Entries[i].TabIndex));

        // Nav.ApplyRail puts all of it on the TabItems, and the XAML no longer carries a heading of its own.
        string nav = Gui("Views", "Nav.cs");
        foreach (var call in new[] { "SetOrder(tab, RailLayout.Position(i))", "SetGroup(tab, entry.Group)", "SetSection(tab, RailLayout.StartsGroup(i)",
                     "AutomationProperties.SetPositionInSet(", "AutomationProperties.SetSizeOfSet(" })
            Assert.Contains(call, nav);
        Assert.DoesNotContain("Nav.Section=", Gui("MainWindow.xaml"));
        Assert.Contains("Views.Nav.ApplyRail(Pages);", Gui("MainWindow.xaml.cs"));
        Assert.Contains("Nav.InRailOrder(pages)", Gui("Views", "PageFinder.xaml.cs"));   // Find a page lists the pages as the rail does
    }

    [Fact]
    public void The_Rail_Panel_Stacks_The_Items_By_Their_Order_So_The_Tabs_Do_Not_Have_To_Move()
    {
        string panel = Gui("Views", "RailPanel.cs");
        Assert.Contains("class RailPanel : Panel", panel);
        Assert.Contains("OrderBy(p => Nav.GetOrder(p.child)).ThenBy(p => p.index)", panel);   // stable: an unlisted tab keeps its place after the listed ones
        var rail = Style(Doc("Themes", "Controls.xaml"), "Nav.Rail");
        var host = rail.Descendants().Single(e => (string?)e.Attribute("IsItemsHost") == "True");
        Assert.Equal(V + "RailPanel", host.Name);
    }

    // -------------------------------------------------------------------- the saved tab

    private sealed record SavedState(int TabLayout, int LastTabIndex);

    [Fact]
    public void A_Window_Saved_By_3_9_3_Opens_On_The_Same_Page_Under_Layout_6()
    {
        // 3.9.3 wrote ui-state.json with its tab layout (5) and the tab it was on; the file below is what it left.
        string Saved(int tab) => "{\"WindowLeft\":120,\"WindowTop\":80,\"WindowWidth\":1240,\"WindowHeight\":780,\"WindowMaximized\":false," +
                                  $"\"LastTabIndex\":{tab},\"TabLayout\":5,\"MinimizeToTray\":true}}";
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        int current = 6, count = 16, dashboard = 3;
        for (int tab = 0; tab <= 14; tab++)
        {
            var state = JsonSerializer.Deserialize<SavedState>(Saved(tab), options)!;
            Assert.Equal(5, state.TabLayout);
            Assert.Equal(tab, TabLayouts.Restore(state.TabLayout, state.LastTabIndex, current, count, dashboard));
        }
        // The names the file uses are the names UiState writes.
        string ui = Gui("Services", "UiState.cs");
        Assert.Contains("public int LastTabIndex { get; set; }", ui);
        Assert.Contains("public int TabLayout { get; set; }", ui);
        // And the window saves its own layout number back.
        Assert.Contains("_ui.TabLayout = MainViewModel.TabLayoutVersion;", Gui("MainWindow.xaml.cs"));
        Assert.Contains("TabLayouts.Restore(_ui.TabLayout, _ui.LastTabIndex, MainViewModel.TabLayoutVersion", Gui("MainWindow.xaml.cs"));
    }

    [Theory]
    [InlineData(6, 15, 15)]    // a 3.10 window on Learn
    [InlineData(6, 0, 0)]
    [InlineData(5, 99, 15)]    // a position past the last tab is kept inside the tabs that exist
    [InlineData(6, -4, 0)]
    [InlineData(4, 8, 3)]      // layout 4 numbered the tabs differently (8 was Watchlist): not read, the Dashboard opens
    [InlineData(3, 5, 3)]
    [InlineData(0, 0, 3)]      // a state file with no layout at all
    [InlineData(7, 2, 3)]      // a file from a later release than this one
    public void A_Saved_Tab_Is_Read_Only_From_A_Layout_That_Numbered_The_Tabs_As_This_One_Does(int layout, int saved, int expected)
        => Assert.Equal(expected, TabLayouts.Restore(layout, saved, currentLayout: 6, tabCount: 16, fallbackIndex: 3));

    [Fact]
    public void The_Migration_Says_Why_It_Is_Identity_And_Refuses_What_It_Cannot_Read()
    {
        Assert.Equal(5, TabLayouts.SameNumbersFrom);
        Assert.Equal(9, TabLayouts.Migrate(5, 9, 6));
        Assert.Equal(15, TabLayouts.Migrate(6, 15, 6));
        Assert.Null(TabLayouts.Migrate(4, 9, 6));
        Assert.Null(TabLayouts.Migrate(7, 9, 6));
        Assert.Null(TabLayouts.Migrate(0, 0, 6));
    }

    // -------------------------------------------------------------------- compact mode

    [Fact]
    public void The_Compact_Threshold_And_The_Widths_Agree_In_Code_And_In_The_Palette()
    {
        Assert.Equal(219, RailLayout.FullWidth);
        Assert.Equal(68, RailLayout.CompactWidth);
        Assert.Equal(1080, RailLayout.CompactBelow);
        Assert.Equal(59, RailLayout.HeaderHeight);

        var palette = Doc("Themes", "Palette.xaml");
        double Layout(string key) => double.Parse(palette.Root!.Elements().Single(e => (string?)e.Attribute(X + "Key") == key).Value, CultureInfo.InvariantCulture);
        Assert.Equal(RailLayout.FullWidth, Layout("Layout.Rail"));
        Assert.Equal(RailLayout.CompactWidth, Layout("Layout.RailCompact"));
        Assert.Equal(RailLayout.CompactBelow, Layout("Layout.CompactBelow"));
        Assert.Equal(RailLayout.HeaderHeight, Layout("Layout.Header"));
        Assert.Equal(RailLayout.HeaderHeight, Layout("Layout.HeaderRow"));
        Assert.Equal(335, Layout("Layout.Inspector"));
        Assert.Equal(280, Layout("Layout.InspectorCompact"));
        Assert.Equal(18, Layout("Layout.SectionGap"));
        Assert.Equal("0,59,0,0", palette.Root!.Elements().Single(e => (string?)e.Attribute(X + "Key") == "Layout.BelowHeader").Value);
        Assert.Equal("30,27,30,28", palette.Root.Elements().Single(e => (string?)e.Attribute(X + "Key") == "Layout.PageInset").Value);
    }

    [Theory]
    [InlineData(1079.9, true)]
    [InlineData(1080, false)]
    [InlineData(1240, false)]
    [InlineData(980, true)]
    [InlineData(500, true)]
    [InlineData(0, false)]     // before the first layout pass the width is 0: not compact, so the rail does not flash narrow
    public void A_Window_Narrower_Than_1080_DIP_Gets_The_Icon_Rail(double width, bool compact)
        => Assert.Equal(compact, RailLayout.IsCompact(width));

    [Fact]
    public void The_Window_Sets_The_Compact_Flag_From_Its_Own_Width_And_The_Rail_And_The_Page_Read_It()
    {
        string code = Gui("MainWindow.xaml.cs");
        Assert.Contains("SetValue(Views.Nav.CompactProperty, RailLayout.IsCompact(e.NewSize.Width))", code);
        var main = Gui("MainWindow.xaml");
        Assert.Contains("SizeChanged=\"OnShellSizeChanged\"", main);
        Assert.Contains("Grid.IsSharedSizeScope=\"True\"", main);
        Assert.Equal(2, Regex.Matches(main + Gui("Themes", "Controls.xaml"), "SharedSizeGroup=\"NavRail\"").Count);   // the window's column and the rail's

        var nav = Gui("Views", "Nav.cs");
        Assert.Contains("FrameworkPropertyMetadataOptions.Inherits", nav[nav.IndexOf("CompactProperty", StringComparison.Ordinal)..]);

        var rail = Style(Doc("Themes", "Controls.xaml"), "Nav.Rail");
        var compact = rail.Descendants(Wpf + "Trigger").Single(t => (string?)t.Attribute("Property") == "v:Nav.Compact");
        Assert.Contains(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "rail" && (string?)s.Attribute("Value") == "{StaticResource Layout.RailCompact}");
        Assert.Contains(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "cardText" && (string?)s.Attribute("Value") == "Collapsed");
        Assert.Contains(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "brandName" && (string?)s.Attribute("Value") == "Collapsed");

        // The inspector panel is 335 DIP wide and 280 in compact mode.
        var inspector = Style(Doc("Themes", "Frame.xaml"), "Inspector.Panel");
        Assert.Equal("{StaticResource Layout.Inspector}", Setter(inspector, "Width"));
        var trigger = inspector.Descendants(Wpf + "Trigger").Single();
        Assert.Equal("v:Nav.Compact", (string?)trigger.Attribute("Property"));
        Assert.Equal("{StaticResource Layout.InspectorCompact}", (string?)trigger.Element(Wpf + "Setter")!.Attribute("Value"));
    }

    // -------------------------------------------------------------------- what automation is told

    [Fact]
    public void Every_Rail_Item_Has_Its_Page_Title_As_Its_Name_And_Its_Shortcut_As_Its_Key_In_Every_Mode()
    {
        var item = Style(Doc("Themes", "Controls.xaml"), "Nav.Item");
        // The name is the title, and the count with what it counts when the item has one (RailCounts.Describe, through Nav.Name).
        var name = item.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "AutomationProperties.Name").Descendants(Wpf + "MultiBinding").Single();
        Assert.Equal("{StaticResource Nav.Name}", (string?)name.Attribute("Converter"));
        Assert.Equal(new[] { "Header", "(v:Nav.Badge)" }, name.Elements(Wpf + "Binding").Select(b => (string?)b.Attribute("Path")).ToArray());
        Assert.Equal("{Binding ToolTip, RelativeSource={RelativeSource Self}}", Setter(item, "AutomationProperties.AcceleratorKey"));

        Tabs(out var tabs);
        var shortcuts = new List<string>();
        foreach (var tab in tabs)
        {
            Assert.Equal("{StaticResource Nav.Item}", (string?)tab.Attribute("Style"));
            Assert.False(string.IsNullOrWhiteSpace(Header(tab)));
            string key = (string?)tab.Attribute("ToolTip") ?? "";
            Assert.StartsWith("Ctrl+", key);
            shortcuts.Add(key);
            Assert.False(string.IsNullOrEmpty(tab.Attributes().SingleOrDefault(a => a.Name == V + "Nav.Icon")?.Value), Header(tab) + " has no icon, so compact mode would show nothing");
        }
        Assert.Equal(shortcuts.Count, shortcuts.Distinct().Count());
        Assert.Equal("Ctrl+Shift+H", (string?)tabs[15].Attribute("ToolTip"));

        // Incident triage carries the count of the incidents in its library, like the reference; the other badges are the ones it always had.
        Assert.Equal("{Binding Triage.Incidents.Count}", tabs[0].Attributes().Single(a => a.Name == V + "Nav.Badge").Value);

        // In compact mode the words are hidden, not the name: the title column goes, the item and its name stay, and the tooltip says both.
        var template = item.Descendants(Wpf + "ControlTemplate").Single();
        var compact = template.Descendants(Wpf + "Trigger").Single(t => (string?)t.Attribute("Property") == "v:Nav.Compact");
        Assert.Contains(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "titleBox" && (string?)s.Attribute("Value") == "Collapsed");
        Assert.DoesNotContain(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("Property") == "Visibility" && (string?)s.Attribute("TargetName") == "bd");
        // The tooltip is the same in every mode: the name with its count, then the shortcut (RailNameConverter).
        var tip = template.Descendants(Wpf + "Border.ToolTip").Single().Element(Wpf + "MultiBinding")!;
        Assert.Equal("{StaticResource Nav.Name}", (string?)tip.Attribute("Converter"));
        Assert.Equal(new[] { "Header", "(v:Nav.Badge)", "ToolTip" }, tip.Elements(Wpf + "Binding").Select(b => (string?)b.Attribute("Path")).ToArray());
        // A count that the dot stands for stays in the badge value; with none, neither badge nor dot shows (the later trigger wins).
        var order = template.Descendants(Wpf + "Trigger").Select(t => (string?)t.Attribute("Property")).ToList();
        Assert.True(order.IndexOf("v:Nav.Compact") < order.IndexOf("v:Nav.Badge"), "the no-count trigger must come after the compact one");
    }

    [Fact]
    public void Find_A_Page_Keeps_Its_Name_And_Its_Key_In_The_Icon_Column_Too()
    {
        var rail = Style(Doc("Themes", "Controls.xaml"), "Nav.Rail");
        var find = rail.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute(X + "Name") == "find");
        Assert.Equal("Find a page", (string?)find.Attribute("AutomationProperties.Name"));
        Assert.Equal("Ctrl+K", (string?)find.Attribute("AutomationProperties.AcceleratorKey"));
        Assert.Equal("{x:Static v:Nav.FindPage}", (string?)find.Attribute("Command"));
        Assert.Contains("Ctrl+K", (string?)find.Attribute("ToolTip"));

        // The box shows the key in the wide rail; the compact one drops the words but keeps the magnifier.
        var template = Style(Doc("Themes", "Controls.xaml"), "Nav.Find").Descendants(Wpf + "ControlTemplate").Single();
        Assert.Contains(template.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("Text") == "Ctrl K");
        var compact = template.Descendants(Wpf + "Trigger").Single(t => (string?)t.Attribute("Property") == "v:Nav.Compact");
        Assert.Contains(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "label" && (string?)s.Attribute("Value") == "Collapsed");
        Assert.DoesNotContain(compact.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "glyph" && (string?)s.Attribute("Value") == "Collapsed");
    }

    [Fact]
    public void The_Card_Under_The_Rail_Names_This_PC_And_Says_Whether_It_Is_Monitored_From_The_View_Model()
    {
        var rail = Style(Doc("Themes", "Controls.xaml"), "Nav.Rail");
        var card = rail.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "card");
        Assert.Equal("{Binding MachineName}", (string?)card.Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding RailStatus}", (string?)card.Attribute("AutomationProperties.HelpText"));
        var texts = card.Descendants(Wpf + "TextBlock").Select(t => (string?)t.Attribute("Text")).ToList();
        Assert.Contains("{Binding MachineName}", texts);
        Assert.Contains("{Binding RailStatus}", texts);
        Assert.Contains("public string MachineName { get; } = Environment.MachineName;", Gui("ViewModels", "MainViewModel.cs"));
    }

    // -------------------------------------------------------------------- the header and the set-up stage

    [Fact]
    public void The_Header_Shows_The_Breadcrumb_And_The_Real_State_And_Never_The_Previews_Sample_Words()
    {
        var main = Gui("MainWindow.xaml");
        var doc = Doc("MainWindow.xaml");
        var header = doc.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "PageHeader");
        Assert.Equal("{StaticResource Layout.Header}", (string?)header.Attribute("Height"));

        var texts = header.Descendants(Wpf + "TextBlock").Select(t => (string?)t.Attribute("Text") ?? "").ToList();
        Assert.Contains("{Binding SelectedItem.(v:Nav.Group), ElementName=Pages}", texts);   // the group, then the page
        Assert.Contains("{Binding SelectedItem.(v:Nav.Crumb), ElementName=Pages}", texts);   // the page, unless it only repeats the group ("Learn > Learn")
        Assert.Contains("{Binding RailStatus}", texts);                                       // the monitoring state
        Assert.Contains("{Binding ModeText, Converter={StaticResource SentenceCase}}", texts);   // the response mode, in sentence case
        Assert.Contains("{Binding Scout.StatusBarText, Converter={StaticResource SentenceCase}}", texts);
        Assert.DoesNotContain("REPLAY", texts);                                               // a replay says "Replay" once, in the status chip
        Assert.Contains("Start", texts);                                                      // the set-up stage's own breadcrumb
        Assert.Contains("Set up BruceEDR", texts);

        foreach (var sample in new[] { "Simulation only", "Training", "Explore", "LAB-07", "Session setup" })
            Assert.DoesNotContain(sample, main);

        // The status bar keeps the counts; the chips moved up.
        string bar = main[main.IndexOf("<!-- Status bar:", StringComparison.Ordinal)..];
        Assert.DoesNotContain("Text=\"REPLAY\"", bar);
        Assert.DoesNotContain("Text=\"{Binding ModeText}\"", bar);
        Assert.DoesNotContain("Text=\"{Binding RailStatus}\"", bar);
        Assert.Contains("SIGNALS/SEC", bar);
    }

    [Fact]
    public void The_Set_Up_Stage_Covers_The_Page_Under_The_Header_And_The_Rail_Is_Off_While_It_Shows()
    {
        var doc = Doc("MainWindow.xaml");
        var tabControl = doc.Descendants(Wpf + "TabControl").Single();
        Assert.Equal("{Binding TabsEnabled}", (string?)tabControl.Attribute("IsEnabled"));
        var setup = doc.Descendants(V + "SetupView").Single();
        Assert.Equal("1", (string?)setup.Attribute("Grid.Column"));
        Assert.Equal("{StaticResource Layout.BelowHeader}", (string?)setup.Attribute("Margin"));
        Assert.Equal("{Binding ShowSetup, Converter={StaticResource BoolToVis}}", (string?)setup.Attribute("Visibility"));
        // The header is not inside the TabControl, so setting it disabled does not take the state chips with it.
        Assert.DoesNotContain(tabControl.Descendants(), e => (string?)e.Attribute(X + "Name") == "PageHeader");
    }

    // -------------------------------------------------------------------- the page frame

    [Fact]
    public void The_Page_Frame_Has_The_Pieces_Every_Page_Is_Built_From()
    {
        var frame = Doc("Themes", "Frame.xaml");
        var keys = frame.Root!.Elements().Select(e => (string?)e.Attribute(X + "Key")).Where(k => k is not null).ToHashSet();
        foreach (var key in new[] { "Page.Scroll", "Page.Content", "Page.Subtitle", "Page.Header", "Section.Card", "Section.Title", "Section.Panel",
                     "Inspector.Panel", "Kpi.Card", "Kpi.Label", "Kpi.Value", "Kpi.Caption", "Table.Header", "Table.HeaderText", "Table.Row", "Table.Cell",
                     "List.Item", "List.Plain", "Tag.Neutral", "Tag.Safe", "Tag.Watch", "Tag.Threat", "Tag.Accent", "Tag.Info", "Tag.Text",
                     "Notice.Neutral", "Notice.Info", "Notice.Safe", "Notice.Watch", "Notice.Threat", "Notice.Title", "Notice.Text", "Empty.State" })
            Assert.Contains(key, keys);
        // App.xaml merges it after the palette and the controls, which every key in it uses.
        var app = Gui("App.xaml");
        Assert.True(app.IndexOf("Themes/Palette.xaml", StringComparison.Ordinal) < app.IndexOf("Themes/Controls.xaml", StringComparison.Ordinal));
        Assert.True(app.IndexOf("Themes/Controls.xaml", StringComparison.Ordinal) < app.IndexOf("Themes/Frame.xaml", StringComparison.Ordinal));
    }

    [Fact]
    public void The_Page_Header_Is_A_Level_One_Heading_Of_30_DIP_With_The_Sentence_In_Mist_And_The_Buttons_At_The_Right()
    {
        var palette = Doc("Themes", "Palette.xaml");
        Assert.Equal("{StaticResource Size.Display}", Setter(Style(palette, "Text.Display"), "FontSize"));
        var heading = Style(palette, "Page.Heading");
        Assert.Equal("Level1", Setter(heading, "AutomationProperties.HeadingLevel"));

        var frame = Doc("Themes", "Frame.xaml");
        var header = Style(frame, "Page.Header");
        var template = header.Descendants(Wpf + "ControlTemplate").Single();
        var title = template.Descendants(Wpf + "Label").Single();
        Assert.Equal("{TemplateBinding Header}", (string?)title.Attribute("Content"));
        Assert.Equal("{StaticResource Page.Heading}", (string?)title.Attribute("Style"));                 // the level 1 heading, named after the page
        Assert.Equal("{TemplateBinding Tag}", (string?)template.Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute(X + "Name") == "sentence").Attribute("Text"));
        Assert.Equal("{StaticResource Brush.Mist}", Setter(Style(palette, "Text.Muted"), "Foreground"));
        Assert.Equal("{StaticResource Text.Muted}", (string?)Style(frame, "Page.Subtitle").Attribute("BasedOn"));
        // The title block and the buttons sit in a wrapping row, not in two columns: when the buttons no longer fit beside the title
        // (a narrow window, 200 % scaling) they drop under it instead of drawing over it. The title block takes what is left.
        var buttons = template.Descendants(Wpf + "ContentPresenter").Single();
        Assert.Equal("FlowPanel", buttons.Parent!.Name.LocalName);
        Assert.Equal("1", template.Descendants(Wpf + "StackPanel").First().Attributes().Single(a => a.Name.LocalName == "FlowPanel.Grow").Value);
        Assert.Null(buttons.Attribute("Grid.Column"));

        // A section title is a 16 DIP level 2 heading.
        var section = Style(frame, "Section.Title");
        Assert.Equal("{StaticResource Text.Title}", (string?)section.Attribute("BasedOn"));
        Assert.Equal("Level2", Setter(section, "AutomationProperties.HeadingLevel"));
        Assert.Equal("{StaticResource Size.Title}", Setter(Style(palette, "Text.Title"), "FontSize"));
    }

    [Fact]
    public void The_Frame_Measures_Are_The_Reference_Ones_30_Inset_18_Gap_20_Padding_And_A_1640_Column()
    {
        var palette = Doc("Themes", "Palette.xaml");
        string Value(string key) => palette.Root!.Elements().Single(e => (string?)e.Attribute(X + "Key") == key).Value;
        Assert.Equal("30,27,30,28", Value("Layout.PageInset"));
        Assert.Equal("0,0,0,18", Value("Layout.SectionBelow"));
        Assert.Equal("20", Value("Layout.PanelPadding"));
        Assert.Equal("1640", Value("Layout.ContentMax"));
        Assert.Equal("{StaticResource Layout.PanelPadding}", Setter(Style(palette, "Card"), "Padding"));
        Assert.Equal("{StaticResource Radius.Card}", Setter(Style(palette, "Card"), "CornerRadius"));
        Assert.Equal("{StaticResource Brush.Surface}", Setter(Style(palette, "Card"), "Background"));

        var frame = Doc("Themes", "Frame.xaml");
        Assert.Equal("{StaticResource Layout.PageInset}", Setter(Style(frame, "Page.Scroll"), "Padding"));
        Assert.Equal("{StaticResource Layout.SectionBelow}", Setter(Style(frame, "Section.Card"), "Margin"));
        Assert.Equal("{StaticResource Layout.ContentMax}", Setter(Style(frame, "Page.Content"), "MaxWidth"));
        Assert.Equal("18", frame.Root!.Elements(Wpf + "GridLength").Single(g => (string?)g.Attribute(X + "Key") == "Layout.GapColumn").Value);
    }

    [Theory]
    [InlineData("Tag.Safe", "SafeDim", "Safe")]
    [InlineData("Tag.Watch", "WatchDim", "Watch")]
    [InlineData("Tag.Threat", "ThreatDim", "Threat")]
    [InlineData("Tag.Accent", "AccentDim", "AccentHover")]
    [InlineData("Tag.Info", "InfoDim", "Info")]
    public void Each_Tag_Variant_Is_A_Dim_Fill_With_Text_In_Its_Colour_On_The_Squared_Pill(string key, string dim, string text)
    {
        var frame = Doc("Themes", "Frame.xaml");
        var style = Style(frame, key);
        Assert.Equal("{StaticResource Tag.Neutral}", (string?)style.Attribute("BasedOn"));
        Assert.Equal("{StaticResource Brush." + dim + "}", Setter(style, "Background"));
        Assert.Equal("{StaticResource Brush." + text + "}", Setter(style, "TextElement.Foreground"));
        Assert.Equal("{StaticResource Pill}", (string?)Style(frame, "Tag.Neutral").Attribute("BasedOn"));
        // The shared tag radius is the chip radius, 6, which the shape tests allow: never a capsule.
        Assert.Equal("{StaticResource Radius.Chip}", Setter(Style(Doc("Themes", "Controls.xaml"), "Pill"), "CornerRadius"));
    }

    [Fact]
    public void The_Selected_Row_Has_The_Violet_Bar_On_Tables_And_Lists_And_The_Rail_Item()
    {
        var palette = Doc("Themes", "Palette.xaml");
        var row = palette.Root!.Elements(Wpf + "LinearGradientBrush").Single(b => (string?)b.Attribute(X + "Key") == "Brush.RowSelected");
        Assert.Equal("Absolute", (string?)row.Attribute("MappingMode"));
        Assert.Equal("3,0", (string?)row.Attribute("EndPoint"));   // the bar is 3 DIP wide whatever the row's width

        var controls = Doc("Themes", "Controls.xaml");
        var selected = Style(controls, "Grid.Row").Descendants(Wpf + "Trigger").Single(t => (string?)t.Attribute("Property") == "IsSelected");
        Assert.Equal("{StaticResource Brush.RowSelected}", (string?)selected.Element(Wpf + "Setter")!.Attribute("Value"));
        var listTrigger = Style(Doc("Themes", "Frame.xaml"), "List.Item").Descendants(Wpf + "Trigger").Single(t => (string?)t.Attribute("Property") == "IsSelected");
        Assert.Equal("{StaticResource Brush.RowSelected}", (string?)listTrigger.Element(Wpf + "Setter")!.Attribute("Value"));
        var railTrigger = Style(controls, "Nav.Item").Descendants(Wpf + "Trigger").Single(t => (string?)t.Attribute("Property") == "IsSelected");
        Assert.Contains(railTrigger.Elements(Wpf + "Setter"), s => (string?)s.Attribute("TargetName") == "bar" && (string?)s.Attribute("Value") == "{StaticResource Brush.SelectionBar}");
    }

    [Fact]
    public void The_Learn_Page_Is_Built_From_The_Frame_And_Has_A_Level_One_Title_And_An_Empty_State()
    {
        var learn = Doc("Views", "LearnView.xaml");
        Assert.Equal("{StaticResource View.Root}", (string?)learn.Root!.Attribute("Style"));
        // One scrolling frame (the code boxes have a scroll host of their own inside their template, named PART_ContentHost).
        Assert.Single(learn.Descendants(Wpf + "ScrollViewer"), v => (string?)v.Attribute("Style") == "{StaticResource Page.Scroll}");
        // The page has four levels now (the stub had one): the title and the sentence under it follow the level the view model is on.
        var header = learn.Descendants(Wpf + "HeaderedContentControl").Single(h => (string?)h.Attribute("Style") == "{StaticResource Page.Header}");
        Assert.Equal("{Binding PageTitle}", (string?)header.Attribute("Header"));
        var sentence = header.Element(Wpf + "HeaderedContentControl.Tag")!.Element(Wpf + "MultiBinding")!;
        Assert.Equal("{StaticResource Learn.HomeSentence}", (string?)sentence.Attribute("Converter"));
        Assert.False(string.IsNullOrWhiteSpace(LearnLevels.Sentence(LearnPage.Home, "")));
        // Nothing installed for a module is the one empty state left (Learn.EmptyModule is based on Empty.State).
        Assert.Contains(learn.Descendants(Wpf + "Style"), s => (string?)s.Attribute("BasedOn") == "{StaticResource Empty.State}");
        Assert.True(File.Exists(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "LearnView.xaml.cs")));
    }

    // -------------------------------------------------------------------- guards for what only fails at run time

    [Fact]
    public void Every_Template_Setter_And_Trigger_Names_An_Element_That_Is_In_That_Template()
    {
        // A TargetName that is not in its template compiles and then throws the first time the control is drawn.
        var missing = new List<string>();
        foreach (var file in new[] { new[] { "Themes", "Controls.xaml" }, new[] { "Themes", "Frame.xaml" }, new[] { "MainWindow.xaml" } })
            foreach (var template in Doc(file).Descendants(Wpf + "ControlTemplate"))
            {
                var names = template.Descendants().Select(e => (string?)e.Attribute(X + "Name")).Where(n => n is not null).ToHashSet();
                foreach (var target in template.Descendants().Select(e => (string?)e.Attribute("TargetName")).Where(n => n is not null))
                    if (!names.Contains(target)) missing.Add($"{file[^1]}: {target}");
            }
        Assert.True(missing.Count == 0, "TargetName not in its template:\n  " + string.Join("\n  ", missing));
    }

    [Fact]
    public void No_Style_Or_Template_Uses_A_Resource_That_The_Theme_Files_Define_Further_Down()
    {
        // A StaticResource must already be defined above its use, inside a template too (the 3.10 rail used the Icon style from a template, a few hundred lines above where it was defined, and the app did not start): Palette, then Controls, then Frame.
        var seen = new HashSet<string>();
        var forward = new List<string>();
        foreach (var file in new[] { "Palette.xaml", "Art.xaml", "Controls.xaml", "Frame.xaml" })   // the order App.xaml merges them in
        {
            var doc = Doc("Themes", file);
            foreach (var entry in doc.Root!.Elements())
            {
                string? key = (string?)entry.Attribute(X + "Key");
                Walk(entry, false);
                void Walk(XElement element, bool insideTemplate)
                {
                    bool template = insideTemplate || element.Name == Wpf + "ControlTemplate" || element.Name == Wpf + "DataTemplate" || element.Name == Wpf + "ItemsPanelTemplate";
                    foreach (var attribute in element.Attributes())
                        foreach (Match m in Regex.Matches(attribute.Value, @"\{StaticResource\s+([A-Za-z0-9_.]+)\s*\}"))
                            if (m.Groups[1].Value != key && !seen.Contains(m.Groups[1].Value)) forward.Add($"{file}: {key} -> {m.Groups[1].Value}");
                    foreach (var child in element.Elements()) Walk(child, template);
                }
                if (key is not null) seen.Add(key);
            }
        }
        Assert.True(forward.Count == 0, "defined after use:\n  " + string.Join("\n  ", forward));
    }
}
