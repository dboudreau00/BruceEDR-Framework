using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The four configuration pages in the 3.10 theme: Watchlist, Scout, Coverage and Integrations. The GUI is not referenced from the
/// test project (see GuiResourceTests), so the XAML is read as text and checked for what can be proved without opening a window:
/// no colour written as a hex literal (a brush says it), every StaticResource defined, one level 1 title, names a screen reader
/// can say and that are not the same on two controls of one page, every command bound to a command the view model has, and the
/// shared wrapping row's arithmetic (<see cref="FlowLayout"/>). What the pages look like is the lab VM's to compare with the
/// reference screens.
/// </summary>
public class GuiConfigPagesTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    /// <summary>The views ported so far, with the file that holds their commands.</summary>
    public static IEnumerable<object[]> Pages() => new[]
    {
        new object[] { "CoverageView", "ViewModels/MainViewModel.cs" },
        new object[] { "IntegrationsView", "ViewModels/Status/IntegrationsViewModel.cs" },
        new object[] { "WatchlistView", "ViewModels/WatchlistViewModel.cs" },
        new object[] { "ScoutView", "ViewModels/ScoutEditor/ScoutViewModel.cs" },
    };

    [Fact]
    public void A_long_drop_down_list_scrolls()
    {
        var host = XDocument.Parse(Gui("Themes", "Controls.xaml")).Descendants(Wpf + "Popup").Descendants(Wpf + "StackPanel")
            .Single(e => (string?)e.Attribute("IsItemsHost") == "True");
        Assert.Equal(Wpf + "ScrollViewer", host.Parent!.Name);
        Assert.Equal("{TemplateBinding MaxDropDownHeight}", (string?)host.Parent.Attribute("MaxHeight"));
    }

    /// <summary>A horizontal stack gives its children unlimited width, so a wrapping line beside an icon is cut off instead.</summary>
    [Theory]
    [InlineData("IntegrationsView")]
    [InlineData("WatchlistView")]
    [InlineData("LearnView")]
    public void No_wrapping_line_sits_in_a_horizontal_stack(string view)
    {
        var cut = XDocument.Parse(Gui("Views", view + ".xaml")).Descendants(Wpf + "TextBlock").Where(t =>
            ((string?)t.Attribute("Text"))?.StartsWith("{Binding", StringComparison.Ordinal) == true
            && (((string?)t.Attribute("Style"))?.Contains("Caption}") == true || (string?)t.Attribute("TextWrapping") == "Wrap"
                || ((string?)t.Attribute("Style"))?.Contains("CertificateText") == true)
            && t.Parent!.Name == Wpf + "StackPanel" && (string?)t.Parent.Attribute("Orientation") == "Horizontal");
        Assert.Empty(cut.Select(t => (string?)t.Attribute("Text")));
    }

    // ---------------------------------------------------------------- the wrapping row
    private static double[][] Widths(double width, double gap, params (double Basis, double Grow)[] items)
        => FlowLayout.Plan(items.Select(i => new FlowItem(i.Basis, i.Grow)).ToList(), width, gap)
            .Select(line => line.Select(s => s.Width).ToArray()).ToArray();

    [Fact]
    public void Three_Cards_Share_A_Wide_Row_Wrap_To_Two_And_Then_To_One()
    {
        var card = (220.0, 1.0);

        var wide = Widths(1000, 18, card, card, card);
        Assert.Single(wide);
        Assert.All(wide[0], w => Assert.Equal((1000 - 36) / 3.0, w, 6));

        var middle = Widths(560, 18, card, card, card);
        Assert.Equal(2, middle.Length);
        Assert.Equal(new[] { 271.0, 271.0 }, middle[0]);         // two share the line
        Assert.Equal(new[] { 560.0 }, middle[1]);                  // the third fills its own

        var narrow = Widths(300, 18, card, card, card);
        Assert.Equal(3, narrow.Length);
        Assert.All(narrow, line => Assert.Equal(new[] { 300.0 }, line));
    }

    [Fact]
    public void A_Fixed_List_Beside_An_Editor_Stacks_Under_It_When_There_Is_No_Room()
    {
        // The Scout page: 266 for the rules, the editor takes the rest and wraps below 266 + 18 + 400.
        var wide = Widths(900, 18, (266, 0), (400, 1));
        Assert.Single(wide);
        Assert.Equal(new[] { 266.0, 616.0 }, wide[0]);

        var stacked = Widths(600, 18, (266, 0), (400, 1));
        Assert.Equal(2, stacked.Length);
        Assert.Equal(new[] { 600.0 }, stacked[0]);                 // alone on its line it fills the line
        Assert.Equal(new[] { 600.0 }, stacked[1]);
    }

    [Fact]
    public void Columns_Of_A_Table_Row_Grow_In_Proportion_And_Keep_Their_Basis_When_They_Do_Not_Grow()
    {
        // switch, match, value (2 shares), action, note (1 share)
        var row = Widths(1000, 10, (56, 0), (124, 0), (150, 2), (124, 0), (120, 1));
        Assert.Single(row);
        double fixedWidths = 56 + 124 + 124, leftover = 1000 - 40 - fixedWidths - 150 - 120;
        Assert.Equal(new[] { 56.0, 124.0, 150 + leftover * 2 / 3, 124.0, 120 + leftover / 3 }, row[0]);
        Assert.Equal(1000.0 - 40, row[0].Sum(), 6);

        // Without a grower the cells keep their basis and the line is left short, never stretched.
        var plain = Widths(1000, 10, (56, 0), (124, 0));
        Assert.Equal(new[] { 56.0, 124.0 }, plain[0]);
    }

    [Fact]
    public void An_Unbounded_Width_Is_One_Line_At_The_Basis_And_A_Basis_Wider_Than_The_Row_Is_Cut_To_It()
    {
        var open = Widths(double.PositiveInfinity, 18, (300, 1), (300, 1), (300, 1));
        Assert.Single(open);
        Assert.Equal(new[] { 300.0, 300.0, 300.0 }, open[0]);

        var cut = Widths(200, 18, (500, 1));
        Assert.Equal(new[] { 200.0 }, cut[0]);
        Assert.Empty(FlowLayout.Plan(Array.Empty<FlowItem>(), 500, 18));
    }

    [Fact]
    public void The_Panel_Takes_Its_Arithmetic_From_The_Tested_Class_And_Leaves_Collapsed_Children_Out()
    {
        string panel = Gui("Views", "FlowPanel.cs");
        Assert.Contains("FlowLayout.Plan(", panel);
        Assert.Contains("c.Visibility != Visibility.Collapsed", panel);
        Assert.DoesNotContain("Visibility.Hidden", panel);   // a Hidden child keeps its place
    }

    // ---------------------------------------------------------------- every page
    /// <summary>Hex colours in a view: a brush names every colour. (The old palette's literals are what this finds.)</summary>
    [Theory, MemberData(nameof(Pages))]
    public void No_Colour_Is_Written_As_A_Hex_Literal(string view, string vmFile)
    {
        _ = vmFile;
        string xaml = Gui("Views", view + ".xaml");
        var found = Regex.Matches(xaml, @"[""'>](#(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{3,4}))\b").Select(m => m.Groups[1].Value).Distinct().ToList();
        Assert.True(found.Count == 0, $"{view}.xaml writes colours as literals, name a brush instead: " + string.Join(", ", found));
    }

    [Theory, MemberData(nameof(Pages))]
    public void Every_StaticResource_Of_The_Page_Is_Defined_In_The_Theme_Or_In_The_Page(string view, string vmFile)
    {
        _ = vmFile;
        string xaml = Gui("Views", view + ".xaml");
        var defined = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in new[] { "Themes/Palette.xaml", "Themes/Art.xaml", "Themes/Controls.xaml", "Themes/Frame.xaml", "App.xaml", "Views/" + view + ".xaml" })
        {
            string path = TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(file.Split('/')).ToArray());
            if (!File.Exists(path)) continue;
            foreach (var e in XDocument.Parse(File.ReadAllText(path)).Descendants())
                if ((string?)e.Attribute(X + "Key") is { Length: > 0 } key) defined.Add(key.Trim());
        }

        var missing = Regex.Matches(xaml, @"\{StaticResource\s+([A-Za-z0-9_.]+)\s*\}").Select(m => m.Groups[1].Value).Distinct()
            .Where(k => !defined.Contains(k)).ToList();
        Assert.True(missing.Count == 0, $"{view}.xaml uses keys nothing defines (they throw when the page opens): " + string.Join(", ", missing));
    }

    [Theory, MemberData(nameof(Pages))]
    public void The_Page_Has_One_Level_One_Title_And_Level_Two_Panel_Titles(string view, string vmFile)
    {
        _ = vmFile;
        string xaml = Gui("Views", view + ".xaml");
        Assert.Single(Regex.Matches(xaml, @"Style=""\{StaticResource Page\.(?:Heading|Header)\}"""));
        Assert.DoesNotContain("HeadingLevel=\"Level1\"", xaml);   // the frame's title is the only level 1

        var frame = XDocument.Parse(Gui("Themes", "Frame.xaml")).Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Section.Title");
        Assert.Equal("Level2", (string?)frame.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "AutomationProperties.HeadingLevel").Attribute("Value"));
    }

    [Theory, MemberData(nameof(Pages))]
    public void A_Name_Written_In_The_Page_Is_Not_The_Same_On_Two_Controls_Outside_A_Template(string view, string vmFile)
    {
        _ = vmFile;
        var doc = XDocument.Parse(Gui("Views", view + ".xaml"));
        bool InTemplate(XElement e) => e.Ancestors().Any(a => a.Name == Wpf + "DataTemplate" || a.Name == Wpf + "ControlTemplate" || a.Name == Wpf + "Style");

        var names = doc.Descendants().Where(e => !InTemplate(e))
            .Select(e => (string?)e.Attribute("AutomationProperties.Name"))
            .Where(n => !string.IsNullOrWhiteSpace(n) && !n.StartsWith("{", StringComparison.Ordinal)).ToList();
        var dup = names.GroupBy(n => n, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        Assert.True(dup.Count == 0, $"{view}.xaml names two controls alike: " + string.Join("; ", dup));
    }

    [Theory, MemberData(nameof(Pages))]
    public void Every_Command_The_Page_Binds_Is_A_Command_The_View_Model_Has(string view, string vmFile)
    {
        string xaml = Gui("Views", view + ".xaml");
        string vm = Gui(vmFile.Split('/'));
        // The Scout page binds ScoutViewModel, which keeps its status part in a second file.
        if (view == "ScoutView") vm += Gui("ViewModels", "ScoutEditor", "ScoutViewModel.Status.cs");
        var known = Regex.Matches(vm, @"public\s+\w+\s+(\w+Command)\s*\{").Select(m => m.Groups[1].Value).ToHashSet();

        var bound = Regex.Matches(xaml, @"Command=""\{Binding\s+(?:DataContext\.)?(\w+Command)\b").Select(m => m.Groups[1].Value)
            .Concat(Regex.Matches(xaml, @"<Setter Property=""Command"" Value=""\{Binding\s+(?:DataContext\.)?(\w+Command)\b").Select(m => m.Groups[1].Value))
            .Distinct().ToList();
        var missing = bound.Where(c => !known.Contains(c)).ToList();
        Assert.True(missing.Count == 0, $"{view}.xaml binds commands the view model does not have: " + string.Join(", ", missing));
    }

    [Theory, MemberData(nameof(Pages))]
    public void The_Page_Does_Not_Switch_Row_Virtualisation_Off(string view, string vmFile)
    {
        _ = vmFile;
        string xaml = Gui("Views", view + ".xaml");
        Assert.DoesNotContain("IsVirtualizing=\"False\"", xaml);
        Assert.DoesNotContain("CanContentScroll=\"False\"", xaml);
    }

    // ---------------------------------------------------------------- Watchlist
    [Fact]
    public void Watchlist_Keeps_Every_Match_Kind_Action_Points_Field_And_Both_Switches_On_The_Row_And_The_List()
    {
        string xaml = Gui("Views", "WatchlistView.xaml");

        // The kinds and actions are the view model's lists; the row binds them, never a copy that could drift.
        Assert.Contains("ItemsSource=\"{Binding DataContext.MatchKinds, RelativeSource={RelativeSource AncestorType=UserControl}}\"", xaml);
        Assert.Contains("ItemsSource=\"{Binding DataContext.Actions, RelativeSource={RelativeSource AncestorType=UserControl}}\"", xaml);
        Assert.Contains("SelectedItem=\"{Binding Match, Mode=TwoWay}\"", xaml);
        Assert.Contains("SelectedItem=\"{Binding Action, Mode=TwoWay}\"", xaml);
        Assert.Contains("Text=\"{Binding Value, UpdateSourceTrigger=PropertyChanged, Mode=TwoWay}\"", xaml);
        // Through PointsText, so Save can refuse text that is not a number instead of writing the old points.
        Assert.Contains("Text=\"{Binding PointsText, Mode=TwoWay}\"", xaml);
        Assert.Contains("Text=\"{Binding Note, UpdateSourceTrigger=PropertyChanged, Mode=TwoWay}\"", xaml);
        Assert.Contains("IsChecked=\"{Binding Enabled}\"", xaml);
        Assert.Contains("IsChecked=\"{Binding AlertOnEveryHit}\"", xaml);

        // Points only matter for the score action: the cell is kept (Hidden) in the table and gone (Collapsed) in the form.
        Assert.Contains("Binding=\"{Binding IsScoreAction}\" Value=\"False\"", xaml);

        // The validation of each row, from the engine's own compiler, and the confirmation of Save, are the view model's and still shown.
        Assert.Contains("Text=\"{Binding Problem}\"", xaml);
        Assert.Contains("Text=\"{Binding Warning}\"", xaml);
        Assert.Contains("Visibility=\"{Binding HasProblem, Converter={StaticResource BoolToVis}}\"", xaml);
        Assert.Contains("Visibility=\"{Binding HasWarning, Converter={StaticResource BoolToVis}}\"", xaml);
        Assert.Contains("Command=\"{Binding SaveCommand}\"", xaml);
        string vm = Gui("ViewModels", "WatchlistViewModel.cs");
        Assert.Contains("MessageBoxButton.YesNo", vm);
        Assert.Contains("onDisk.Watchlist.Entries = Rows.Select(r => r.ToConfig()).ToArray();", vm);
    }

    [Fact]
    public void Watchlist_Says_What_Save_Or_Reload_Did_In_A_Live_Region_And_Names_Its_Switches()
    {
        string xaml = Gui("Views", "WatchlistView.xaml");
        Assert.Contains("AutomationProperties.LiveSetting=\"Polite\"", xaml);
        Assert.Contains("DataTrigger Binding=\"{Binding MessageIsError}\" Value=\"True\"", xaml);
        Assert.Contains("AutomationProperties.Name=\"Watchlist armed\"", xaml);
        Assert.Contains("AutomationProperties.Name=\"Alert on every hit\"", xaml);
        // Form fields are 37 DIP high.
        Assert.Matches(@"x:Key=""CellInput""[\s\S]*?Property=""Height"" Value=""37""", xaml);
        Assert.Matches(@"x:Key=""CellPicker""[\s\S]*?Property=""Height"" Value=""37""", xaml);
    }

    // ---------------------------------------------------------------- Scout
    [Fact]
    public void Scout_Keeps_Its_Save_Bar_The_Three_Modes_And_The_Rule_Editor_In_A_Wrapping_Row()
    {
        string xaml = Gui("Views", "ScoutView.xaml");

        // Save is in view at any height: the bar is docked at the bottom, outside the scrolling page.
        Assert.Matches(@"<Border DockPanel\.Dock=""Bottom""[\s\S]*?Command=""\{Binding SaveCommand\}""[\s\S]*?</Border>\s*<ScrollViewer Style=""\{StaticResource Page\.Scroll\}"">", xaml);
        Assert.Contains("Command=\"{Binding ReloadCommand}\"", xaml);

        // Off, Dry run and Armed, for Scout and for the selected rule, say what they are in words.
        foreach (var (name, parameter) in new[] { ("Scout mode: off", "off"), ("Scout mode: dry run", "dryrun"), ("Scout mode: armed", "armed"),
                                                  ("This rule: off", "off"), ("This rule: dry run", "dryrun"), ("This rule: armed", "armed") })
            Assert.Contains($"CommandParameter=\"{parameter}\"", xaml);
        foreach (var name in new[] { "Scout mode: off", "Scout mode: dry run", "Scout mode: armed", "This rule: off", "This rule: dry run", "This rule: armed" })
            Assert.Contains($"AutomationProperties.Name=\"{name}\"", xaml);
        Assert.Contains("AutomationProperties.ItemStatus\" Value=\"Selected\"", xaml);

        // The rule list and the editor are one flowing row: side by side with room, stacked without.
        Assert.Contains("<v:FlowPanel Gap=\"18\" RowGap=\"18\">", xaml);
        Assert.Contains("v:FlowPanel.Basis=\"266\"", xaml);
        Assert.Contains("Visibility=\"{Binding HasSelectedRule, Converter={StaticResource BoolToVis}}\"", xaml);
    }

    [Fact]
    public void Scout_Takes_The_Unlock_Password_Only_In_A_Password_Box_And_The_Modals_Open_On_Cancel()
    {
        string xaml = Gui("Views", "ScoutView.xaml");
        string overlay = xaml[xaml.IndexOf("<Grid x:Name=\"PasswordOverlay\"", StringComparison.Ordinal)..];

        foreach (var box in new[] { "CurrentPassword", "NewPassword", "ConfirmPassword" })
            Assert.Matches($@"<PasswordBox x:Name=""{box}"" Style=""\{{StaticResource KeyBox\}}""", overlay);
        Assert.DoesNotContain("<TextBox", overlay);                       // no field of the password dialog can show what is typed
        Assert.DoesNotContain("Password=\"{Binding", xaml);               // and no password sits in a bindable string
        var key = XDocument.Parse(xaml).Root!.Descendants(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "KeyBox");
        Assert.Equal("PasswordBox", (string?)key.Attribute("TargetType"));
        Assert.Equal("{StaticResource Input.Password}", (string?)key.Attribute("BasedOn"));
        Assert.Contains("_vm.SetPassword(_vm.PasswordNeedsCurrent ? CurrentPassword.Password : null, NewPassword.Password, ConfirmPassword.Password)", Gui("Views", "ScoutView.xaml.cs"));

        // Every confirmation still has a Cancel that is the default button, and the dim sheet is the ground colour, not a literal.
        Assert.Equal(4, System.Text.RegularExpressions.Regex.Matches(xaml, "AutomationProperties.AutomationId=\"ModalCancel\"").Count);
        Assert.Contains("<SolidColorBrush Color=\"{StaticResource Ink}\" Opacity=\"0.82\"/>", xaml);
    }

    [Fact]
    public void Scout_Fields_Are_37_High_And_Every_Single_Line_Field_Uses_One_Of_The_Field_Styles()
    {
        var doc = XDocument.Parse(Gui("Views", "ScoutView.xaml"));
        foreach (var key in new[] { "FieldText", "FieldPicker", "KeyBox" })
        {
            var style = doc.Root!.Descendants(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == key);
            Assert.Equal("37", (string?)style.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "Height").Attribute("Value"));
        }
        var loose = doc.Descendants(Wpf + "TextBox")
            .Where(t => (string?)t.Attribute("AcceptsReturn") != "True")
            .Where(t => !((string?)t.Attribute("Style") ?? "").Contains("Field") && !((string?)t.Attribute("Style") ?? "").Contains("MiniInput"))
            .Select(t => (string?)t.Attribute("AutomationProperties.Name")).ToList();
        Assert.Empty(loose);
    }
}
