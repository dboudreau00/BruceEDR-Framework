using System.Xml.Linq;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What the views tell a screen reader and the keyboard. The GUI needs WPF, which the test assembly does not reference, so the XAML and the
/// code-behind are read as text.
/// </summary>
public class GuiViewsSpeechTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Gui(params string[] parts) =>
        File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray())).Replace("\r\n", "\n");

    private static IEnumerable<(string File, XDocument Doc)> Screens()
    {
        string views = Path.GetDirectoryName(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "DashboardView.xaml"))!;
        foreach (var path in Directory.GetFiles(views, "*.xaml").OrderBy(p => p, StringComparer.Ordinal))
            yield return (Path.GetFileName(path), XDocument.Parse(File.ReadAllText(path)));
        yield return ("MainWindow.xaml", XDocument.Parse(Gui("MainWindow.xaml")));
    }

    private static string? Attr(XElement e, XName name) => (string?)e.Attribute(name);

    // ------------------------------------------------------------ names

    [Fact]
    public void A_Button_Whose_Content_Is_A_Panel_Has_A_Name()
    {
        // WPF's button peer reads a string or a lone TextBlock as the name. A panel with an icon and a word in it gives no name at all.
        var panels = new[] { "StackPanel", "Grid", "DockPanel", "WrapPanel", "Border" };
        var missing = new List<string>();
        foreach (var (file, doc) in Screens())
        {
            var naming = doc.Descendants(Wpf + "Style")
                .Where(s => s.Elements(Wpf + "Setter").Any(x => Attr(x, "Property") == "AutomationProperties.Name"))
                .Select(s => "{StaticResource " + (string?)s.Attribute(X + "Key") + "}").ToHashSet();
            foreach (var b in doc.Descendants().Where(e => e.Name == Wpf + "Button" || e.Name == Wpf + "ToggleButton" || e.Name == Wpf + "RepeatButton"))
            {
                if (!b.Elements().Any(c => c.Name.Namespace == Wpf && panels.Contains(c.Name.LocalName))) continue;
                if (b.Attribute("AutomationProperties.Name") is not null || b.Element(Wpf + "AutomationProperties.Name") is not null) continue;
                if (naming.Contains(Attr(b, "Style") ?? "")) continue;
                missing.Add($"{file}: {Attr(b, "Command") ?? Attr(b, "Style")}");
            }
        }
        Assert.True(missing.Count == 0, "Buttons with a panel inside and no name:\n  " + string.Join("\n  ", missing));
    }

    [Fact]
    public void A_Bound_Text_Is_Not_Hidden_Behind_A_Constant_Name()
    {
        // A name replaces the text for a screen reader: a constant one means the label is read and the result or the number never is.
        var hidden = new List<string>();
        foreach (var (file, doc) in Screens())
            foreach (var t in doc.Descendants(Wpf + "TextBlock"))
                if ((Attr(t, "Text")?.StartsWith('{') ?? false) && Attr(t, "Text")!.Contains("Binding")
                    && Attr(t, "AutomationProperties.Name") is { } name && !name.StartsWith('{'))
                    hidden.Add($"{file}: {Attr(t, "Text")} is read as '{name}'");
        Assert.True(hidden.Count == 0, "Texts a screen reader never hears:\n  " + string.Join("\n  ", hidden));
    }

    [Fact]
    public void The_Start_Button_Says_Enforce_When_It_Says_It_On_Screen()
    {
        var setup = XDocument.Parse(Gui("Views", "SetupView.xaml"));
        var button = setup.Descendants(Wpf + "Button").Single(b => Attr(b, "Command") == "{Binding StartCommand}");
        var enforce = button.Descendants(Wpf + "DataTrigger").Single(t => Attr(t, "Binding") == "{Binding Setup.Enforce}");
        Assert.Contains(enforce.Elements(Wpf + "Setter"),
            s => Attr(s, "Property") == "AutomationProperties.Name" && Attr(s, "Value") == "Start in enforce mode");
    }

    // ------------------------------------------------------------ live regions

    [Fact]
    public void Every_Live_Region_Text_Is_Announced_By_The_One_Helper()
    {
        XNamespace v = "clr-namespace:BruceEDR.Gui.Views";
        var silent = new List<string>();
        int live = 0;
        foreach (var (file, doc) in Screens())
            foreach (var t in doc.Descendants(Wpf + "TextBlock").Where(t => t.Attribute("AutomationProperties.LiveSetting") is not null))
            {
                live++;
                if (Attr(t, v + "LiveRegion.Announce") != "True") silent.Add($"{file}: {Attr(t, "Text")}");
            }
        Assert.True(live > 30, $"only {live} live texts found");
        Assert.True(silent.Count == 0, "Live texts nothing announces:\n  " + string.Join("\n  ", silent));

        // WPF raises nothing by itself: the helper must raise the event, and it is the only place the views need for texts.
        Assert.Contains("RaiseAutomationEvent(AutomationEvents.LiveRegionChanged)", Gui("Views", "LiveRegion.cs"));
    }

    [Fact]
    public void The_Replay_Count_Is_Not_Announced_While_It_Runs()
    {
        // The line changes many times a second during a replay; the start of the silence and its end are what LabViewModel.IsRunning marks.
        string lab = Gui("Views", "LabView.xaml");
        int at = lab.IndexOf("Text=\"{Binding RunLine}\"", StringComparison.Ordinal);
        string element = lab[at..lab.IndexOf("/>", at, StringComparison.Ordinal)];
        Assert.Contains("v:LiveRegion.Quiet=\"{Binding IsRunning}\"", element);
    }

    // ------------------------------------------------------------ the session menu

    [Fact]
    public void The_Session_Menu_Takes_The_Keyboard_And_Gives_It_Back()
    {
        string code = Gui("Views", "SourceBar.xaml.cs");
        Assert.Contains("Menu.Opened +=", code);
        Assert.Contains("MenuBody.MoveFocus(new TraversalRequest(FocusNavigationDirection.First))", code);
        foreach (var key in new[] { "Key.Escape", "Key.Down", "Key.Up" }) Assert.Contains(key, code);
        Assert.Contains("Picker.Focus()", code);

        var bar = XDocument.Parse(Gui("Views", "SourceBar.xaml"));
        var body = bar.Descendants(Wpf + "Border").Single(b => Attr(b, X + "Name") == "MenuBody");
        Assert.Equal("Cycle", Attr(body, "KeyboardNavigation.TabNavigation"));
        // The list and its scroller are not stops of their own: Tab goes from row to row.
        Assert.All(body.Descendants().Where(e => e.Name == Wpf + "ScrollViewer" || e.Name == Wpf + "ItemsControl"),
            e => Assert.Equal("False", Attr(e, "Focusable")));
    }

    // ------------------------------------------------------------ the page finder

    [Fact]
    public void Enter_In_The_Finder_List_Opens_The_Chosen_Line_And_A_Button_Keeps_Its_Own_Enter()
    {
        string code = Gui("Views", "PageFinder.xaml.cs");
        string key = code[code.IndexOf("private void OnKey(", StringComparison.Ordinal)..];
        key = key[..key.IndexOf("\n    }", StringComparison.Ordinal)];
        // The preview handler sees Enter before the Close button does: it must leave it alone, or Close opens a page.
        Assert.Contains("case Key.Enter when Keyboard.FocusedElement is ButtonBase: return;", key);
        // With the focus in the list, its highlight is the person's choice, however they moved it there.
        Assert.Contains("if (Results.IsKeyboardFocusWithin) _chosenByHand = true;", key);
    }

    // ------------------------------------------------------------ cut-off names

    [Fact]
    public void Process_Names_On_Api_Surface_Are_Trimmed_With_The_Full_Name_To_Hand()
    {
        var surface = XDocument.Parse(Gui("Views", "SurfaceView.xaml"));
        // A horizontal StackPanel offers its children endless width, so an ellipsis inside one never appears.
        Assert.DoesNotContain(surface.Descendants(Wpf + "StackPanel").Where(p => Attr(p, "Orientation") == "Horizontal")
            .SelectMany(p => p.Elements(Wpf + "TextBlock")), t => t.Attribute("TextTrimming") is not null);

        var link = surface.Descendants(Wpf + "Button").Single(b => Attr(b, "Style") == "{StaticResource Btn.ProcessLink}");
        Assert.Contains(link.Descendants(Wpf + "TextBlock"), t => Attr(t, "Text") == "{Binding Process}" && Attr(t, "TextTrimming") == "CharacterEllipsis");
        var tip = link.Element(Wpf + "Button.ToolTip");
        Assert.NotNull(tip);
        Assert.Contains(tip!.Descendants(Wpf + "Run"), r => Attr(r, "Text") == "{Binding Process, Mode=OneWay}");
        Assert.Contains("{0}", Attr(link, "AutomationProperties.Name"));
    }

    // ------------------------------------------------------------ wording

    [Fact]
    public void No_Page_Says_Alert_Forwarding_Waits_For_A_Restart()
    {
        string page = Gui("Views", "IntegrationsView.xaml");
        Assert.DoesNotContain("next time monitoring starts", page);
        Assert.Contains("The Forwarder applies them a few seconds after you save.", page);
        Assert.Contains("alert forwarding applies within a few seconds", Gui("ViewModels", "SettingsViewModel.cs"));
    }

    // ------------------------------------------------------------ the chosen chip

    [Fact]
    public void A_Chosen_Chip_Says_It_Is_Chosen()
    {
        var silent = new List<string>();
        int chips = 0;
        foreach (var (file, doc) in Screens())
            foreach (var style in doc.Descendants(Wpf + "Style").Where(s => Attr(s, "TargetType") == "Button"))
                foreach (var trigger in style.Elements(Wpf + "Style.Triggers").Elements(Wpf + "DataTrigger"))
                {
                    if (!trigger.Descendants(Wpf + "MultiBinding").Any(m => Attr(m, "Converter") is "{StaticResource ChipSelected}" or "{StaticResource SpeedSelected}"))
                        continue;
                    chips++;
                    if (!trigger.Elements(Wpf + "Setter").Any(s => Attr(s, "Property") == "AutomationProperties.ItemStatus" && Attr(s, "Value") == "Selected"))
                        silent.Add($"{file}: {(string?)style.Attribute(X + "Key")}");
                }
        Assert.True(chips >= 9, $"only {chips} chip styles found");
        Assert.True(silent.Count == 0, "Chosen state told by colour only:\n  " + string.Join("\n  ", silent));
    }
}
