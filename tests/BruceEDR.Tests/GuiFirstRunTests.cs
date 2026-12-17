using System.Text.Json;
using System.Xml.Linq;
using BruceEDR.Activity;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The first minutes in the desktop app, before anything is monitored: screens that said something false (a missing geo
/// table on a good install), showed nothing and said nothing (a map of a replay, Coverage with no rules, a Settings page
/// of zeros), or looked like good news when nothing was being watched (a green tick). The GUI is not referenced from the
/// test project, so the screens are read as text and the rules they apply are tested where they live.
/// </summary>
public class GuiFirstRunTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";

    // ------------------------------------------------------------ N1: the geo table is not "missing" before the first start

    [Fact]
    public void The_Geo_Table_Is_Read_When_The_Window_Is_Built_Not_Only_When_A_Run_Starts()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int ctor = vm.IndexOf("public MainViewModel(string configPath", StringComparison.Ordinal);
        int load = vm.IndexOf("        LoadGeo();", ctor, StringComparison.Ordinal);
        int coverage = vm.IndexOf("ApplyRuleCoverage(Setup.Rules, 0);", ctor, StringComparison.Ordinal);

        Assert.True(ctor > 0 && load > ctor && load < coverage, "LoadGeo() is called in the constructor");
        // The shipped table is there, so the check the screen makes is true on a good install.
        Assert.True(File.Exists(TeachingFixtures.RepoFile("intel", "geo", "ipv4-country.bin")));
        Assert.True(File.Exists(TeachingFixtures.RepoFile("intel", "geo", "world.txt")));
    }

    // ------------------------------------------------------------ M2: a replay whose files were all "created"

    [Fact]
    public void An_Empty_File_Map_Of_A_Run_Whose_Files_Were_Only_Created_Says_So_And_Offers_Them()
    {
        Assert.Equal("No melted, deleted or renamed files here. 14 files were only created.",
            MapNotes.CreatedOnly(shown: 0, runHasFiles: true, searching: false, focused: false, createdChipOn: false, createdCount: 14));
        Assert.Equal("No melted, deleted or renamed files here. 1 file was only created.",
            MapNotes.CreatedOnly(0, true, false, false, false, 1));

        // Not when something is shown, when a search or a focus explains the emptiness, when the chip is already on,
        // when there is no run, or when nothing was created either.
        Assert.Equal("", MapNotes.CreatedOnly(3, true, false, false, false, 14));
        Assert.Equal("", MapNotes.CreatedOnly(0, true, true, false, false, 14));
        Assert.Equal("", MapNotes.CreatedOnly(0, true, false, true, false, 14));
        Assert.Equal("", MapNotes.CreatedOnly(0, true, false, false, true, 14));
        Assert.Equal("", MapNotes.CreatedOnly(0, false, false, false, false, 14));
        Assert.Equal("", MapNotes.CreatedOnly(0, true, false, false, false, 0));

        string vm = Gui("ViewModels", "FileMapViewModel.cs");
        Assert.Contains("MapNotes.CreatedOnly(", vm);
        Assert.Contains("ShowCreatedCommand = new RelayCommand(() => ToggleChip(Chips.First(c => c.Fate == FileFate.Created))", vm);
        string xaml = Gui("Views", "FileMapView.xaml");
        Assert.Contains("Command=\"{Binding ShowCreatedCommand}\"", xaml);
        Assert.Contains("Binding CanShowCreated", xaml);
    }

    [Fact]
    public void The_File_Map_Filter_Chips_Wrap_Instead_Of_Being_Cut_Off()
    {
        var doc = XDocument.Parse(Gui("Views", "FileMapView.xaml"));
        var show = doc.Descendants(Wpf + "TextBlock").First(t => (string?)t.Attribute("Text") == "SHOW");
        // An outer WrapPanel gives its ItemsControl infinite width. Check the panel that lays out the chips.
        var chips = doc.Descendants(Wpf + "ItemsControl").Single(t => (string?)t.Attribute("ItemsSource") == "{Binding Chips}");
        Assert.Equal("DockPanel", show.Parent!.Name.LocalName);
        Assert.Same(chips, show.Parent.Elements().Last());
        Assert.Single(chips.Descendants(Wpf + "ItemsPanelTemplate").Elements(Wpf + "WrapPanel"));
        foreach (var file in new[] { "FileMapView.xaml", "ProcessMapView.xaml" })
        {
            var search = XDocument.Parse(Gui("Views", file)).Descendants(Wpf + "TextBox")
                .Single(t => (string?)t.Attribute("Style") == "{StaticResource Input.Search}");
            // Wave 4: the first toolbar row is a Grid (one row down to 980 DIP, the search box shrinking), not a wrapping panel.
            Assert.Equal("Grid", search.Parent!.Name.LocalName);
        }
    }

    [Fact]
    public void Neither_Map_Draws_Its_Root_Node_Under_The_Empty_State_Text()
    {
        foreach (var view in new[] { "FileMapView.xaml", "ProcessMapView.xaml" })
        {
            var doc = XDocument.Parse(Gui("Views", view));
            XNamespace views = "clr-namespace:BruceEDR.Gui.Views";
            var canvas = Assert.Single(doc.Descendants(views + "MapCanvas"));
            Assert.Equal("Map", (string?)canvas.Attribute(XName.Get("Name", "http://schemas.microsoft.com/winfx/2006/xaml")));
            Assert.Equal("{Binding HasData, Converter={StaticResource BoolToVis}}", (string?)canvas.Attribute("Visibility"));
        }
    }

    [Fact]
    public void Process_Map_Separates_The_Toolbar_From_The_Tree_And_Explains_Keyboard_Navigation()
    {
        var doc = XDocument.Parse(Gui("Views", "ProcessMapView.xaml"));
        var tree = Assert.Single(doc.Descendants(XName.Get("MapCanvas", "clr-namespace:BruceEDR.Gui.Views")));
        var fit = doc.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute("Command") == "{Binding FitCommand}");
        Assert.Same(tree.Parent, fit.Parent!.Parent);
        Assert.NotEqual((string?)tree.Attribute("Grid.Row") ?? "0", (string?)fit.Parent.Attribute("Grid.Row") ?? "0");
        Assert.Equal("Polite", (string?)tree.Attribute("AutomationProperties.LiveSetting"));
        Assert.Contains("arrow keys", (string?)tree.Attribute("AutomationProperties.HelpText"));
    }

    [Fact]
    public void Navigation_Exposes_The_Selected_Page_To_Automation_And_Tabs_Into_It()
    {
        var doc = XDocument.Parse(Gui("Themes", "Controls.xaml"));
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        var rail = doc.Descendants(Wpf + "Style").Single(e => (string?)e.Attribute(x + "Key") == "Nav.Rail");
        var host = rail.Descendants(Wpf + "ContentPresenter").Single(e => (string?)e.Attribute("ContentSource") == "SelectedContent");
        Assert.Equal("PART_SelectedContentHost", (string?)host.Attribute(x + "Name"));
        var tabs = rail.Descendants().Single(e => (string?)e.Attribute("IsItemsHost") == "True");   // the RailPanel
        Assert.Equal("Once", (string?)tabs.Attribute("KeyboardNavigation.TabNavigation"));
    }

    // ------------------------------------------------------------ X3: no rules, a config that cannot be read

    [Fact]
    public void Coverage_Builds_Its_Matrix_Once_Even_When_There_Is_Nothing_To_Merge()
    {
        // With no rules and nothing seen the technique list is empty before and after, so "nothing changed" was true
        // for ever and the page stayed at "0 of 0" over a blank panel.
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("private bool _matrixBuilt;", vm);
        Assert.Contains("if (_matrixBuilt && rows.Length == Techniques.Count", vm);
        Assert.Contains("_matrixBuilt = true;", vm);
    }

    [Fact]
    public void A_Missing_Or_Refused_Rule_Pack_Is_Said_Beside_Start_On_Coverage_And_In_The_Status_Bar()
    {
        string setup = Gui("Views", "SetupView.xaml");
        int start = setup.IndexOf("x:Name=\"StartButton\"", StringComparison.Ordinal);
        string footer = setup[start..];
        Assert.Contains("Binding Setup.RulesMissing", footer);
        Assert.Contains("Text=\"{Binding Setup.RulesSummary}\"", footer);

        string coverage = Gui("Views", "CoverageView.xaml");
        Assert.Contains("Binding RuleCount}\" Value=\"0\"", coverage);
        Assert.Contains("Text=\"{Binding Setup.RulesSummary}\"", coverage);

        string window = Gui("MainWindow.xaml");
        int rules = window.IndexOf("Text=\"RULES\"", StringComparison.Ordinal);
        string cell = window[rules..window.IndexOf("REJECTED", rules, StringComparison.Ordinal)];
        Assert.Contains("Binding RuleCount}\" Value=\"0\"", cell);
        Assert.Contains("No detection rules are loaded", cell);
    }

    [Fact]
    public void Coverage_Does_Not_Call_A_Replay_This_Host()
    {
        string coverage = Gui("Views", "CoverageView.xaml");
        // The figure's label is in sentence case in the 3.10 theme (the reference's KPI card); the words are the same.
        Assert.Contains("Seen in this replay", coverage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("seen in this replay", coverage);
        Assert.Contains("Binding IsReplay", coverage);
    }

    [Fact]
    public void A_Config_That_Cannot_Be_Read_Shows_Its_Error_On_Settings_And_Turns_Save_Off()
    {
        string settingsVm = Gui("ViewModels", "SettingsViewModel.cs");
        Assert.Contains("SaveCommand = new RelayCommand(Save, () => !HasConfigProblem);", settingsVm);
        Assert.Contains("public bool HasConfigProblem => _configProblem.Length > 0;", settingsVm);
        // A file that reads again clears the banner: Reload from disk would otherwise leave Save off for good.
        string reload = settingsVm[settingsVm.IndexOf("private void ReloadFromDisk()", StringComparison.Ordinal)..];
        Assert.Contains("ConfigProblem = \"\";", reload[..reload.IndexOf("catch", StringComparison.Ordinal)]);

        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("Settings.ConfigProblem = Setup.LoadError;", vm);
        Assert.Contains("e.PropertyName == nameof(SetupViewModel.LoadError)", vm);

        string xaml = Gui("Views", "SettingsView.xaml");
        int banner = xaml.IndexOf("Binding HasConfigProblem", StringComparison.Ordinal);
        Assert.True(banner > 0);
        Assert.Contains("Save is off", xaml);
        // The banner sits above the first field (Save is in the page header now, above the banner, as in the 3.10 design).
        Assert.True(banner < xaml.IndexOf("IsChecked=\"{Binding Enforce}\"", StringComparison.Ordinal));
        Assert.True(banner < xaml.IndexOf("Binding WarnThreshold", StringComparison.Ordinal));
        Assert.Contains("Command=\"{Binding SaveCommand}\"", xaml);
    }

    // ------------------------------------------------------------ X1: a failed start names the log

    [Fact]
    public void A_Failed_Start_Points_At_The_Log_And_No_Longer_Blames_Missing_Administrator_Rights()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.DoesNotContain("running without administrator rights", vm);
        Assert.DoesNotContain("has to run as Administrator", vm);
        Assert.Contains("The log has the details: \" + AppLog.LogPath", vm);
        // The host's own words (its first monitor error) still come first.
        Assert.Contains("_host.StartProblem.Length > 0 ? _host.StartProblem", vm);
    }

    // ------------------------------------------------------------ D3 and E2: nothing running is not good news

    [Fact]
    public void The_Empty_Dashboard_Does_Not_Show_A_Green_Tick_When_Nothing_Is_Being_Watched()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        string empty = xaml[xaml.IndexOf("A green tick means", StringComparison.Ordinal)..];
        empty = empty[..empty.IndexOf("Set up and start", StringComparison.Ordinal)];

        Assert.Contains("Nothing flagged", empty);
        Assert.Contains("Binding IsLive}\" Value=\"False\"", empty);
        // The words come from the service's state, so they are "nothing is being checked" only when that is true of the PC.
        Assert.Contains("<Setter Property=\"Text\" Value=\"{Binding ServiceWatch.Headline}\"/>", empty);
        Assert.Equal("Not monitoring. Nothing is being checked.", BruceEDR.Gui.ViewModels.ServiceWatchState.NotRunning.Headline);
    }

    [Fact]
    public void An_Error_Row_Counts_As_Unread_So_A_Dead_Sensor_Is_Not_An_Unbadged_Row()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("e.Level is \"QUARANTINE\" or \"WARN\" or \"ERROR\"", vm);
        Assert.Contains("if (e.Level is \"QUARANTINE\" or \"ERROR\") UnreadLevel = \"threat\";", vm);
    }

    // ------------------------------------------------------------ S5: the first save of a session

    [Fact]
    public void The_Interface_Settings_File_Can_Be_Written_Before_The_Window_Has_A_Position()
    {
        // The window position starts as NaN ("not placed yet"); the default writer throws on it, so the first
        // save of a session failed and the "baseline done" flag was lost if the app did not close cleanly.
        string ui = Gui("Services", "UiState.cs");
        Assert.Contains("JsonNumberHandling.AllowNamedFloatingPointLiterals", ui);

        var plain = new JsonSerializerOptions { WriteIndented = true };
        var tolerant = new JsonSerializerOptions { WriteIndented = true, NumberHandling = System.Text.Json.Serialization.JsonNumberHandling.AllowNamedFloatingPointLiterals };
        var state = new { WindowLeft = double.NaN, WindowTop = double.NaN, Width = 1240.0 };
        Assert.Throws<ArgumentException>(() => JsonSerializer.Serialize(state, plain));
        Assert.Contains("\"NaN\"", JsonSerializer.Serialize(state, tolerant));
    }

    // ------------------------------------------------------------ N2: "not trusted" is not "suspicious"

    [Fact]
    public void An_Ordinary_Connection_Is_Plain_Not_Amber_And_The_Screen_Has_A_Key()
    {
        string rows = Gui("ViewModels", "SurfaceRows.cs");
        Assert.Contains("public string Look => Beaconing && !Trusted ? \"threat\" : Beaconing ? \"watch\" : Trusted ? \"safe\" : \"plain\";", rows);

        string xaml = Gui("Views", "SurfaceView.xaml");
        string fill = xaml[xaml.IndexOf("<Style x:Key=\"SeverityFill\"", StringComparison.Ordinal)..];
        fill = fill[..fill.IndexOf("</Style>", StringComparison.Ordinal)];
        Assert.Contains("Binding Look", fill);
        Assert.DoesNotContain("Binding Severity", fill);
        Assert.Contains("Brush.Faint", fill[..fill.IndexOf("<Style.Triggers>", StringComparison.Ordinal)]);   // plain is the default

        Assert.Contains("beaconing, untrusted", xaml);
        Assert.Contains("trusted publisher", xaml);
        Assert.Contains("DataContext.ShowProcessCommand", xaml);   // and the process is a link
        Assert.Contains("Process id: a number Windows gives a running process", xaml);
    }

    // ------------------------------------------------------------ W5 and C2: small things a reader looks for

    [Fact]
    public void Settings_Lists_The_Shortcut_That_Opens_It_And_The_Time_Column_Says_It_Is_Local()
    {
        string settings = Gui("Views", "SettingsView.xaml");
        Assert.Contains("Text=\"Ctrl+,\"", settings);
        Assert.Contains("open Settings", settings, StringComparison.OrdinalIgnoreCase);   // the shortcut table says "Open Settings"

        string events = Gui("Views", "EventsView.xaml");
        Assert.Contains("Local time. Export writes UTC.", events);
        // A line copied into a ticket carries its offset, so it can be lined up with the UTC export.
        Assert.Contains("yyyy-MM-dd HH:mm:ss zzz", Gui("ViewModels", "Rows.cs"));
    }
}
