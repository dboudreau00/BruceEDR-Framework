using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Configuration;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What the Scout tab's XAML and code-behind must keep doing, read as text because the test project does not reference the WPF
/// app (see BruceEDR.Tests.csproj). Behaviour that can run is tested in <see cref="ScoutGuiViewModelTests"/>; these pin only
/// the wiring that cannot: which keys and mouse events reach the same view model calls, what is bound to the constants of the
/// contract, and that the banner and chips live outside the tab control so they show on every screen.
/// </summary>
public class ScoutGuiViewTextTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string ScoutXaml => Gui("Views", "ScoutView.xaml");
    private static string ScoutCode => Gui("Views", "ScoutView.xaml.cs");
    private static string MainXaml => Gui("MainWindow.xaml");

    // -------------------------------------------------------------- reordering: three paths, one set of moves
    [Fact]
    public void Alt_Up_And_Alt_Down_Run_The_Same_Commands_As_The_Up_And_Down_Buttons()
    {
        string code = ScoutCode;
        string handler = code[code.IndexOf("private void OnBlockKeyDown", StringComparison.Ordinal)..];
        handler = handler[..handler.IndexOf("/// <summary>Enter in the offset box", StringComparison.Ordinal)];

        Assert.Contains("Keyboard.Modifiers != ModifierKeys.Alt", handler);
        Assert.Contains("e.SystemKey", handler);                       // WPF reports Alt+key as Key.System
        Assert.Contains("_vm.MoveUpCommand.Execute(row)", handler);
        Assert.Contains("_vm.MoveDownCommand.Execute(row)", handler);

        string xaml = ScoutXaml;
        Assert.Contains("PreviewKeyDown=\"OnBlockKeyDown\"", xaml);
        Assert.Contains("Command=\"{Binding DataContext.MoveUpCommand, RelativeSource={RelativeSource AncestorType=UserControl}}\" CommandParameter=\"{Binding}\"", xaml);
        Assert.Contains("Command=\"{Binding DataContext.MoveDownCommand, RelativeSource={RelativeSource AncestorType=UserControl}}\" CommandParameter=\"{Binding}\"", xaml);
        Assert.Contains("Focusable=\"True\"", xaml);                   // a block can hold the keyboard focus
    }

    [Fact]
    public void A_Click_On_A_Block_Gives_It_The_Keyboard_Focus()
    {
        // Issue 66: a Focusable Border takes no focus from the mouse, so after a click Alt+Up and Alt+Down did nothing until a Tab.
        var doc = XDocument.Parse(ScoutXaml);
        var block = doc.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "Block");
        Assert.Equal("True", (string?)block.Attribute("Focusable"));
        // The bubbling event, not the preview one: a click in the offset box or on a button of the block keeps its own focus.
        Assert.Equal("OnBlockMouseDown", (string?)block.Attribute("MouseLeftButtonDown"));
        Assert.Null(block.Attribute("PreviewMouseLeftButtonDown"));

        string code = ScoutCode;
        string handler = code[code.IndexOf("private void OnBlockMouseDown", StringComparison.Ordinal)..];
        handler = handler[..handler.IndexOf("/// <summary>Enter in the offset box", StringComparison.Ordinal)];
        Assert.Contains("block.Focus()", handler);
        // Handled once the block has the focus: unhandled, the click reaches the page's ScrollViewer, which takes the
        // focus back (the 3.7.0 VM test). The drag handle listens on the tunnelling event, so it still sees the click.
        Assert.Contains("e.Handled = block.IsKeyboardFocused", handler);
        Assert.Contains("PreviewMouseLeftButtonDown=\"OnHandleMouseDown\"", ScoutXaml);
    }

    [Fact]
    public void A_Closed_Drop_Down_Shows_The_Options_Words_Not_The_Record()
        => Assert.Equal("Default (all)", new BruceEDR.Gui.ViewModels.ScoutOption("", "Default (all)").ToString());

    [Fact]
    public void Dragging_A_Block_Goes_Through_The_View_Models_DropStep_And_Needs_A_Handle()
    {
        string xaml = ScoutXaml;
        Assert.Contains("PreviewMouseLeftButtonDown=\"OnHandleMouseDown\"", xaml);
        Assert.Contains("PreviewMouseMove=\"OnHandleMouseMove\"", xaml);
        Assert.Contains("AllowDrop=\"True\"", xaml);
        Assert.Contains("Drop=\"OnBlockDrop\"", xaml);
        Assert.Contains("ToolTip=\"Drag to reorder\"", xaml);

        string code = ScoutCode;
        Assert.Contains("DragDrop.DoDragDrop(", code);
        Assert.Contains("_vm.DropStep(dragged, target);", code);
        Assert.Contains("e.Effects = sameRule && !ReferenceEquals(dragged, target) ? DragDropEffects.Move : DragDropEffects.None;", code);
    }

    [Fact]
    public void After_A_Move_Or_An_Offset_Edit_The_Focus_Goes_Back_To_The_Block_And_Enter_Commits_The_Offset()
    {
        string code = ScoutCode;
        Assert.Contains("_vm.StepFocusRequested += OnStepFocusRequested;", code);
        Assert.Contains("FindName(\"Block\", presenter)", code);
        Assert.Contains("FindName(\"OffsetBox\", presenter)", code);
        Assert.Contains("e.Key != Key.Enter", code);
        Assert.Contains("GetBindingExpression(TextBox.TextProperty)?.UpdateSource()", code);

        string xaml = ScoutXaml;
        Assert.Contains("x:Name=\"Block\"", xaml);
        Assert.Contains("x:Name=\"OffsetBox\"", xaml);
        Assert.Contains("Text=\"{Binding OffsetText, UpdateSourceTrigger=LostFocus}\"", xaml);   // typing "2" on the way to "25" does not re-sort
    }

    [Fact]
    public void Every_Block_And_Every_Button_On_It_Has_An_Automation_Name_A_Screen_Reader_Can_Announce()
    {
        var doc = XDocument.Parse(ScoutXaml);
        var blockTemplate = doc.Descendants(Wpf + "DataTemplate")
            .First(t => ((string?)t.Attribute("DataType") ?? "").Contains("ScoutStepRow"));

        var block = blockTemplate.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute(X + "Name") == "Block");
        Assert.Equal("{Binding AutomationName}", Attr(block, "AutomationProperties.Name"));

        foreach (var button in blockTemplate.Descendants(Wpf + "Button"))
        {
            bool named = Attr(button, "AutomationProperties.Name") is { Length: > 0 }
                         || button.Elements().Any(e => e.Name.LocalName == "AutomationProperties.Name");
            Assert.True(named, "a button in a block has no automation name: " + (Attr(button, "ToolTip") ?? button.ToString()[..60]));
        }
    }

    private static string? Attr(XElement e, string name) => (string?)e.Attribute(name);

    // -------------------------------------------------------------- the switches that ask first
    [Fact]
    public void The_Switches_That_Ask_First_Cannot_Be_Turned_On_By_A_Two_Way_Binding()
    {
        string xaml = ScoutXaml;
        foreach (var guarded in new[] { "AllowCustomCommands", "PowerOffOnRunningMatch", "Immediate" })
        {
            Assert.Contains($"IsChecked=\"{{Binding {(guarded == "PowerOffOnRunningMatch" ? "SelectedRule." : "")}{guarded}, Mode=OneWay}}\"", xaml);
            Assert.DoesNotContain($"{guarded}, Mode=TwoWay", xaml);
        }
        string code = ScoutCode;
        Assert.Contains("_vm?.RequestCustomCommands(!_vm.AllowCustomCommands);", code);
        Assert.Contains("_vm.RequestPowerOffOnRunningMatch(rule, !rule.PowerOffOnRunningMatch);", code);
        Assert.Contains("_vm.RequestImmediate(row, !row.Immediate);", code);
        Assert.Contains("GetBindingExpression(ToggleButton.IsCheckedProperty)?.UpdateTarget()", code);   // the switch shows what is really set
    }

    // -------------------------------------------------------------- the modals
    [Fact]
    public void The_Custom_Commands_Modal_Shows_The_Contracts_Words_Defaults_To_Cancel_And_Esc_Cancels()
    {
        string xaml = ScoutXaml;
        string modal = xaml[xaml.IndexOf("<Grid x:Name=\"CustomOverlay\"", StringComparison.Ordinal)..];
        modal = modal[..modal.IndexOf("<!-- ============================ power off", StringComparison.Ordinal)];

        Assert.Contains("Text=\"{Binding CustomWarning}\"", modal);          // bound to ScoutWarnings.CustomCommands, never a copy
        Assert.Contains("Text=\"{Binding CustomPhraseLabel}\"", modal);
        Assert.Contains("Text=\"{Binding TypedPhrase, UpdateSourceTrigger=PropertyChanged}\"", modal);
        Assert.Contains("Header=\"What this means\"", modal);
        Assert.Contains("Text=\"{Binding CustomDetails}\"", modal);
        Assert.Contains("Command=\"{Binding ConfirmCustomCommandsCommand}\"", modal);

        // Cancel is the default button; Turn on is not.
        Assert.Matches(@"<Button x:Name=""CustomCancel""[^>]*IsDefault=""True""", modal);
        Assert.DoesNotMatch(@"<Button x:Name=""CustomTurnOn""[^>]*IsDefault", modal);
        Assert.DoesNotContain("don't show again", modal, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("do not show again", modal, StringComparison.OrdinalIgnoreCase);

        // The words live in the contract and in one place in the screen's text, not here.
        Assert.DoesNotContain("unrestricted console access", xaml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(ScoutWarnings.CustomCommandsPhrase, xaml);

        string code = ScoutCode;
        Assert.Contains("e.Key != Key.Escape", code);
        Assert.Contains("_vm.CancelCustomCommands()", code);
        Assert.Contains("_vm.CancelPowerOff()", code);
        Assert.Contains("_vm.CancelArm()", code);
    }

    [Fact]
    public void A_Modal_Opens_With_The_Focus_On_Cancel_And_The_Page_Behind_It_Is_Switched_Off()
    {
        string xaml = ScoutXaml;
        Assert.Contains("<DockPanel IsEnabled=\"{Binding NoModalOpen}\">", xaml);
        foreach (var overlay in new[] { "ArmOverlay", "CustomOverlay", "PowerOffOverlay", "PasswordOverlay", "AddStepOverlay" })
            Assert.Contains($"x:Name=\"{overlay}\"", xaml);
        Assert.True(Regex.Matches(xaml, "AutomationProperties.AutomationId=\"ModalCancel\"").Count >= 4, "arm, custom commands, power off and password each have a Cancel to land on");

        string code = ScoutCode;
        Assert.Contains("AutomationProperties.GetAutomationId(b) == \"ModalCancel\"", code);
        Assert.Contains("cancel.Focus()", code);
    }

    [Fact]
    public void The_Power_Off_Modal_Shows_One_Consequence_At_A_Time_With_Its_Own_Tick_Box()
    {
        string xaml = ScoutXaml;
        string modal = xaml[xaml.IndexOf("<Grid x:Name=\"PowerOffOverlay\"", StringComparison.Ordinal)..];
        modal = modal[..modal.IndexOf("<!-- ============================ set the unlock password", StringComparison.Ordinal)];

        Assert.Contains("Text=\"{Binding Current.Text}\"", modal);
        Assert.Contains("IsChecked=\"{Binding Current.IsTicked, Mode=TwoWay}\"", modal);
        Assert.Contains("Visibility=\"{Binding IsConsequenceStage, Converter={StaticResource BoolToVis}}\"", modal);
        Assert.Contains("Visibility=\"{Binding IsReview, Converter={StaticResource BoolToVis}}\"", modal);
        Assert.Contains("DataContext.ConfirmPowerOffCommand", modal);
        Assert.Contains("DataContext.CancelPowerOffCommand", modal);
        Assert.Contains("DataContext.PowerOffNextCommand", modal);
        Assert.Matches(@"<Button Style=""\{StaticResource Btn.Subtle\}"" IsDefault=""True""[^>]*\s+Command=""\{Binding DataContext.CancelPowerOffCommand", modal);
    }

    [Fact]
    public void The_Arming_Confirmation_Binds_To_The_Request_And_Cancel_Is_Its_Default()
    {
        string xaml = ScoutXaml;
        string modal = xaml[xaml.IndexOf("<Grid x:Name=\"ArmOverlay\"", StringComparison.Ordinal)..];
        modal = modal[..modal.IndexOf("<!-- ============================ custom commands", StringComparison.Ordinal)];

        Assert.Contains("Content=\"{Binding PendingArm}\"", modal);
        Assert.Contains("ItemsSource=\"{Binding HostSteps}\"", modal);
        Assert.Contains("ItemsSource=\"{Binding Running}\"", modal);
        Assert.Contains("ARMING ACTS ON THESE AT ONCE", modal);
        Assert.Matches(@"IsDefault=""True""[^>]*\s+Command=""\{Binding DataContext.CancelArmCommand", modal);
    }

    // -------------------------------------------------------------- every screen
    [Fact]
    public void The_Lockdown_And_Held_Back_Banners_And_The_Alert_Chips_Sit_Outside_The_Tab_Control_So_They_Show_On_Every_Screen()
    {
        var doc = XDocument.Parse(MainXaml);
        var tabControl = doc.Descendants(Wpf + "TabControl").Single();

        foreach (var name in new[] { "LockdownBanner" })
            Assert.NotNull(doc.Descendants().SingleOrDefault(e => (string?)e.Attribute(X + "Name") == name));
        Assert.DoesNotContain(tabControl.Descendants(), e => (string?)e.Attribute(X + "Name") == "LockdownBanner");

        string xaml = MainXaml;
        int banner = xaml.IndexOf("Scout.ShowLockdown", StringComparison.Ordinal);
        int tabs = xaml.IndexOf("<TabControl", StringComparison.Ordinal);
        int setup = xaml.IndexOf("<v:SetupView", StringComparison.Ordinal);
        Assert.True(banner > 0 && banner < tabs && tabs < setup, "the banner is above the tabs and the set-up screen, in its own row");
        Assert.Contains("ItemsSource=\"{Binding Scout.HeldBack}\"", xaml);
        Assert.Contains("Content=\"Re-arm\"", xaml);
        Assert.Contains("DataContext.Scout.RearmCommand", xaml);
        Assert.Contains("Text=\"{Binding Scout.LockdownTitle}\"", xaml);
        Assert.Contains("Text=\"{Binding Scout.UnlockNote}\"", xaml);                    // ScoutWarnings.UnlockIsNotABoundary, under the unlock box
        Assert.Contains("ItemsSource=\"{Binding Scout.DriftLines}\"", xaml);
        Assert.Contains("Text=\"{Binding Scout.StatusBarText, Converter={StaticResource SentenceCase}}\"", xaml);
        Assert.Contains("Text=\"{Binding Scout.CustomChipText}\"", xaml);
        Assert.Contains("Text=\"{Binding Scout.PowerOffChipText}\"", xaml);
        Assert.Contains("Text=\"{Binding Scout.HostActionsText}\"", xaml);
        Assert.Contains("OnUnlockClick", xaml);

        // The unlock box hands the password to the view model and clears itself; nothing keeps it.
        string code = Gui("MainWindow.xaml.cs");
        string unlock = code[code.IndexOf("private void OnUnlockClick", StringComparison.Ordinal)..];
        unlock = unlock[..unlock.IndexOf("private void OnUnlockBoxKeyDown", StringComparison.Ordinal)];
        Assert.Contains("UnlockBox.Clear();", unlock);
        Assert.Contains("_vm.Scout.Unlock(password);", unlock);
        Assert.DoesNotContain("AppLog", unlock);
    }

    [Fact]
    public void The_Status_Bar_Says_What_Monitor_Only_Does_Not_Cover()
    {
        Assert.Contains("Monitor only: detections are logged. Scout rules you armed still act.", Gui("ViewModels", "MainViewModel.cs"));
        Assert.Contains("ToolTip\" Value=\"{Binding MonitorOnlyTooltip}\"", MainXaml);

        string setup = Gui("Views", "SetupView.xaml");
        Assert.Contains("Scout rules you armed on the Scout tab still act.", setup);
        Assert.Contains("Text=\"{Binding Scout.SetupLine}\"", setup);
        Assert.Contains("Text=\"Monitor only: detections are logged. Scout rules you armed still act.\"", setup);
        Assert.Contains("Command=\"{Binding OpenScoutCommand}\"", setup);
    }

    [Fact]
    public void The_Tray_Tooltip_Carries_A_Scout_Line_So_Monitor_Only_Is_Not_The_Whole_Story()
    {
        string code = Gui("MainWindow.xaml.cs");
        Assert.Contains("_vm.Scout.TrayLine", code);
        Assert.Contains("TrayLine", Gui("ViewModels", "ScoutEditor", "ScoutViewModel.Status.cs"));
        Assert.Contains("text.Length > 120", Gui("Services", "TrayIcon.cs"));           // NotifyIcon allows 127 characters
    }

    // -------------------------------------------------------------- the sidebar
    [Fact]
    public void The_Scout_Tab_Is_In_The_Sidebar_After_Watchlist_And_The_Tab_Numbers_Match_The_Order()
    {
        var doc = XDocument.Parse(MainXaml);
        var tabs = doc.Descendants(Wpf + "TabItem").Select(t => (string?)t.Attribute("Header")).ToList();
        string vm = Gui("ViewModels", "MainViewModel.cs");

        int Const(string name) => int.Parse(Regex.Match(vm, $@"public const int {name} = (\d+);").Groups[1].Value);

        Assert.Equal(tabs.Count, Const("TabCount"));
        Assert.Equal(tabs.IndexOf("Scout"), Const("ScoutTabIndex"));
        Assert.Equal(tabs.IndexOf("Settings"), Const("SettingsTabIndex"));
        Assert.Equal(tabs.IndexOf("Watchlist") + 1, tabs.IndexOf("Scout"));
        Assert.Equal(tabs.IndexOf("Dashboard"), Const("DashboardTabIndex"));
        Assert.True(Const("TabLayoutVersion") >= 3, "saved tab positions from before Scout was added must be ignored");

        // The shortcuts: Ctrl+Shift+S is Scout, and the ones that were already there still reach the tab they named.
        Assert.Matches(@"Key=""S"" Modifiers=""Control\+Shift"" Command=""\{Binding SelectTabCommand\}"" CommandParameter=""" + Const("ScoutTabIndex") + @"""", MainXaml);
        Assert.Matches(@"Key=""D0"" Modifiers=""Control"" Command=""\{Binding SelectTabCommand\}"" CommandParameter=""" + tabs.IndexOf("Coverage") + @"""", MainXaml);
        Assert.Matches(@"Key=""OemComma"" Modifiers=""Control"" Command=""\{Binding SelectTabCommand\}"" CommandParameter=""" + Const("SettingsTabIndex") + @"""", MainXaml);
        Assert.Contains("ToolTip=\"Ctrl+Shift+S\"", MainXaml);
        Assert.Contains("Text=\"Ctrl+Shift+S\"", Gui("Views", "SettingsView.xaml"));
    }

    // -------------------------------------------------------------- the wiring point
    [Fact]
    public void The_Only_Place_That_Names_The_Engines_Service_Is_The_Wiring_File_And_It_Adds_No_Second_Client_Or_Process()
    {
        string wiring = Gui("Services", "ScoutWiring.cs");
        Assert.Contains("public static IScoutService? ForEngine(Composition engine)", wiring);
        Assert.Contains("public static IScoutService? Offline(string configPath)", wiring);

        string main = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("AttachScout(ScoutWiring.Offline(configPath))", main);
        Assert.Contains("AttachScout(ScoutWiring.ForEngine(_composition) ?? ScoutWiring.Offline(_configPath))", main);
        Assert.DoesNotContain("PowerOffGate", main);

        // The three real sources only read: no new HTTP client, no process started, nothing written.
        string sources = Gui("Services", "ScoutSources.cs");
        foreach (var forbidden in new[] { "HttpClient", "Process.Start", "ProcessStartInfo", "File.Write", "File.Delete", "Registry", "DllImport" })
            Assert.DoesNotContain(forbidden, sources);
    }

    [Fact]
    public void No_Scout_Text_In_The_Screen_Uses_An_Em_Dash()
    {
        foreach (var file in new[]
        {
            Gui("Views", "ScoutView.xaml"), Gui("Views", "ScoutView.xaml.cs"), Gui("MainWindow.xaml"), Gui("MainWindow.xaml.cs"),
            Gui("Services", "ScoutWiring.cs"), Gui("Services", "ScoutSources.cs"), Gui("Views", "SetupView.xaml"),
        })
            Assert.DoesNotContain(((char)0x2014).ToString(), file);   // the release script rejects em dashes
    }
}
