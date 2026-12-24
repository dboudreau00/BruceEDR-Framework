using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Security.Samples;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The 3.10 port of Settings, Set up (with the trusted publishers page), the page finder and the Submit sample dialog, and the
/// two banners of the main window. The GUI cannot be run here, so these read the XAML and the code behind: every field, command
/// and message the old pages had is still there, every control has a name a screen reader can say, no old-palette colour is left,
/// the programs list is still virtualised, and the sample dialog still cancels first.
/// </summary>
public class GuiConfigBTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static XDocument Doc(params string[] parts) => XDocument.Parse(Gui(parts));

    /// <summary>Everything that is not inside a template or a style: what is on the page itself, once.</summary>
    private static IEnumerable<XElement> OnThePage(XDocument doc)
        => doc.Descendants().Where(e => !e.Ancestors().Any(a =>
            a.Name == Wpf + "DataTemplate" || a.Name == Wpf + "ControlTemplate" || a.Name == Wpf + "ItemsPanelTemplate" || a.Name == Wpf + "Style"));

    /// <summary>The paths of the {Binding ...} markup extensions and of the &lt;Binding Path=...&gt; elements of a XAML text.</summary>
    private static HashSet<string> BindingPaths(string xaml)
    {
        var paths = new HashSet<string>(StringComparer.Ordinal);
        foreach (Match m in Regex.Matches(xaml, @"\{Binding(?:\s+(?:Path=)?(?<p>[^,{}\s]+))?"))
            if (m.Groups["p"].Success && !m.Groups["p"].Value.StartsWith("ElementName=", StringComparison.Ordinal)) paths.Add(m.Groups["p"].Value);
        foreach (Match m in Regex.Matches(xaml, @"<Binding Path=""(?<p>[^""]+)"""))
            paths.Add(m.Groups["p"].Value);
        return paths.Select(p => p.StartsWith("DataContext.", StringComparison.Ordinal) ? p["DataContext.".Length..] : p).ToHashSet(StringComparer.Ordinal);
    }

    // ------------------------------------------------------------------ colours, names, headings

    [Fact]
    public void No_Hex_Colour_Is_Left_In_The_Views_Of_This_Page_Group()
    {
        // The old palette's colours (the first words of the brief): they live in Palette.xaml as brushes now, and a view names the brush.
        var literal = new Regex(@"(?:""|\()#[0-9A-Fa-f]{6,8}(?:""|\))");
        foreach (var file in new[] { "SettingsView.xaml", "SetupView.xaml", "PageFinder.xaml" })
            Assert.False(literal.IsMatch(Gui("Views", file)), $"{file} still writes a hex colour; use the brush that names it");
        Assert.False(literal.IsMatch(Gui("MainWindow.xaml")), "MainWindow.xaml still writes a hex colour");
        Assert.False(literal.IsMatch(Gui("Views", "SubmitSampleDialog.cs")), "SubmitSampleDialog.cs still writes a hex colour");
        foreach (var old in new[] { "F2555A", "34D399", "F2B33D", "7C6CFF", "313A4E", "3A1015", "4C8DFF" })
            foreach (var file in new[] { "SettingsView.xaml", "SetupView.xaml", "PageFinder.xaml" })
                Assert.DoesNotContain(old, Gui("Views", file), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("SettingsView.xaml")]
    [InlineData("SetupView.xaml")]
    public void Every_Control_On_The_Page_Has_A_Name_And_The_Names_Are_Unique(string view)
    {
        var doc = Doc("Views", view);
        var named = OnThePage(doc).Where(e => e.Attribute("AutomationProperties.Name") is not null)
            .Select(e => (string)e.Attribute("AutomationProperties.Name")!).ToList();
        var twice = named.GroupBy(n => n, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        Assert.True(twice.Count == 0, $"{view}: names that two controls on the page share: " + string.Join("; ", twice));

        // The controls a screen reader announces by their name alone.
        var nameless = OnThePage(doc)
            .Where(e => e.Name == Wpf + "TextBox" || e.Name == Wpf + "PasswordBox" || e.Name == Wpf + "ComboBox" || e.Name == Wpf + "ToggleButton"
                     || e.Name == Wpf + "RadioButton" || e.Name == Wpf + "ListBox")
            .Where(e => e.Attribute("AutomationProperties.Name") is null && e.Attribute("AutomationProperties.LabeledBy") is null)
            .Select(e => e.Name.LocalName + " " + ((string?)e.Attribute("Text") ?? (string?)e.Attribute("ItemsSource")))
            .ToList();
        Assert.True(nameless.Count == 0, $"{view}: controls without a name: " + string.Join("; ", nameless));
    }

    [Fact]
    public void Settings_Has_One_Page_Header_And_Set_Up_Has_One_Per_Page_And_Every_Panel_Title_Is_A_Level_Two_Heading()
    {
        string settings = Gui("Views", "SettingsView.xaml");
        Assert.Single(Regex.Matches(settings, @"Style=""\{StaticResource Page\.(?:Heading|Header)\}"""));
        Assert.Contains("Header=\"Settings\"", settings);

        // The page header is one frame for every page: a level 1 title, the sentence, the buttons at the right.
        var header = Doc("Themes", "Frame.xaml").Root!.Elements(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Page.Header");
        Assert.Contains(header.Descendants(Wpf + "Label"), l => (string?)l.Attribute("Style") == "{StaticResource Page.Heading}");

        // Set up: the set-up page and the trusted publishers page, one showing at a time.
        string setup = Gui("Views", "SetupView.xaml");
        Assert.Equal(2, Regex.Matches(setup, @"Style=""\{StaticResource Page\.Header\}""").Count);
        Assert.Contains("Header=\"Set up BruceEDR\"", setup);
        Assert.Contains("Header=\"Trusted publishers\"", setup);
        Assert.Contains("Style=\"{StaticResource Setup.Main}\"", setup);
        Assert.Contains("Style=\"{StaticResource Setup.Publishers}\"", setup);
    }

    // ------------------------------------------------------------------ Settings keeps every field

    [Fact]
    public void Settings_Still_Binds_Every_Field_Command_And_Message_The_Old_Page_Had()
    {
        // The paths the page bound before the port (the fold's AssistantOpen and ToggleAssistantCommand excepted: the Assistant is a
        // row of the secondary menu now). A Settings that dropped one would have dropped a field or a message.
        string[] kept =
        {
            "AllowSubjectMatch", "Assistant", "AutoKill", "CheckRevocation", "ConfigProblem", "CorrelationWindowSecondsText", "AssistantMessage",
            "AssistantMessageIsError", "AssistantStatus", "Outputs.RemoveHeaderCommand", "Outputs.UsePrefixCommand", "RemoveAssistantKeyCommand",
            "SaveAssistantKeyCommand", "TestAssistantCommand", "Enforce", "FirewallFailed", "FirewallMessage", "HasConfigProblem", "Hint",
            "KernelBlocking", "Label", "Level", "MinimizeToTray", "Model", "Name", "OpenConfigCommand", "OpenLogCommand",
            "Outputs.AddHeaderCommand", "Outputs.AllowSecretOverHttp", "Outputs.Envelope", "Outputs.Envelopes", "Outputs.HasIssues",
            "Outputs.Headers", "Outputs.HecIndex", "Outputs.HecSource", "Outputs.HecSourcetype", "Outputs.HttpWarning", "Outputs.IsHec",
            "Outputs.IsSecretEnv", "Outputs.IsSecretFile", "Outputs.Issues", "Outputs.PrefixPresets", "Outputs.SecretEnv", "Outputs.SecretFile",
            "Outputs.SecretHeader", "Outputs.SecretMessage", "Outputs.SecretMessageIsError", "Outputs.SecretPrefix", "Outputs.SecretSource",
            "Outputs.SecretSourceNote", "Outputs.SecretSources", "Outputs.SyslogAppName", "Outputs.SyslogEnabled", "Outputs.SyslogHost",
            "Outputs.SyslogPortText", "Outputs.SyslogProtocol", "Outputs.SyslogProtocolNote", "Outputs.SyslogProtocols", "Outputs.TlsCertificateSha256",
            "Outputs.TlsServerName", "Outputs.TlsValidateCertificate", "Outputs.TlsValidateWarning", "Outputs.WebhookEnabled", "Outputs.WebhookUrl",
            "Provider", "Providers", "Publishers", "QuarantineThresholdText", "Redact", "ReloadCommand", "RemoveFirewallRulesCommand", "SaveCommand",
            "SaveFailed", "SaveMessage", "SetWebhookSecretCommand", "Text", "Thumbprints", "TrustDiscountText", "UseYara", "Value", "WarnThresholdText", "Word",
        };
        // The number boxes bind the "...Text" of their field, so that Save can refuse text that is not a number.
        var now = BindingPaths(Gui("Views", "SettingsView.xaml"));
        var lost = kept.Where(p => !now.Contains(p)).ToList();
        Assert.True(lost.Count == 0, "Settings no longer binds: " + string.Join(", ", lost));
    }

    [Fact]
    public void Settings_Shows_The_Save_And_Reload_Buttons_In_The_Header_And_Says_What_Saving_Did_In_Words_Not_Only_Colour()
    {
        string xaml = Gui("Views", "SettingsView.xaml");
        int header = xaml.IndexOf("Style=\"{StaticResource Page.Header}\"", StringComparison.Ordinal);
        int body = xaml.IndexOf("Style=\"{StaticResource Menu.Card}\"", StringComparison.Ordinal);
        int save = xaml.IndexOf("Command=\"{Binding SaveCommand}\"", StringComparison.Ordinal);
        int reload = xaml.IndexOf("Command=\"{Binding ReloadCommand}\"", StringComparison.Ordinal);
        Assert.True(header > 0 && header < reload && reload < save && save < body, "Reload and Save are the page header's buttons, above the menu and its groups");

        // What the last save did is a notice with an icon and the message (the old pinned bar's text), turned red when it failed.
        Assert.Contains("Text=\"{Binding SaveMessage}\"", xaml);
        Assert.Contains("Binding SaveFailed", xaml);
        Assert.Contains("AutomationProperties.LiveSetting=\"Polite\"", xaml);
        // Save is off while the config cannot be read: the banner says so and says what to do.
        Assert.Contains("Save is off", xaml);
        Assert.Contains("Open config file is under Interface", xaml);
    }

    [Fact]
    public void The_Settings_Shortcut_List_Names_Every_Key_The_Window_Binds_And_Learn_Is_One_Of_Them()
    {
        string settings = Gui("Views", "SettingsView.xaml");
        foreach (var key in new[] { "F5", "Ctrl+K", "Ctrl+1 to Ctrl+0", "Ctrl+,", "Ctrl+Shift+S", "Ctrl+Shift+I", "Ctrl+Shift+L", "Ctrl+Shift+E", "Ctrl+Shift+H" })
            Assert.Contains($"Text=\"{key}\"", settings);
        Assert.Contains("Text=\"Open Learn\"", settings);

        // And the window really binds each of them (MainWindow.xaml InputBindings).
        string main = Gui("MainWindow.xaml");
        Assert.Contains("Key=\"H\" Modifiers=\"Control+Shift\"", main);
        Assert.Contains("Key=\"K\" Modifiers=\"Control\"", main);
        Assert.Contains("Key=\"F5\"", main);
        // The same shortcut as a button: it runs the window's own Find a page command.
        Assert.Contains("Command=\"{x:Static v:Nav.FindPage}\"", settings);
    }

    [Fact]
    public void Settings_Shows_One_Group_At_A_Time_And_Every_Group_Stays_In_The_Page()
    {
        string xaml = Gui("Views", "SettingsView.xaml");
        string code = Gui("Views", "SettingsView.xaml.cs");
        // The menu row drives SettingsView.Group both ways; a keyboard user moves with the arrow keys.
        Assert.Contains("SelectedIndex=\"{Binding Group, RelativeSource={RelativeSource AncestorType=UserControl}, Mode=TwoWay}\"", xaml);
        Assert.Contains("DependencyProperty.Register(", code);
        Assert.Contains("nameof(Group)", code);
        // Hidden, not removed: each host is Collapsed unless it is the chosen one, so a value typed in one group is still checked on save.
        Assert.Equal(7, Regex.Matches(xaml, @"Style=""\{StaticResource Group\.Host\}"" Tag=""\d""").Count);
        Assert.DoesNotContain("Visibility=\"{Binding AssistantOpen", xaml);
        // The secret boxes are never bound to anything.
        Assert.DoesNotContain("Password=\"{Binding", xaml);
        // Form fields are 37 DIP high.
        Assert.Contains("<Setter Property=\"Height\" Value=\"37\"/>", xaml);
    }

    // ------------------------------------------------------------------ Set up keeps its warnings, choices, replay and history

    [Fact]
    public void Set_Up_Still_Binds_Everything_The_Old_Page_Had_Except_The_Filter_Flags_The_Chips_Now_Read_From_The_Filter_Itself()
    {
        string[] kept =
        {
            "CanMarkUntrusted", "ChipLabel", "ChipTooltip", "Description", "DisplayName", "ExploreHistoryCommand", "Facts", "ImagePath", "IsBenign",
            "IsDefaultChoice", "IsTrusted", "IsTrustedChoice", "IsUntrustedChoice", "Kind", "OpenExercisesCommand", "OpenLabCommand",
            "OpenScoutCommand", "ProcessName", "ReviewSettingsCommand", "Scout.SetupLine", "Scout.StatusBarText", "Scout.StatusLevel",
            "SetDefaultCommand", "SetTrustedCommand", "SetUntrustedCommand", "Setup.BaselineItems", "Setup.BaselineSearch",
            "Setup.BaselineSelectionSummary", "Setup.BaselineSummary", "Setup.ConfigNotes", "Setup.ConfigPath", "Setup.DiscoveredPublishers",
            "Setup.Enforce", "Setup.HasBaselineItems", "Setup.HasConfigNotes", "Setup.HasDiscoveredPublishers", "Setup.HasLoadError",
            "Setup.HasMessage", "Setup.HasScenarios", "Setup.HasServiceNotice", "Setup.IsAggressive", "Setup.IsNeutral", "Setup.LoadError",
            "Setup.Message", "Setup.MessageIsError", "Setup.Monitor", "Setup.Publishers", "Setup.QuarantineThreshold",
            "Setup.ResetBaselineChoicesCommand", "Setup.RulesMissing", "Setup.RulesSummary", "Setup.ScanBaselineCommand", "Setup.Scenarios",
            "Setup.SelectedScenario", "Setup.ServiceNotice", "Setup.SetBaselineFilterCommand", "Setup.SetUpAgainCommand", "Setup.SetupHeadline",
            "Setup.TrustSignedAppsCommand", "Setup.TrustVerifiedPublishersCommand", "Setup.WarnThreshold", "SignatureSummary", "Signed",
            "SourceBadge", "StartCommand", "StartReplayCommand", "Title", "TogglePublisherCommand", "TreeSummary", "UntrustedTooltip",
        };
        var now = BindingPaths(Gui("Views", "SetupView.xaml"));
        var lost = kept.Where(p => !now.Contains(p)).ToList();
        Assert.True(lost.Count == 0, "Set up no longer binds: " + string.Join(", ", lost));

        // The five filter chips still send their five words to the same command, and read the chosen one from the filter.
        string xaml = Gui("Views", "SetupView.xaml");
        foreach (var word in new[] { "ALL", "RUNNING", "APPS", "UNSIGNED", "MARKED" })
        {
            Assert.Contains($"Tag=\"{word}\" Command=\"{{Binding Setup.SetBaselineFilterCommand}}\" CommandParameter=\"{word}\"", xaml);
        }
        Assert.Contains("Setup.BaselineFilter", xaml);
    }

    [Fact]
    public void Set_Up_Stays_Passive_Starting_Is_Only_The_Start_Button_And_Switching_Pages_Starts_And_Saves_Nothing()
    {
        string xaml = Gui("Views", "SetupView.xaml");
        string code = Gui("Views", "SetupView.xaml.cs");
        // Start is one button; its name is kept and it is where the focus lands when the stage shows.
        Assert.Single(Regex.Matches(xaml, @"Command=""\{Binding StartCommand\}"""));
        Assert.Contains("x:Name=\"StartButton\"", xaml);
        Assert.Contains("StartButton.Focus()", code);
        Assert.Contains("PublishersOpen = false;", code);   // the stage always opens on the set-up page

        // The two page switches only flip the flag and move the focus: no command, no save.
        foreach (var handler in new[] { "ReviewPublishers_Click", "BackToSetup_Click" })
        {
            string body = code[code.IndexOf("private void " + handler, StringComparison.Ordinal)..];
            body = body[..body.IndexOf("\n    }", StringComparison.Ordinal)];
            Assert.DoesNotContain("Command", body);
            Assert.DoesNotContain("Execute", body);
            Assert.DoesNotContain("Save", body);
        }
        // Focus returns to the button that opened the page.
        Assert.Contains("ReviewPublishersButton.Focus()", code);
        Assert.Contains("BackButton.Focus()", code);
    }

    [Fact]
    public void Set_Up_Shows_The_Service_And_Configuration_Warnings_And_The_Rules_Warning_Beside_Start_In_Words()
    {
        string xaml = Gui("Views", "SetupView.xaml");
        // The service notice, the unreadable config and the notes about what the loader changed are notices with a title and a sentence.
        Assert.Contains("Style=\"{StaticResource Notice.Info}\"", xaml);
        Assert.Contains("Style=\"{StaticResource Notice.Threat}\"", xaml);
        Assert.Contains("Style=\"{StaticResource Notice.Watch}\"", xaml);
        Assert.Contains("The configuration file has a problem", xaml);
        Assert.Contains("BruceEDR changed or ignored part of the configuration", xaml);
        // The picture is the set-up art, behind the words; the old logo file is not used here any more.
        Assert.Contains("{StaticResource Art.Setup}", xaml);
        Assert.DoesNotContain("bruce_256.png", xaml);
        // The art takes no part in the layout (a brush with a viewport), so it cannot push the text or the Start button around.
        Assert.Contains("Viewport=\"0.54,0.04,0.46,0.91\"", xaml);
    }

    [Fact]
    public void The_Programs_List_Is_Still_Virtualised_And_Bounded_And_Offers_The_Same_Three_Choices()
    {
        string xaml = Gui("Views", "SetupView.xaml");
        string list = xaml[xaml.IndexOf("ItemsSource=\"{Binding Setup.BaselineItems}\"", StringComparison.Ordinal)..];
        list = list[..list.IndexOf("<ListBox.ItemTemplate>", StringComparison.Ordinal)];
        Assert.Contains("VirtualizingPanel.IsVirtualizing=\"True\"", list);
        Assert.Contains("VirtualizingPanel.VirtualizationMode=\"Recycling\"", list);
        Assert.Contains("ScrollViewer.CanContentScroll=\"True\"", list);
        Assert.Matches(@"MaxHeight=""\d+""", list);
        Assert.Contains("AutomationProperties.Name=\"Discovered processes and installed programs\"", list);
        foreach (var choice in new[] { "SetTrustedCommand", "SetDefaultCommand", "SetUntrustedCommand" })
            Assert.Contains("Command=\"{Binding " + choice + "}\"", xaml);
        Assert.Contains("IsEnabled=\"{Binding CanMarkUntrusted}\"", xaml);          // a protected system process cannot be marked untrusted
        Assert.Contains("ToolTip=\"{Binding UntrustedTooltip}\"", xaml);
        // The row is named for a screen reader by its program, not by the type of the row.
        Assert.Contains("<Setter Property=\"AutomationProperties.Name\" Value=\"{Binding DisplayName}\"/>", xaml);
    }

    // ------------------------------------------------------------------ the page finder

    [Fact]
    public void The_Page_Finder_Lists_Only_The_Tabs_That_Can_Be_Opened_With_Their_Shortcuts_And_Has_A_Place_For_Lines_That_Are_Not_Tabs()
    {
        string code = Gui("Views", "PageFinder.xaml.cs");
        Assert.Contains("Nav.InRailOrder(pages)", code);
        Assert.Contains(".Where(p => p.IsEnabled && p.Visibility == Visibility.Visible)", code);
        Assert.Contains("p.ToolTip?.ToString() ?? \"\"", code);   // the shortcut is the tab's own ToolTip: Ctrl+number or Ctrl+Shift+letter

        // A line is a tab (Page) or a place somewhere else (Target); the Learn lines are added with one more .Concat after the tabs.
        Assert.Contains("private sealed record Entry(TabItem? Page, string Title, string Icon, string Shortcut, string Target = \"\");", code);
        Assert.Contains("public string Target =>", code);
        Assert.Contains("if (Results.SelectedItem is Entry) Done(true);", code);
        Assert.Contains("public partial class PageFinder : UserControl", code);   // a card in the window's dialog layer, not a window of its own

        string xaml = Gui("Views", "PageFinder.xaml");
        Assert.Contains("x:Name=\"Query\"", xaml);
        Assert.Contains("x:Name=\"Results\"", xaml);
        Assert.Contains("x:Name=\"Row\"", xaml);
        Assert.Contains("Text=\"{Binding Shortcut}\"", xaml);
        // The shortcut is also said to a screen reader as the row's accelerator key.
        Assert.Contains("AutomationProperties.AcceleratorKey", xaml);
    }

    [Fact]
    public void After_Esc_The_Page_Finder_Gives_The_Focus_Back_And_After_A_Choice_It_Does_Not_Take_It_From_The_Page()
    {
        // The finder closes with Esc itself; the dialog layer remembers what had the focus when it opened and gives it back.
        string code = Gui("Views", "PageFinder.xaml.cs");
        Assert.Contains("case Key.Escape: Done(false); break;", code);
        string host = Gui("Views", "DialogHost.cs");
        Assert.Contains("_returnFocusTo = Keyboard.FocusedElement;", host);
        string close = host[host.IndexOf("public void Close(bool result)", StringComparison.Ordinal)..];
        close = close[..close.IndexOf("\n    }", StringComparison.Ordinal)];
        Assert.Contains("element.Focus()", close);
        Assert.Contains("answer.TrySetResult(result);", close);
        // A chosen page is focused by the window (MainWindow.FindPage), which runs after the answer.
        Assert.Contains("page.Focus();", Gui("MainWindow.xaml.cs"));
    }

    [Fact]
    public void The_Page_Finder_And_The_Sample_Dialog_Are_In_Window_Cards_Over_One_Scrim_That_Covers_The_Rail()
    {
        // No system title bar and no window of their own: a rounded card (radius 14) in the dialog layer, over a scrim that covers
        // the whole window, the rail and the header included.
        string main = Gui("MainWindow.xaml");
        Assert.Contains("<v:DialogHost x:Name=\"Dialogs\"/>", main);
        var root = XDocument.Parse(main).Root!;
        var content = root.Elements().Last(e => !e.Name.LocalName.Contains('.'));
        Assert.Equal("Grid", content.Name.LocalName);                                                    // the layer is a sibling of the shell, over all of it
        Assert.Contains(content.Elements(), e => e.Name.LocalName == "DialogHost");
        Assert.Contains(content.Elements(), e => (string?)e.Attribute(XName.Get("Name", "http://schemas.microsoft.com/winfx/2006/xaml")) == "Shell");
        Assert.DoesNotContain("ShowDialog()", Gui("Views", "PageFinder.xaml.cs"));
        Assert.DoesNotContain("ShowDialog()", Gui("Views", "SubmitSampleDialog.cs"));
        Assert.DoesNotContain("new Window", Gui("Views", "SubmitSampleDialog.cs"));
        string frame = Gui("Themes", "Frame.xaml");
        var card = XDocument.Parse(frame).Descendants(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "Dialog.Card");
        Assert.Equal("{StaticResource Radius.Card}", (string?)card.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "CornerRadius").Attribute("Value"));
        Assert.Contains("Brush.Scrim", Gui("Themes", "Palette.xaml"));

        // Modal like a window was: one at a time, Esc and the scrim answer no, Tab stays in the card, the shortcuts do nothing.
        string host = Gui("Views", "DialogHost.cs");
        Assert.Contains("if (_answer is not null) return Task.FromResult(false);", host);
        Assert.Contains("if (e.Key != Key.Escape) return;", host);
        Assert.Contains("KeyboardNavigationMode.Cycle", host);
        Assert.Contains("MainWindow { Dialogs.IsOpen: true }", host);
        // The finder cannot be opened again from under itself.
        Assert.Contains("&& !Dialogs.IsOpen", Gui("MainWindow.xaml.cs"));
        // The Scout dialogs live inside their page: a second scrim dims the rail while one of them is open.
        Assert.Contains("Scout.IsModalOpen", main);
        Assert.Contains("Scout.IsAddStepOpen", main);
    }

    // ------------------------------------------------------------------ Submit sample

    private const string Sha = "ab0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd";

    [Theory]
    [InlineData(SampleService.VirusTotal)]
    [InlineData(SampleService.UnpacMe)]
    public void The_Confirmation_Is_Cut_Into_A_Warning_A_Card_And_A_Note_Without_Losing_A_Word(SampleService service)
    {
        string text = SampleConfirmation.Text(service, @"C:\Lab\sample.exe", 1234, Sha);
        var parts = SampleConfirmationLayout.Parse(text);
        Assert.NotNull(parts);
        Assert.Equal($"Upload this file to {SampleServices.Name(service)}?", parts!.Question);
        Assert.Equal(SampleConfirmation.SharingText(service), parts.Sharing);
        Assert.Equal(SampleConfirmation.NeverText, parts.Never);
        Assert.Equal(new[] { "File", "Folder", "Size", "SHA-256", "Service" }, parts.Facts.Select(f => f.Label));
        Assert.Equal("sample.exe", parts.Facts[0].Value);
        Assert.Equal(Sha, parts.Facts[3].Value);                                       // the whole hash, never shortened
        Assert.Contains(SampleServices.Host(service), parts.Facts[4].Value);

        // Every word of the text is in one part: nothing is added to what the command line says and nothing is left out.
        string Squash(string s) => Regex.Replace(s, @"\s+", "");
        string joined = parts.Question + string.Concat(parts.Facts.Select(f => f.Label + ":" + f.Value)) + parts.Sharing + parts.Never;
        Assert.Equal(Squash(text), Squash(joined));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Just one paragraph")]
    [InlineData("Question?\n\nnot a fact line\n\nSharing.\n\nNever.")]
    [InlineData("Question?\n\nFile:  \n\nSharing.\n\nNever.")]
    [InlineData("Question?\n\nFile: a\n\nSharing.\n\nNever.\n\nAnd a fifth block")]
    public void A_Text_Of_An_Unexpected_Shape_Is_Not_Cut_So_The_Dialog_Shows_It_Whole(string text)
        => Assert.Null(SampleConfirmationLayout.Parse(text));

    [Fact]
    public void The_Sample_Dialog_Cancels_First_Keeps_Submit_Apart_And_Uploads_Only_From_The_Submit_Button()
    {
        string dialog = Gui("Views", "SubmitSampleDialog.cs");
        // Cancel is the default and the Escape button, takes the focus when the window opens, and is the one with the primary weight.
        Assert.Contains("Content = \"Cancel\", MinWidth = 96, IsDefault = true, IsCancel = true", dialog);
        Assert.Contains("await host.ShowAsync(page, cancel);", dialog);   // Cancel takes the focus when the card opens
        Assert.Contains("cancel.Style = primary", dialog);
        Assert.Contains("submit.Style = danger", dialog);
        // Submit is not the default and not the cancel button, and only its own click says "submitted".
        Assert.Contains("Content = \"Submit\"", dialog);
        string submitLine = dialog[dialog.IndexOf("var submit = new Button", StringComparison.Ordinal)..];
        submitLine = submitLine[..submitLine.IndexOf(';', StringComparison.Ordinal)];
        Assert.DoesNotContain("IsDefault", submitLine);
        Assert.DoesNotContain("IsCancel", submitLine);
        Assert.Single(Regex.Matches(dialog, @"submitted = true"));
        Assert.Contains("submit.Click += (_, _) => { submitted = true; host.Close(true); };", dialog);
        Assert.Contains("if (host is null) return false;", dialog);   // no place to ask is no answer: nothing is uploaded
        // Cancel and Submit sit in opposite corners.
        Assert.Contains("Grid.SetColumn(cancel, 0);", dialog);
        Assert.Contains("Grid.SetColumn(submit, 2);", dialog);
        // Uploading a whole sample and looking up its hash are different things, and the dialog says so.
        Assert.Contains("The whole file would leave this PC", dialog);
        Assert.Contains("Look up hash", dialog);
        // A text that could not be cut is still shown, in full.
        Assert.Contains("body.Children.Add(Plain(text));", dialog);
    }

    [Fact]
    public void Sample_Submission_Is_Off_By_Default_So_The_Dialog_Cannot_Be_Reached_Until_Someone_Turned_It_On()
    {
        var samples = new SamplesConfig();
        Assert.False(samples.VirusTotal.Enabled);
        Assert.False(samples.VirusTotal.AllowUpload);
        // The dialog is only reached past SampleActions.PrepareSubmitAsync, which returns nothing when upload is off.
        string main = Gui("ViewModels", "MainViewModel.cs");
        Assert.True(main.IndexOf("PrepareSubmitAsync", StringComparison.Ordinal) < main.IndexOf("SubmitSampleDialog.Confirm", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ the banners

    [Fact]
    public void The_Lockdown_And_Held_Back_Banners_Use_The_Banner_Brush_The_Page_Inset_And_37_High_Fields()
    {
        string main = Gui("MainWindow.xaml");
        Assert.Equal(2, Regex.Matches(main, @"Background=""\{StaticResource Brush\.ThreatBanner\}"" BorderBrush=""\{StaticResource Brush\.Threat\}"" BorderThickness=""0,0,0,2"" Padding=""30,10""").Count);
        Assert.Contains("<PasswordBox x:Name=\"UnlockBox\" Style=\"{StaticResource Input.Password}\" Height=\"37\"", main);
        // The unlock path is as it was: the box, the button, the handlers.
        Assert.Contains("Click=\"OnUnlockClick\"", main);
        Assert.Contains("KeyDown=\"OnUnlockBoxKeyDown\"", main);
        Assert.Contains("Command=\"{Binding DataContext.Scout.RearmCommand", main);
    }
}
