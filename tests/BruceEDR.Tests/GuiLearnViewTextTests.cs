using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using BruceEDR.Education;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What the Lab page, the Exercises page and the console window's XAML and code-behind must keep doing, read as text because the
/// test project does not reference the WPF app. Every binding names a member of the view model or of the row its list shows;
/// the pages sit in the sidebar where the constants say; the window flushes on a timer and the view models never touch the
/// machine themselves. Behaviour is tested in GuiLabTests, GuiExercisesTests and GuiConsoleFeedTests.
/// </summary>
public sealed class GuiLearnViewTextTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    /// <summary>
    /// Every {Binding Name ...} path in a XAML text (the first segment), without ElementName, Source or RelativeSource bindings: the
    /// pages read their own width through <c>{Binding ActualWidth, ElementName=Page}</c>, which names no member of a view model.
    /// The braces are counted, so a nested converter or format does not end the binding early.
    /// </summary>
    internal static IEnumerable<string> BindingPaths(string xaml)
    {
        const string open = "{Binding";
        var found = new List<string>();
        for (int at = xaml.IndexOf(open, StringComparison.Ordinal); at >= 0; at = xaml.IndexOf(open, at + 1, StringComparison.Ordinal))
        {
            int depth = 0, end = -1;
            for (int i = at; i < xaml.Length; i++)
            {
                if (xaml[i] == '{') depth++;
                else if (xaml[i] == '}' && --depth == 0) { end = i; break; }
            }
            if (end < 0) continue;
            string body = xaml[(at + open.Length)..end].Trim();
            if (Regex.IsMatch(body, @"\b(ElementName|Source|RelativeSource)=")) continue;
            var path = Regex.Match(body, @"^(?:Path=)?([A-Za-z_][A-Za-z0-9_.]*)\s*(?:,|$)");
            if (path.Success) found.Add(path.Groups[1].Value.Split('.')[0]);
        }
        return found.Distinct();
    }

    private static HashSet<string> Members(params Type[] types)
        => types.SelectMany(t => t.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static)).Select(p => p.Name).ToHashSet();

    /// <summary>The bindings inside each list's template name members of the row type the list holds.</summary>
    private static void ListsBindTheirRows(string xaml, params (string List, Type Row)[] lists)
    {
        var doc = XDocument.Parse(xaml);
        foreach (var (list, row) in lists)
        {
            var items = doc.Descendants().Where(e => e.Name.LocalName is "ItemsControl" or "ListBox" or "ComboBox")
                .Single(e => (string?)e.Attribute("ItemsSource") == "{Binding " + list + "}");
            // The row's own bindings: a list nested in the row template binds its own rows, which are checked on their own.
            static bool IsList(XElement e) => e.Name.LocalName is "ItemsControl" or "ListBox" or "ComboBox";
            var own = items.Descendants().Where(d => !d.Ancestors().TakeWhile(a => a != items).Any(IsList))
                .SelectMany(d => d.Attributes()).Select(a => a.Value);
            var inside = BindingPaths(string.Join("\n", own)).ToList();
            if (row == typeof(string)) { Assert.Empty(inside); continue; }
            // A drop-down shows its rows through DisplayMemberPath; any other list binds its row in a template.
            Assert.True(inside.Count > 0 || items.Attribute("DisplayMemberPath") is not null, $"the {list} list binds nothing of its rows");
            var known = Members(row);
            foreach (var p in inside)
                Assert.True(known.Contains(p), $"the {list} list binds '{p}', which {row.Name} does not have");
            if ((string?)items.Attribute("DisplayMemberPath") is { } shown)
                Assert.True(known.Contains(shown), $"the {list} list shows '{shown}', which {row.Name} does not have");
        }
    }

    // -------------------------------------------------------------- the Lab page

    [Fact]
    public void Every_binding_on_the_Lab_page_names_a_member_of_the_view_model_or_of_its_row()
    {
        string xaml = Gui("Views", "LabView.xaml");
        var known = Members(typeof(LabViewModel), typeof(SigmaRuleRow), typeof(LabRuleRow), typeof(LabStepRow), typeof(LabVerdictRow),
            typeof(LabExpectationRow), typeof(LabOption<LabRuleChoice>), typeof(LabOption<double>));
        var paths = BindingPaths(xaml).ToList();
        Assert.True(paths.Count >= 40, "the page binds its four sections");
        foreach (var p in paths) Assert.True(known.Contains(p), $"LabView.xaml binds '{p}', which neither LabViewModel nor a row has");

        foreach (var needed in new[]
        {
            "CanPickFile", "FileLine", "FileNotes", "FileWarnings", "RuleChoices", "SelectedRuleChoice", "SigmaLine", "SigmaRules", "SigmaProblems",
            "PacksLine", "RulesLine", "UseConfiguredSigmaCommand", "ReloadRulesCommand", "Paces", "SelectedPace", "RunCommand", "StopCommand",
            "Progress", "RunLine", "ResultHeadline", "RulesFired", "ScoredSteps", "Verdicts", "Expectations", "Quiet", "QuietSigma", "CanExport", "ExportLine",
        })
            Assert.Contains(needed, paths);

        ListsBindTheirRows(xaml,
            ("SigmaRules", typeof(SigmaRuleRow)), ("RulesFired", typeof(LabRuleRow)), ("ScoredSteps", typeof(LabStepRow)),
            ("Verdicts", typeof(LabVerdictRow)), ("Expectations", typeof(LabExpectationRow)), ("RuleChoices", typeof(LabOption<LabRuleChoice>)),
            ("Paces", typeof(LabOption<double>)), ("FileNotes", typeof(string)), ("Quiet", typeof(string)));
    }

    [Fact]
    public void The_Lab_page_picks_files_with_dialogs_exports_without_overwriting_and_opens_the_console()
    {
        string code = Gui("Views", "LabView.xaml.cs");
        Assert.Contains("Filter = LabViewModel.FileFilter", code);
        Assert.Contains("_ = vm.LoadFileAsync(dialog.FileName);", code);
        Assert.Contains("new Microsoft.Win32.OpenFolderDialog", code);
        Assert.Contains("_ = vm.LoadRulesAsync(dialog.FolderName);", code);
        Assert.Contains("OverwritePrompt = false", code);
        Assert.Contains("_ = vm.ExportAsync(dialog.FileName);", code);
        Assert.Contains("ConsoleWindow.ShowFor(vm.Feed, Window.GetWindow(this))", code);
        Assert.Single(Regex.Matches(code, @"Process\.Start"));          // the guide, shown in File Explorer; nothing else is run
        Assert.Contains("\"explorer.exe\", $\"/select,\\\"{path}\\\"\"", code);

        foreach (var ext in ReplayLoaderExtensions())
            Assert.Contains("*" + ext, LabViewModel.FileFilter);
        string xaml = Gui("Views", "LabView.xaml");
        Assert.Contains("Click=\"Export_Click\" IsEnabled=\"{Binding CanExport}\"", xaml);
        Assert.Contains("Tag=\"docs/DETECTION_LAB.md\"", xaml);
        Assert.Contains("VirtualizingPanel.IsVirtualizing\" Value=\"True\"", xaml);   // the result lists stay quick on a big recording
    }

    private static IEnumerable<string> ReplayLoaderExtensions() => BruceEDR.Replay.ReplayLoader.Extensions;

    // -------------------------------------------------------------- the Exercises page

    [Fact]
    public void Every_binding_on_the_Exercises_page_names_a_member_of_the_view_model_or_of_its_row()
    {
        string xaml = Gui("Views", "ExercisesView.xaml");
        var known = Members(typeof(ExercisesViewModel), typeof(ExerciseIncidentRow), typeof(ExerciseChoice), typeof(ModuleChoice), typeof(LabOption<int>), typeof(ContainOption),
            typeof(ProcessChoice), typeof(GradePartRow), typeof(MetricRow), typeof(IncidentReportRow), typeof(WalkRow), typeof(MetricExplanation));
        var paths = BindingPaths(xaml).ToList();
        Assert.True(paths.Count >= 50, "the page binds its three stages");
        foreach (var p in paths) Assert.True(known.Contains(p), $"ExercisesView.xaml binds '{p}', which neither ExercisesViewModel nor a row has");

        foreach (var needed in new[]
        {
            "IsChoosing", "IsRunning", "IsReport", "Choices", "SelectedChoice", "Speeds", "SelectedSpeed", "StartCommand",
            "SetClock", "SetLine", "PauseCommand", "PauseLabel", "FinishCommand", "ActionLine", "Incidents",
            "Heading", "Status", "Timer", "AlertLine", "AcknowledgeCommand", "TriageCommand", "ContainCommand", "RecoverCommand", "FalsePositiveCommand",
            "ContainOptions", "SelectedContain", "Processes", "SelectedProcess", "ContainHint",
            "Grade", "GradeLine", "GradeParts", "Bands", "SetMetrics", "IncidentReports", "Walkthrough", "Explanations", "Honesty",
            "MachineLine", "CertificateLine", "CanSaveCertificate", "SaveLine", "NewExerciseCommand",
            // the module choice, the Learn page's note, the stage and the progress line
            "ModuleChoices", "SelectedModuleChoice", "FullSession", "SingleSession", "StartLabel", "ChoiceDetail", "ChoiceNote", "ChoiceNoteLevel",
            "ProgressLine", "ProgressLevel", "CardText", "Available",
        })
            Assert.Contains(needed, paths);

        ListsBindTheirRows(xaml,
            ("Choices", typeof(ExerciseChoice)), ("ModuleChoices", typeof(ModuleChoice)), ("Incidents", typeof(ExerciseIncidentRow)), ("GradeParts", typeof(GradePartRow)),
            ("SetMetrics", typeof(MetricRow)), ("IncidentReports", typeof(IncidentReportRow)), ("Explanations", typeof(MetricExplanation)),
            ("Facts", typeof(MetricRow)), ("Walkthrough", typeof(WalkRow)), ("ContainOptions", typeof(ContainOption)),
            ("Processes", typeof(ProcessChoice)), ("Bands", typeof(string)));
    }

    [Fact]
    public void Start_opens_the_console_the_report_and_certificate_are_saved_with_dialogs_and_no_name_is_ever_asked_for()
    {
        string xaml = Gui("Views", "ExercisesView.xaml");
        Assert.Contains("Command=\"{Binding StartCommand}\" Click=\"OpenConsole_Click\"", xaml);
        Assert.Contains("Click=\"SaveCertificate_Click\" IsEnabled=\"{Binding CanSaveCertificate}\"", xaml);
        Assert.Contains("Tag=\"docs/EDUCATION.md\"", xaml);

        string code = Gui("Views", "ExercisesView.xaml.cs");
        Assert.Contains("_ = vm.SaveReportAsync(dialog.FileName);", code);
        Assert.Contains("_ = vm.SaveCertificateAsync(dialog.FileName);", code);
        Assert.Contains("ConsoleWindow.ShowFor(vm.Feed, Window.GetWindow(this))", code);

        // The certificate identifies a machine by a salted hash, never a person: nothing on the page or behind it reads a name.
        foreach (var file in new[] { xaml, code, Gui("ViewModels", "Learn", "ExercisesViewModel.cs"), Gui("Services", "ExerciseSource.cs") })
            foreach (var forbidden in new[] { "UserName", "MachineName", "Environment.UserName", "WindowsIdentity", "Learner name", "Your name" })
                Assert.DoesNotContain(forbidden, file);
        Assert.Contains("MachineIdentifier.ForThisPc()", Gui("Services", "ExerciseSource.cs"));
    }

    // -------------------------------------------------------------- the console window

    [Fact]
    public void The_console_window_binds_its_feed_flushes_on_a_background_timer_and_follows_the_newest_line()
    {
        string xaml = Gui("Views", "ConsoleWindow.xaml");
        var known = Members(typeof(ConsoleFeed), typeof(ConsoleLine));
        foreach (var p in BindingPaths(xaml)) Assert.True(known.Contains(p), $"ConsoleWindow.xaml binds '{p}', which ConsoleFeed and ConsoleLine do not have");
        ListsBindTheirRows(xaml, ("Lines", typeof(ConsoleLine)));
        Assert.Contains("IsChecked=\"{Binding Follow, Mode=TwoWay}\"", xaml);
        Assert.Contains("Command=\"{Binding PauseCommand}\"", xaml);
        Assert.Contains("Command=\"{Binding ClearCommand}\"", xaml);
        Assert.Contains("Click=\"Copy_Click\"", xaml);
        Assert.Contains("VirtualizingPanel.IsVirtualizing=\"True\"", xaml);
        Assert.Contains("FontFamily\" Value=\"{StaticResource Font.Data}\"", xaml);   // monospaced

        string code = Gui("Views", "ConsoleWindow.xaml.cs");
        Assert.Contains("new DispatcherTimer(DispatcherPriority.Background)", code);
        Assert.Contains("_feed.Flush()", code);
        Assert.Contains("LineList.ScrollIntoView(_feed.Lines[^1])", code);
        Assert.Contains("if (!_feed.Follow", code);
        Assert.Contains("Clipboard.SetText(text)", code);
        Assert.Contains("window.Owner = owner", code);                  // closes with the app
        Assert.Contains("OpenWindows.Remove(_feed)", code);
    }

    // -------------------------------------------------------------- the sidebar and the window

    [Fact]
    public void The_LEARN_pages_sit_before_CONFIGURE_with_their_own_shortcuts_and_the_old_ones_still_reach_their_tabs()
    {
        string main = Gui("MainWindow.xaml");
        var doc = XDocument.Parse(main);
        var tabs = doc.Descendants(Wpf + "TabItem").ToList();
        var headers = tabs.Select(t => (string?)t.Attribute("Header")).ToList();
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int Const(string name) => int.Parse(Regex.Match(vm, $@"public const int {name} = (\d+);").Groups[1].Value);
        string Shortcut(string key, string modifiers) => Regex.Match(main,
            $@"Key=""{key}"" Modifiers=""{Regex.Escape(modifiers)}"" Command=""\{{Binding SelectTabCommand\}}"" CommandParameter=""(\d+)""").Groups[1].Value;

        Assert.Equal(headers.IndexOf("Detection lab"), Const("LabTabIndex"));
        Assert.Equal(headers.IndexOf("Exercises"), Const("ExercisesTabIndex"));
        Assert.Equal(headers.IndexOf("Network map") + 1, Const("LabTabIndex"));
        Assert.Equal(Const("LabTabIndex") + 1, Const("ExercisesTabIndex"));
        Assert.Equal(Const("ExercisesTabIndex") + 1, headers.IndexOf("Watchlist"));
        Assert.Equal(headers.Count, Const("TabCount"));
        Assert.True(Const("TabLayoutVersion") >= 5, "a tab position saved before the LEARN pages were added must be ignored: 8 was Watchlist");

        var lab = tabs[Const("LabTabIndex")];
        // The group is the rail's (RailLayout), no longer an attribute on the TabItem: the Lab and Exercises sit under LEARN, after the hub.
        Assert.Equal("Learn", RailLayout.Find(Const("LabTabIndex"))!.Group);
        Assert.Equal("Learn", RailLayout.Find(Const("ExercisesTabIndex"))!.Group);
        Assert.Equal(RailLayout.Position(Const("LabTabIndex")) + 1, RailLayout.Position(Const("ExercisesTabIndex")));
        Assert.DoesNotContain(lab.Attributes(), a => a.Name.LocalName == "Nav.Section");
        Assert.Equal("{Binding Lab}", (string?)Assert.Single(lab.Elements()).Attribute("DataContext"));
        Assert.Equal("LabView", lab.Elements().Single().Name.LocalName);
        var ex = tabs[Const("ExercisesTabIndex")];
        Assert.Equal("{Binding Exercises}", (string?)Assert.Single(ex.Elements()).Attribute("DataContext"));
        Assert.Equal("ExercisesView", ex.Elements().Single().Name.LocalName);

        Assert.Equal(Const("LabTabIndex").ToString(), Shortcut("L", "Control+Shift"));
        Assert.Equal(Const("ExercisesTabIndex").ToString(), Shortcut("E", "Control+Shift"));
        Assert.Equal("Ctrl+Shift+L", (string?)lab.Attribute("ToolTip"));
        Assert.Equal("Ctrl+Shift+E", (string?)ex.Attribute("ToolTip"));
        for (int i = 1; i <= 8; i++) Assert.Equal((i - 1).ToString(), Shortcut("D" + i, "Control"));   // Ctrl+1..8 did not move
        Assert.Equal(headers.IndexOf("Watchlist").ToString(), Shortcut("D9", "Control"));
        Assert.Contains("Text=\"Ctrl+Shift+L\"", Gui("Views", "SettingsView.xaml"));
        Assert.Contains("Text=\"Ctrl+Shift+E\"", Gui("Views", "SettingsView.xaml"));
    }

    [Fact]
    public void The_window_builds_the_pages_with_their_real_sources_fills_them_when_opened_and_the_setup_screen_opens_them()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        // The logger is handed in so the Lab's Stop writes its timing line to the app log (#98).
        Assert.Contains("Lab = new LabViewModel(new LabSource(configPath), a => _dispatcher.BeginInvoke(a), log: AppLog.Info);", vm);
        Assert.Contains("Exercises = new ExercisesViewModel(new ExerciseSource(), a => _dispatcher.BeginInvoke(a));", vm);
        Assert.Contains("if (value == LabTabIndex) _ = Lab.EnsureRulesAsync();", vm);
        Assert.Contains("if (value == ExercisesTabIndex) _ = Exercises.EnsureLoadedAsync();", vm);
        Assert.Contains("Lab.Dispose(); Exercises.Dispose();", vm);

        string setup = Gui("Views", "SetupView.xaml");
        Assert.Contains("Command=\"{Binding OpenLabCommand}\"", setup);
        Assert.Contains("Command=\"{Binding OpenExercisesCommand}\"", setup);
    }

    // -------------------------------------------------------------- what the code may and may not do

    [Fact]
    public void The_view_models_never_touch_the_machine_and_run_the_source_off_the_calling_thread()
    {
        foreach (var name in new[] { "LabViewModel.cs", "LabRun.cs", "ExercisesViewModel.cs", "ConsoleFeed.cs" })
        {
            string code = Gui("ViewModels", "Learn", name);
            foreach (var forbidden in new[] { "File.", "Directory.", "Process.Start", "HttpClient", "Registry", "Dispatcher", "System.Windows.Controls", "MessageBox" })
                Assert.False(code.Contains(forbidden, StringComparison.Ordinal), $"{name} contains '{forbidden}'");
        }
        string lab = Gui("ViewModels", "Learn", "LabViewModel.cs");
        Assert.Contains("await Task.Run(() => _source.Load(path))", lab);
        Assert.Contains("await Task.Run(() => _source.LoadRules(sigmaFolder))", lab);
        Assert.Contains("await Task.Run(() => _source.WriteScenario(path, lines))", lab);
        Assert.Contains("await Task.Run(async () =>", lab);              // the replay and the results are built off the UI thread
        Assert.Contains("ReplayConvert.ScenarioLines(_file, scenario, header)", lab);   // the export goes through the conversion code

        string ex = Gui("ViewModels", "Learn", "ExercisesViewModel.cs");
        Assert.Contains("await Task.Run(_source.Load)", ex);
        Assert.Contains("await Task.Run(() => player.RunAsync(ct))", ex);
        Assert.Contains("await Task.Run(() => (ExerciseReportBuilder.Build(session, date, _source.Version), _source.Machine()))", ex);
        Assert.Contains("CertificatePdf.Write(Certificate.From(report, machine))", ex);
    }

    [Fact]
    public void The_sources_read_rules_as_the_agent_does_and_write_only_new_files()
    {
        string lab = Gui("Services", "LabSource.cs");
        Assert.Contains("SigmaLoader.LoadDirectory(sigmaDir, KernelPolicy.WriteRisk)", lab);   // the agent's folder, with the agent's trust check
        Assert.Contains("ReplayConvert.WriteNew(path, lines)", lab);
        Assert.Contains("ReplayLoader.Load(path)", lab);
        foreach (var forbidden in new[] { "HttpClient", "Process.Start", "Registry", "File.Write", "File.Delete" })
            Assert.DoesNotContain(forbidden, lab);
    }

    [Fact]
    public void No_new_text_uses_an_em_or_en_dash()
    {
        foreach (var parts in new[]
        {
            new[] { "Views", "LabView.xaml" }, new[] { "Views", "LabView.xaml.cs" }, new[] { "Views", "ExercisesView.xaml" }, new[] { "Views", "ExercisesView.xaml.cs" },
            new[] { "Views", "ConsoleWindow.xaml" }, new[] { "Views", "ConsoleWindow.xaml.cs" }, new[] { "Services", "LabSource.cs" }, new[] { "Services", "ExerciseSource.cs" },
            new[] { "ViewModels", "Learn", "LabViewModel.cs" }, new[] { "ViewModels", "Learn", "LabRun.cs" }, new[] { "ViewModels", "Learn", "ExercisesViewModel.cs" },
            new[] { "ViewModels", "Learn", "ConsoleFeed.cs" },
        })
        {
            string text = Gui(parts);
            Assert.DoesNotContain(((char)0x2014).ToString(), text);
            Assert.DoesNotContain(((char)0x2013).ToString(), text);
        }
    }
}
