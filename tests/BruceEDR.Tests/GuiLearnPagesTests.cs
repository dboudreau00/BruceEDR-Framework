using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The 3.10 port of the Detection lab, the Exercises page and the live console to the new theme, read as text because the test
/// project does not reference the WPF app. These are the things that can be proved without opening a window: every colour is a
/// palette brush, every resource key resolves, the pages are named for a screen reader, the lists stay virtualized, the buttons
/// keep their words and their handlers, and nothing the page shows is copied from the preview. Behaviour is tested in
/// GuiLabTests, GuiExercisesTests, GuiLearnExercisesTests and GuiConsoleFeedTests; the old bindings in GuiLearnViewTextTests.
/// </summary>
public sealed class GuiLearnPagesTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static readonly string[] Views = { "LabView.xaml", "ExercisesView.xaml", "ConsoleWindow.xaml" };

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static string View(string file) => Gui("Views", file);

    private static XDocument Doc(string file) => XDocument.Parse(View(file));

    // -------------------------------------------------------------------- colour

    [Theory]
    [InlineData("LabView.xaml")]
    [InlineData("ExercisesView.xaml")]
    [InlineData("ConsoleWindow.xaml")]
    public void Every_colour_is_a_palette_brush_and_no_old_palette_value_is_left(string file)
    {
        string text = View(file);
        // A glyph is written as &#xE756; (no hex colour starts with #x); a colour is #RRGGBB or #AARRGGBB.
        var literals = Regex.Matches(text, @"(?<![&\w])#[0-9A-Fa-f]{6,8}\b").Select(m => m.Value).Distinct().ToList();
        Assert.True(literals.Count == 0, file + " writes colours by hand: " + string.Join(", ", literals));
        foreach (var named in new[] { "White", "Black", "Gray", "DarkGray" })
            Assert.DoesNotMatch(@"(Foreground|Background|BorderBrush|Fill|Stroke)=""" + named + "\"", text);
        Assert.DoesNotMatch(@"FontFamily=""[^""]*(Inter|JetBrains|Geist|IBM Plex)", text);
    }

    // -------------------------------------------------------------------- resources

    private static HashSet<string> Keys(params string[] parts)
        => XDocument.Parse(Gui(parts)).Descendants().Select(e => (string?)e.Attribute(X + "Key")).Where(k => k is not null).Select(k => k!).ToHashSet();

    private static readonly Regex StaticRef = new(@"\{StaticResource\s+([A-Za-z0-9_.]+)\s*\}", RegexOptions.Compiled);

    [Theory]
    [InlineData("LabView.xaml")]
    [InlineData("ExercisesView.xaml")]
    [InlineData("ConsoleWindow.xaml")]
    public void Every_StaticResource_resolves_to_the_theme_or_to_a_key_the_view_defines_above_its_use(string file)
    {
        var theme = new HashSet<string>();
        foreach (var dictionary in new[] { "Palette.xaml", "Art.xaml", "Controls.xaml", "Frame.xaml" }) theme.UnionWith(Keys("Themes", dictionary));
        theme.UnionWith(Keys("App.xaml"));

        var doc = Doc(file);
        var resources = doc.Root!.Elements().Where(e => e.Name.LocalName.EndsWith(".Resources", StringComparison.Ordinal)).SingleOrDefault();
        var local = resources?.Elements().Select(e => (string?)e.Attribute(X + "Key")).Where(k => k is not null).Select(k => k!).ToHashSet() ?? new HashSet<string>();
        var problems = new List<string>();

        // Inside the resource dictionary, outside a template, a key must be defined before the entry that uses it.
        var seen = new HashSet<string>();
        foreach (var entry in resources?.Elements() ?? Enumerable.Empty<XElement>())
        {
            string? own = (string?)entry.Attribute(X + "Key");
            Walk(entry, false);
            void Walk(XElement element, bool inTemplate)
            {
                bool template = inTemplate || element.Name.LocalName is "ControlTemplate" or "DataTemplate" or "ItemsPanelTemplate";
                foreach (var attribute in element.Attributes())
                    foreach (Match m in StaticRef.Matches(attribute.Value))
                    {
                        string key = m.Groups[1].Value;
                        if (theme.Contains(key) || key == own) continue;
                        if (!local.Contains(key)) problems.Add($"{file}: {key} is defined nowhere");
                        else if (!template && !seen.Contains(key)) problems.Add($"{file}: {own} uses {key}, which is defined further down");
                    }
                foreach (var child in element.Elements()) Walk(child, template);
            }
            if (own is not null) seen.Add(own);
        }

        // The page itself may use anything in the theme or in the resources.
        string body = doc.Root.Elements().Where(e => !e.Name.LocalName.EndsWith(".Resources", StringComparison.Ordinal))
            .Aggregate("", (acc, e) => acc + e);
        foreach (Match m in StaticRef.Matches(body))
            if (!theme.Contains(m.Groups[1].Value) && !local.Contains(m.Groups[1].Value))
                problems.Add($"{file}: {m.Groups[1].Value} is defined nowhere");

        Assert.True(problems.Count == 0, string.Join("\n", problems.Distinct()));
    }

    [Fact]
    public void A_template_setter_or_trigger_names_an_element_that_is_in_its_template()
    {
        foreach (var file in Views)
            foreach (var template in Doc(file).Descendants(Wpf + "ControlTemplate"))
            {
                var names = template.Descendants().Select(e => (string?)e.Attribute(X + "Name")).Where(n => n is not null).ToHashSet();
                foreach (var target in template.Descendants().Select(e => (string?)e.Attribute("TargetName")).Where(n => n is not null))
                    Assert.True(names.Contains(target), $"{file}: TargetName {target} is not in its template");
            }
    }

    // -------------------------------------------------------------------- headings and names

    [Fact]
    public void Each_page_has_one_level_one_title_and_the_console_window_has_one_too()
    {
        foreach (var file in new[] { "LabView.xaml", "ExercisesView.xaml" })
            Assert.Single(Regex.Matches(View(file), @"Style=""\{StaticResource Page\.(?:Heading|Header)\}"""));
        Assert.Single(Regex.Matches(View("ConsoleWindow.xaml"), @"AutomationProperties\.HeadingLevel=""Level1"""));

        // The panels under the title are level 2: Section.Panel's title is, and the hero and incident titles say so.
        Assert.Contains("AutomationProperties.HeadingLevel=\"Level2\"", View("ExercisesView.xaml"));
        Assert.DoesNotContain("HeadingLevel=\"Level1\"", View("LabView.xaml"));
        Assert.DoesNotContain("HeadingLevel=\"Level1\"", View("ExercisesView.xaml"));
    }

    [Theory]
    [InlineData("LabView.xaml")]
    [InlineData("ExercisesView.xaml")]
    [InlineData("ConsoleWindow.xaml")]
    public void Names_given_to_a_screen_reader_are_unique_on_the_page_and_every_control_without_words_has_one(string file)
    {
        var doc = Doc(file);
        var names = doc.Descendants().Select(e => (string?)e.Attribute("AutomationProperties.Name"))
            .Where(n => !string.IsNullOrEmpty(n) && !n!.StartsWith('{')).Select(n => n!).ToList();
        // A picture that only decorates says nothing: an empty name, never a made-up one.
        foreach (var image in doc.Descendants(Wpf + "Image"))
            Assert.Equal("", (string?)image.Attribute("AutomationProperties.Name"));
        var dup = names.GroupBy(n => n).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        Assert.True(dup.Count == 0, file + " names two controls alike: " + string.Join("; ", dup));

        // (what a control template draws itself is not a control of the page)
        foreach (var e in doc.Descendants().Where(e => (e.Name == Wpf + "ComboBox" || e.Name == Wpf + "TextBox" || e.Name == Wpf + "ToggleButton")
                                                      && !e.Ancestors(Wpf + "ControlTemplate").Any()))
            Assert.True(e.Attribute("AutomationProperties.Name") is not null, $"{file}: a {e.Name.LocalName} has no name");
        foreach (var b in doc.Descendants(Wpf + "Button").Where(b => !b.Ancestors(Wpf + "ControlTemplate").Any()))
        {
            bool named = b.Attribute("AutomationProperties.Name") is not null;
            Assert.True(named, $"{file}: a button has no name ({(string?)b.Attribute("Command") ?? (string?)b.Attribute("Click")})");
            // The name contains the visible words (so "click Stop" reaches it), whatever else it says.
            var words = b.Descendants(Wpf + "TextBlock").Select(t => (string?)t.Attribute("Text")).FirstOrDefault(t => t is { Length: > 1 } && !t.StartsWith('{') && t[0] < '');
            string name = (string?)b.Attribute("AutomationProperties.Name") ?? "";
            if (words is not null && !name.StartsWith('{'))
                Assert.True(name.Contains(words.TrimEnd('.'), StringComparison.OrdinalIgnoreCase),
                    $"{file}: the button '{words}' is named '{name}'");
        }
    }

    // -------------------------------------------------------------------- the structure the three share

    [Fact]
    public void The_three_pages_share_one_set_of_button_words_and_the_same_header()
    {
        string lab = View("LabView.xaml"), ex = View("ExercisesView.xaml"), console = View("ConsoleWindow.xaml");
        foreach (var page in new[] { lab, ex })
        {
            Assert.Contains("AutomationProperties.Name=\"Open the live console\"", page);
            Assert.Contains("Text=\"Open the live console\" Style=\"{StaticResource HeaderLabel}\"", page);
            Assert.Contains("Click=\"OpenConsole_Click\"", page);
        }
        // Start, Stop and Pause
        Assert.Contains("Text=\"Start replay\"", lab);
        Assert.Contains("AutomationProperties.Name=\"Stop the replay\"", lab);
        Assert.Contains("<TextBlock Text=\"Stop\"/>", lab);
        Assert.Contains("Text=\"{Binding StartLabel}\"", ex);
        Assert.Contains("Text=\"{Binding PauseLabel}\"", ex);
        Assert.Contains("Text=\"{Binding PauseLabel}\"", console);
        // Save the report and Save the certificate
        Assert.Contains("Text=\"Save the report\"", ex);
        Assert.Contains("Text=\"Save the certificate\"", ex);
        Assert.Contains("Click=\"SaveReport_Click\"", ex);
        // The Lab's save keeps its own words: it writes a regression scenario, not a report.
        Assert.Contains("Text=\"Save as a regression scenario...\"", lab);

        // The same frame: a page header, cards in Section.Panel, the shared tag and notice styles.
        foreach (var page in new[] { lab, ex })
        {
            Assert.Contains("Style=\"{StaticResource Page.Scroll}\"", page);
            Assert.Contains("Style=\"{StaticResource Page.Content}\"", page);
            Assert.Contains("Style=\"{StaticResource Section.Panel}\"", page);
            Assert.Contains("BasedOn=\"{StaticResource Notice.Neutral}\"", page);
            Assert.Contains("BasedOn=\"{StaticResource Tag.Neutral}\"", page);
        }
    }

    [Fact]
    public void A_page_reads_its_own_width_to_stack_what_sits_side_by_side_and_to_turn_header_buttons_into_icons()
    {
        string lab = View("LabView.xaml"), ex = View("ExercisesView.xaml");
        foreach (var page in new[] { lab, ex })
        {
            Assert.Contains("<StackPanel x:Name=\"Page\" Style=\"{StaticResource Page.Content}\">", page);
            Assert.Contains("ElementName=Page, Converter={StaticResource LessThan}", page);
            // every header button keeps a name when its words are hidden, and says what it does in a tooltip
            var header = XDocument.Parse(page).Descendants(Wpf + "HeaderedContentControl").First(h => ((string?)h.Attribute("Style")) == "{StaticResource Page.Header}");
            foreach (var button in header.Descendants(Wpf + "Button"))
            {
                Assert.NotNull(button.Attribute("AutomationProperties.Name"));
                Assert.NotNull(button.Attribute("ToolTip"));
            }
        }
        // Lab: the Replay card drops under the Choose cards. Exercises: the two choice cards, Start and the four steps stack.
        Assert.Contains("<Setter Property=\"Grid.ColumnSpan\" Value=\"3\"/>", lab);
        Assert.Contains("<Setter Property=\"Grid.Row\" Value=\"1\"/>", lab);
        foreach (var key in new[] { "ModeCardSecond", "StartButton", "StepGrid", "TileGrid" })
            Assert.Contains($"x:Key=\"{key}\"", ex);
        Assert.Contains("<Setter Property=\"Columns\" Value=\"1\"/>", ex);
        // The art behind the hero words fades on a narrow page, as the artwork notes say.
        Assert.Contains("<Setter Property=\"Opacity\" Value=\"0.55\"/>", ex);
        Assert.Contains("<Setter Property=\"Opacity\" Value=\"0.15\"/>", ex);
        Assert.Contains("Source=\"{StaticResource Art.Exercises}\"", ex);
    }

    [Fact]
    public void The_result_lists_stay_virtualized_and_bounded_and_the_console_stream_too()
    {
        var lab = Doc("LabView.xaml");
        var style = lab.Descendants(Wpf + "Style").Single(s => (string?)s.Attribute(X + "Key") == "ResultList");
        string? Set(string property) => (string?)style.Elements(Wpf + "Setter").SingleOrDefault(s => (string?)s.Attribute("Property") == property)?.Attribute("Value");
        Assert.Equal("True", Set("VirtualizingPanel.IsVirtualizing"));
        Assert.Equal("Recycling", Set("VirtualizingPanel.VirtualizationMode"));
        Assert.Equal("True", Set("ScrollViewer.CanContentScroll"));
        Assert.Equal("300", Set("MaxHeight"));
        foreach (var list in lab.Descendants(Wpf + "ListBox"))
            Assert.Equal("{StaticResource ResultList}", (string?)list.Attribute("Style"));

        string console = View("ConsoleWindow.xaml");
        Assert.Contains("VirtualizingPanel.VirtualizationMode=\"Recycling\"", console);
        Assert.Contains("ScrollViewer.CanContentScroll=\"True\"", console);
        Assert.Contains("ScrollViewer.HorizontalScrollBarVisibility=\"Auto\"", console);
    }

    [Fact]
    public void A_table_or_list_that_cannot_move_hands_the_mouse_wheel_to_the_page()
    {
        // A scroll viewer takes the wheel whether it can use it or not, so every table well (which scrolls only sideways) and every
        // standalone list forwards the wheel to its parent when it has nowhere to go; otherwise a pointer over a table stops the page.
        string xaml = View("LabView.xaml");
        Assert.Contains("<EventSetter Event=\"PreviewMouseWheel\" Handler=\"Wheel_Preview\"/>", xaml);
        Assert.Equal(4, Regex.Matches(xaml, @"<ScrollViewer Style=""\{StaticResource WellScroll\}"">").Count);
        Assert.Equal(2, Regex.Matches(xaml, @"PreviewMouseWheel=""Wheel_Preview""").Count);
        Assert.DoesNotContain("<ScrollViewer HorizontalScrollBarVisibility", xaml);
        string code = Gui("Views", "LabView.xaml.cs");
        Assert.Contains("private void Wheel_Preview(object sender, MouseWheelEventArgs e)", code);
        Assert.Contains("RoutedEvent = UIElement.MouseWheelEvent", code);
        Assert.Contains("e.Handled = true;", code);
    }

    // -------------------------------------------------------------------- the Lab

    [Fact]
    public void The_Lab_keeps_its_dialogs_its_commands_its_diagnostics_and_its_export()
    {
        string lab = View("LabView.xaml");
        foreach (var kept in new[]
        {
            "Click=\"PickFile_Click\"", "Click=\"PickSigma_Click\"", "Click=\"Export_Click\" IsEnabled=\"{Binding CanExport}\"", "Click=\"OpenGuide_Click\"",
            "Command=\"{Binding RunCommand}\"", "Command=\"{Binding StopCommand}\"", "Command=\"{Binding ReloadRulesCommand}\"",
            "Command=\"{Binding UseConfiguredSigmaCommand}\"", "ItemsSource=\"{Binding SigmaRules}\"", "ItemsSource=\"{Binding SigmaProblems}\"",
            "ItemsSource=\"{Binding FileWarnings}\"", "ItemsSource=\"{Binding Expectations}\"", "ItemsSource=\"{Binding QuietSigma}\"",
            "Text=\"{Binding SigmaFolderLine}\"", "Text=\"{Binding ExportLine}\"", "Text=\"{Binding RunLine}\"", "Text=\"{Binding ResultHeadline}\"",
        })
            Assert.Contains(kept, lab);
        // The replay can be cancelled while it runs: Stop is not hidden by anything but the command's own state.
        Assert.DoesNotContain("Visibility=\"{Binding IsRunning", lab);
        // The result cards appear only when there is a result.
        Assert.True(Regex.Matches(lab, @"Visibility=""\{Binding HasResult, Converter=\{StaticResource BoolToVis\}\}""").Count >= 6);
        // The expectations, the processes that did something and scored nothing, and the Sigma rules that never fired are all still said.
        foreach (var said in new[] { "What was missed", "Make it a regression test", "Rules that fired, on which process", "Steps that scored", "Verdicts" })
            Assert.Contains(said, lab, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------- Exercises

    [Fact]
    public void Exercises_offers_the_real_modules_with_their_real_counts_and_the_rule_for_the_certificate()
    {
        string ex = View("ExercisesView.xaml");
        Assert.Contains("ItemsSource=\"{Binding ModuleChoices}\"", ex);
        Assert.Contains("SelectedItem=\"{Binding SelectedModuleChoice, Mode=TwoWay}\"", ex);
        Assert.Contains("Text=\"{Binding Label}\"", ex);
        Assert.Contains("Text=\"{Binding CardText}\"", ex);
        Assert.Contains("Visibility=\"{Binding Available, Converter={StaticResource NotToVis}}\"", ex);
        Assert.Contains("IsChecked=\"{Binding FullSession, Mode=TwoWay}\"", ex);
        Assert.Contains("IsChecked=\"{Binding SingleSession, Mode=TwoWay}\"", ex);
        Assert.Contains("Text=\"{Binding ChoiceDetail}\"", ex);
        Assert.Contains("Text=\"{Binding ChoiceNote}\"", ex);
        Assert.Contains("Text=\"{Binding ProgressLine}\"", ex);
        Assert.Contains("Text=\"{Binding SaveLine}\"", ex);
        Assert.Contains("Text=\"{Binding CertificateLine}\"", ex);
        Assert.Contains("Text=\"{Binding MachineLine}\"", ex);
        Assert.Contains("Visibility=\"{Binding CanSaveCertificate, Converter={StaticResource BoolToVis}}\"", ex);

        // Which modules exist and how many incidents each holds come from the view model, never from the page.
        foreach (var module in new[] { "Beginner", "Intermediate", "Advanced", "Mastery", "Starter set" })
            Assert.DoesNotContain(module, ex);
        Assert.DoesNotMatch(@"\b\d+ incidents?\b", ex);

        // Practice (one incident) earns no module certificate, and the page says it where the choice is made.
        Assert.Contains("never earns a module certificate", ex);
        // The certificate button is the view model's own command state, not a rule of the page.
        Assert.Contains("Click=\"SaveCertificate_Click\" IsEnabled=\"{Binding CanSaveCertificate}\"", ex);
    }

    [Fact]
    public void The_Exercises_title_follows_the_stage_and_the_stage_is_read_from_the_view_model()
    {
        string ex = View("ExercisesView.xaml");
        Assert.DoesNotContain("Header=\"Exercises\"", ex);
        Assert.Contains("<MultiBinding Converter=\"{StaticResource Headline}\" ConverterParameter=\"title\">", ex);
        Assert.Contains("<MultiBinding Converter=\"{StaticResource Headline}\" ConverterParameter=\"sentence\">", ex);
        Assert.Contains("<Binding Path=\"Stage\"/>", ex);
        Assert.Contains("<Binding Path=\"SingleSession\"/>", ex);
        string code = Gui("Views", "ExercisesView.xaml.cs");
        foreach (var title in new[] { "\"Exercises\"", "\"Exercise in progress\"", "\"Practice session\"", "\"Exercise report\"" })
            Assert.Contains(title, code);
        Assert.Contains("class ExerciseHeadlineConverter : IMultiValueConverter", code);
        Assert.DoesNotContain("Dispatcher", code);
    }

    [Fact]
    public void Property_element_bindings_name_members_too()
    {
        // {Binding Path} written as an element (a MultiBinding in a header, an automation name) is read by neither the regex of the
        // older test nor the compiler.
        var known = new HashSet<string>(new[] { typeof(ExercisesViewModel), typeof(ModuleChoice), typeof(ExerciseChoice), typeof(LabOption<int>) }
            .SelectMany(t => t.GetProperties(BindingFlags.Public | BindingFlags.Instance)).Select(p => p.Name));
        foreach (Match m in Regex.Matches(View("ExercisesView.xaml"), @"<Binding\s+Path=""([^""]+)"""))
            Assert.True(known.Contains(m.Groups[1].Value.Split('.')[0]), $"ExercisesView.xaml binds '{m.Groups[1].Value}', which nothing has");
        var feed = typeof(ConsoleFeed).GetProperties().Select(p => p.Name).Concat(typeof(ConsoleLine).GetProperties().Select(p => p.Name)).ToHashSet();
        foreach (Match m in Regex.Matches(View("ConsoleWindow.xaml"), @"<Binding\s+Path=""([^""]+)"""))
            Assert.True(feed.Contains(m.Groups[1].Value.Split('.')[0]), $"ConsoleWindow.xaml binds '{m.Groups[1].Value}', which nothing has");
    }

    [Fact]
    public void Every_command_the_pages_bind_exists_on_its_view_model_and_is_a_command()
    {
        void Check(string file, params Type[] owners)
        {
            var commands = Regex.Matches(View(file), @"Command=""\{Binding (\w+)\}""").Select(m => m.Groups[1].Value).Distinct().ToList();
            Assert.NotEmpty(commands);
            foreach (var name in commands)
            {
                var property = owners.Select(t => t.GetProperty(name)).FirstOrDefault(p => p is not null);
                Assert.True(property is not null, $"{file} binds {name}, which none of {string.Join(", ", owners.Select(t => t.Name))} has");
                Assert.True(typeof(System.Windows.Input.ICommand).IsAssignableFrom(property!.PropertyType), $"{file}: {name} is not an ICommand");
            }
        }
        Check("LabView.xaml", typeof(LabViewModel));
        Check("ExercisesView.xaml", typeof(ExercisesViewModel), typeof(ExerciseIncidentRow));
        Check("ConsoleWindow.xaml", typeof(ConsoleFeed));
    }

    [Fact]
    public void Nothing_the_pages_show_is_copied_from_the_preview()
    {
        foreach (var file in Views)
        {
            string text = View(file);
            foreach (var sample in new[] { "LAB-07", "Simulation only", "office-session.evtx", "file-activity.jsonl", "browser-session.xml", "sync-helper.exe", "Demo certificate",
                                           "Illustrative", "Demo exercise", "Simplified demo scoring", "818 signals" })
                Assert.DoesNotContain(sample, text);
        }
    }

    // -------------------------------------------------------------------- the console window

    [Fact]
    public void The_console_stays_its_own_window_with_pause_follow_and_copy_and_says_what_it_is_doing_in_words()
    {
        string xaml = View("ConsoleWindow.xaml");
        Assert.Contains("<Window x:Class=\"BruceEDR.Gui.Views.ConsoleWindow\"", xaml);
        Assert.Contains("Click=\"Copy_Click\"", xaml);
        Assert.Contains("Command=\"{Binding PauseCommand}\"", xaml);
        Assert.Contains("Command=\"{Binding ClearCommand}\"", xaml);
        Assert.Contains("IsChecked=\"{Binding Follow, Mode=TwoWay}\"", xaml);
        Assert.Contains("Background=\"{StaticResource Brush.Ink}\"", xaml);
        // Following, Paused and Not following are words, not only a colour.
        foreach (var word in new[] { "Following", "Paused", "Not following" })
            Assert.Contains($"Value=\"{word}\"", xaml, StringComparison.Ordinal);
        // The legend names each column's colour in words.
        foreach (var column in new[] { "time", "process[pid]", "what happened", "rules that scored", "score change = score", "verdict (WARN from 40, QUARANTINE from 70)", "you" })
            Assert.Contains($"Text=\"{column}\"", xaml);
        // The code behind is untouched: the window flushes on a timer and follows the newest line.
        string code = Gui("Views", "ConsoleWindow.xaml.cs");
        Assert.Contains("new DispatcherTimer(DispatcherPriority.Background)", code);
        Assert.Contains("OpenWindows.Remove(_feed)", code);
    }
}
