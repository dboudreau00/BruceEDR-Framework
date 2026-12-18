using System.Reflection;
using System.Text.RegularExpressions;
using System.Windows.Input;
using System.Xml.Linq;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Learn page (Views/LearnView.xaml): four levels in one control, each drawn from a view model that has no WPF types. The GUI is not
/// referenced from the test project (see GuiResourceTests), so the XAML is read as text and every binding is walked through the view
/// models by reflection, the way WPF will resolve it when the page opens: a binding to a member that is not there only shows when the
/// tab is first drawn. What the view models do is tested in GuiLearnTests; nothing here starts the app.
/// </summary>
public sealed class GuiLearnPageTests
{
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static XDocument View() => XDocument.Parse(Gui("Views", "LearnView.xaml"), LoadOptions.SetLineInfo);

    private static XElement Resources(XDocument view) => view.Root!.Element(Wpf + "UserControl.Resources")!;

    private static string? Key(XElement e) => (string?)e.Attribute(X + "Key");

    // ------------------------------------------------------------------ one page, one title, four levels

    [Fact]
    public void The_page_is_one_scrolling_frame_with_one_level_one_title_and_no_other_level_one_heading()
    {
        var view = View();
        Assert.Equal("{StaticResource View.Root}", (string?)view.Root!.Attribute("Style"));
        Assert.Equal("Learn", (string?)view.Root.Attribute("AutomationProperties.Name"));
        var scroller = Assert.Single(view.Descendants(Wpf + "ScrollViewer"), v => (string?)v.Attribute("Style") == "{StaticResource Page.Scroll}");
        Assert.Equal("{StaticResource Page.Content}", (string?)scroller.Element(Wpf + "StackPanel")!.Attribute("Style"));
        // The only other scroller is the host inside the code box's template: the page's own scrolling is the one frame.
        Assert.All(view.Descendants(Wpf + "ScrollViewer").Where(v => v != scroller), v => Assert.Equal("PART_ContentHost", (string?)v.Attribute(X + "Name")));
        // A picture is decoration: it is unnamed, so a screen reader passes it by.
        Assert.Equal("", (string?)view.Descendants(Wpf + "Style").Single(st => (string?)st.Attribute(X + "Key") == "Learn.HeroArt").Elements(Wpf + "Setter")
            .Single(st => (string?)st.Attribute("Property") == "AutomationProperties.Name").Attribute("Value"));

        var header = Assert.Single(view.Descendants(Wpf + "HeaderedContentControl"), h => (string?)h.Attribute("Style") == "{StaticResource Page.Header}");
        Assert.Equal("{Binding PageTitle}", (string?)header.Attribute("Header"));
        Assert.DoesNotContain(view.Descendants(Wpf + "Label"), l => ((string?)l.Attribute("Style") ?? "").Contains("Page.Heading"));

        // The panel titles inside the page are level 2 (Section.Title) and the questions and hints level 3: nothing else is level 1.
        foreach (var e in view.Descendants().Where(e => e.Attribute("AutomationProperties.HeadingLevel") is not null))
            Assert.Contains((string)e.Attribute("AutomationProperties.HeadingLevel")!, new[] { "Level2", "Level3" });
        Assert.Equal("{StaticResource Learn.Eyebrow}", (string?)view.Descendants(Wpf + "TextBlock").First(t => (string?)t.Attribute("Text") == "{Binding Heading}" && t.Attribute("AutomationProperties.HeadingLevel") is not null).Attribute("Style"));

        // The sentence under the title is the page's own, except on the four-module page (LearnLevels).
        Assert.Equal("Four modules from your first alert to writing detections.", LearnLevels.HomeSentence);
        Assert.Equal(LearnLevels.HomeSentence, LearnLevels.Sentence(LearnPage.Home, "anything"));
        Assert.Equal("Read it.", LearnLevels.Sentence(LearnPage.Lesson, "Read it."));
        Assert.Equal("Write it.", LearnLevels.Sentence(LearnPage.Challenge, "Write it."));
        Assert.Equal("", LearnLevels.Sentence(LearnPage.Module, null));
    }

    [Fact]
    public void Every_state_of_the_view_model_has_a_template_and_a_trigger_that_picks_it()
    {
        var view = View();
        var resources = Resources(view);
        var pages = Enum.GetValues<LearnPage>().Select(p => p.ToString()).ToList();
        Assert.Equal(new[] { "Home", "Module", "Lesson", "Challenge" }, pages);   // a new level needs a template: this list is the reminder

        var templateKeys = resources.Elements(Wpf + "DataTemplate").Select(Key).Where(k => k is not null && k.StartsWith("Learn.Page.", StringComparison.Ordinal)).ToList();
        Assert.Equal(pages.Select(p => "Learn.Page." + p).OrderBy(k => k), templateKeys.OrderBy(k => k));

        var picker = resources.Elements(Wpf + "Style").Single(s => Key(s) == "Learn.Pages");
        Assert.Equal("ContentControl", (string?)picker.Attribute("TargetType"));
        foreach (var page in pages)
        {
            var trigger = Assert.Single(picker.Descendants(Wpf + "DataTrigger"), t => (string?)t.Attribute("Value") == page);
            Assert.Equal("{Binding Page}", (string?)trigger.Attribute("Binding"));
            Assert.Equal("{StaticResource Learn.Page." + page + "}", (string?)trigger.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "ContentTemplate").Attribute("Value"));
        }

        // The control that shows them holds the view model itself, so each template reads Home, Module, Lesson or Challenge from it.
        var pageHost = Assert.Single(view.Descendants(Wpf + "ContentControl"));
        Assert.Equal("{StaticResource Learn.Pages}", (string?)pageHost.Attribute("Style"));
        Assert.Equal("{Binding}", (string?)pageHost.Attribute("Content"));

        // Module, Lesson and Challenge read their own page object, which is null until opened: only the template for that level binds it.
        foreach (var (page, path) in new[] { ("Module", "Module"), ("Lesson", "Lesson"), ("Challenge", "Challenge") })
        {
            var template = resources.Elements(Wpf + "DataTemplate").Single(t => Key(t) == "Learn.Page." + page);
            Assert.Equal("{Binding " + path + "}", (string?)template.Elements().First().Attribute("DataContext"));
        }
    }

    // ------------------------------------------------------------------ every binding is a member of the view model it reads

    private sealed record Bound(string Attribute, string Path, string Mode, Type Context, Type? Final, string Where, string Element);

    private sealed class Walker
    {
        private readonly XElement _resources;
        private readonly Dictionary<string, XElement> _styles;
        private readonly Dictionary<string, XElement> _templates;
        public List<Bound> Bindings { get; } = new();
        public List<string> Problems { get; } = new();

        public Walker(XDocument view)
        {
            _resources = Resources(view);
            _styles = _resources.Elements(Wpf + "Style").ToDictionary(s => Key(s)!);
            _templates = _resources.Elements(Wpf + "DataTemplate").ToDictionary(t => Key(t)!);
        }

        public void Run(XDocument view, Type root)
        {
            foreach (var child in view.Root!.Elements().Where(e => !e.Name.LocalName.StartsWith("UserControl.", StringComparison.Ordinal)))
                Visit(child, root);
        }

        private static string? StaticKey(string? value)
        {
            var m = Regex.Match(value ?? "", @"^\{StaticResource\s+([\w.]+)\}$");
            return m.Success ? m.Groups[1].Value : null;
        }

        private static IEnumerable<string> Markups(string value, string name)
        {
            int i = 0;
            while ((i = value.IndexOf("{" + name, i, StringComparison.Ordinal)) >= 0)
            {
                int j = i + 1 + name.Length;
                if (j < value.Length && (char.IsLetterOrDigit(value[j]) || value[j] == '.')) { i = j; continue; }
                int depth = 1, k = i + 1;
                for (; k < value.Length && depth > 0; k++)
                {
                    if (value[k] == '{') depth++;
                    else if (value[k] == '}') depth--;
                }
                yield return value[j..(k - 1)].Trim();
                i = k;
            }
        }

        private static IEnumerable<string> TopLevelParts(string body)
        {
            int depth = 0, start = 0;
            for (int i = 0; i < body.Length; i++)
            {
                if (body[i] == '{') depth++;
                else if (body[i] == '}') depth--;
                else if (body[i] == ',' && depth == 0) { yield return body[start..i]; start = i + 1; }
            }
            yield return body[start..];
        }

        /// <summary>The path and mode of a binding written as markup, or null when it reads something other than the data context.</summary>
        private static (string Path, string Mode)? ParseBinding(string body)
        {
            string path = "", mode = "";
            bool first = true;
            foreach (var raw in TopLevelParts(body))
            {
                string part = raw.Trim();
                if (part.Length == 0) { first = false; continue; }
                int eq = part.IndexOf('=');
                if (eq < 0 && first) path = part;
                else if (eq > 0)
                {
                    string name = part[..eq].Trim(), value = part[(eq + 1)..].Trim();
                    if (name is "ElementName" or "RelativeSource") return null;
                    if (name == "Path") path = value;
                    else if (name == "Mode") mode = value;
                }
                first = false;
            }
            return (path, mode);
        }

        private Type? Resolve(string path, Type context, string where)
        {
            Type? type = context;
            foreach (var segment in path.Split('.', StringSplitOptions.RemoveEmptyEntries))
            {
                if (type is null) return null;
                var m = Regex.Match(segment, @"^(?<name>\w+)(?<index>\[\d+\])?$");
                if (!m.Success) { Problems.Add($"{where}: cannot read the path '{path}'"); return null; }
                var property = type.GetProperty(m.Groups["name"].Value, BindingFlags.Public | BindingFlags.Instance);
                if (property is null) { Problems.Add($"{where}: {type.Name} has no member '{m.Groups["name"].Value}' (path '{path}')"); return null; }
                type = property.PropertyType;
                if (m.Groups["index"].Success) type = ElementOf(type) ?? type.GetProperty("Item")?.PropertyType;
            }
            return type;
        }

        private static Type? ElementOf(Type? collection)
        {
            if (collection is null || collection == typeof(string)) return null;
            var enumerable = new[] { collection }.Concat(collection.GetInterfaces())
                .FirstOrDefault(i => i.IsGenericType && i.GetGenericTypeDefinition() == typeof(IEnumerable<>));
            return enumerable?.GetGenericArguments()[0];
        }

        private void Record(XElement element, XAttribute attribute, Type context, string where)
        {
            foreach (var body in Markups(attribute.Value, "Binding"))
            {
                if (ParseBinding(body) is not { } b) continue;
                var final = Resolve(b.Path, context, where + "/" + attribute.Name.LocalName);
                Bindings.Add(new Bound(attribute.Name.LocalName, b.Path, b.Mode, context, final, where, element.Name.LocalName));
            }
        }

        private void VisitStyle(string key, Type context, HashSet<string> seen)
        {
            if (!_styles.TryGetValue(key, out var style) || !seen.Add(key)) return;
            if (StaticKey((string?)style.Attribute("BasedOn")) is { } baseKey) VisitStyle(baseKey, context, seen);
            Visit(style, context, key);
        }

        private void VisitTemplate(string key, Type context)
        {
            if (!_templates.TryGetValue(key, out var template)) return;
            foreach (var child in template.Elements()) Visit(child, context, key);
        }

        /// <summary>The templates a style (or the styles it is based on) puts on a content control.</summary>
        private IEnumerable<string> ContentTemplates(string styleKey, HashSet<string>? seen = null)
        {
            seen ??= new HashSet<string>();
            if (!_styles.TryGetValue(styleKey, out var style) || !seen.Add(styleKey)) yield break;
            if (StaticKey((string?)style.Attribute("BasedOn")) is { } baseKey)
                foreach (var k in ContentTemplates(baseKey, seen)) yield return k;
            foreach (var setter in style.Descendants(Wpf + "Setter").Where(s => (string?)s.Attribute("Property") == "ContentTemplate"))
                if (StaticKey((string?)setter.Attribute("Value")) is { } k) yield return k;
        }

        public void Visit(XElement element, Type context, string where = "page")
        {
            // A DataContext on the element is read in the parent's context and becomes this element's own.
            var dataContext = element.Attribute("DataContext");
            if (dataContext is not null)
            {
                foreach (var body in Markups(dataContext.Value, "Binding"))
                    if (ParseBinding(body) is { } b)
                    {
                        var final = Resolve(b.Path, context, where + "/DataContext");
                        Bindings.Add(new Bound("DataContext", b.Path, b.Mode, context, final, where, element.Name.LocalName));
                        if (final is not null) context = final;
                    }
            }

            // <Binding Path="Page"/> inside a MultiBinding reads the data context like the markup form does.
            if (element.Name == Wpf + "Binding" && (string?)element.Attribute("Path") is { } elementPath)
            {
                var final = Resolve(elementPath, context, where + "/Binding");
                Bindings.Add(new Bound("Path", elementPath, "", context, final, where, "Binding"));
            }

            Type? itemContext = null;
            Type contentContext = context;
            foreach (var attribute in element.Attributes().Where(a => a.Name.LocalName != "DataContext" && !a.IsNamespaceDeclaration))
            {
                Record(element, attribute, context, where);
                if (attribute.Name.LocalName == "ItemsSource")
                {
                    foreach (var body in Markups(attribute.Value, "Binding"))
                        if (ParseBinding(body) is { } b) itemContext = ElementOf(Resolve(b.Path, context, where));
                }
                if (attribute.Name.LocalName == "Content")
                {
                    foreach (var body in Markups(attribute.Value, "Binding"))
                        if (ParseBinding(body) is { } b && Resolve(b.Path, context, where) is { } t) contentContext = t;
                }
            }

            // Styles bring their own bindings (triggers, setters, template content) into the element's context.
            string? styleKey = StaticKey((string?)element.Attribute("Style"));
            if (styleKey is not null)
            {
                VisitStyle(styleKey, context, new HashSet<string>());
                foreach (var key in ContentTemplates(styleKey)) VisitTemplate(key, contentContext);
            }

            // Rows are drawn in the context of one item.
            if (itemContext is not null)
            {
                if (StaticKey((string?)element.Attribute("ItemTemplate")) is { } rowTemplate) VisitTemplate(rowTemplate, itemContext);
                if (StaticKey((string?)element.Attribute("ItemContainerStyle")) is { } container) VisitStyle(container, itemContext, new HashSet<string>());
            }

            foreach (var child in element.Elements())
            {
                string name = child.Name.LocalName;
                if (name.EndsWith(".ItemTemplate", StringComparison.Ordinal))
                {
                    foreach (var inner in child.Elements()) foreach (var grand in inner.Elements()) Visit(grand, itemContext ?? context, where);
                }
                else if (name.EndsWith(".Resources", StringComparison.Ordinal)) continue;
                else Visit(child, context, where);
            }
        }
    }

    private static Walker WalkThePage()
    {
        var view = View();
        var walker = new Walker(view);
        walker.Run(view, typeof(LearnViewModel));
        return walker;
    }

    [Fact]
    public void Every_binding_on_the_page_names_a_member_of_the_view_model_or_row_it_reads()
    {
        var walker = WalkThePage();
        Assert.True(walker.Problems.Count == 0, "bindings WPF cannot resolve:\n  " + string.Join("\n  ", walker.Problems.Distinct()));
        Assert.True(walker.Bindings.Count >= 250, $"the walk found only {walker.Bindings.Count} bindings: it is not reaching the templates");
    }

    [Fact]
    public void The_page_binds_everything_the_four_levels_were_given_to_show()
    {
        var bound = WalkThePage().Bindings.Select(b => b.Path.Split('.').Last()).ToHashSet();
        string[] needed =
        {
            // the page
            "Page", "PageTitle", "PageSummary", "BackLabel", "BackCommand", "HomeCommand", "NoticeLine", "NoticeLevel", "IsHome", "IsLesson", "IsChallenge",
            // the four modules
            "LoadLine", "LoadLevel", "ReadyLine", "IsLoaded", "IsLoading", "ReloadCommand", "ProblemGroups", "HasProblems", "Heading", "Lines", "More", "HasMore",
            "OverallLine", "ProgressNote", "NextLine", "NextLabel", "NextCommand", "CanGoNext", "Cards", "ResetProgressCommand", "ResetLine", "ResetLevel",
            "Number", "Name", "Audience", "CountsLine", "ProgressPercent", "ProgressLine", "BestGrade", "BestGradeLine", "CertificateLine", "CertificateEarned",
            "StateText", "StateLevel", "State", "PrimaryLabel", "OpenCommand", "AutomationName", "IsRecommended", "Id",
            // one module
            "Module", "LessonsHeading", "Lessons", "HasLessons", "IncidentsHeading", "Incidents", "HasIncidents", "ChallengesHeading", "Challenges", "HasChallenges",
            "Card", "PlayExerciseCommand", "ExerciseLabel", "ExerciseLine", "CertificateRule", "Title", "Summary", "MinutesLine", "ScoreLine", "ActionLabel",
            "BestLine", "PlayLabel", "PlayCommand", "Techniques",
            // one lesson
            "Lesson", "ModuleName", "Sections", "Paragraphs", "KeyPoints", "Terms", "HasTerms", "Term", "Meaning", "Questions", "PassMarkLine", "SubmitCommand",
            "RetryCommand", "SubmitHint", "IsGraded", "ResultHeadline", "ResultLevel", "SaveLine", "SaveLevel", "PreviousLine", "TryIncidents", "HasTryIncidents",
            "Label", "Command", "NextLessonCommand", "NextLessonLabel", "HasNextLesson", "Choices", "CanChange", "Why", "ResultText", "Text", "Letter", "GroupName",
            "IsSelected", "Mark", "Level",
            // one rule challenge
            "Challenge", "Brief", "TechniqueNames", "StateLine", "HowItIsChecked", "Hints", "HintsLine", "RevealHintCommand", "RevealHintLabel", "CanRevealHint",
            "RuleText", "RuleSizeLine", "RuleTooBig", "ChooseFileCommand", "InsertStarterCommand", "FileLine", "FileLevel", "CheckCommand", "CancelCheckCommand",
            "IsChecking", "CheckLine", "CheckLevel", "HasResult", "StaleLine", "Total", "Verdict", "VerdictLevel", "TotalLine", "Passed", "Parts", "ScoreText", "Message",
            "Problems", "Notes", "HasNotes", "ProcessesLine", "RulesLine", "NextStepLine", "RevealSolutionCommand", "SolutionRevealed", "RevealLine", "SolutionRule",
            "SolutionNote", "ReadEventsCommand", "Events", "HasEvents", "EventsLine", "EventsLevel", "Time", "Kind", "Who", "Fields", "Value",
        };
        var missing = needed.Where(n => !bound.Contains(n)).ToList();
        Assert.True(missing.Count == 0, "the page does not bind: " + string.Join(", ", missing));
    }

    [Fact]
    public void Every_command_the_page_binds_is_a_command_and_a_two_way_binding_has_a_setter()
    {
        var walker = WalkThePage();
        var commands = walker.Bindings.Where(b => b.Attribute == "Command").ToList();
        Assert.True(commands.Count >= 25, "the page binds its buttons to commands");
        foreach (var c in commands)
            Assert.True(c.Final is not null && typeof(ICommand).IsAssignableFrom(c.Final), $"Command={c.Path} in {c.Where} is not an ICommand ({c.Final?.Name})");

        // TextBox.Text, ProgressBar.Value and RadioButton.IsChecked bind two ways unless told otherwise, and a read-only member would throw
        // when the page opens: the ones that show a value say OneWay, the ones that take one name a public setter.
        var defaultsTwoWay = new[] { ("Text", "TextBox"), ("Value", "ProgressBar"), ("IsChecked", "RadioButton") };
        foreach (var b in walker.Bindings.Where(b => defaultsTwoWay.Contains((b.Attribute, b.Element)) || b.Mode == "TwoWay"))
        {
            if (b.Mode == "OneWay" || b.Path.Length == 0) continue;
            var owner = ResolveOwner(b);
            var property = owner.GetProperty(b.Path.Split('.').Last(), BindingFlags.Public | BindingFlags.Instance)!;
            Assert.True(property.SetMethod?.IsPublic == true, $"{b.Element}.{b.Attribute} binds {b.Path} two ways in {b.Where}, and {owner.Name}.{property.Name} has no public setter");
        }
    }

    private static Type ResolveOwner(Bound b)
    {
        Type type = b.Context;
        var segments = b.Path.Split('.');
        foreach (var segment in segments.Take(segments.Length - 1))
        {
            var p = type.GetProperty(Regex.Replace(segment, @"\[\d+\]$", ""), BindingFlags.Public | BindingFlags.Instance)!;
            type = Regex.IsMatch(segment, @"\[\d+\]$") ? p.PropertyType.GetGenericArguments().FirstOrDefault() ?? p.PropertyType : p.PropertyType;
        }
        return type;
    }

    [Fact]
    public void A_trigger_that_compares_an_enum_names_a_value_the_enum_has()
    {
        var view = View();
        var walker = WalkThePage();
        int checkedTriggers = 0;
        foreach (var e in view.Descendants().Where(e => e.Name.LocalName is "DataTrigger" or "Condition"))
        {
            var binding = (string?)e.Attribute("Binding");
            var value = (string?)e.Attribute("Value");
            if (binding is null || value is null) continue;
            var found = walker.Bindings.Where(b => b.Attribute == "Binding" && b.Final is { IsEnum: true } && "{Binding " + b.Path + "}" == binding).ToList();
            foreach (var b in found)
            {
                Assert.True(Enum.GetNames(b.Final!).Contains(value), $"{b.Path} is a {b.Final!.Name}, which has no '{value}'");
                checkedTriggers++;
            }
        }
        Assert.True(checkedTriggers >= 6, "the page picks its level and draws a module card from enums");
    }

    // ------------------------------------------------------------------ resources, colours, shapes

    [Fact]
    public void Every_resource_the_page_uses_exists_and_nothing_outside_a_template_uses_one_defined_below_it()
    {
        var view = View();
        var resources = Resources(view);
        var keys = new Dictionary<string, int>();
        int index = 0;
        foreach (var entry in resources.Elements()) keys[Key(entry)!] = index++;

        var global = new HashSet<string>();
        foreach (var file in new[] { new[] { "Themes", "Palette.xaml" }, new[] { "Themes", "Art.xaml" }, new[] { "Themes", "Controls.xaml" }, new[] { "Themes", "Frame.xaml" }, new[] { "App.xaml" } })
            foreach (var e in XDocument.Parse(Gui(file)).Descendants().Where(e => Key(e) is not null)) global.Add(Key(e)!);

        var missing = new List<string>();
        var forward = new List<string>();
        foreach (var attribute in view.Descendants().SelectMany(e => e.Attributes()))
            foreach (Match m in Regex.Matches(attribute.Value, @"\{(?:Static|Dynamic)Resource\s+([\w.]+)\s*\}"))
            {
                string key = m.Groups[1].Value;
                if (!keys.ContainsKey(key) && !global.Contains(key)) missing.Add(key);
            }
        Assert.True(missing.Count == 0, "undefined resources: " + string.Join(", ", missing.Distinct()));

        // A style or a brush reads its resources when the dictionary loads: the keys it names must already be above it. Templates are read later.
        foreach (var entry in resources.Elements().Where(e => e.Name != Wpf + "DataTemplate"))
        {
            foreach (var e in entry.DescendantsAndSelf().Where(e => !e.Ancestors().Any(a => a.Name.LocalName is "ControlTemplate" or "DataTemplate" or "ItemsPanelTemplate")
                                                                     && e.Name.LocalName is not "ControlTemplate"))
                foreach (var attribute in e.Attributes())
                    foreach (Match m in Regex.Matches(attribute.Value, @"\{StaticResource\s+([\w.]+)\s*\}"))
                        if (keys.TryGetValue(m.Groups[1].Value, out int at) && at >= keys[Key(entry)!] && m.Groups[1].Value != Key(entry))
                            forward.Add($"{Key(entry)} -> {m.Groups[1].Value}");
        }
        Assert.True(forward.Count == 0, "defined after use:\n  " + string.Join("\n  ", forward.Distinct()));
        Assert.Equal(keys.Count, resources.Elements().Count());   // every entry has a key, and no key is used twice
    }

    [Fact]
    public void No_colour_is_written_in_the_page_and_every_tag_and_card_takes_a_shared_radius()
    {
        string xaml = Gui("Views", "LearnView.xaml");
        // The glyphs are written as &#xE73E; and the colours would be #RRGGBB: none of the second kind is left.
        var hex = Regex.Matches(xaml, @"(?<!&)#[0-9A-Fa-f]{3,8}\b").Select(m => m.Value).ToList();
        Assert.True(hex.Count == 0, "hex colours in LearnView.xaml (use the Brush.* keys): " + string.Join(", ", hex));
        Assert.DoesNotContain("Colors.", xaml);

        var view = View();
        foreach (var border in view.Descendants(Wpf + "Border"))
        {
            string? radius = (string?)border.Attribute("CornerRadius");
            if (radius is null) continue;
            Assert.StartsWith("{StaticResource Radius.", radius);
        }
        // No tag says AI: the tags in this page carry what the view models say.
        Assert.DoesNotContain(view.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("Text") == "AI");
    }

    [Fact]
    public void The_text_of_the_page_and_its_code_has_no_em_or_en_dash()
    {
        foreach (var parts in new[]
        {
            new[] { "Views", "LearnView.xaml" }, new[] { "Views", "LearnView.xaml.cs" }, new[] { "Views", "LearnConverters.cs" }, new[] { "Views", "LearnDialogs.cs" },
            new[] { "ViewModels", "Learn", "LearnLevels.cs" },
        })
        {
            string text = Gui(parts);
            Assert.DoesNotContain(((char)0x2014).ToString(), text);
            Assert.DoesNotContain(((char)0x2013).ToString(), text);
        }
    }

    // ------------------------------------------------------------------ names for screen readers

    private static bool Glyph(string? text) => text is { Length: 1 } && text[0] >= '' && text[0] <= '';

    [Fact]
    public void Every_control_is_named_for_a_screen_reader_and_the_names_written_in_the_page_are_unique()
    {
        var view = View();
        bool Named(XElement e) => e.Attribute("AutomationProperties.Name") is not null;
        var unnamed = new List<string>();

        foreach (var b in view.Descendants(Wpf + "Button"))
        {
            string? content = (string?)b.Attribute("Content");
            bool words = content is not null ? !Glyph(content) : b.Descendants(Wpf + "TextBlock").Any(t => t.Attribute("Text") is { } a && !Glyph(a.Value));
            if (!Named(b) && !words) unnamed.Add($"Button {content ?? (string?)b.Attribute("Command")}");
        }
        foreach (var e in view.Descendants().Where(e => e.Name.LocalName is "TextBox" or "ComboBox" or "ListBox" or "ProgressBar" or "RadioButton" or "ToggleButton"))
            if (!Named(e)) unnamed.Add($"{e.Name.LocalName} {(string?)e.Attribute("Text") ?? (string?)e.Attribute("ItemsSource")}");
        Assert.True(unnamed.Count == 0, "controls a screen reader can only call 'button' or 'edit':\n  " + string.Join("\n  ", unnamed));

        // Rows of one kind carry their own words from the view model (AutomationName), so the name is a binding there and a sentence here.
        var written = view.Descendants().Select(e => (string?)e.Attribute("AutomationProperties.Name")).Where(n => n is not null && !n.StartsWith("{", StringComparison.Ordinal)).Select(n => n!).ToList();
        Assert.True(written.Count >= 20, "the page names its lists, its boxes and its meters");
        Assert.Equal(written.Count, written.Distinct(StringComparer.OrdinalIgnoreCase).Count());

        foreach (var (control, binding) in new[]
        {
            ("Button", "{Binding AutomationName}"), ("RadioButton", "{Binding AutomationName}"),
        })
            Assert.Contains(view.Descendants(Wpf + control), c => (string?)c.Attribute("AutomationProperties.Name") == binding);
        // The buttons of the module cards, lesson rows, incident rows, challenge rows and the "Try incident" buttons all use the name the view model wrote.
        Assert.True(view.Descendants(Wpf + "Button").Count(b => (string?)b.Attribute("AutomationProperties.Name") == "{Binding AutomationName}") >= 5);
        Assert.Equal("{Binding BackLabel}", (string?)view.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute(X + "Name") == "BackButton").Attribute("AutomationProperties.Name"));
    }

    [Fact]
    public void The_choices_are_radio_buttons_bound_the_way_the_view_model_asks_and_lock_after_grading()
    {
        var view = View();
        var resources = Resources(view);
        var template = resources.Elements(Wpf + "DataTemplate").Single(t => Key(t) == "Learn.Choice");
        var radio = Assert.Single(template.Elements());
        Assert.Equal("RadioButton", radio.Name.LocalName);
        Assert.Equal("{Binding GroupName}", (string?)radio.Attribute("GroupName"));
        Assert.Equal("{Binding IsSelected, Mode=TwoWay}", (string?)radio.Attribute("IsChecked"));
        Assert.Equal("{Binding AutomationName}", (string?)radio.Attribute("AutomationProperties.Name"));

        var question = resources.Elements(Wpf + "DataTemplate").Single(t => Key(t) == "Learn.Question");
        var choices = Assert.Single(question.Descendants(Wpf + "ItemsControl"), i => (string?)i.Attribute("ItemsSource") == "{Binding Choices}");
        Assert.Equal("{Binding CanChange}", (string?)choices.Attribute("IsEnabled"));
        Assert.Equal("{StaticResource Learn.Choice}", (string?)choices.Attribute("ItemTemplate"));
        Assert.Contains(question.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("Text") == "{Binding Why}");   // the explanation, for right and wrong answers

        // The row says right or wrong with words (Mark) beside the colour (Level), and the focus ring is the shared one.
        var style = resources.Elements(Wpf + "Style").Single(s => Key(s) == "Learn.ChoiceRadio");
        Assert.Equal("{StaticResource Focus.Ring}", (string?)style.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "FocusVisualStyle").Attribute("Value"));
        Assert.Contains(style.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("Text") == "{Binding Mark}");
        Assert.Contains(style.Descendants(Wpf + "Border"), b => (string?)b.Attribute("Tag") == "{Binding Level}");
    }

    // ------------------------------------------------------------------ the rule challenge page

    [Fact]
    public void The_rule_box_is_a_monospace_multiline_two_way_box_and_the_reference_rule_is_a_read_only_one_way_box()
    {
        var view = View();
        var boxes = view.Descendants(Wpf + "TextBox").ToList();
        Assert.Equal(2, boxes.Count);

        var rule = Assert.Single(boxes, b => ((string?)b.Attribute("Text") ?? "").StartsWith("{Binding RuleText", StringComparison.Ordinal));
        Assert.Equal("{Binding RuleText, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}", (string?)rule.Attribute("Text"));
        Assert.Equal("True", (string?)rule.Attribute("AcceptsReturn"));
        Assert.Equal("True", (string?)rule.Attribute("AcceptsTab"));
        Assert.Equal("{StaticResource Font.Data}", (string?)rule.Attribute("FontFamily"));
        Assert.Equal("{StaticResource Learn.CodeBox}", (string?)rule.Attribute("Style"));
        var codeBox = Resources(view).Elements(Wpf + "Style").Single(s => Key(s) == "Learn.CodeBox");
        Assert.Equal("{StaticResource Input}", (string?)codeBox.Attribute("BasedOn"));   // the shared field look
        Assert.Equal("{StaticResource Font.Data}", (string?)codeBox.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "FontFamily").Attribute("Value"));
        Assert.Contains(codeBox.Descendants(Wpf + "ScrollViewer"), h => (string?)h.Attribute(X + "Name") == "PART_ContentHost");
        Assert.True(double.Parse((string)rule.Attribute("MaxHeight")!, System.Globalization.CultureInfo.InvariantCulture) is > 200 and < 700, "the box scrolls inside the page");
        Assert.True(int.Parse((string)rule.Attribute("MaxLength")!) >= RuleChallengeLimit, "the box takes anything a challenge reads, and stops a paste that would stall the page");
        Assert.Equal("False", (string?)rule.Attribute("SpellCheck.IsEnabled"));

        var solution = Assert.Single(boxes, b => ((string?)b.Attribute("Text") ?? "").StartsWith("{Binding SolutionRule", StringComparison.Ordinal));
        Assert.Equal("{Binding SolutionRule, Mode=OneWay}", (string?)solution.Attribute("Text"));
        Assert.Equal("True", (string?)solution.Attribute("IsReadOnly"));
        Assert.Equal("{StaticResource Font.Data}", (string?)solution.Attribute("FontFamily"));
        Assert.Equal("{StaticResource Learn.CodeBox}", (string?)solution.Attribute("Style"));

        // The two buttons beside the box, the starter rule and the file, are commands of the page.
        foreach (var command in new[] { "ChooseFileCommand", "InsertStarterCommand", "CheckCommand", "CancelCheckCommand", "RevealHintCommand", "RevealSolutionCommand", "ReadEventsCommand" })
            Assert.Contains(view.Descendants(Wpf + "Button"), b => (string?)b.Attribute("Command") == "{Binding " + command + "}");
        // Choosing a file says .json in the name the reader hears.
        Assert.Contains(".json", (string)view.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute("Command") == "{Binding ChooseFileCommand}").Attribute("AutomationProperties.Name")!);
    }

    private const int RuleChallengeLimit = 64 * 1024;

    [Fact]
    public void The_graded_parts_are_a_table_with_named_columns_and_the_events_are_a_bounded_virtualised_list()
    {
        var view = View();
        var resources = Resources(view);

        // Header and rows share their column widths, so the labels sit over the cells.
        string Widths(XElement grid) => string.Join(",", grid.Element(Wpf + "Grid.ColumnDefinitions")!.Elements().Select(c => (string?)c.Attribute("Width")));
        var header = view.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute("Style") == "{StaticResource Table.Header}");
        var row = resources.Elements(Wpf + "DataTemplate").Single(t => Key(t) == "Learn.PartRow");
        Assert.Equal(Widths(header.Element(Wpf + "Grid")!), Widths(row.Descendants(Wpf + "Grid").First()));
        Assert.Equal(new[] { "PART", "POINTS", "WHAT IT MEANS", "RESULT" }, header.Descendants(Wpf + "TextBlock").Select(t => (string?)t.Attribute("Text")).ToArray());
        // Each row ends in a tag with the words Passed or Not yet, drawn by the part's level.
        var tag = row.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute("Style") == "{StaticResource Learn.Tag}");
        Assert.Equal("{Binding Level}", (string?)tag.Attribute("Tag"));
        Assert.Equal("{Binding Mark}", (string?)tag.Element(Wpf + "TextBlock")!.Attribute("Text"));
        Assert.Contains(view.Descendants(Wpf + "ItemsControl"), i => (string?)i.Attribute("ItemsSource") == "{Binding Parts}" && (string?)i.Attribute("AutomationProperties.Name") == "Graded parts");

        var events = Assert.Single(view.Descendants(Wpf + "ListBox"));
        Assert.Equal("{Binding Events}", (string?)events.Attribute("ItemsSource"));
        Assert.Equal("True", (string?)events.Attribute("VirtualizingPanel.IsVirtualizing"));
        Assert.Equal("Recycling", (string?)events.Attribute("VirtualizingPanel.VirtualizationMode"));
        Assert.True(double.Parse((string)events.Attribute("MaxHeight")!, System.Globalization.CultureInfo.InvariantCulture) > 0);
        Assert.Equal("Disabled", (string?)events.Attribute("ScrollViewer.HorizontalScrollBarVisibility"));
        Assert.Equal("{Binding HasEvents, Converter={StaticResource BoolToVis}}", (string?)events.Attribute("Visibility"));
        // The line that says which fields a rule matches on is shown above the list.
        var panel = events.Parent!;
        Assert.True(panel.Elements().ToList().FindIndex(e => (string?)e.Attribute("Header") == "{Binding EventsLine}") < panel.Elements().ToList().IndexOf(events));
    }

    [Fact]
    public void The_reveal_button_is_the_command_that_asks_and_the_answer_stays_hidden_until_it_is_revealed()
    {
        var view = View();
        var reveal = view.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute("Command") == "{Binding RevealSolutionCommand}");
        Assert.Equal("Reveal the solution", (string?)reveal.Attribute("Content"));
        var solution = view.Descendants(Wpf + "StackPanel").Single(p => p.Elements(Wpf + "TextBox").Any(t => ((string?)t.Attribute("Text") ?? "").StartsWith("{Binding SolutionRule", StringComparison.Ordinal)));
        Assert.Equal("{Binding SolutionRevealed, Converter={StaticResource BoolToVis}}", (string?)solution.Attribute("Visibility"));
        // The solution is not bound anywhere else.
        Assert.Single(Regex.Matches(Gui("Views", "LearnView.xaml"), @"\{Binding SolutionRule"));
    }

    // ------------------------------------------------------------------ the page does not work on the UI thread

    [Fact]
    public void The_view_reads_no_file_and_starts_no_work_and_asks_its_questions_through_the_window()
    {
        foreach (var name in new[] { "LearnView.xaml.cs", "LearnConverters.cs", "LearnDialogs.cs" })
        {
            string code = Gui("Views", name);
            foreach (var forbidden in new[] { "File.", "Directory.", "Task.Run", "Process.Start", "HttpClient", "Registry", ".Wait(", ".Result", "GetResult()", "Thread.Sleep", "Dispatcher.Invoke(" })
                Assert.False(code.Contains(forbidden, StringComparison.Ordinal), $"{name} contains '{forbidden}'");
        }
        string xaml = Gui("Views", "LearnView.xaml");
        Assert.DoesNotContain("Click=", xaml);   // every action is a command of the view model, which does its work off the UI thread

        string dialogs = Gui("Views", "LearnDialogs.cs");
        Assert.Contains("new Microsoft.Win32.OpenFileDialog", dialogs);
        Assert.Contains("Filter = \"Rule files (*.json)|*.json\"", dialogs);
        Assert.Contains("dialog.ShowDialog(owner)", dialogs);                         // shown with the owner window
        Assert.Contains("question.ConfirmLabel", dialogs);                              // the buttons say what they do
        Assert.Contains("question.CancelLabel", dialogs);
        Assert.Contains("IsDefault = true, IsCancel = true", dialogs);                  // the safe answer is the default; Escape keeps things as they were
        Assert.Contains("window.Owner = owner", dialogs);

        string main = Gui("MainWindow.xaml.cs");
        Assert.Contains("_vm.Learn.Confirmer = question => Task.FromResult(Views.LearnDialogs.Ask(this, question));", main);
        Assert.Contains("_vm.Learn.RuleFilePicker = () => Views.LearnDialogs.PickRuleFile(this);", main);
        Assert.Contains("<v:LearnView DataContext=\"{Binding Learn}\"/>", Gui("MainWindow.xaml"));
        // Opening a page from a link or the finder shows the Learn tab: the host wires that once, in the view model.
        Assert.Contains("Learn.ShowRequested += () => { IsSetupOpen = false; SelectedTabIndex = LearnTabIndex; };", Gui("ViewModels", "MainViewModel.cs"));
    }

    // ------------------------------------------------------------------ layout that follows the window

    [Fact]
    public void Two_columns_stack_and_the_cards_become_one_column_when_the_page_is_narrow()
    {
        var view = View();
        var resources = Resources(view);
        string code = Gui("Views", "LearnView.xaml.cs");
        Assert.Contains("public const double StackBelow = 820;", code);
        Assert.Contains("IsStacked = narrow;", code);
        Assert.Contains("CardColumns = narrow ? 1 : 2;", code);
        Assert.Contains("PageContent.SizeChanged", code);

        // The least width the window gives the page is 852 DIP (980 DIP, the compact rail, 30 DIP each side): two columns always fit it.
        Assert.True(852 > 820);

        // The cards sit in a UniformGrid whose column count is the page's, and the aside goes under the main column when stacked.
        var panel = view.Descendants(Wpf + "UniformGrid").Single();
        Assert.Equal("{Binding CardColumns, RelativeSource={RelativeSource AncestorType={x:Type v:LearnView}}}", (string?)panel.Attribute("Columns"));
        foreach (var key in new[] { "Learn.Main", "Learn.Aside", "Learn.Side" })
            Assert.Contains(resources.Elements(Wpf + "Style").Single(s => Key(s) == key).Descendants(Wpf + "DataTrigger"),
                t => ((string?)t.Attribute("Binding") ?? "").StartsWith("{Binding IsStacked", StringComparison.Ordinal) && (string?)t.Attribute("Value") == "True");
        Assert.Equal("{StaticResource Inspector.Panel}", (string?)resources.Elements(Wpf + "Style").Single(s => Key(s) == "Learn.Side").Attribute("BasedOn"));
        foreach (var key in new[] { "Learn.Page.Module", "Learn.Page.Lesson", "Learn.Page.Challenge" })
        {
            var template = resources.Elements(Wpf + "DataTemplate").Single(t => Key(t) == key);
            Assert.Contains(template.Descendants(Wpf + "StackPanel"), p => (string?)p.Attribute("Style") == "{StaticResource Learn.Main}");
            Assert.Contains(template.Descendants(Wpf + "StackPanel"), p => (string?)p.Attribute("Style") == "{StaticResource Learn.Aside}");
        }

        // Reading text is held to about 70 characters a line (490 DIP at 14 DIP), and the lesson's paragraphs use that style.
        var para = resources.Elements(Wpf + "Style").Single(s => Key(s) == "Learn.Para");
        Assert.True(double.Parse((string)para.Elements(Wpf + "Setter").Single(s => (string?)s.Attribute("Property") == "MaxWidth").Attribute("Value")!, System.Globalization.CultureInfo.InvariantCulture) <= 520);
        Assert.Contains(view.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("Text") == "{Binding}" && (string?)t.Attribute("Style") == "{StaticResource Learn.Para}");
        Assert.Equal("{StaticResource Learn.Para}", (string?)view.Descendants(Wpf + "TextBlock").Single(t => (string?)t.Attribute("Text") == "{Binding Brief}").Attribute("Style"));
    }

    [Fact]
    public void The_scroll_position_and_the_keyboard_follow_the_level_and_the_wheel_passes_on_from_the_boxes()
    {
        string code = Gui("Views", "LearnView.xaml.cs");
        Assert.Contains("PageScroller.ScrollToTop();", code);
        Assert.Contains("BackButton.Focus();", code);
        Assert.Contains("card?.Focus();", code);                                   // back on the four modules: the module just left
        Assert.Contains("nameof(LearnViewModel.Page)", code);
        Assert.Contains("old.PropertyChanged -= OnLearnChanged;", code);          // no leak when the data context changes
        Assert.Contains("PageScroller.RaiseEvent(new MouseWheelEventArgs", code);

        var view = View();
        foreach (var box in view.Descendants().Where(e => e.Name.LocalName is "TextBox" or "ListBox"))
            Assert.Equal("PassWheelOn", (string?)box.Attribute("PreviewMouseWheel"));
        // The module card's button carries the module's id in its Tag, which is how the focus finds it again.
        // (there are two, a primary and a secondary, and only one is visible: the focus search takes the visible one)
        Assert.All(view.Descendants(Wpf + "Button").Where(b => (string?)b.Attribute("Command") == "{Binding OpenCommand}" && b.Attribute("Tag") is not null),
            b => Assert.Equal("{Binding Id}", (string?)b.Attribute("Tag")));
        Assert.Contains("b.IsVisible && b.Tag is string tag", code);
    }

    // ------------------------------------------------------------------ the words the colour is drawn from

    [Theory]
    [InlineData("A", "safe")]
    [InlineData("B", "safe")]
    [InlineData("C", "watch")]
    [InlineData("D", "watch")]
    [InlineData("F", "threat")]
    [InlineData("", "plain")]
    [InlineData(null, "plain")]
    public void A_grade_letter_is_drawn_green_amber_or_red_and_no_grade_is_plain(string? grade, string level)
        => Assert.Equal(level, LearnLevels.ForGrade(grade));

    [Fact]
    public void An_earned_certificate_is_green_and_one_not_earned_yet_is_not_a_fault()
    {
        Assert.Equal("safe", LearnLevels.ForEarned(true));
        Assert.Equal("plain", LearnLevels.ForEarned(false));
        // The same four words every view model uses, which the triggers of Learn.Tag and Learn.Notice name.
        var view = View();
        foreach (var key in new[] { "Learn.Tag", "Learn.Notice" })
        {
            var style = Resources(view).Elements(Wpf + "Style").Single(s => Key(s) == key);
            var words = style.Descendants(Wpf + "Trigger").Select(t => (string?)t.Attribute("Value")).ToList();
            Assert.Equal(new[] { "safe", "watch", "threat", "accent" }, words);
        }
    }

    [Fact]
    public void Tags_and_notices_carry_words_beside_the_colour_and_the_icon_changes_with_the_level()
    {
        var view = View();
        var resources = Resources(view);
        var icon = resources.Elements(Wpf + "Style").Single(s => Key(s) == "Learn.NoticeIcon");
        var glyphs = icon.Descendants(Wpf + "Trigger").ToDictionary(t => (string)t.Attribute("Value")!, t => (string)t.Element(Wpf + "Setter")!.Attribute("Value")!);
        Assert.Equal(new[] { "safe", "threat", "watch" }, glyphs.Keys.OrderBy(k => k));
        Assert.Equal(3, glyphs.Values.Distinct().Count());                  // a check, an error and a warning are not the same mark

        // Every tag border holds a text block with the Tag.Text style: a tag is never an empty colour.
        foreach (var tag in view.Descendants(Wpf + "Border").Where(b => ((string?)b.Attribute("Style") ?? "").Contains("Tag.") || (string?)b.Attribute("Style") == "{StaticResource Learn.Tag}"))
            Assert.Contains(tag.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("Style") == "{StaticResource Tag.Text}");

        // One sentence in a notice is a Learn.Say: collapsed when empty, read out when it changes.
        var say = resources.Elements(Wpf + "Style").Single(s => Key(s) == "Learn.Say");
        Assert.Contains(say.Descendants(Wpf + "TextBlock"), t => (string?)t.Attribute("AutomationProperties.LiveSetting") == "Polite");
        Assert.Equal(2, say.Elements(Wpf + "Style.Triggers").Single().Elements(Wpf + "Trigger").Count(t => (string?)t.Element(Wpf + "Setter")!.Attribute("Value") == "Collapsed"));
        foreach (var level in new[] { "FileLine", "CheckLine", "EventsLine", "StaleLine", "NoticeLine", "ResetLine" })
            Assert.Contains(view.Descendants(Wpf + "HeaderedContentControl"), h => (string?)h.Attribute("Style") == "{StaticResource Learn.Say}" && ((string?)h.Attribute("Header") ?? "").Contains(level));
    }

    [Fact]
    public void The_four_module_page_shows_what_the_view_model_says_and_does_not_flash_modules_that_are_not_installed_before_the_first_read()
    {
        var view = View();
        var cards = view.Descendants(Wpf + "ItemsControl").Single(i => (string?)i.Attribute("ItemsSource") == "{Binding Home.Cards}");
        Assert.Equal("{Binding IsLoaded, Converter={StaticResource BoolToVis}}", (string?)cards.Attribute("Visibility"));
        Assert.Equal("{StaticResource Learn.ModuleCard}", (string?)cards.Attribute("ItemTemplate"));
        var hero = view.Descendants(Wpf + "Border").Single(b => (string?)b.Attribute("Style") == "{StaticResource Learn.Hero}");
        Assert.Equal("{Binding IsLoaded, Converter={StaticResource BoolToVis}}", (string?)hero.Attribute("Visibility"));
        Assert.Equal("{StaticResource Art.Exercises}", (string?)hero.Descendants(Wpf + "Image").Single().Attribute("Source"));

        // The primary button of a card says Start, Continue or Review from the view model, and the reader hears what it opens.
        // Only the card that is up next is a primary button; the others are secondary (structure changed in wave 3: two buttons, one shown).
        var openers = view.Descendants(Wpf + "Button").Where(b => (string?)b.Attribute("Command") == "{Binding OpenCommand}" && b.Attribute("Tag") is not null).ToList();
        Assert.Equal(2, openers.Count);
        Assert.Equal(new[] { "{StaticResource Btn.Primary}", "{StaticResource Btn.Secondary}" }, openers.Select(b => (string?)b.Attribute("Style")).ToArray());
        Assert.All(openers, primary =>
        {
            Assert.Equal("{Binding PrimaryLabel}", (string?)primary.Attribute("Content"));
            Assert.Equal("{Binding AutomationName}", (string?)primary.Attribute("AutomationProperties.Name"));
        });

        // Reset is quiet (the subtle button) and goes through the view model, which asks first.
        var reset = view.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute("Command") == "{Binding Home.ResetProgressCommand}");
        Assert.Equal("{StaticResource Btn.Subtle}", (string?)reset.Attribute("Style"));
        Assert.Equal("Reset my progress", (string?)reset.Attribute("Content"));
        // The "what next" notice has its own primary button and shows only when there is something to say.
        var next = view.Descendants(Wpf + "Button").Single(b => (string?)b.Attribute("Command") == "{Binding Home.NextCommand}");
        Assert.Equal("{StaticResource Btn.Primary}", (string?)next.Attribute("Style"));
        Assert.Equal("{Binding Home.CanGoNext, Converter={StaticResource BoolToVis}}", (string?)next.Attribute("Visibility"));
    }
}
