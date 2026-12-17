using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Education;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The lessons: loading fails closed, answers are graded with the lesson's own explanations, and the folder ships.</summary>
public sealed class LessonCatalogTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "bruce-lessons-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static Lesson Parse(string json, IReadOnlyList<ExerciseIncident>? incidents = null)
    {
        var lesson = LessonCatalog.Parse(json, "x.json", incidents, out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        return lesson!;
    }

    private static IReadOnlyList<string> Problems(string json, IReadOnlyList<ExerciseIncident>? incidents = null)
    {
        Assert.Null(LessonCatalog.Parse(json, "x.json", incidents, out var problems));
        Assert.NotEmpty(problems);
        return problems;
    }

    // ------------------------------------------------------------------ loading

    [Fact]
    public void A_lesson_is_read_with_its_sections_key_points_questions_incidents_and_terms()
    {
        var l = Parse(LessonFixtures.Beginner(), LessonFixtures.Incidents());
        Assert.Equal(LessonFixtures.BeginnerId, l.Id);
        Assert.Equal(Difficulty.Beginner, l.Module.Level);
        Assert.Equal(6, l.Minutes);
        Assert.Equal(3, l.Sections.Count);
        Assert.Equal(new[] { "An alert is a question, not an answer.", "Someone has to look." }, l.Sections[0].Paragraphs);
        Assert.Equal(3, l.KeyPoints.Count);
        Assert.Equal(3, l.Check.Count);
        Assert.Equal(new[] { "The parent program", "The colour", "The clock", "The title" }, l.Check[1].Options);
        Assert.Equal(0, l.Check[1].Answer);
        Assert.Equal(new[] { 1, 2 }, l.TryIncidents);
        Assert.Equal("Alert", Assert.Single(l.Terms).Term);
        Assert.Empty(Parse(LessonFixtures.Intermediate()).Terms);   // terms are optional
    }

    [Fact]
    public void A_folder_loads_by_module_and_order_and_reports_a_bad_file_with_its_name_and_field_while_leaving_it_out()
    {
        string dir = LessonFixtures.Folder(_root,
            ("intermediate", "01-spotting-a-proxy.json", LessonFixtures.Intermediate()),
            ("beginner", "02-b.json", LessonFixtures.Beginner("t-second", order: 2)),
            ("beginner", "01-reading-an-alert.json", LessonFixtures.Beginner()),
            ("beginner", "03-broken.json", LessonFixtures.Beginner("t-broken", order: 3).Replace("\"minutes\": 6", "\"minutes\": 600")),
            ("beginner", "notes.txt", "not a lesson"));

        var lessons = LessonCatalog.LoadDirectory(dir, LessonFixtures.Incidents(), out var problems);
        Assert.Equal(new[] { LessonFixtures.BeginnerId, "t-second", LessonFixtures.IntermediateId }, lessons.Select(l => l.Id));
        var problem = Assert.Single(problems);
        Assert.StartsWith("beginner/03-broken.json: minutes must be a whole number", problem);
        Assert.Equal(new[] { "t-second", LessonFixtures.BeginnerId }.OrderBy(x => x), LessonCatalog.In(Modules.Of(Difficulty.Beginner), lessons).Select(l => l.Id).OrderBy(x => x));
        Assert.Equal(new[] { 1, 2 }, LessonCatalog.In(Modules.Of(Difficulty.Beginner), lessons).Select(l => l.Order));
        Assert.Empty(LessonCatalog.In(Modules.Of(Difficulty.Mastery), lessons));
    }

    [Fact]
    public void An_unknown_field_a_wrong_module_and_a_misfiled_lesson_are_problems()
    {
        Assert.Contains(Problems(LessonFixtures.Beginner().Replace("\"minutes\": 6,", "\"minutes\": 6, \"difficulty\": \"hard\",")), p => p.Contains("difficulty is not a field a lesson knows"));
        Assert.Contains(Problems(LessonFixtures.Beginner().Replace("\"answer\": 1, \"why\": \"It asks", "\"answer\": 1, \"colour\": \"red\", \"why\": \"It asks")), p => p.Contains("check[0].colour is not a field"));
        Assert.Contains(Problems(LessonFixtures.Beginner(module: "expert")), p => p.Contains("module must be beginner, intermediate, advanced or mastery"));
        Assert.Contains(Problems(LessonFixtures.Beginner(module: "3")), p => p.Contains("module must be"));
        Assert.Contains(Problems(LessonFixtures.Beginner(id: "Bad Id")), p => p.Contains("id must be 3 to 60 characters"));

        string dir = LessonFixtures.Folder(_root, ("advanced", "01-x.json", LessonFixtures.Beginner()), ("beginnr", "01-y.json", LessonFixtures.Beginner("t-other")));
        Assert.Empty(LessonCatalog.LoadDirectory(dir, null, out var problems));
        Assert.Contains(problems, p => p.StartsWith("advanced/01-x.json: module is 'beginner' but the file is in the advanced folder"));
        Assert.Contains(problems, p => p.StartsWith("beginnr: not a module folder"));
    }

    [Fact]
    public void Shape_problems_are_each_reported_not_just_the_first()
    {
        string bad = LessonFixtures.Beginner()
            .Replace("\"order\": 1", "\"order\": 0")
            .Replace("\"summary\": \"You can say what an alert tells you and what it does not.\",", "\"summary\": \"\",")
            .Replace("\"answer\": 1, \"why\": \"It asks", "\"answer\": 3, \"why\": \"It asks")
            .Replace("\"keyPoints\": [\"An alert is a question.\", \"Read the parent first.\", \"Decide before you act.\"]", "\"keyPoints\": [\"one\"]");
        var problems = Problems(bad);
        Assert.Contains(problems, p => p.StartsWith("order must be a whole number from 1 to 99"));
        Assert.Contains(problems, p => p.StartsWith("summary is empty"));
        Assert.Contains(problems, p => p.StartsWith("check[0].answer is 3 but there are 3 options"));
        Assert.Contains(problems, p => p.StartsWith("keyPoints holds 1 entries; it needs 3 to 5"));
        Assert.True(problems.Count >= 4);

        Assert.Contains(Problems("{ not json"), p => p.StartsWith("not valid JSON"));
        Assert.Contains(Problems("[1,2]"), p => p.Contains("one JSON object"));
        // Two questions where three are required.
        string two = Regex.Replace(LessonFixtures.Beginner(), @",\s*\{ ""question"": ""When do you act\?"".*?\}\s*\n", "\n", RegexOptions.Singleline);
        Assert.Contains(Problems(two), p => p.Contains("check holds 2 entries; it needs 3"));
        // Two options that read the same.
        Assert.Contains(Problems(LessonFixtures.Beginner().Replace("\"A verdict\", \"A question to answer\", \"A virus\"", "\"A verdict\", \"a verdict\", \"A virus\"")), p => p.Contains("two options that are the same"));
        // A property written twice.
        Assert.Contains(Problems(LessonFixtures.Beginner().Replace("\"minutes\": 6,", "\"minutes\": 6, \"minutes\": 7,")), p => p.Contains("minutes is written twice"));
    }

    [Fact]
    public void Ids_are_unique_and_order_is_unique_per_module_and_both_files_of_a_clash_are_left_out()
    {
        string dir = LessonFixtures.Folder(_root,
            ("beginner", "01-a.json", LessonFixtures.Beginner("t-same", order: 1)),
            ("beginner", "02-b.json", LessonFixtures.Beginner("t-same", order: 2)),
            ("beginner", "03-c.json", LessonFixtures.Beginner("t-c", order: 3)),
            ("beginner", "03-d.json", LessonFixtures.Beginner("t-d", order: 3)),
            ("beginner", "04-e.json", LessonFixtures.Beginner("t-e", order: 4)),
            ("intermediate", "01-f.json", LessonFixtures.Intermediate("t-f", order: 3)));   // the same order in another module is fine

        var lessons = LessonCatalog.LoadDirectory(dir, null, out var problems);
        Assert.Equal(new[] { "t-e", "t-f" }, lessons.Select(l => l.Id));
        Assert.Contains(problems, p => p.Contains("lesson id 't-same' is used by 01-a.json and 02-b.json"));
        Assert.Contains(problems, p => p.Contains("order 3 in the beginner module is used by 03-c.json and 03-d.json"));
    }

    [Fact]
    public void A_try_incident_that_is_not_installed_only_loses_its_link_and_the_lesson_still_loads()
    {
        string json = LessonFixtures.Beginner(tryIncidents: "[1, 98]");
        Assert.Equal(new[] { 1 }, Parse(json, LessonFixtures.Incidents()).TryIncidents);   // Parse asserts there is no problem
        Assert.Equal(new[] { 1, 98 }, Parse(json, null).TryIncidents);
        Assert.Contains(Problems(LessonFixtures.Beginner(tryIncidents: "[1, 1]")), p => p.Contains("repeats incident 1"));
        Assert.Contains(Problems(LessonFixtures.Beginner(tryIncidents: "[0]")), p => p.Contains("must be an incident number from 1 to 99"));
        Assert.Contains(Problems(LessonFixtures.Beginner(tryIncidents: "\"1\"")), p => p.Contains("tryIncidents must be an array"));
        Assert.Empty(Parse(LessonFixtures.Beginner(tryIncidents: "[]")).TryIncidents);
    }

    [Fact]
    public void A_file_over_the_size_cap_is_not_read_and_a_missing_folder_is_a_problem()
    {
        string dir = LessonFixtures.Folder(_root, ("beginner", "01-big.json", new string(' ', LessonCatalog.MaxFileBytes + 1)));
        Assert.Empty(LessonCatalog.LoadDirectory(dir, null, out var problems));
        Assert.Contains("larger than", Assert.Single(problems));

        Assert.Empty(LessonCatalog.LoadDirectory(Path.Combine(_root, "nowhere"), null, out var missing));
        Assert.Single(missing);
    }

    // ------------------------------------------------------------------ grading

    [Fact]
    public void Grading_gives_right_or_wrong_per_question_with_the_why_and_passes_at_two_of_three()
    {
        var lesson = Parse(LessonFixtures.Beginner());   // right answers: 1, 0, 1

        var all = LessonCatalog.Grade(lesson, new[] { 1, 0, 1 });
        Assert.Equal((3, 3, true), (all.Right, all.Total, all.Passed));
        Assert.All(all.Answers, a => Assert.True(a.IsRight));
        Assert.Equal("It asks for a decision; it is not proof.", all.Answers[0].Why);

        var two = LessonCatalog.Grade(lesson, new[] { 1, 2, 1 });
        Assert.Equal((2, true), (two.Right, two.Passed));
        Assert.Equal(new[] { true, false, true }, two.Answers.Select(a => a.IsRight));
        Assert.Equal(2, two.Answers[1].Chosen);
        Assert.Equal(0, two.Answers[1].Correct);
        Assert.Equal("The parent tells you how it started.", two.Answers[1].Why);   // the explanation is given for a wrong answer too

        var one = LessonCatalog.Grade(lesson, new[] { 0, 2, 1 });
        Assert.Equal((1, false), (one.Right, one.Passed));
        Assert.False(LessonCatalog.Grade(lesson, new[] { 0, 1, 0 }).Passed);
        Assert.Equal(2, LessonCatalog.PassMark);
        Assert.Equal(new[] { 0, 2, 1 }, one.Given);
    }

    [Fact]
    public void An_unanswered_or_impossible_answer_is_wrong_and_the_wrong_number_of_answers_is_refused()
    {
        var lesson = Parse(LessonFixtures.Beginner());
        var r = LessonCatalog.Grade(lesson, new int?[] { 1, null, 9 });
        Assert.Equal(1, r.Right);
        Assert.False(r.Passed);
        Assert.Null(r.Answers[1].Chosen);
        Assert.Null(r.Answers[2].Chosen);   // an option that does not exist is not kept as a choice
        Assert.Equal(new[] { 1, -1, -1 }, r.Given);
        Assert.Equal(-1, LessonCatalog.Grade(lesson, new[] { -1, -1, -1 }).Given[0]);

        Assert.Throws<ArgumentException>(() => LessonCatalog.Grade(lesson, new[] { 1, 0 }));
        Assert.Throws<ArgumentException>(() => LessonCatalog.Grade(lesson, new[] { 1, 0, 1, 1 }));
    }

    [Fact]
    public void The_answers_text_counts_from_zero_as_the_lesson_prints_the_options_and_is_checked_against_each_question()
    {
        var lesson = Parse(LessonFixtures.Beginner());   // 3, 4 and 3 options
        Assert.Equal(new[] { 1, 0, 1 }, LessonCatalog.ParseAnswers(lesson, "1, 0,1", out var none));
        Assert.Equal(new[] { 2, 3, 2 }, LessonCatalog.ParseAnswers(lesson, "2,3,2", out _));
        Assert.Equal("", none);
        foreach (var bad in new[] { "", "1,2", "1,2,3,1", "3,0,0", "0,4,0", "0,0,3", "a,b,c", "1,-1,1", "1.5,1,1" })
        {
            Assert.Null(LessonCatalog.ParseAnswers(lesson, bad, out var error));
            Assert.NotEqual("", error);
        }
        LessonCatalog.ParseAnswers(lesson, "1,5,1", out var e2);
        Assert.Contains("Answer 2 must be a number from 0 to 3", e2);
    }

    [Fact]
    public void A_lesson_is_found_by_its_id_in_any_case()
    {
        var lessons = new[] { Parse(LessonFixtures.Beginner()), Parse(LessonFixtures.Intermediate()) };
        Assert.Equal(LessonFixtures.IntermediateId, LessonCatalog.Find(lessons, " T-Spotting-A-Proxy ")!.Id);
        Assert.Null(LessonCatalog.Find(lessons, "nope"));
        Assert.Null(LessonCatalog.Find(lessons, ""));
        Assert.Null(LessonCatalog.Find(lessons, null));
    }

    // ------------------------------------------------------------------ what ships

    [Fact]
    public void Every_shipped_lesson_loads_against_the_shipped_incidents_and_keeps_to_the_rules_of_the_plan()
    {
        string? dir = Directory.Exists(TeachingFixtures.RepoFile("Education", "lessons")) ? TeachingFixtures.RepoFile("Education", "lessons") : null;
        if (dir is null) return;   // the lessons arrive with their own change; this guards them once they do
        var lessons = LessonCatalog.LoadDirectory(dir, LessonFixtures.Incidents(), out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        // A missing incident only drops a lesson's link at run time, so the shipped content is checked here: every incident a shipped lesson names must ship.
        var shipped = ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out _).Select(i => i.Number).ToHashSet();
        foreach (var l in LessonCatalog.LoadDirectory(dir, null, out _))
            Assert.All(l.TryIncidents, n => Assert.True(shipped.Contains(n), $"{l.Id} names incident {n}, which does not ship"));
        Assert.NotEmpty(lessons);
        foreach (var l in lessons)
        {
            string text = File.ReadAllText(l.File);
            Assert.DoesNotContain('\u2014', text);
            Assert.DoesNotContain('\u2013', text);
            Assert.Matches(@"^[0-9]{2}-[a-z0-9-]+\.json$", Path.GetFileName(l.File));
            Assert.All(l.Check, q => Assert.True(q.Why.Length > 20, l.Id + ": the explanation is too short"));
        }
        // The right answer is not always the first option, nor always the longest.
        var questions = lessons.SelectMany(l => l.Check).ToList();
        Assert.Contains(questions, q => q.Answer != 0);
        Assert.Contains(questions, q => q.Options[q.Answer].Length < q.Options.Max(o => o.Length));
    }

    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    [Fact]
    public void The_lessons_are_copied_by_the_build_staged_by_the_release_script_and_harvested_by_the_installer()
    {
        string csproj = File.ReadAllText(TeachingFixtures.RepoFile("BruceEDR.csproj"));
        Assert.Contains(@"<None Update=""Education\lessons\**\*.json"" CopyToOutputDirectory=""PreserveNewest"" />", csproj);

        string script = File.ReadAllText(TeachingFixtures.RepoFile("publish-release.ps1"));
        Assert.Contains("(Join-Path $root \"Education/lessons\") (Join-Path $stage \"Education/lessons\")", script);
        Assert.Contains("throw \"Education/lessons is missing", script);

        var doc = XDocument.Load(TeachingFixtures.RepoFile("installer", "Package.wxs"));
        XElement Dir(string id) => doc.Descendants(Wix + "Directory").Single(d => (string?)d.Attribute("Id") == id);
        Assert.Equal("Education", (string?)Dir("ShippedLessonsRootDir").Attribute("Name"));
        Assert.Equal("InstallDir", (string?)Dir("ShippedLessonsRootDir").Parent!.Attribute("Id"));
        Assert.Equal("lessons", (string?)Dir("ShippedLessonsDir").Attribute("Name"));
        Assert.Equal("ShippedLessonsRootDir", (string?)Dir("ShippedLessonsDir").Parent!.Attribute("Id"));
        foreach (var m in Modules.All)
        {
            var d = Dir("ShippedLessons" + m.Name + "Dir");
            Assert.Equal(m.Id, (string?)d.Attribute("Name"));
            Assert.Equal("ShippedLessonsDir", (string?)d.Parent!.Attribute("Id"));
        }
    }

    [Fact]
    public void The_installer_removes_each_shipped_lesson_by_name_before_writing_it()
    {
        var doc = XDocument.Load(TeachingFixtures.RepoFile("installer", "Package.wxs"));
        var rows = doc.Descendants(Wix + "Component").Single(c => (string?)c.Attribute("Id") == "ReplaceShippedContent").Elements(Wix + "RemoveFile").ToList();
        foreach (var m in Modules.All)
        {
            string folder = TeachingFixtures.RepoFile("Education", "lessons", m.Id);
            var files = Directory.Exists(folder)
                ? Directory.GetFiles(folder, "*.json").Select(Path.GetFileName).Select(n => n!).OrderBy(n => n, StringComparer.Ordinal).ToList()
                : new List<string>();
            var removed = rows.Where(r => (string?)r.Attribute("Directory") == "ShippedLessons" + m.Name + "Dir")
                .Select(r => (string)r.Attribute("Name")!).OrderBy(n => n, StringComparer.Ordinal).ToList();
            // A new lesson file needs a row: <RemoveFile Id="StaleLesson..." Directory="ShippedLessons<Module>Dir" Name="NN-slug.json" On="install" />
            Assert.True(files.SequenceEqual(removed), $"installer/Package.wxs: the {m.Id} lesson rows differ from Education/lessons/{m.Id}. Missing: {string.Join(", ", files.Except(removed))}. Not shipped: {string.Join(", ", removed.Except(files))}");
        }
    }
}
