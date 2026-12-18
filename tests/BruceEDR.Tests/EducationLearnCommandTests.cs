using System.Text.RegularExpressions;
using BruceEDR.Core;
using BruceEDR.Education;
using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// <c>--exercise --module</c>, <c>--lessons</c> and <c>--progress</c>: what they accept, print, write and remember. The module
/// exercise plays through the shipped rules, so it shares the replay-alone collection with the other exercise tests.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class EducationLearnCommandTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "bruce-learn-" + Guid.NewGuid().ToString("N"));
    private string Out => Path.Combine(_root, "out");
    private string ProgressFolder => Path.Combine(_root, "progress");

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static string IncidentsDir() => TeachingFixtures.RepoFile("Replay", "scenarios", "education");

    private ExerciseEnvironment Env(string? incidents = null, string? lessons = null) => new()
    {
        IncidentsDirectory = incidents ?? IncidentsDir(),
        RulesDirectory = TeachingFixtures.RepoFile("rules", "detection"),
        LessonsDirectory = lessons ?? Lessons(),
        ProgressFolder = ProgressFolder,
        Machine = () => new MachineIdentity("0123-4567-89AB-CDEF", false),
        Clock = new ManualClock(new DateTime(2026, 12, 17, 9, 30, 0, DateTimeKind.Utc)),
    };

    private string? _lessons;
    private string Lessons() => _lessons ??= LessonFixtures.Folder(Path.Combine(_root, "lessons"),
        ("beginner", "01-reading-an-alert.json", LessonFixtures.Beginner()),
        ("intermediate", "01-spotting-a-proxy.json", LessonFixtures.Intermediate()));

    /// <summary>The shipped incidents that are not Mastery ones, in a temp folder (what the first modules shipped with).</summary>
    private string DirWithoutMastery(string name)
    {
        string dir = Path.Combine(_root, name);
        Directory.CreateDirectory(dir);
        foreach (var f in Directory.GetFiles(IncidentsDir(), "*.jsonl"))
            if (!Regex.IsMatch(File.ReadAllText(f), "\"difficulty\":\\s*\"mastery\"")) File.Copy(f, Path.Combine(dir, Path.GetFileName(f)));
        return dir;
    }

    /// <summary>The non-Mastery shipped incidents plus one more: a copy of the first, numbered 99 and made a Mastery incident.</summary>
    private string DirWithAMasteryIncident()
    {
        string dir = DirWithoutMastery("incidents");
        string text = File.ReadAllText(Path.Combine(IncidentsDir(), "01-phishing-macro-cradle.jsonl"));
        text = Regex.Replace(text, "\"order\":\\s*1\\b", "\"order\":99");
        text = text.Replace("\"name\":\"edu-01-phishing-macro-cradle\"", "\"name\":\"edu-99-extra\"");
        text = Regex.Replace(text, "\"difficulty\":\\s*\"[a-z]+\"", "\"difficulty\":\"mastery\"");
        File.WriteAllText(Path.Combine(dir, "99-extra.jsonl"), text);
        return dir;
    }

    private static List<int> ModuleNumbers(Difficulty level)
    {
        var catalog = ExerciseCatalog.LoadDirectory(IncidentsDir(), out _);
        return Modules.NumbersOf(Modules.All.Single(m => m.Level == level), catalog).ToList();
    }

    private (int Exit, string Text) Run(string[] args, ExerciseEnvironment? env = null)
    {
        var w = new StringWriter();
        int exit = ExerciseCommandLine.Run(args, TextReader.Null, w, env ?? Env());
        return (exit, w.ToString());
    }

    private (int Exit, string Text) Lesson(string[] args, ExerciseEnvironment? env = null)
    {
        var w = new StringWriter();
        int exit = ExerciseCommandLine.Lessons(args, w, env ?? Env());
        return (exit, w.ToString());
    }

    private (int Exit, string Text) Progress(string[] args, ExerciseEnvironment? env = null)
    {
        var w = new StringWriter();
        int exit = ExerciseCommandLine.Progress(args, w, env ?? Env());
        return (exit, w.ToString());
    }

    // ------------------------------------------------------------------ the module exercise

    [Fact]
    public void A_module_exercise_plays_that_modules_incidents_names_them_on_the_report_and_certificate_and_remembers_the_result()
    {
        var (exit, text) = Run(new[] { "--exercise", "--module", "Beginner", "--learner", "model-answer", "--out", Out });
        Assert.True(exit == 0, text);
        Assert.Contains($"{ModuleNumbers(Difficulty.Beginner).Count} incident(s)", text);
        Assert.Contains("Grade: A (100%)", text);
        Assert.Contains("Progress saved", text);

        string md = File.ReadAllText(Directory.GetFiles(Out, "*.md").Single());
        Assert.Contains("- Exercise set: BruceEDR Beginner module", md);
        Assert.Contains("- Module: Beginner", md);
        var beginner = ModuleNumbers(Difficulty.Beginner);
        foreach (int n in beginner) Assert.Contains($"### {n}. ", md);
        foreach (int n in ModuleNumbers(Difficulty.Intermediate).Concat(ModuleNumbers(Difficulty.Advanced))) Assert.DoesNotContain($"### {n}. ", md);
        Assert.Equal(beginner.Count, Regex.Matches(md, @"^### \d+\. ", RegexOptions.Multiline).Count);

        string pdf = Directory.GetFiles(Out, "*.pdf").Single();
        var verify = new StringWriter();
        Assert.Equal(0, ExerciseCommandLine.Verify(pdf, verify));
        Assert.Contains($"BruceEDR Beginner module ({beginner.Count} incidents)", verify.ToString());
        Assert.Contains("Grade        : A (100%", verify.ToString());
        Assert.Contains("0123-4567-89AB-CDEF", verify.ToString());

        // The result is remembered: each incident's own grade and the module's.
        var p = new ProgressStore(ProgressFolder).Load();
        Assert.Equal(ModuleNumbers(Difficulty.Beginner).OrderBy(n => n), p.Incidents.Keys.OrderBy(n => n));
        Assert.Equal(("A", 100), (p.Modules["beginner"].Grade, p.Modules["beginner"].Percent));
        Assert.Equal(new DateTime(2026, 12, 17, 9, 30, 0, DateTimeKind.Utc), p.Modules["beginner"].At);
    }

    [Fact]
    public void The_starter_set_certificate_and_a_module_certificate_both_verify_and_an_edit_to_the_module_name_is_caught()
    {
        Assert.Equal(0, Run(new[] { "--exercise", "--learner", "model-answer", "--out", Out }).Exit);
        Assert.Equal(0, Run(new[] { "--exercise", "--module", "intermediate", "--learner", "model-answer", "--out", Path.Combine(Out, "m") }).Exit);
        string starter = Directory.GetFiles(Out, "*.pdf").Single();
        string module = Directory.GetFiles(Path.Combine(Out, "m"), "*.pdf").Single();

        var a = new StringWriter();
        Assert.Equal(0, ExerciseCommandLine.Verify(starter, a));
        Assert.Contains("BruceEDR starter set (10 incidents)", a.ToString());
        var b = new StringWriter();
        Assert.Equal(0, ExerciseCommandLine.Verify(module, b));
        Assert.Contains($"BruceEDR Intermediate module ({ModuleNumbers(Difficulty.Intermediate).Count} incidents)", b.ToString());

        // Someone calls the Beginner certificate an Advanced one: the code no longer matches.
        string forged = Path.Combine(Out, "forged.pdf");
        File.WriteAllBytes(forged, System.Text.Encoding.Latin1.GetBytes(System.Text.Encoding.Latin1.GetString(File.ReadAllBytes(module)).Replace("Intermediate module", "Advanced     module")));
        Assert.Equal(1, ExerciseCommandLine.Verify(forged, new StringWriter()));
    }

    [Fact]
    public void A_plain_exercise_or_one_incident_remembers_nothing_unless_asked_and_progress_asks()
    {
        Assert.Equal(0, Run(new[] { "--exercise", "10", "--learner", "model-answer", "--out", Out }).Exit);
        Assert.False(Directory.Exists(ProgressFolder));        // as before the modules: nothing but the report is written

        var (exit, text) = Run(new[] { "--exercise", "10", "--progress", "--learner", "model-answer", "--out", Path.Combine(Out, "p") });
        Assert.True(exit == 0, text);
        Assert.Contains("Progress saved", text);
        var p = new ProgressStore(ProgressFolder).Load();
        Assert.Equal(new[] { 10 }, p.Incidents.Keys);
        Assert.Empty(p.Modules);
    }

    [Fact]
    public void A_module_with_an_incident_installed_plays_it_and_a_module_with_none_says_so_and_plays_nothing()
    {
        var env = Env(incidents: DirWithAMasteryIncident());
        var (exit, text) = Run(new[] { "--exercise", "--module", "mastery", "--learner", "model-answer", "--out", Out }, env);
        Assert.True(exit == 0, text);
        Assert.Contains("1 incident(s)", text);
        Assert.Contains("- Exercise set: BruceEDR Mastery module", File.ReadAllText(Directory.GetFiles(Out, "*.md").Single()));
        Assert.Equal(99, new ProgressStore(ProgressFolder).Load().Incidents.Keys.Single());
        Assert.Equal("mastery", new ProgressStore(ProgressFolder).Load().Modules.Keys.Single());

        // With no Mastery incident installed nothing starts and nothing is written.
        string other = Path.Combine(_root, "o2");
        var (exit2, text2) = Run(new[] { "--exercise", "--module", "mastery", "--learner", "model-answer", "--out", other }, Env(incidents: DirWithoutMastery("none")));
        Assert.Equal(2, exit2);
        Assert.Contains("The Mastery module has no incident installed yet", text2);
        Assert.False(Directory.Exists(other) && Directory.GetFiles(other).Length > 0);

        // Starting without a module still plays the starter set of ten, with the extra incident installed.
        var (exit3, text3) = Run(new[] { "--exercise", "--learner", "model-answer", "--out", Path.Combine(_root, "o3") }, env);
        Assert.True(exit3 == 0, text3);
        Assert.Contains("10 incident(s)", text3);
    }

    [Theory]
    [InlineData("expert")]
    [InlineData("3")]
    [InlineData("")]
    public void An_unknown_module_lists_the_modules_and_starts_nothing(string name)
    {
        var (exit, text) = Run(new[] { "--exercise", "--module", name, "--out", Out });
        Assert.Equal(2, exit);
        Assert.Contains("The modules are beginner, intermediate, advanced or mastery.", text);
        Assert.False(Directory.Exists(Out) && Directory.GetFiles(Out).Length > 0);
        Assert.False(Directory.Exists(ProgressFolder));
    }

    [Fact]
    public void A_module_and_an_incident_number_together_or_a_module_without_an_exercise_is_refused_with_the_fix()
    {
        var (e1, t1) = Run(new[] { "--exercise", "3", "--module", "beginner", "--out", Out });
        Assert.Equal(2, e1);
        Assert.Contains("not both", t1);
        var (e2, t2) = Run(new[] { "--module", "beginner", "--out", Out });
        Assert.Equal(2, e2);
        Assert.Contains("--module goes with --exercise", t2);
        Assert.False(Directory.Exists(ProgressFolder));
    }

    // ------------------------------------------------------------------ the lessons

    [Fact]
    public void Lessons_lists_each_module_with_its_lessons_and_says_when_one_has_none()
    {
        var (exit, text) = Lesson(new[] { "--lessons" });
        Assert.Equal(0, exit);
        Assert.Contains("BruceEDR lessons: 2 lessons in 4 modules.", text);
        Assert.Contains("Beginner module: For someone who has never worked", text);
        Assert.Contains("  t-reading-an-alert  Reading an alert (6 min)", text);
        Assert.Contains("  t-spotting-a-proxy  Spotting a proxy (7 min)", text);
        Assert.Contains("Mastery module", text);
        Assert.Contains("(no lessons installed)", text);
        Assert.DoesNotContain("[passed]", text);          // state only with --progress
        Assert.False(Directory.Exists(ProgressFolder));
    }

    [Fact]
    public void One_lesson_prints_its_text_key_points_terms_numbered_questions_and_the_incidents_to_try()
    {
        var (exit, text) = Lesson(new[] { "--lessons", "T-Reading-An-Alert" });
        Assert.Equal(0, exit);
        foreach (var expect in new[]
        {
            "Reading an alert", "Beginner module, about 6 minutes.", "What an alert is", "  An alert is a question, not an answer.", "  Someone has to look.",
            "Keep in mind:", "  - Read the parent first.", "Alert: A message that something may be wrong.",
            "Question 2: What do you read first?", "  0  The parent program", "  3  The title",
            "--lessons t-reading-an-alert --answers 0,0,0", "You pass with 2 of 3 right.", "Then try: BruceEDR.exe --exercise 1, BruceEDR.exe --exercise 2"
        })
            Assert.Contains(expect, text);
        Assert.False(Directory.Exists(ProgressFolder));
    }

    [Fact]
    public void Answers_are_graded_per_question_with_the_why_and_the_exit_code_says_whether_the_lesson_is_passed()
    {
        var (exit, text) = Lesson(new[] { "--lessons", "t-reading-an-alert", "--answers", "1,0,1" });
        Assert.Equal(0, exit);
        Assert.Contains("Question 1: What is an alert?", text);
        Assert.Contains("Your answer: 1 (A question to answer). Right.", text);
        Assert.Contains("Why: It asks for a decision; it is not proof.", text);
        Assert.Contains("3 of 3 right. Lesson passed.", text);
        Assert.Contains("Add --progress to remember this result.", text);
        Assert.False(Directory.Exists(ProgressFolder));

        var (exit2, text2) = Lesson(new[] { "--lessons", "t-reading-an-alert", "--answers", "1,2,1" });   // 2 of 3 passes
        Assert.Equal(0, exit2);
        Assert.Contains("Your answer: 2 (The clock). Not right. The answer is 0 (The parent program).", text2);
        Assert.Contains("Why: The parent tells you how it started.", text2);
        Assert.Contains("2 of 3 right. Lesson passed.", text2);

        var (exit3, text3) = Lesson(new[] { "--lessons", "t-reading-an-alert", "--answers", "0,2,0" });
        Assert.Equal(1, exit3);
        Assert.Contains("0 of 3 right. Not passed yet: you need 2 of 3.", text3);
    }

    [Fact]
    public void Answers_with_progress_are_remembered_and_a_read_is_remembered_too()
    {
        Assert.Equal(1, Lesson(new[] { "--lessons", "t-reading-an-alert", "--answers", "0,1,1", "--progress" }).Exit);
        var r = new ProgressStore(ProgressFolder).Load().Lessons["t-reading-an-alert"];
        Assert.Equal(new[] { 0, 1, 1 }, r.Answers);
        Assert.Equal((1, false), (r.Right, r.Passed));

        var (exit, text) = Lesson(new[] { "--lessons", "t-reading-an-alert", "--answers", "1,0,1", "--progress" });
        Assert.Equal(0, exit);
        Assert.Contains("Progress saved", text);
        r = new ProgressStore(ProgressFolder).Load().Lessons["t-reading-an-alert"];
        Assert.Equal((3, true), (r.Right, r.Passed));

        Assert.Equal(0, Lesson(new[] { "--lessons", "t-spotting-a-proxy", "--progress" }).Exit);   // reading it is remembered
        Assert.Empty(new ProgressStore(ProgressFolder).Load().Lessons["t-spotting-a-proxy"].Answers);

        var (_, list) = Lesson(new[] { "--lessons", "--progress" });
        Assert.Contains("t-reading-an-alert  Reading an alert (6 min)  [passed]", list);
        Assert.Contains("t-spotting-a-proxy  Spotting a proxy (7 min)  [read]", list);
    }

    [Theory]
    [InlineData("1,0", "has 3 questions")]
    [InlineData("1,0,1,1", "has 3 questions")]
    [InlineData("1,9,1", "Answer 2 must be a number from 0 to 3")]
    [InlineData("a,b,c", "Answer 1 must be a number from 0 to 2")]
    [InlineData("-1,0,1", "Answer 1 must be a number")]
    public void Answers_that_do_not_fit_the_lesson_are_refused_with_the_reason_and_remember_nothing(string answers, string reason)
    {
        var (exit, text) = Lesson(new[] { "--lessons", "t-reading-an-alert", "--answers", answers, "--progress" });
        Assert.Equal(2, exit);
        Assert.Contains(reason, text);
        Assert.False(Directory.Exists(ProgressFolder));
    }

    [Fact]
    public void An_unknown_lesson_or_answers_without_a_lesson_or_a_module_flag_is_refused_with_the_fix()
    {
        var (e1, t1) = Lesson(new[] { "--lessons", "nope" });
        Assert.Equal(2, e1);
        Assert.Contains("There is no lesson 'nope'. The lessons are:", t1);
        Assert.Contains("t-reading-an-alert", t1);
        var (e2, t2) = Lesson(new[] { "--lessons", "--answers", "1,0,1" });
        Assert.Equal(2, e2);
        Assert.Contains("--answers needs the lesson to grade", t2);
        var (e3, t3) = Lesson(new[] { "--answers", "1,0,1" });
        Assert.Equal(2, e3);
        Assert.Contains("--answers goes with a lesson", t3);
        Assert.Equal(2, Lesson(new[] { "--lessons", "--module", "beginner" }).Exit);
    }

    [Fact]
    public void A_lesson_that_does_not_load_means_no_lesson_is_shown_and_every_problem_is_listed_with_file_and_field()
    {
        string dir = LessonFixtures.Folder(Path.Combine(_root, "bad"),
            ("beginner", "01-good.json", LessonFixtures.Beginner()),
            ("beginner", "02-bad.json", LessonFixtures.Beginner("t-bad", order: 2).Replace("\"minutes\": 6", "\"minutes\": 0")),
            ("beginner", "03-bad.json", LessonFixtures.Beginner("t-bad2", order: 3, tryIncidents: "[1, 90]")));
        var (exit, text) = Lesson(new[] { "--lessons" }, Env(lessons: dir));
        Assert.Equal(2, exit);
        Assert.Contains("The lessons did not load, so none is shown:", text);
        Assert.Contains("beginner/02-bad.json: minutes must be a whole number from 1 to 60", text);
        Assert.DoesNotContain("03-bad.json", text);   // a link to an incident that is not installed is dropped, never a reason to refuse the lesson
        Assert.DoesNotContain("t-reading-an-alert", text);

        var (exit2, text2) = Lesson(new[] { "--lessons" }, Env(lessons: Path.Combine(_root, "nowhere")));
        Assert.Equal(2, exit2);
        Assert.Contains("The lessons were not found", text2);
    }

    // ------------------------------------------------------------------ the progress

    [Fact]
    public void Progress_prints_in_plain_words_what_is_done_and_what_next_and_reset_forgets_it()
    {
        var (e0, t0) = Progress(new[] { "--progress" });
        Assert.Equal(0, e0);
        Assert.Contains("No progress yet: nothing has been recorded on this PC.", t0);
        Assert.Contains("Beginner module: not started", t0);
        Assert.Contains("Next: Read the lesson \"Reading an alert\" in the Beginner module.", t0);
        Assert.False(Directory.Exists(ProgressFolder));       // looking creates nothing

        Assert.Equal(0, Lesson(new[] { "--lessons", "t-reading-an-alert", "--answers", "1,0,1", "--progress" }).Exit);
        var (e1, t1) = Progress(new[] { "--progress" });
        Assert.Equal(0, e1);
        Assert.DoesNotContain("No progress yet", t1);
        Assert.Contains("Beginner module: in progress", t1);
        Assert.Contains("Lessons passed: 1 of 1", t1);
        Assert.Contains("lesson t-reading-an-alert: passed", t1);
        Assert.Contains("Next: Play incident 1 in the Beginner module.", t1);
        Assert.Contains(Path.Combine(ProgressFolder, "education-progress.json"), t1);
        Assert.DoesNotContain('\u2014', t1);

        var (e2, t2) = Progress(new[] { "--progress", "--reset" });
        Assert.Equal(0, e2);
        Assert.Contains("progress was forgotten", t2);
        Assert.False(File.Exists(Path.Combine(ProgressFolder, "education-progress.json")));
        Assert.Equal(0, Progress(new[] { "--progress", "--reset" }).Exit);     // nothing to forget is fine
        Assert.Contains("No progress yet", Progress(new[] { "--progress" }).Text);
    }

    [Fact]
    public void A_reset_without_progress_is_refused_with_the_fix_and_forgets_nothing()
    {
        new ProgressStore(ProgressFolder).RecordIncident(1, 80, "B");
        var (exit, text) = Progress(new[] { "--reset" });
        Assert.Equal(2, exit);
        Assert.Contains("--reset goes with --progress", text);
        Assert.True(File.Exists(Path.Combine(ProgressFolder, "education-progress.json")));
    }

    [Fact]
    public void A_corrupt_progress_file_is_kept_aside_and_the_command_says_so_instead_of_failing()
    {
        Directory.CreateDirectory(ProgressFolder);
        File.WriteAllText(Path.Combine(ProgressFolder, "education-progress.json"), "{ nope");
        var (exit, text) = Progress(new[] { "--progress" });
        Assert.Equal(0, exit);
        Assert.Contains("kept as education-progress.unreadable-", text);
        Assert.Contains("No progress yet", text);
    }

    // ------------------------------------------------------------------ the command line itself

    [Theory]
    [InlineData(new[] { "--exercise", "--module", "beginner" }, LaunchMode.Exercise)]
    [InlineData(new[] { "--module", "beginner" }, LaunchMode.Exercise)]
    [InlineData(new[] { "--exercise", "--module", "mastery", "--speed", "5", "--progress" }, LaunchMode.Exercise)]
    [InlineData(new[] { "--exercise", "4", "--progress" }, LaunchMode.Exercise)]
    [InlineData(new[] { "--lessons" }, LaunchMode.Lessons)]
    [InlineData(new[] { "--lessons", "b1-reading-an-alert" }, LaunchMode.Lessons)]
    [InlineData(new[] { "--lessons", "b1-reading-an-alert", "--answers", "1,0,2" }, LaunchMode.Lessons)]
    [InlineData(new[] { "--lessons", "b1-reading-an-alert", "--answers", "1,0,2", "--progress" }, LaunchMode.Lessons)]
    [InlineData(new[] { "--answers", "1,0,2" }, LaunchMode.Lessons)]
    [InlineData(new[] { "--progress" }, LaunchMode.Progress)]
    [InlineData(new[] { "--progress", "--reset" }, LaunchMode.Progress)]
    [InlineData(new[] { "--reset" }, LaunchMode.Progress)]
    [InlineData(new[] { "--exercise", "--module" }, LaunchMode.Invalid)]
    [InlineData(new[] { "--lessons", "x", "--answers" }, LaunchMode.Invalid)]
    [InlineData(new[] { "--lessons", "--exercise" }, LaunchMode.Invalid)]
    [InlineData(new[] { "--lessons", "--selftest" }, LaunchMode.Invalid)]
    [InlineData(new[] { "--lesson" }, LaunchMode.Invalid)]
    [InlineData(new[] { "--modules", "beginner" }, LaunchMode.Invalid)]
    [InlineData(new[] { "--verify-certificate", "c.pdf" }, LaunchMode.VerifyCertificate)]
    public void The_command_line_knows_the_module_lesson_and_progress_words(string[] args, LaunchMode expected)
        => Assert.Equal(expected, LaunchModes.Resolve(args, runningAsService: false));

    [Fact]
    public void A_missing_module_or_answers_value_says_what_it_wants()
    {
        Assert.Contains("--module <name>", LaunchModes.Problem(new[] { "--exercise", "--module" }));
        Assert.Contains("--answers <list>", LaunchModes.Problem(new[] { "--lessons", "x", "--answers" }));
        Assert.Contains("did you mean '--lessons'", LaunchModes.Problem(new[] { "--lesson" }));
    }

    [Fact]
    public void The_usage_text_documents_each_new_word_and_still_calls_the_exercise_the_starter_set()
    {
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        foreach (var word in new[] { "--module <name>", "--lessons [<id>]", "--answers <list>", "--progress ", "--reset ", "beginner, intermediate, advanced or mastery", "play the starter set of ten education incidents" })
            Assert.Contains(word, program);
    }
}
