using BruceEDR.Core;
using BruceEDR.Education;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The progress file: what it keeps, that it is written whole and safely, and what happens to a file that cannot be used.</summary>
public sealed class EducationProgressTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "bruce-progress-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> _log = new();
    private DateTime _now = new(2026, 12, 17, 10, 30, 15, 987, DateTimeKind.Utc);

    public void Dispose()
    {
        try { Directory.Delete(_folder, recursive: true); } catch { }
    }

    private ProgressStore Store() => new(_folder, () => _now, _log.Add);

    private static Lesson Beginner() => LessonCatalog.Parse(LessonFixtures.Beginner(), "b.json", null, out _)!;
    private static Lesson Beginner2() => LessonCatalog.Parse(LessonFixtures.Beginner("t-second", order: 2), "b2.json", null, out _)!;
    private static Lesson Intermediate() => LessonCatalog.Parse(LessonFixtures.Intermediate(), "i.json", null, out _)!;

    private static readonly IReadOnlyList<Lesson> SampleLessons = new[] { Beginner(), Beginner2(), Intermediate() };

    private static IReadOnlyList<ExerciseIncident> Starter() => ExerciseCatalog.StarterSet(LessonFixtures.Incidents());

    private string[] Files() => Directory.Exists(_folder) ? Directory.GetFiles(_folder).Select(f => Path.GetFileName(f)).OrderBy(n => n, StringComparer.Ordinal).ToArray() : Array.Empty<string>();

    // ------------------------------------------------------------------ where and what

    [Fact]
    public void The_file_lives_in_the_desktop_apps_own_data_folder_and_nothing_is_written_until_a_result_is_recorded()
    {
        Assert.Equal(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BruceEDR"), ProgressStore.DefaultFolder());
        // The app's AppPaths.DataRoot is the same folder: the learner's files are all in one place.
        string appPaths = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Services", "AppPaths.cs"));
        Assert.Contains("Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), \"BruceEDR\")", appPaths);

        var store = Store();
        Assert.Equal(Path.Combine(_folder, "education-progress.json"), store.FilePath);
        Assert.True(store.Load().IsEmpty);
        Assert.False(Directory.Exists(_folder));   // looking creates nothing
    }

    [Fact]
    public void A_lesson_result_keeps_the_answers_last_given_the_best_and_the_pass_and_comes_back_in_a_new_store()
    {
        var lesson = Beginner();
        var store = Store();
        Assert.True(store.RecordLesson(LessonCatalog.Grade(lesson, new[] { 1, 0, 1 })));
        _now = _now.AddMinutes(5);
        Assert.True(store.RecordLesson(LessonCatalog.Grade(lesson, new int?[] { 0, null, 1 })));   // a worse try later

        var r = new ProgressStore(_folder).Load().Lessons[lesson.Id];
        Assert.Equal(new[] { 0, -1, 1 }, r.Answers);      // the answers last given
        Assert.Equal(1, r.Right);
        Assert.Equal(3, r.BestRight);
        Assert.True(r.Passed);                            // a pass is not taken away by a worse try
        Assert.Equal(new DateTime(2026, 12, 17, 10, 35, 15, DateTimeKind.Utc), r.At);
        Assert.Equal(DateTimeKind.Utc, r.At.Kind);
    }

    [Fact]
    public void Reading_a_lesson_is_remembered_and_never_undoes_an_answer_or_a_pass()
    {
        var lesson = Beginner();
        var store = Store();
        Assert.True(store.RecordLessonRead(lesson.Id));
        var read = store.Load().Lessons[lesson.Id];
        Assert.Empty(read.Answers);
        Assert.False(read.Passed);

        store.RecordLesson(LessonCatalog.Grade(lesson, new[] { 1, 0, 1 }));
        Assert.True(store.RecordLessonRead(lesson.Id));
        Assert.True(store.Load().Lessons[lesson.Id].Passed);
        Assert.Equal(3, store.Load().Lessons[lesson.Id].Right);

        Assert.False(store.RecordLessonRead("Not An Id"));
        Assert.Contains("not a lesson id", store.LastError);
    }

    [Fact]
    public void An_incident_keeps_its_best_result_and_a_module_run_keeps_its_best_percent()
    {
        var store = Store();
        Assert.True(store.RecordIncident(3, 70, "C"));
        _now = _now.AddDays(1);
        Assert.True(store.RecordIncident(3, 55, "D"));    // worse: the best stays, with its own date
        Assert.Equal((70, "C", new DateTime(2026, 12, 17, 10, 30, 15, DateTimeKind.Utc)), Tuple(store.Load().Incidents[3]));
        Assert.True(store.RecordIncident(3, 92, "A"));
        Assert.Equal((92, "A", new DateTime(2026, 12, 18, 10, 30, 15, DateTimeKind.Utc)), Tuple(store.Load().Incidents[3]));

        var beginner = Modules.Of(Difficulty.Beginner);
        Assert.True(store.RecordModuleRun(beginner, 81, "B"));
        Assert.True(store.RecordModuleRun(beginner, 40, "F"));
        Assert.Equal(81, store.Load().Modules["beginner"].Percent);
        Assert.Equal("B", store.Load().Modules["beginner"].Grade);
    }

    private static (int, string, DateTime) Tuple(IncidentRecord r) => (r.Percent, r.Grade, r.At);

    [Theory]
    [InlineData(0, 50, "B")]
    [InlineData(100, 50, "B")]
    [InlineData(3, -1, "B")]
    [InlineData(3, 101, "B")]
    [InlineData(3, 50, "Z")]
    [InlineData(3, 50, "")]
    [InlineData(3, 50, "AB")]
    public void A_result_that_makes_no_sense_is_refused_with_a_reason_and_writes_nothing(int number, int percent, string grade)
    {
        var store = Store();
        Assert.False(store.RecordIncident(number, percent, grade));
        Assert.NotEqual("", store.LastError);
        Assert.Empty(Files());
        Assert.NotEmpty(_log);
    }

    [Fact]
    public void The_file_is_version_one_json_with_no_name_machine_user_or_path_in_it()
    {
        var store = Store();
        store.RecordLesson(LessonCatalog.Grade(Beginner(), new[] { 1, 0, 1 }));
        store.RecordIncident(1, 88, "B");
        store.RecordModuleRun(Modules.Of(Difficulty.Beginner), 88, "B");

        string text = File.ReadAllText(store.FilePath);
        using var doc = System.Text.Json.JsonDocument.Parse(text);
        Assert.Equal(1, doc.RootElement.GetProperty("version").GetInt32());
        Assert.Equal(new[] { "version", "lessons", "incidents", "modules", "challenges" }, doc.RootElement.EnumerateObject().Select(p => p.Name));
        Assert.Contains("\"at\": \"2026-12-17T10:30:15Z\"", text);
        foreach (var personal in new[] { Environment.UserName, Environment.MachineName, _folder, Path.GetTempPath(), "\\", ":\\" }.Where(x => x.Length >= 2))
            Assert.DoesNotContain(personal, text, StringComparison.OrdinalIgnoreCase);
        // A copy of an older file is read the same: the format is the contract.
        Assert.Equal(88, new ProgressStore(_folder).Load().Incidents[1].Percent);
    }

    // ------------------------------------------------------------------ writing safely

    [Fact]
    public void The_file_is_replaced_whole_and_no_temporary_file_is_left_behind()
    {
        var store = Store();
        for (int i = 1; i <= 5; i++) Assert.True(store.RecordIncident(i, 50 + i, "C"));
        Assert.Equal(new[] { "education-progress.json" }, Files());
        Assert.Equal(5, store.Load().Incidents.Count);
    }

    [Fact]
    public void A_write_that_fails_says_so_leaves_the_old_file_alone_and_leaves_no_temporary_file()
    {
        var store = Store();
        Assert.True(store.RecordIncident(1, 60, "D"));
        string before = File.ReadAllText(store.FilePath);

        // Another program holds the file open: replacing it fails.
        using (var held = new FileStream(store.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.False(store.RecordIncident(2, 70, "C"));
            Assert.Contains("could not be saved", store.LastError);
        }
        Assert.Equal(before, File.ReadAllText(store.FilePath));
        Assert.Equal(new[] { "education-progress.json" }, Files());
        Assert.Contains(_log, l => l.Contains("could not be saved"));

        Assert.True(store.RecordIncident(2, 70, "C"));      // and it works again once the file is free
        Assert.Equal("", store.LastError);
    }

    [Fact]
    public void A_file_that_cannot_be_read_just_now_is_never_overwritten_or_set_aside()
    {
        var store = Store();
        Assert.True(store.RecordIncident(1, 60, "D"));
        using (new FileStream(store.FilePath, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.False(store.RecordIncident(2, 70, "C"));
            Assert.Contains("could not be read just now", store.LastError);
            Assert.True(store.Load().IsEmpty);   // a reader sees nothing, but nothing is destroyed
        }
        Assert.Equal(new[] { "education-progress.json" }, Files());
        Assert.Equal(60, store.Load().Incidents[1].Percent);
    }

    // ------------------------------------------------------------------ a file that cannot be used

    [Theory]
    [InlineData("not json at all {{{")]
    [InlineData("[1,2,3]")]
    [InlineData("{}")]
    [InlineData("{\"version\":2,\"lessons\":[],\"incidents\":[],\"modules\":[]}")]
    [InlineData("{\"version\":1,\"lessons\":[],\"incidents\":[{\"number\":0,\"percent\":50,\"grade\":\"C\",\"at\":\"2026-12-17T10:30:15Z\"}],\"modules\":[]}")]
    [InlineData("{\"version\":1,\"lessons\":[],\"incidents\":[{\"number\":1,\"percent\":150,\"grade\":\"C\",\"at\":\"2026-12-17T10:30:15Z\"}],\"modules\":[]}")]
    [InlineData("{\"version\":1,\"lessons\":[],\"incidents\":[{\"number\":1,\"percent\":50,\"grade\":\"C\",\"at\":\"yesterday\"}],\"modules\":[]}")]
    [InlineData("{\"version\":1,\"lessons\":[{\"id\":\"..\\\\..\\\\evil\",\"answers\":[],\"right\":0,\"best\":0,\"passed\":false,\"at\":\"2026-12-17T10:30:15Z\"}],\"incidents\":[],\"modules\":[]}")]
    [InlineData("{\"version\":1,\"lessons\":[],\"incidents\":[],\"modules\":[{\"module\":\"wizard\",\"percent\":50,\"grade\":\"C\",\"at\":\"2026-12-17T10:30:15Z\"}]}")]
    [InlineData("{\"version\":1,\"lessons\":[],\"incidents\":[{\"number\":1,\"percent\":50,\"grade\":\"C\",\"at\":\"2026-12-17T10:30:15Z\"},{\"number\":1,\"percent\":60,\"grade\":\"C\",\"at\":\"2026-12-17T10:30:15Z\"}],\"modules\":[]}")]
    [InlineData("{\"version\":1,\"lessons\":[{\"id\":\"\\ud83d\",\"answers\":[],\"right\":0,\"best\":0,\"passed\":false,\"at\":\"2026-12-17T10:30:15Z\"}],\"incidents\":[],\"modules\":[]}")]
    public void A_corrupt_or_unknown_file_is_kept_aside_the_progress_starts_empty_and_the_log_says_so(string content)
    {
        Directory.CreateDirectory(_folder);
        File.WriteAllText(Path.Combine(_folder, "education-progress.json"), content);
        var store = Store();

        Assert.True(store.Load().IsEmpty);
        Assert.False(File.Exists(store.FilePath));
        var aside = Assert.Single(Files());
        Assert.StartsWith("education-progress.unreadable-20261217-103015-", aside);
        Assert.Equal(content, File.ReadAllText(Path.Combine(_folder, aside)));     // kept exactly as it was
        Assert.Contains(_log, l => l.Contains("kept as " + aside) && l.Contains("starts empty"));

        Assert.True(store.RecordIncident(4, 77, "C"));                                // and the learner carries on
        Assert.Equal(77, store.Load().Incidents[4].Percent);
        Assert.Equal(2, Files().Length);
    }

    [Fact]
    public void A_huge_file_is_not_read_and_is_kept_aside()
    {
        Directory.CreateDirectory(_folder);
        File.WriteAllText(Path.Combine(_folder, "education-progress.json"), new string(' ', 1024 * 1024 + 1));
        Assert.True(Store().Load().IsEmpty);
        Assert.Contains(_log, l => l.Contains("larger than 1 MB"));
        Assert.Single(Files());
        Assert.StartsWith("education-progress.unreadable-", Files()[0]);
    }

    [Fact]
    public void Reset_deletes_the_file_and_is_fine_when_there_is_none()
    {
        var store = Store();
        Assert.True(store.Reset());
        store.RecordIncident(1, 60, "D");
        Assert.True(store.Reset());
        Assert.Empty(Files());
        Assert.True(store.Load().IsEmpty);

        store.RecordIncident(1, 60, "D");
        using (new FileStream(store.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.False(store.Reset());
            Assert.Contains("could not be deleted", store.LastError);
        }
    }

    // ------------------------------------------------------------------ module status and what next

    [Fact]
    public void A_module_reports_its_lessons_and_incidents_with_counts_and_states()
    {
        var store = Store();
        var incidents = Starter();
        var beginner = Modules.Of(Difficulty.Beginner);
        var beginnerNumbers = Modules.NumbersOf(beginner, incidents);
        Assert.Equal(new[] { 1, 2, 4, 5 }, beginnerNumbers);

        var fresh = store.Load().Status(beginner, SampleLessons, incidents);
        Assert.Equal((ModuleState.NotStarted, 2, 0, 4, 0, false), (fresh.State, fresh.LessonsTotal, fresh.LessonsPassed, fresh.IncidentsTotal, fresh.IncidentsDone, fresh.CertificateIssued));
        Assert.Null(fresh.BestIncidentGrade);

        store.RecordLessonRead("t-second");
        store.RecordLesson(LessonCatalog.Grade(Beginner(), new[] { 1, 0, 0 }));      // 2 of 3: passed
        store.RecordIncident(2, 64, "D");
        store.RecordIncident(4, 91, "A");
        var s = store.Load().Status(beginner, SampleLessons, incidents);
        Assert.Equal(ModuleState.InProgress, s.State);
        Assert.Equal((1, 2), (s.LessonsPassed, s.IncidentsDone));
        Assert.Equal(new[] { LessonState.Passed, LessonState.Read }, s.Lessons.Select(l => l.State));
        Assert.Equal(2, s.Lessons[0].LastRight);
        Assert.Null(s.Lessons[1].LastRight);                                          // read only: no answers yet
        Assert.Equal(new[] { false, true, true, false }, s.Incidents.Select(i => i.Done));
        Assert.Equal("A", s.BestIncidentGrade);
        Assert.Equal(ModuleState.NotStarted, store.Load().Status(Modules.Of(Difficulty.Mastery), SampleLessons, incidents).State);   // nothing installed there

        store.RecordLesson(LessonCatalog.Grade(Beginner2(), new[] { 1, 0, 1 }));
        store.RecordIncident(1, 80, "B");
        store.RecordIncident(5, 85, "B");
        Assert.Equal(ModuleState.Completed, store.Load().Status(beginner, SampleLessons, incidents).State);
        Assert.False(store.Load().Status(beginner, SampleLessons, incidents).CertificateIssued);
        store.RecordModuleRun(beginner, 83, "B");
        Assert.True(store.Load().Status(beginner, SampleLessons, incidents).CertificateIssued);
        Assert.Equal(4, store.Load().Statuses(SampleLessons, incidents).Count);
    }

    [Fact]
    public void Progress_on_a_lesson_or_incident_that_is_no_longer_installed_is_kept_but_not_counted()
    {
        var store = Store();
        store.RecordLesson(LessonCatalog.Grade(Beginner(), new[] { 1, 0, 1 }));
        store.RecordIncident(77, 90, "A");
        var s = store.Load().Status(Modules.Of(Difficulty.Beginner), Array.Empty<Lesson>(), Starter());
        Assert.Equal(0, s.LessonsPassed);
        Assert.Equal(0, s.IncidentsDone);
        Assert.True(store.Load().Lessons.ContainsKey(Beginner().Id));
        Assert.True(store.Load().Incidents.ContainsKey(77));
    }

    [Fact]
    public void What_next_walks_the_modules_in_order_lesson_then_incident_then_the_module_exercise()
    {
        var store = Store();
        var incidents = Starter();
        var next = store.Load().WhatNext(SampleLessons, incidents);
        Assert.Equal((NextKind.Lesson, "beginner", "t-reading-an-alert"), (next.Kind, next.Module!.Id, next.LessonId));
        Assert.Equal("Read the lesson \"Reading an alert\" in the Beginner module.", next.Text);

        store.RecordLesson(LessonCatalog.Grade(Beginner(), new[] { 0, 0, 0 }));      // tried, not passed
        next = store.Load().WhatNext(SampleLessons, incidents);
        Assert.Equal("t-reading-an-alert", next.LessonId);
        Assert.EndsWith("and pass its questions.", next.Text);

        store.RecordLesson(LessonCatalog.Grade(Beginner(), new[] { 1, 0, 1 }));
        store.RecordLesson(LessonCatalog.Grade(Beginner2(), new[] { 1, 0, 1 }));
        next = store.Load().WhatNext(SampleLessons, incidents);
        Assert.Equal((NextKind.Incident, 1), (next.Kind, next.IncidentNumber));
        Assert.Equal("Play incident 1 in the Beginner module.", next.Text);

        foreach (int n in new[] { 1, 2, 4, 5 }) store.RecordIncident(n, 70, "C");
        next = store.Load().WhatNext(SampleLessons, incidents);
        Assert.Equal(NextKind.ModuleExercise, next.Kind);
        Assert.Equal("beginner", next.Module!.Id);

        store.RecordModuleRun(Modules.Of(Difficulty.Beginner), 70, "C");
        next = store.Load().WhatNext(SampleLessons, incidents);
        Assert.Equal((NextKind.Lesson, "intermediate"), (next.Kind, next.Module!.Id));      // on to the next module's lesson
    }

    [Fact]
    public void What_next_when_everything_is_done_or_nothing_is_installed()
    {
        var store = Store();
        Assert.Equal(NextKind.Nothing, store.Load().WhatNext(Array.Empty<Lesson>(), Array.Empty<ExerciseIncident>()).Kind);

        // Incidents only (no lessons yet): the next step is an incident.
        var starter = Starter();
        Assert.Equal((NextKind.Incident, 1), (store.Load().WhatNext(Array.Empty<Lesson>(), starter).Kind, store.Load().WhatNext(Array.Empty<Lesson>(), starter).IncidentNumber));

        foreach (var i in starter) store.RecordIncident(i.Number, 90, "A");
        foreach (var m in Modules.All) store.RecordModuleRun(m, 90, "A");
        store.RecordLesson(LessonCatalog.Grade(Beginner(), new[] { 1, 0, 1 }));
        store.RecordLesson(LessonCatalog.Grade(Beginner2(), new[] { 1, 0, 1 }));
        store.RecordLesson(LessonCatalog.Grade(Intermediate(), new[] { 1, 1, 0 }));
        var done = store.Load().WhatNext(SampleLessons, starter);
        Assert.Equal(NextKind.AllDone, done.Kind);
        Assert.Contains("finished every module", done.Text);
    }

    // ------------------------------------------------------------------ from an exercise

    [Fact]
    public void A_finished_exercise_is_recorded_incident_by_incident_and_a_whole_module_earns_its_result()
    {
        var starter = Starter();
        var beginner = Modules.Of(Difficulty.Beginner);
        var mine = Modules.IncidentsOf(beginner, starter);
        var session = new ExerciseSession(mine, TeachingFixtures.ShippedRules(), beginner.SetName, fullSet: true);
        ExercisePlayer.RunToEnd(session, ScriptedLearner.ModelAnswer(mine));
        var report = ExerciseReportBuilder.Build(session, new DateOnly(2026, 12, 17), "3.10.0");

        var store = Store();
        Assert.True(store.RecordReport(report, beginner));
        var p = store.Load();
        Assert.Equal(new[] { 1, 2, 4, 5 }, p.Incidents.Keys.OrderBy(n => n));
        Assert.All(p.Incidents.Values, i => Assert.Equal(("A", 100), (i.Grade, i.Percent)));
        Assert.Equal(("A", 100), (p.Modules["beginner"].Grade, p.Modules["beginner"].Percent));

        // One incident, or an exercise that is not a module: incidents are recorded, no module result.
        var one = new ExerciseSession(new[] { starter.Single(i => i.Number == 10) }, TeachingFixtures.ShippedRules(), "x", fullSet: false);
        ExercisePlayer.RunToEnd(one, null);
        var oneReport = ExerciseReportBuilder.Build(one, new DateOnly(2026, 12, 17), "3.10.0");
        var other = new ProgressStore(Path.Combine(_folder, "other"), () => _now);
        Assert.True(other.RecordReport(oneReport, Modules.Of(Difficulty.Advanced)));
        Assert.Equal(new[] { 10 }, other.Load().Incidents.Keys);
        Assert.Empty(other.Load().Modules);
        Assert.True(other.Load().Incidents[10].Percent < 50);   // doing nothing is graded on this one incident alone
    }

    [Fact]
    public void The_progress_in_plain_words_names_each_module_lesson_and_incident_and_what_to_do_next()
    {
        var store = Store();
        var incidents = Starter();
        store.RecordLesson(LessonCatalog.Grade(Beginner(), new[] { 1, 0, 0 }));
        store.RecordLesson(LessonCatalog.Grade(Beginner2(), new[] { 0, 0, 0 }));
        store.RecordIncident(2, 91, "A");
        string text = ProgressStore.Describe(store.Load(), SampleLessons, incidents);

        Assert.Contains("Beginner module: in progress", text);
        Assert.Contains("Lessons passed: 1 of 2", text);
        Assert.Contains("Incidents played: 1 of 4 (best grade A)", text);
        Assert.Contains("lesson t-reading-an-alert: passed", text);
        Assert.Contains("lesson t-second: tried, 1 of 3 right last time", text);
        Assert.Contains("incident 2: best grade A (91%)", text);
        Assert.Contains("incident 1: not played", text);
        Assert.Contains("Mastery module: not started", text);
        Assert.Contains("Next: Read the lesson \"Reading an alert\" in the Beginner module and pass its questions.", text);
        Assert.DoesNotContain('\u2014', text);
        Assert.DoesNotContain('\u2013', text);
    }

    [Fact]
    public void A_rule_challenge_keeps_its_best_percent_never_loses_a_pass_and_comes_back_in_plain_words()
    {
        var store = Store();
        Assert.True(store.RecordChallenge(new ChallengeResult("rc-01", 55, false, _now)));
        Assert.True(store.RecordChallenge(new ChallengeResult("rc-01", 90, true, _now)));
        Assert.True(store.RecordChallenge(new ChallengeResult("rc-01", 40, false, _now)));      // a worse later attempt changes nothing
        var c = new ProgressStore(_folder).Load().Challenges["rc-01"];
        Assert.Equal((90, true), (c.Percent, c.Passed));
        Assert.Equal(1, store.Load().ChallengesPassed(new[] { "rc-01", "rc-02" }));

        Assert.False(store.RecordChallenge(new ChallengeResult("../x", 50, false, _now)));      // an id that is not a challenge id is refused
        Assert.False(store.RecordChallenge(new ChallengeResult("rc-02", 101, true, _now)));
        Assert.DoesNotContain("rc-02", store.Load().Challenges.Keys);

        string text = ProgressStore.Describe(store.Load(), SampleLessons, Starter());
        Assert.Contains("Rule-writing challenges (Mastery):", text);
        Assert.Contains("rc-01: passed, best 90%", text);

        // The progress file written before the challenges existed still reads.
        var old = ProgressStore.Parse(System.Text.Encoding.UTF8.GetBytes("{\"version\":1,\"lessons\":[],\"incidents\":[],\"modules\":[]}"), out string why);
        Assert.True(old is not null, why);
        Assert.Empty(old!.Challenges);
    }
}
