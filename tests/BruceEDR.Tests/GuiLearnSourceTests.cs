using System.Text;
using BruceEDR.Education;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The real source of the Learn pages (gui/.../Services/LearnSource.cs, compiled into the tests because it has no WPF types), run
/// against the shipped folders and against folders the tests build: what loads, what a broken folder says (the sentences the
/// command line prints), and what a rule file the learner chose may be (a network path and a file over 64 KB are refused).
/// The rule checker itself is in GuiLearnCheckerTests, which runs alone.
/// </summary>
public sealed class GuiLearnSourceTests : IDisposable
{
    private readonly List<string> _temp = new();

    public void Dispose()
    {
        foreach (var d in _temp) try { Directory.Delete(d, recursive: true); } catch { }
    }

    private string NewTemp()
    {
        string d = Path.Combine(Path.GetTempPath(), "bruce-learn-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        _temp.Add(d);
        return d;
    }

    internal static LearnFolders Shipped() => new()
    {
        Lessons = TeachingFixtures.RepoFile("Education", "lessons"),
        Incidents = TeachingFixtures.RepoFile("Replay", "scenarios", "education"),
        Challenges = TeachingFixtures.RepoFile("Education", "challenges"),
        Scenarios = TeachingFixtures.RepoFile("Replay", "scenarios"),
        Rules = TeachingFixtures.RepoFile("rules", "detection"),
        Sigma = TeachingFixtures.RepoFile("rules", "sigma"),
    };

    private LearnSource Source(LearnFolders? folders = null, string? progressFolder = null)
        => new(progressFolder ?? NewTemp(), null, folders ?? Shipped());

    // -------------------------------------------------------------- what loads

    [Fact]
    public void The_shipped_lessons_incidents_and_challenges_load_as_the_command_line_loads_them_with_no_problem()
    {
        var lib = Source().Load();

        Assert.Empty(lib.LessonProblems);
        Assert.Empty(lib.IncidentProblems);
        Assert.Empty(lib.ChallengeProblems);

        var incidents = ExerciseCatalog.LoadDirectory(Shipped().Incidents!, out _);
        Assert.Equal(incidents.Select(i => i.Number), lib.Incidents.Select(i => i.Number));
        Assert.Equal(LessonCatalog.LoadDirectory(Shipped().Lessons!, incidents, out _).Select(l => l.Id), lib.Lessons.Select(l => l.Id));
        Assert.Equal(RuleChallengeCatalog.LoadDirectory(Shipped().Challenges!, Shipped().Scenarios!, out _).Select(c => c.Id), lib.Challenges.Select(c => c.Id));
        Assert.NotEmpty(lib.Lessons);
        Assert.NotEmpty(lib.Incidents);
        Assert.NotEmpty(lib.Challenges);
        foreach (var m in Modules.All) Assert.NotEmpty(LessonCatalog.In(m, lib.Lessons));
    }

    [Fact]
    public void A_folder_that_is_not_there_is_one_plain_sentence_that_says_what_to_do_and_nothing_throws()
    {
        string nowhere = Path.Combine(NewTemp(), "nowhere");
        var lib = Source(new LearnFolders { Lessons = nowhere, Incidents = nowhere, Challenges = nowhere, Scenarios = nowhere }).Load();

        Assert.Empty(lib.Lessons);
        Assert.Equal("The lessons were not found (Education/lessons beside BruceEDR). Reinstall BruceEDR to bring them back.", Assert.Single(lib.LessonProblems));
        Assert.Empty(lib.Incidents);
        Assert.Equal("The education incidents were not found (Replay/scenarios/education beside BruceEDR). Reinstall BruceEDR to bring them back.", Assert.Single(lib.IncidentProblems));
        Assert.Empty(lib.Challenges);
        string challenge = Assert.Single(lib.ChallengeProblems);
        Assert.Contains("were not found", challenge);
        Assert.Contains("Reinstall BruceEDR", challenge);
    }

    [Fact]
    public void An_empty_folder_says_it_holds_nothing()
    {
        string empty = NewTemp();
        var lib = Source(new LearnFolders { Lessons = empty, Incidents = empty, Challenges = empty, Scenarios = TeachingFixtures.RepoFile("Replay", "scenarios") }).Load();

        Assert.Equal("The lessons folder holds no lesson.", Assert.Single(lib.LessonProblems));
        Assert.Equal("The incidents folder holds no incident.", Assert.Single(lib.IncidentProblems));
        Assert.Equal("No rule challenge was found.", Assert.Single(lib.ChallengeProblems));
    }

    [Fact]
    public void A_broken_lesson_is_named_with_its_file_the_good_ones_still_load_and_a_lesson_naming_a_missing_incident_is_caught()
    {
        string root = NewTemp();
        LessonFixtures.Folder(Path.Combine(root, "lessons"),
            ("beginner", "01-good.json", LessonFixtures.Beginner()),
            ("beginner", "02-broken.json", "{ this is not json"),
            ("intermediate", "01-lost.json", LessonFixtures.Intermediate().Replace("\"tryIncidents\": [3]", "\"tryIncidents\": [77]")));
        var lib = Source(new LearnFolders { Lessons = Path.Combine(root, "lessons"), Incidents = Shipped().Incidents, Challenges = Shipped().Challenges, Scenarios = Shipped().Scenarios }).Load();

        Assert.Equal(new[] { LessonFixtures.BeginnerId }, lib.Lessons.Where(l => l.Module.Level == BruceEDR.Education.Difficulty.Beginner).Select(l => l.Id));
        Assert.Contains(lib.LessonProblems, p => p.StartsWith("beginner/02-broken.json: not valid JSON", StringComparison.Ordinal));
        // A link to an incident that is not installed only loses the link: the lesson itself loads.
        Assert.DoesNotContain(lib.LessonProblems, p => p.StartsWith("intermediate/01-lost.json:", StringComparison.Ordinal));
        Assert.Empty(lib.Lessons.Single(l => l.Module.Level == BruceEDR.Education.Difficulty.Intermediate).TryIncidents);
    }

    [Fact]
    public void A_broken_incident_and_a_broken_challenge_are_reported_with_their_files()
    {
        string root = NewTemp();
        string incidents = Path.Combine(root, "incidents");
        string challenges = Path.Combine(root, "challenges");
        Directory.CreateDirectory(incidents);
        Directory.CreateDirectory(challenges);
        File.WriteAllText(Path.Combine(incidents, "01-bad.jsonl"), "not a trace\n");
        File.WriteAllText(Path.Combine(challenges, "rc-09-bad.json"), "{ \"id\": \"rc-09\" }");
        var lib = Source(new LearnFolders { Lessons = Shipped().Lessons, Incidents = incidents, Challenges = challenges, Scenarios = Shipped().Scenarios }).Load();

        Assert.Empty(lib.Incidents);
        Assert.NotEmpty(lib.IncidentProblems);
        Assert.Contains(lib.IncidentProblems, p => p.Contains("01-bad.jsonl", StringComparison.Ordinal));
        Assert.Empty(lib.Challenges);
        Assert.Contains(lib.ChallengeProblems, p => p.StartsWith("rc-09-bad.json", StringComparison.Ordinal));
        // With no incident installed the lessons still load; they only lose their "Try incident" links.
        Assert.Empty(lib.LessonProblems);
        Assert.NotEmpty(lib.Lessons);
        Assert.All(lib.Lessons, l => Assert.Empty(l.TryIncidents));
    }

    // -------------------------------------------------------------- a rule file the learner chose

    [Theory]
    [InlineData(@"\\server\share\rule.json")]
    [InlineData("//server/share/rule.json")]
    [InlineData(@"\\?\C:\rules\rule.json")]
    public void A_rule_file_on_a_network_path_is_refused_as_the_command_line_refuses_it(string path)
    {
        var read = Source().ReadRuleFile(path);

        Assert.False(read.Ok);
        Assert.Equal("", read.Text);
        Assert.Equal("A rule file on a network path is not read. Copy it to this PC and choose that copy.", read.Problem);
    }

    [Fact]
    public void A_rule_file_over_64_KB_is_refused_unread_and_one_of_exactly_64_KB_is_read()
    {
        string dir = NewTemp();
        string big = Path.Combine(dir, "big.json");
        string exact = Path.Combine(dir, "exact.json");
        File.WriteAllBytes(big, Enumerable.Repeat((byte)' ', RuleChallengeChecker.MaxBytes + 1).ToArray());
        File.WriteAllBytes(exact, Enumerable.Repeat((byte)' ', RuleChallengeChecker.MaxBytes).ToArray());
        var source = Source();

        var refused = source.ReadRuleFile(big);
        Assert.False(refused.Ok);
        Assert.Equal("big.json", refused.FileName);
        Assert.Equal("The rule file is more than 64 KB; a challenge reads at most 64 KB. A detection rule is a few lines.", refused.Problem);

        var read = source.ReadRuleFile(exact);
        Assert.True(read.Ok);
        Assert.Equal(RuleChallengeChecker.MaxBytes, read.Text.Length);
    }

    [Fact]
    public void A_rule_file_is_read_as_text_a_missing_one_and_a_folder_and_an_empty_path_are_sentences_and_none_throws()
    {
        string dir = NewTemp();
        string file = Path.Combine(dir, "my-rule.json");
        File.WriteAllBytes(file, new UTF8Encoding(true).GetPreamble().Concat(Encoding.UTF8.GetBytes("{ \"id\": \"mine\" }")).ToArray());
        var source = Source();

        var read = source.ReadRuleFile(file);
        Assert.True(read.Ok);
        Assert.Equal("my-rule.json", read.FileName);
        Assert.Equal("{ \"id\": \"mine\" }", read.Text);        // the byte order mark is not part of the text

        var missing = source.ReadRuleFile(Path.Combine(dir, "missing.json"));
        Assert.Equal("The rule file 'missing.json' was not found.", missing.Problem);
        Assert.Equal("The rule file 'sub' was not found.", source.ReadRuleFile(Path.Combine(Directory.CreateDirectory(Path.Combine(dir, "sub")).FullName)).Problem);
        Assert.Equal("Choose a rule file first.", source.ReadRuleFile("  ").Problem);
        Assert.Equal("Choose a rule file first.", source.ReadRuleFile(null!).Problem);
        Assert.DoesNotContain(dir, missing.Problem, StringComparison.Ordinal);   // the file's name, not where it is
    }

    [Fact]
    public void A_rule_file_that_is_locked_for_writing_by_another_program_can_still_be_read()
    {
        string file = Path.Combine(NewTemp(), "open-in-an-editor.json");
        File.WriteAllText(file, "{ }");
        using var editor = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);

        Assert.Equal("{ }", Source().ReadRuleFile(file).Text);
    }

    // -------------------------------------------------------------- the folder for certificates and the progress file

    [Fact]
    public void Certificates_are_offered_Documents_BruceEDR_exercises_unless_told_otherwise()
    {
        Assert.Equal(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "BruceEDR exercises"), Source().CertificateFolder);
        Assert.Equal(@"D:\certs", Source(new LearnFolders { CertificateFolder = @"D:\certs" }).CertificateFolder);
    }

    [Fact]
    public void The_progress_calls_go_to_the_same_store_the_command_line_uses_and_a_file_problem_is_a_false_with_a_sentence()
    {
        string folder = NewTemp();
        var progress = Source(progressFolder: folder).Progress;

        Assert.True(progress.Load().IsEmpty);
        Assert.True(progress.RecordLessonRead("t-reading-an-alert"));
        Assert.Equal("", progress.LastError);
        Assert.True(File.Exists(Path.Combine(folder, ProgressStore.FileName)));
        Assert.True(new ProgressStore(folder).Load().Lessons.ContainsKey("t-reading-an-alert"));
        Assert.True(progress.RecordChallenge(new ChallengeResult("rc-01", 80, true, DateTime.UtcNow)));
        Assert.True(progress.Load().Challenges["rc-01"].Passed);
        Assert.True(progress.Reset());
        Assert.False(File.Exists(Path.Combine(folder, ProgressStore.FileName)));

        // A folder that is really a file: nothing can be written, and nothing throws.
        string notAFolder = Path.Combine(NewTemp(), "file.txt");
        File.WriteAllText(notAFolder, "x");
        var stuck = Source(progressFolder: notAFolder).Progress;
        Assert.False(stuck.RecordLessonRead("t-reading-an-alert"));
        Assert.NotEqual("", stuck.LastError);
        Assert.True(stuck.Load().IsEmpty);
    }

    // -------------------------------------------------------------- what the file may do

    [Fact]
    public void The_source_has_no_window_no_network_no_process_and_does_not_reach_for_the_app_folders()
    {
        string code = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Services", "LearnSource.cs"));
        // It is compiled into the tests, so it takes its folders and its log as arguments.
        foreach (var forbidden in new[] { "HttpClient", "Process.Start", "Registry", "System.Windows", "AppPaths", "AppLog", "File.Write", "File.Delete", "Directory.Delete" })
            Assert.False(code.Contains(forbidden, StringComparison.Ordinal), $"LearnSource.cs contains '{forbidden}'");
        Assert.Contains("RuleChallengeChecker.MaxBytes", code);
        Assert.Contains("RuleChallengeChecker.Check(challenge, ruleText, _checkEnvironment)", code);
        // The checker is given no progress store: the page records each result once.
        Assert.DoesNotContain("Progress =", code.Split("_checkEnvironment = new RuleChallengeEnvironment")[1].Split("};")[0], StringComparison.Ordinal);
    }
}
