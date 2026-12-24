using System.Text;
using BruceEDR.Core;
using BruceEDR.Education;
using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// <c>--exercise</c> and <c>--verify-certificate</c>: what they accept, what they write, and that the exercise code has
/// no way to reach the monitors or act on this PC.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class EducationCommandLineTests : IDisposable
{
    private readonly string _out = Path.Combine(Path.GetTempPath(), "bruce-edu-" + Guid.NewGuid().ToString("N"));
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-cert-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_out, recursive: true); } catch { }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private static string Dir() => TeachingFixtures.RepoFile("Replay", "scenarios", "education");

    private static IReadOnlyList<ExerciseIncident> Shipped()
    {
        var list = ExerciseCatalog.LoadDirectory(Dir(), out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        return list;
    }

    private ExerciseEnvironment Env() => new()
    {
        IncidentsDirectory = Dir(),
        RulesDirectory = TeachingFixtures.RepoFile("rules", "detection"),
        Machine = () => new MachineIdentity("0123-4567-89AB-CDEF", false),
        Clock = new ManualClock(new DateTime(2026, 12, 13, 9, 30, 0, DateTimeKind.Utc)),
    };

    [Fact]
    public void The_command_plays_the_set_with_a_scripted_learner_and_writes_only_the_report_and_a_certificate_that_verifies()
    {
        var output = new StringWriter();
        int exit = ExerciseCommandLine.Run(new[] { "--exercise", "--learner", "model-answer", "--out", _out }, TextReader.Null, output, Env());
        string text = output.ToString();
        Assert.True(exit == 0, text);
        Assert.Contains("No monitor runs and nothing on this PC is touched.", text);
        Assert.Contains("Grade: A (100%)", text);

        var files = Directory.GetFiles(_out).Select(f => Path.GetFileName(f)).OrderBy(n => n, StringComparer.Ordinal).ToArray();
        Assert.Equal(new[] { "exercise-certificate-20261213-093000.pdf", "exercise-report-20261213-093000.md" }, files);
        string md = File.ReadAllText(Path.Combine(_out, files[1]));
        var starter = ExerciseCatalog.StarterSet(Shipped());
        foreach (var i in starter) Assert.Contains($"### {i.Number}. {i.Info.Title}", md);
        Assert.Equal(starter.Count, System.Text.RegularExpressions.Regex.Matches(md, @"^### \d+\. ", System.Text.RegularExpressions.RegexOptions.Multiline).Count);

        var verify = new StringWriter();
        Assert.Equal(0, ExerciseCommandLine.Verify(Path.Combine(_out, files[0]), verify));
        Assert.Contains("0123-4567-89AB-CDEF", verify.ToString());
        Assert.Contains($"BruceEDR starter set ({starter.Count} incidents)", verify.ToString());
    }

    /// <summary>The shipped incidents plus one more (a copy of the first, numbered 99 and made a Mastery incident), in a temp folder.</summary>
    private string DirWithAnEleventh()
    {
        string dir = Path.Combine(_dir, "incidents");
        Directory.CreateDirectory(dir);
        foreach (var f in Directory.GetFiles(Dir(), "*.jsonl")) File.Copy(f, Path.Combine(dir, Path.GetFileName(f)));
        string text = File.ReadAllText(Path.Combine(Dir(), "01-phishing-macro-cradle.jsonl"));
        text = System.Text.RegularExpressions.Regex.Replace(text, "\"order\":\\s*1\\b", "\"order\":99");
        text = text.Replace("\"name\":\"edu-01-phishing-macro-cradle\"", "\"name\":\"edu-99-extra\"");
        text = System.Text.RegularExpressions.Regex.Replace(text, "\"difficulty\":\\s*\"[a-z]+\"", "\"difficulty\":\"mastery\"");
        File.WriteAllText(Path.Combine(dir, "99-extra.jsonl"), text);
        return dir;
    }

    [Fact]
    public void Without_a_module_the_set_is_the_starter_set_of_ten_however_many_incidents_ship_and_a_number_still_plays_one()
    {
        var env = Env() with { IncidentsDirectory = DirWithAnEleventh() };
        var output = new StringWriter();
        Assert.Equal(0, ExerciseCommandLine.Run(new[] { "--exercise", "--learner", "model-answer", "--out", _out }, TextReader.Null, output, env));
        string text = output.ToString();
        Assert.Contains("10 incident(s)", text);
        Assert.Contains("Grade: A (100%)", text);
        var report = Directory.GetFiles(_out, "*.md").Single();
        Assert.DoesNotContain("### 99.", File.ReadAllText(report));
        var verify = new StringWriter();
        Assert.Equal(0, ExerciseCommandLine.Verify(Directory.GetFiles(_out, "*.pdf").Single(), verify));
        Assert.Contains("BruceEDR starter set (10 incidents)", verify.ToString());

        var one = new StringWriter();
        string outOne = Path.Combine(_out, "one");
        Assert.Equal(0, ExerciseCommandLine.Run(new[] { "--exercise", "11", "--learner", "model-answer", "--out", outOne }, TextReader.Null, one, env));
        Assert.Contains("1 incident(s)", one.ToString());
        Assert.Contains("### 11. ", File.ReadAllText(Directory.GetFiles(outOne, "*.md").Single()));
    }

    [Fact]
    public void One_incident_earns_a_report_and_no_certificate()
    {
        var output = new StringWriter();
        int exit = ExerciseCommandLine.Run(new[] { "--exercise", "10", "--learner", "model-answer", "--out", _out }, TextReader.Null, output, Env());
        Assert.True(exit == 0, output.ToString());
        Assert.Single(Directory.GetFiles(_out));
        Assert.Contains("A certificate is for the whole set", output.ToString());
    }

    [Fact]
    public void A_typed_finish_ends_an_interactive_run_on_an_injected_clock()
    {
        var clock = new ManualClock(new DateTime(2026, 12, 13, 9, 30, 0, DateTimeKind.Utc));
        var env = Env() with { Clock = clock, Delay = (t, _) => { clock.Advance(t); Thread.Sleep(1); return Task.CompletedTask; } };
        var output = new StringWriter();
        var input = new StringReader("status\nfinish\n");
        int exit = ExerciseCommandLine.Run(new[] { "--exercise", "--speed", "50", "--out", _out }, input, output, env);
        string text = output.ToString();
        Assert.True(exit == 0, text);
        Assert.Contains("exercise over: you finished the exercise", text);
        Assert.Contains("Grade: ", text);
        Assert.Equal(2, Directory.GetFiles(_out).Length);
    }

    [Theory]
    [InlineData("--exercise", "42")]
    [InlineData("--exercise", "--speed", "0")]
    [InlineData("--exercise", "--speed", "fast")]
    [InlineData("--exercise", "--speed", "101")]
    public void Bad_arguments_start_nothing(params string[] args)
    {
        var output = new StringWriter();
        Assert.Equal(2, ExerciseCommandLine.Run(args.Concat(new[] { "--out", _out }).ToArray(), TextReader.Null, output, Env()));
        Assert.False(Directory.Exists(_out) && Directory.GetFiles(_out).Length > 0);
    }

    [Fact]
    public void A_broken_learner_script_starts_nothing()
    {
        Directory.CreateDirectory(_out);
        string script = Path.Combine(_out, "learner.json");
        File.WriteAllText(script, """{"actions":[{"incident":1,"do":"panic","at":3}]}""");
        var output = new StringWriter();
        Assert.Equal(2, ExerciseCommandLine.Run(new[] { "--exercise", "--learner", script, "--out", _out }, TextReader.Null, output, Env()));
        Assert.Contains("could not be used", output.ToString());
        Assert.Single(Directory.GetFiles(_out));
    }

    [Fact]
    public void A_report_that_cannot_be_written_still_gives_the_grade_and_saves_the_progress()
    {
        string outDir = Path.Combine(_dir, "out"), progress = Path.Combine(_dir, "progress");
        // A folder where the report's file should go stands in for any reason the write is refused at the end.
        Directory.CreateDirectory(Path.Combine(outDir, "exercise-report-20261213-093000.md"));
        var env = new ExerciseEnvironment
        {
            IncidentsDirectory = Dir(), RulesDirectory = TeachingFixtures.RepoFile("rules", "detection"),
            Machine = () => new MachineIdentity("0123-4567-89AB-CDEF", false),
            Clock = new ManualClock(new DateTime(2026, 12, 13, 9, 30, 0, DateTimeKind.Utc)), ProgressFolder = progress,
        };
        var w = new StringWriter();

        int exit = ExerciseCommandLine.Run(new[] { "--exercise", "--module", "beginner", "--learner", "model-answer", "--out", outDir }, TextReader.Null, w, env);

        Assert.Equal(2, exit);
        Assert.Contains("Grade:", w.ToString());
        Assert.Contains("could not be written", w.ToString());
        Assert.Contains("--out", w.ToString());
        Assert.NotEmpty(Directory.GetFiles(progress));
        Assert.Single(Directory.GetFiles(outDir, "*.pdf"));   // the certificate is another file, and it could be written
    }

    [Fact]
    public void The_verify_command_reports_genuine_edited_and_unreadable_files_with_distinct_exit_codes()
    {
        Directory.CreateDirectory(_dir);
        string good = Path.Combine(_dir, "good.pdf"), bad = Path.Combine(_dir, "bad.pdf");
        byte[] pdf = CertificatePdf.Write(EducationCertificateTests.Sample(random: true));
        File.WriteAllBytes(good, pdf);
        File.WriteAllBytes(bad, Encoding.Latin1.GetBytes(Encoding.Latin1.GetString(pdf).Replace("Grade: B", "Grade: A")));

        var w = new StringWriter();
        Assert.Equal(0, ExerciseCommandLine.Verify(good, w));
        Assert.Contains("(random)", w.ToString());
        Assert.Contains("cannot rule out a determined forger", w.ToString());
        Assert.Equal(1, ExerciseCommandLine.Verify(bad, new StringWriter()));
        Assert.Equal(2, ExerciseCommandLine.Verify(Path.Combine(_dir, "missing.pdf"), new StringWriter()));
    }

    [Theory]
    [InlineData(new[] { "--exercise" }, LaunchMode.Exercise)]
    [InlineData(new[] { "--exercise", "3" }, LaunchMode.Exercise)]
    [InlineData(new[] { "--exercise", "3", "--speed", "10" }, LaunchMode.Exercise)]
    [InlineData(new[] { "--exercise", "--learner", "model-answer", "--out", "x" }, LaunchMode.Exercise)]
    [InlineData(new[] { "--verify-certificate", "c.pdf" }, LaunchMode.VerifyCertificate)]
    [InlineData(new[] { "--exercise", "--selftest" }, LaunchMode.Invalid)]
    [InlineData(new[] { "--verify-certificate" }, LaunchMode.Invalid)]
    [InlineData(new[] { "--exercise", "--speed" }, LaunchMode.Invalid)]
    [InlineData(new[] { "--excercise" }, LaunchMode.Invalid)]
    public void The_command_line_knows_the_exercise_and_the_certificate_check(string[] args, LaunchMode expected)
        => Assert.Equal(expected, LaunchModes.Resolve(args, runningAsService: false));

    [Fact]
    public void A_missing_speed_says_it_wants_a_number()
        => Assert.Contains("--speed <n>", LaunchModes.Problem(new[] { "--exercise", "--speed" }));

    [Fact]
    public void The_education_code_cannot_start_a_monitor_or_act_on_this_pc()
    {
        // A source guard: the exercise is a replay, so it must not reach the host, the monitors or the response code.
        var files = Directory.GetFiles(TeachingFixtures.RepoFile("Education"), "*.cs")
            .Append(TeachingFixtures.RepoFile("Hosting", "ExerciseCommandLine.cs"));
        foreach (var f in files)
        {
            string text = File.ReadAllText(f);
            foreach (var banned in new[] { "BruceHost", "Composition", "ResponseManager", "Process.Start", "Monitoring.", "NetworkIsolation", "SuspendLedger" })
                Assert.False(text.Contains(banned, StringComparison.Ordinal), $"{Path.GetFileName(f)} mentions {banned}");
        }
    }

}
