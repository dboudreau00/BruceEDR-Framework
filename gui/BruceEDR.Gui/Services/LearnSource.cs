using System.IO;
using System.Text;
using BruceEDR.Education;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Services;

// This file has no WPF types and does not reach for the app's own folder or log helpers, on purpose: the test project compiles it
// (see BruceEDR.Tests.csproj) and runs it against folders it builds, so what the Learn pages read and refuse is tested for real.

/// <summary>Where the Learn pages read from. Every folder is optional: null means the shipped one beside the program.</summary>
internal sealed record LearnFolders
{
    public string? Lessons { get; init; }
    public string? Incidents { get; init; }
    public string? Challenges { get; init; }
    /// <summary>The <c>Replay/scenarios</c> folder (the challenge replays are in its <c>challenges</c> folder).</summary>
    public string? Scenarios { get; init; }
    public string? Rules { get; init; }
    public string? Sigma { get; init; }
    public string? CertificateFolder { get; init; }
}

/// <summary>The progress file through <see cref="ProgressStore"/>, the same class the command line uses.</summary>
internal sealed class StoreProgress : IEducationProgress
{
    private readonly ProgressStore _store;

    public StoreProgress(ProgressStore store) => _store = store;

    /// <param name="folder">The folder of <c>education-progress.json</c>: the app's data folder.</param>
    /// <param name="log">Told, in plain words, when the file is set aside or cannot be written (the app log).</param>
    public StoreProgress(string folder, Action<string>? log = null) : this(new ProgressStore(folder, null, log)) { }

    public EducationProgress Load() => _store.Load();
    public bool RecordLessonRead(string lessonId) => _store.RecordLessonRead(lessonId);
    public bool RecordLesson(LessonResult result) => _store.RecordLesson(result);
    public bool RecordChallenge(ChallengeResult result) => _store.RecordChallenge(result);
    public bool RecordReport(ExerciseReport report, EducationModule? module) => _store.RecordReport(report, module);
    public bool Reset() => _store.Reset();
    public string LastError => _store.LastError;
}

/// <summary>
/// The machine's side of the Learn pages (see <see cref="LearnViewModel"/>): the lessons, incidents and rule challenges as
/// the command line loads them, the progress file, the rule checker and the rule file the learner chose. It starts nothing,
/// monitors nothing and writes only the progress file. Called off the UI thread.
/// </summary>
internal sealed class LearnSource : ILearnSource
{
    private readonly LearnFolders _folders;
    private readonly RuleChallengeEnvironment _checkEnvironment;

    /// <param name="progressFolder">Where <c>education-progress.json</c> lives: the app's data folder.</param>
    /// <param name="log">The app log, told when the progress file is set aside.</param>
    public LearnSource(string progressFolder, Action<string>? log = null, LearnFolders? folders = null)
        : this(new StoreProgress(progressFolder, log), folders) { }

    public LearnSource(IEducationProgress progress, LearnFolders? folders = null)
    {
        Progress = progress;
        _folders = folders ?? new LearnFolders();
        // The checker records nothing itself (Progress stays null): the page records each result once, through Progress.
        _checkEnvironment = new RuleChallengeEnvironment
        {
            ChallengesDirectory = _folders.Challenges,
            ScenariosDirectory = _folders.Scenarios,
            RulesDirectory = _folders.Rules,
            SigmaDirectory = _folders.Sigma,
        };
    }

    public IEducationProgress Progress { get; }

    public string CertificateFolder => _folders.CertificateFolder
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "BruceEDR exercises");

    // ------------------------------------------------------------------ what there is to learn

    public LearnLibrary Load()
    {
        var incidents = LoadIncidents(out var incidentProblems, out bool incidentsFound);
        var lessons = LoadLessons(incidentsFound ? incidents : null, out var lessonProblems);
        var challenges = LoadChallenges(out var challengeProblems);
        return new LearnLibrary(lessons, lessonProblems, incidents, incidentProblems, challenges, challengeProblems);
    }

    private IReadOnlyList<ExerciseIncident> LoadIncidents(out IReadOnlyList<string> problems, out bool found)
    {
        found = false;
        try
        {
            string? dir = _folders.Incidents ?? ExerciseCatalog.DefaultDirectory();
            if (dir is null || !Directory.Exists(dir))
            {
                problems = new[] { $"The education incidents were not found ({ExerciseCatalog.RelativeDirectory} beside BruceEDR). Reinstall BruceEDR to bring them back." };
                return Array.Empty<ExerciseIncident>();
            }
            found = true;
            var list = ExerciseCatalog.LoadDirectory(dir, out var p);
            problems = list.Count == 0 && p.Count == 0 ? new[] { "The incidents folder holds no incident." } : p;
            return list;
        }
        catch (Exception ex)
        {
            problems = new[] { "The education incidents could not be read: " + ex.Message };
            return Array.Empty<ExerciseIncident>();
        }
    }

    private IReadOnlyList<Lesson> LoadLessons(IReadOnlyList<ExerciseIncident>? incidents, out IReadOnlyList<string> problems)
    {
        try
        {
            string? dir = _folders.Lessons ?? LessonCatalog.DefaultDirectory();
            if (dir is null || !Directory.Exists(dir))
            {
                problems = new[] { $"The lessons were not found ({LessonCatalog.RelativeDirectory} beside BruceEDR). Reinstall BruceEDR to bring them back." };
                return Array.Empty<Lesson>();
            }
            // The incidents are passed so a lesson that sends the learner to an incident that does not exist is caught.
            var list = LessonCatalog.LoadDirectory(dir, incidents, out var p);
            problems = list.Count == 0 && p.Count == 0 ? new[] { "The lessons folder holds no lesson." } : p;
            return list;
        }
        catch (Exception ex)
        {
            problems = new[] { "The lessons could not be read: " + ex.Message };
            return Array.Empty<Lesson>();
        }
    }

    private IReadOnlyList<RuleChallenge> LoadChallenges(out IReadOnlyList<string> problems)
    {
        try
        {
            var list = RuleChallengeCatalog.Load(_checkEnvironment, out var p);
            problems = list.Count == 0 && p.Count == 0 ? new[] { "No rule challenge was found." } : p;
            return list;
        }
        catch (Exception ex)
        {
            problems = new[] { "The rule challenges could not be read: " + ex.Message };
            return Array.Empty<RuleChallenge>();
        }
    }

    // ------------------------------------------------------------------ the rule challenges

    public ChallengeGrade Check(RuleChallenge challenge, string ruleText, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        return RuleChallengeChecker.Check(challenge, ruleText, _checkEnvironment);
    }

    public IReadOnlyList<ChallengeEvent> Events(RuleChallenge challenge) => RuleChallengeCatalog.Events(challenge);

    public RuleFileRead ReadRuleFile(string path)
    {
        string name = path is null ? "" : Path.GetFileName(path);
        RuleFileRead Refused(string why) => new(name, "", why);
        if (string.IsNullOrWhiteSpace(path)) return Refused("Choose a rule file first.");

        // As the command line does: a path on the network is not read, whatever is behind it.
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
            return Refused("A rule file on a network path is not read. Copy it to this PC and choose that copy.");
        try
        {
            if (!File.Exists(path)) return Refused($"The rule file '{name}' was not found.");

            // Read at most one byte more than the limit, so a file that grows after it was looked at is refused too.
            int limit = RuleChallengeChecker.MaxBytes;
            var buffer = new byte[limit + 1];
            int count = 0;
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                int n;
                while (count < buffer.Length && (n = stream.Read(buffer, count, buffer.Length - count)) > 0) count += n;
            }
            if (count > limit)
                return Refused($"The rule file is more than {limit / 1024} KB; a challenge reads at most {limit / 1024} KB. A detection rule is a few lines.");
            using var reader = new StreamReader(new MemoryStream(buffer, 0, count), new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
            return new RuleFileRead(name, reader.ReadToEnd(), "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return Refused($"The rule file '{name}' could not be read: {ex.Message}");
        }
    }
}
