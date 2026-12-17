using BruceEDR.Education;

namespace BruceEDR.Gui.ViewModels;

// The seam between the Learn pages and this PC. Plain C# with no WPF types, like everything under ViewModels/Learn: the real
// one is Services/LearnSource.cs, and the tests pass a fake. Every method here blocks (it reads or writes files), so the
// view models call them on a background task and never on the UI thread.

/// <summary>
/// The learner's progress file, through the calls the command line makes (<see cref="ProgressStore"/>). Every call returns
/// true when the state on disk is what was asked for, and false with <see cref="LastError"/> saying why; none throws for a
/// file problem.
/// </summary>
public interface IEducationProgress
{
    /// <summary>The progress as it stands on disk. A missing or unusable file reads as empty.</summary>
    EducationProgress Load();
    bool RecordLessonRead(string lessonId);
    bool RecordLesson(LessonResult result);
    bool RecordChallenge(ChallengeResult result);
    /// <summary>A finished exercise: each incident in it, and the module result when <paramref name="module"/> is given and the whole module was played.</summary>
    bool RecordReport(ExerciseReport report, EducationModule? module);
    /// <summary>Forgets everything: deletes the progress file.</summary>
    bool Reset();
    /// <summary>Why the last call returned false, in a sentence; empty after one that worked.</summary>
    string LastError { get; }
}

/// <summary>
/// What the Learn pages teach with, as the source read it: the lessons, the incidents and the rule challenges, each with the
/// problems found in its folder. The command line shows none of a folder when any file in it is broken; the Learn pages do
/// the same (<see cref="LearnViewModel"/>).
/// </summary>
public sealed record LearnLibrary(
    IReadOnlyList<Lesson> Lessons, IReadOnlyList<string> LessonProblems,
    IReadOnlyList<ExerciseIncident> Incidents, IReadOnlyList<string> IncidentProblems,
    IReadOnlyList<RuleChallenge> Challenges, IReadOnlyList<string> ChallengeProblems)
{
    public static readonly LearnLibrary Empty = new(
        Array.Empty<Lesson>(), Array.Empty<string>(), Array.Empty<ExerciseIncident>(), Array.Empty<string>(),
        Array.Empty<RuleChallenge>(), Array.Empty<string>());
}

/// <summary>A rule file the learner chose: its text, or a plain sentence saying why it was not read.</summary>
public sealed record RuleFileRead(string FileName, string Text, string Problem)
{
    public bool Ok => Problem.Length == 0;
}

/// <summary>
/// Everything the Learn pages need from the machine. The real one is Services/LearnSource.cs; the tests pass a fake.
/// Nothing here monitors, contains or changes anything on this PC: the only file ever written is the progress file.
/// </summary>
public interface ILearnSource
{
    /// <summary>Reads the lessons, the incidents and the rule challenges. Never throws: a problem is a sentence in the result.</summary>
    LearnLibrary Load();

    /// <summary>The learner's progress file.</summary>
    IEducationProgress Progress { get; }

    /// <summary>
    /// Grades a rule the learner wrote against a challenge, with the checker's own time budget. Records nothing: the page
    /// records the result once, through <see cref="Progress"/>. Never throws for what the learner wrote.
    /// </summary>
    ChallengeGrade Check(RuleChallenge challenge, string ruleText, CancellationToken cancel);

    /// <summary>The events of a challenge's replay, in time order. Empty when the replay cannot be read.</summary>
    IReadOnlyList<ChallengeEvent> Events(RuleChallenge challenge);

    /// <summary>
    /// Reads a rule file the learner chose, as <c>BruceEDR.exe --rule-challenge ... --rule</c> does: a network path is refused,
    /// a file over 64 KB is refused, nothing is executed. Never throws.
    /// </summary>
    RuleFileRead ReadRuleFile(string path);

    /// <summary>Where the save dialogs for a certificate open: Documents\BruceEDR exercises.</summary>
    string CertificateFolder { get; }
}

/// <summary>A yes or no the Learn pages ask the learner, through whatever dialog the view uses.</summary>
public sealed record LearnConfirmation(string Title, string Message, string ConfirmLabel, string CancelLabel);
