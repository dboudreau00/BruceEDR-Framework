using System.Globalization;
using System.Windows.Input;
using BruceEDR.Education;

namespace BruceEDR.Gui.ViewModels;

/// <summary>Where a module stands for the learner, as its card says it.</summary>
public enum LearnModuleState
{
    /// <summary>Nothing is installed for the module (no lesson, incident or challenge loaded).</summary>
    Unavailable,
    NotStarted,
    InProgress,
    /// <summary>Every lesson passed, every incident played, every challenge passed, and the module exercise finished.</summary>
    Completed,
}

/// <summary>
/// One of the four module cards on the Learn home page: the module's name and who it is for, what is in it, how far the
/// learner is, the best grade, whether the certificate was earned, and a primary button that says Start, Continue or Review
/// according to the real state.
/// </summary>
public sealed class LearnModuleCard : ScoutObservable
{
    /// <summary>What a screen reader says for a row of this kind: its content, not the type name.</summary>
    public override string ToString() => $"{Name} module";

    private readonly LearnViewModel _owner;

    internal LearnModuleCard(LearnViewModel owner, EducationModule module)
    {
        _owner = owner;
        Module = module;
        OpenCommand = new ScoutCommand(() => _ = _owner.OpenModuleAsync(module.Id), () => _state != LearnModuleState.Unavailable);
        PlayCommand = new ScoutCommand(() => _ = _owner.PlayModuleAsync(module.Id), () => _incidentCount > 0);
        _countsLine = "";
        _progressLine = "";
        _bestGradeLine = "No grade yet";
        _certificateLine = "";
        _stateText = "";
        _stateLevel = "plain";
        _primaryLabel = "Start";
        _automationName = $"Start the {module.Name} module";
    }

    internal EducationModule Module { get; }

    /// <summary>The lower-case id: beginner, intermediate, advanced or mastery. What the commands take.</summary>
    public string Id => Module.Id;
    public string Name => Module.Name;
    /// <summary>One sentence: who the module is for.</summary>
    public string Audience => Module.Audience;
    /// <summary>1 to 4, the order a learner meets the modules in.</summary>
    public int Number => Modules.All.ToList().FindIndex(m => m.Level == Module.Level) + 1;

    /// <summary>Opens the module's page. Its label is <see cref="PrimaryLabel"/>.</summary>
    public ICommand OpenCommand { get; }
    /// <summary>Hands the whole module to the Exercises page.</summary>
    public ICommand PlayCommand { get; }

    private int _lessonCount, _incidentCount, _challengeCount, _lessonsPassed, _incidentsDone, _challengesPassed;
    public int LessonCount { get => _lessonCount; private set => Set(ref _lessonCount, value); }
    public int IncidentCount { get => _incidentCount; private set => Set(ref _incidentCount, value); }
    /// <summary>The rule-writing challenges: Mastery only, 0 for the others.</summary>
    public int ChallengeCount { get => _challengeCount; private set => Set(ref _challengeCount, value); }
    public int LessonsPassed { get => _lessonsPassed; private set => Set(ref _lessonsPassed, value); }
    public int IncidentsDone { get => _incidentsDone; private set => Set(ref _incidentsDone, value); }
    public int ChallengesPassed { get => _challengesPassed; private set => Set(ref _challengesPassed, value); }

    private string _countsLine;
    /// <summary>"5 lessons, 4 incidents": what is in the module, with the rule challenges when it has them.</summary>
    public string CountsLine { get => _countsLine; private set => Set(ref _countsLine, value); }

    private double _progressFraction;
    /// <summary>0 to 1: lessons passed, incidents played and challenges passed, over all of them.</summary>
    public double ProgressFraction { get => _progressFraction; private set => Set(ref _progressFraction, value); }

    private int _progressPercent;
    public int ProgressPercent { get => _progressPercent; private set => Set(ref _progressPercent, value); }

    private string _progressLine;
    /// <summary>"3 of 9 done".</summary>
    public string ProgressLine { get => _progressLine; private set => Set(ref _progressLine, value); }

    private string _bestGrade = "";
    /// <summary>The best grade letter over the module's incidents and its module exercise, or empty when none was played.</summary>
    public string BestGrade { get => _bestGrade; private set => Set(ref _bestGrade, value); }

    private string _bestGradeLine;
    public string BestGradeLine { get => _bestGradeLine; private set => Set(ref _bestGradeLine, value); }

    private bool _certificateEarned;
    public bool CertificateEarned { get => _certificateEarned; private set => Set(ref _certificateEarned, value); }

    private string _certificateLine;
    /// <summary>"Certificate earned: grade B" or what it takes to earn it.</summary>
    public string CertificateLine { get => _certificateLine; private set => Set(ref _certificateLine, value); }

    private LearnModuleState _state = LearnModuleState.Unavailable;
    public LearnModuleState State { get => _state; private set => Set(ref _state, value); }

    private string _stateText;
    /// <summary>"Not started", "In progress", "Completed" or "Not installed".</summary>
    public string StateText { get => _stateText; private set => Set(ref _stateText, value); }

    private string _stateLevel;
    /// <summary>plain, watch or safe, with the words the other pages colour by.</summary>
    public string StateLevel { get => _stateLevel; private set => Set(ref _stateLevel, value); }

    private string _primaryLabel;
    /// <summary>Start, Continue or Review.</summary>
    public string PrimaryLabel { get => _primaryLabel; private set => Set(ref _primaryLabel, value); }

    private string _automationName;
    /// <summary>The name a screen reader says for the primary button: "Continue the Beginner module. 5 lessons, 4 incidents. 3 of 9 done."</summary>
    public string AutomationName { get => _automationName; private set => Set(ref _automationName, value); }

    private bool _isRecommended;
    /// <summary>This module holds the step the "what next" line recommends.</summary>
    public bool IsRecommended { get => _isRecommended; private set => Set(ref _isRecommended, value); }

    internal void Apply(LearnSnapshot s)
    {
        var status = s.StatusOf(Module);
        int challenges = s.ChallengesOf(Module).Count;
        int challengesPassed = s.ChallengesPassed(Module);
        int challengesTried = s.ChallengesTried(Module);
        LessonCount = status.LessonsTotal;
        IncidentCount = status.IncidentsTotal;
        ChallengeCount = challenges;
        LessonsPassed = status.LessonsPassed;
        IncidentsDone = status.IncidentsDone;
        ChallengesPassed = challengesPassed;

        int total = status.LessonsTotal + status.IncidentsTotal + challenges;
        int done = status.LessonsPassed + status.IncidentsDone + challengesPassed;
        var parts = new List<string>();
        if (status.LessonsTotal > 0) parts.Add(LearnViewModel.Count(status.LessonsTotal, "lesson"));
        if (status.IncidentsTotal > 0) parts.Add(LearnViewModel.Count(status.IncidentsTotal, "incident"));
        if (challenges > 0) parts.Add(LearnViewModel.Count(challenges, "rule challenge"));
        CountsLine = parts.Count > 0 ? string.Join(", ", parts) : "Nothing is installed for this module yet.";
        ProgressFraction = total == 0 ? 0 : (double)done / total;
        ProgressPercent = total == 0 ? 0 : (int)Math.Round(100.0 * done / total);
        ProgressLine = total == 0 ? "" : $"{done.ToString(CultureInfo.InvariantCulture)} of {total.ToString(CultureInfo.InvariantCulture)} done";

        // The best grade is the best of the module's incidents and its module exercise, by percent.
        var best = status.Incidents.Where(i => i.Best is not null).Select(i => (i.Best!.Percent, i.Best.Grade)).ToList();
        if (status.Result is { } run) best.Add((run.Percent, run.Grade));
        var top = best.Count == 0 ? default : best.OrderByDescending(b => b.Percent).First();
        BestGrade = best.Count == 0 ? "" : top.Grade;
        BestGradeLine = best.Count == 0 ? "No grade yet" : $"Best grade: {top.Grade} ({top.Percent.ToString(CultureInfo.InvariantCulture)}%)";

        CertificateEarned = status.CertificateIssued;
        CertificateLine = status.IncidentsTotal == 0 ? ""
            : status.Result is { } r ? $"Certificate earned: grade {r.Grade} ({r.Percent.ToString(CultureInfo.InvariantCulture)}%)"
            : "Certificate not earned yet: play the whole module as one exercise";

        bool started = done > 0 || status.Lessons.Any(l => l.State != LessonState.NotStarted) || status.CertificateIssued || challengesTried > 0;
        State = total == 0 ? LearnModuleState.Unavailable
            : done == total && (status.IncidentsTotal == 0 || status.CertificateIssued) ? LearnModuleState.Completed
            : started ? LearnModuleState.InProgress
            : LearnModuleState.NotStarted;
        (StateText, StateLevel, PrimaryLabel) = State switch
        {
            LearnModuleState.Completed => ("Completed", "safe", "Review"),
            LearnModuleState.InProgress => ("In progress", "watch", "Continue"),
            LearnModuleState.NotStarted => ("Not started", "plain", "Start"),
            _ => ("Not installed", "plain", "Start"),
        };
        IsRecommended = s.Next.Module is { } next && next.Level == Module.Level;
        AutomationName = State == LearnModuleState.Unavailable
            ? $"The {Name} module is not installed"
            : $"{PrimaryLabel} the {Name} module. {CountsLine}. {ProgressLine}.";
        ((ScoutCommand)OpenCommand).Raise();
        ((ScoutCommand)PlayCommand).Raise();
    }
}

/// <summary>
/// The Learn home page: the four module cards, the "what next" line from the progress API, an overall line, and a command
/// that forgets the progress after the learner confirms.
/// </summary>
public sealed class LearnHomeViewModel : ScoutObservable
{
    private readonly LearnViewModel _owner;
    private readonly List<LearnModuleCard> _cards = new();
    private NextStep _next = new(NextKind.Nothing, null, null, null, "");

    internal LearnHomeViewModel(LearnViewModel owner)
    {
        _owner = owner;
        foreach (var m in Modules.All) _cards.Add(new LearnModuleCard(owner, m));
        NextCommand = new ScoutCommand(GoNext, () => CanGoNext);
        ResetProgressCommand = new ScoutCommand(() => _ = ResetProgressAsync(), () => HasProgress && !_resetting);
    }

    /// <summary>The four module cards: Beginner, Intermediate, Advanced, Mastery, in that order, always.</summary>
    public IReadOnlyList<LearnModuleCard> Cards => _cards;

    private string _nextLine = "";
    /// <summary>The one thing to do next, in a sentence: the first lesson not passed, then the first incident not played, then the module exercise.</summary>
    public string NextLine { get => _nextLine; private set => Set(ref _nextLine, value); }

    private string _nextLabel = "";
    /// <summary>What the button beside the line says: "Open the lesson", "Play incident 3", "Play the Beginner module", "Open the challenge". Empty when there is nothing to do.</summary>
    public string NextLabel { get => _nextLabel; private set => Set(ref _nextLabel, value); }

    private string _overallLine = "";
    /// <summary>"Lessons passed 4 of 21. Incidents played 3 of 23."</summary>
    public string OverallLine { get => _overallLine; private set => Set(ref _overallLine, value); }

    private bool _hasProgress;
    /// <summary>The learner has progress on this PC: something to reset.</summary>
    public bool HasProgress { get => _hasProgress; private set { if (Set(ref _hasProgress, value)) ((ScoutCommand)ResetProgressCommand).Raise(); } }

    /// <summary>Where the progress lives, in words: no path, no name.</summary>
    public string ProgressNote => "Your progress is kept on this PC only, in a small file with no name, account or computer name in it.";

    /// <summary>Does the step on the "what next" line: opens the lesson, hands the incident or the module to the Exercises page.</summary>
    public ICommand NextCommand { get; }
    public bool CanGoNext => _step != Step.None;

    /// <summary>Forgets the learner's progress after asking. The question is asked through <see cref="LearnViewModel.Confirmer"/>.</summary>
    public ICommand ResetProgressCommand { get; }

    private string _resetLine = "";
    public string ResetLine { get => _resetLine; private set => Set(ref _resetLine, value); }

    private string _resetLevel = "plain";
    public string ResetLevel { get => _resetLevel; private set => Set(ref _resetLevel, value); }

    private bool _resetting;

    // The "what next" step the page offers: the API's, or the first rule challenge not passed once everything else is done.
    private enum Step { None, Lesson, Incident, ModuleExercise, Challenge }
    private Step _step = Step.None;
    private string? _nextChallengeId;

    internal void Apply(LearnSnapshot s)
    {
        foreach (var card in _cards) card.Apply(s);

        _next = s.Next;
        _nextChallengeId = null;
        _step = _next.Kind switch
        {
            NextKind.Lesson when _next.LessonId is not null => Step.Lesson,
            NextKind.Incident when _next.IncidentNumber is not null => Step.Incident,
            NextKind.ModuleExercise when _next.Module is not null => Step.ModuleExercise,
            _ => Step.None,
        };
        NextLine = _next.Text;
        if (_next.Kind == NextKind.AllDone)
        {
            var open = s.Challenges.FirstOrDefault(c => s.RecordOf(c.Id)?.Passed != true);
            if (open is not null)
            {
                _nextChallengeId = open.Id;
                _step = Step.Challenge;
                NextLine = $"You have finished every lesson and incident. Next, try the rule challenge \"{open.Title}\" in the {Modules.Of(Difficulty.Mastery).Name} module.";
            }
        }
        NextLabel = _step switch
        {
            Step.Lesson => "Open the lesson",
            Step.Incident => $"Play incident {_next.IncidentNumber?.ToString(CultureInfo.InvariantCulture)}",
            Step.ModuleExercise => $"Play the {_next.Module?.Name} module",
            Step.Challenge => "Open the challenge",
            _ => "",
        };
        OnPropertyChanged(nameof(CanGoNext));
        ((ScoutCommand)NextCommand).Raise();

        int lessons = s.Lessons.Count, incidents = s.Incidents.Count;
        int lessonsPassed = s.Statuses.Sum(m => m.LessonsPassed), incidentsDone = s.Statuses.Sum(m => m.IncidentsDone);
        OverallLine = lessons + incidents == 0 ? ""
            : $"Lessons passed {lessonsPassed.ToString(CultureInfo.InvariantCulture)} of {lessons.ToString(CultureInfo.InvariantCulture)}. " +
              $"Incidents played {incidentsDone.ToString(CultureInfo.InvariantCulture)} of {incidents.ToString(CultureInfo.InvariantCulture)}." +
              (s.Challenges.Count > 0 ? $" Rule challenges passed {s.Challenges.Count(c => s.RecordOf(c.Id)?.Passed == true).ToString(CultureInfo.InvariantCulture)} of {s.Challenges.Count.ToString(CultureInfo.InvariantCulture)}." : "");
        HasProgress = !s.Progress.IsEmpty;
    }

    private void GoNext()
    {
        switch (_step)
        {
            case Step.Lesson when _next.LessonId is { } lesson: _ = _owner.OpenLessonAsync(lesson); break;
            case Step.Incident when _next.IncidentNumber is { } number: _ = _owner.PlayIncidentAsync(number); break;
            case Step.ModuleExercise when _next.Module is { } module: _ = _owner.PlayModuleAsync(module.Id); break;
            case Step.Challenge when _nextChallengeId is { } challenge: _ = _owner.OpenChallengeAsync(challenge); break;
        }
    }

    /// <summary>Asks, then forgets the lessons passed, the incident grades, the challenge results and the module certificates earned. Certificate files already saved stay where they are.</summary>
    public async Task ResetProgressAsync()
    {
        if (_resetting) return;
        _resetting = true;
        ((ScoutCommand)ResetProgressCommand).Raise();
        try
        {
            bool yes = await _owner.ConfirmAsync(new LearnConfirmation(
                "Reset your progress?",
                "This forgets the lessons you passed, your best grade on each incident, your rule challenge results and the module certificates you earned on this PC. " +
                "Certificate files you already saved stay where you saved them. It cannot be undone.",
                "Reset my progress", "Keep my progress"));
            if (!yes)
            {
                (ResetLine, ResetLevel) = ("Nothing was changed. Your progress is still here.", "plain");
                return;
            }
            var (saved, error) = await _owner.RecordAsync(p => p.Reset());
            (ResetLine, ResetLevel) = saved
                ? ("Your progress was cleared. Everything starts again from the beginning.", "safe")
                : ($"Your progress could not be cleared: {error}", "threat");
            await _owner.RefreshProgressAsync();
        }
        finally
        {
            _resetting = false;
            ((ScoutCommand)ResetProgressCommand).Raise();
        }
    }
}
