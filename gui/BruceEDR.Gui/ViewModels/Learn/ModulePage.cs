using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Input;
using BruceEDR.Education;

namespace BruceEDR.Gui.ViewModels;

/// <summary>One lesson on a module page: its state, what the last try scored, and the button that opens it.</summary>
public sealed class LearnLessonRow : ScoutObservable
{
    internal LearnLessonRow(LearnViewModel owner, Lesson lesson)
    {
        Id = lesson.Id;
        Number = lesson.Order;
        Title = lesson.Title;
        Summary = lesson.Summary;
        Minutes = lesson.Minutes;
        MinutesLine = lesson.Minutes == 1 ? "1 minute" : $"{lesson.Minutes.ToString(CultureInfo.InvariantCulture)} minutes";
        OpenCommand = new ScoutCommand(() => _ = owner.OpenLessonAsync(lesson.Id));
        _stateText = "Not started";
        _stateLevel = "plain";
        _actionLabel = "Read";
        _scoreLine = "";
        _automationName = $"Read the lesson {lesson.Title}";
    }

    public string Id { get; }
    /// <summary>The lesson's place in its module, from 1.</summary>
    public int Number { get; }
    public string Title { get; }
    /// <summary>One sentence: what you can do after the lesson.</summary>
    public string Summary { get; }
    public int Minutes { get; }
    /// <summary>"6 minutes".</summary>
    public string MinutesLine { get; }
    public ICommand OpenCommand { get; }

    private LessonState _state;
    public LessonState State { get => _state; private set => Set(ref _state, value); }

    private string _stateText;
    /// <summary>"Not started", "Read" (opened, questions not passed) or "Passed".</summary>
    public string StateText { get => _stateText; private set => Set(ref _stateText, value); }

    private string _stateLevel;
    public string StateLevel { get => _stateLevel; private set => Set(ref _stateLevel, value); }

    private string _scoreLine;
    /// <summary>"Last try 2 of 3 right. Best 3 of 3." Empty when the questions were never answered.</summary>
    public string ScoreLine { get => _scoreLine; private set => Set(ref _scoreLine, value); }

    private string _actionLabel;
    /// <summary>Read, Continue or Read again.</summary>
    public string ActionLabel { get => _actionLabel; private set => Set(ref _actionLabel, value); }

    private string _automationName;
    public string AutomationName { get => _automationName; private set => Set(ref _automationName, value); }

    internal void Apply(ModuleLesson l)
    {
        State = l.State;
        (StateText, StateLevel, ActionLabel) = l.State switch
        {
            LessonState.Passed => ("Passed", "safe", "Read again"),
            LessonState.Read => ("Read", "watch", "Continue"),
            _ => ("Not started", "plain", "Read"),
        };
        ScoreLine = l.LastRight is { } last
            ? $"Last try {last.ToString(CultureInfo.InvariantCulture)} of {LessonCatalog.QuestionsPerLesson} right." +
              (l.BestRight is { } best && best > last ? $" Best {best.ToString(CultureInfo.InvariantCulture)} of {LessonCatalog.QuestionsPerLesson}." : "")
            : "";
        AutomationName = $"{ActionLabel} the lesson {Title}. {StateText}. {MinutesLine}.";
    }
}

/// <summary>One incident on a module page: its best grade and the button that hands it to the Exercises page.</summary>
public sealed class LearnIncidentRow : ScoutObservable
{
    internal LearnIncidentRow(LearnViewModel owner, ExerciseIncident incident)
    {
        Number = incident.Number;
        Title = incident.Info.Title;
        Heading = $"Incident {incident.Number.ToString(CultureInfo.InvariantCulture)}: {incident.Info.Title}";
        PlayCommand = new ScoutCommand(() => _ = owner.PlayIncidentAsync(incident.Number));
        _stateText = "Not played";
        _stateLevel = "plain";
        _bestLine = "No grade yet";
        _playLabel = "Play";
        _automationName = $"Play incident {incident.Number}";
    }

    public int Number { get; }
    public string Title { get; }
    /// <summary>"Incident 3: LOLBin proxy execution".</summary>
    public string Heading { get; }

    /// <summary>Hands the incident to the Exercises page, with it chosen. The learner presses Start there.</summary>
    public ICommand PlayCommand { get; }

    private bool _played;
    public bool Played { get => _played; private set => Set(ref _played, value); }

    private string _stateText;
    /// <summary>"Not played" or "Played".</summary>
    public string StateText { get => _stateText; private set => Set(ref _stateText, value); }

    private string _stateLevel;
    public string StateLevel { get => _stateLevel; private set => Set(ref _stateLevel, value); }

    private string _bestGrade = "";
    /// <summary>The best grade letter, or empty when never played.</summary>
    public string BestGrade { get => _bestGrade; private set => Set(ref _bestGrade, value); }

    private int _bestPercent;
    public int BestPercent { get => _bestPercent; private set => Set(ref _bestPercent, value); }

    private string _bestLine;
    /// <summary>"Best grade B (84%)" or "No grade yet".</summary>
    public string BestLine { get => _bestLine; private set => Set(ref _bestLine, value); }

    private string _playLabel;
    /// <summary>Play, or Play again.</summary>
    public string PlayLabel { get => _playLabel; private set => Set(ref _playLabel, value); }

    private string _automationName;
    public string AutomationName { get => _automationName; private set => Set(ref _automationName, value); }

    internal void Apply(ModuleIncident i)
    {
        Played = i.Done;
        BestGrade = i.Best?.Grade ?? "";
        BestPercent = i.Best?.Percent ?? 0;
        BestLine = i.Best is { } b ? $"Best grade {b.Grade} ({b.Percent.ToString(CultureInfo.InvariantCulture)}%)" : "No grade yet";
        (StateText, StateLevel, PlayLabel) = i.Done ? ("Played", b2l(i.Best!.Grade), "Play again") : ("Not played", "plain", "Play");
        AutomationName = $"{PlayLabel} incident {Number.ToString(CultureInfo.InvariantCulture)}: {Title}. {StateText}. {BestLine}.";

        // A grade letter reads as green (A, B), amber (C, D) or red (F), as on the report.
        static string b2l(string grade) => grade is "A" or "B" ? "safe" : grade is "C" or "D" ? "watch" : "threat";
    }
}

/// <summary>One rule-writing challenge on the Mastery module page.</summary>
public sealed class LearnChallengeRow : ScoutObservable
{
    internal LearnChallengeRow(LearnViewModel owner, RuleChallenge challenge)
    {
        Id = challenge.Id;
        Number = challenge.Order;
        Title = challenge.Title;
        Techniques = string.Join(", ", challenge.Techniques);
        OpenCommand = new ScoutCommand(() => _ = owner.OpenChallengeAsync(challenge.Id));
        _stateText = "Not tried yet";
        _stateLevel = "plain";
        _actionLabel = "Start";
        _automationName = $"Start the rule challenge {challenge.Title}";
    }

    public string Id { get; }
    public int Number { get; }
    public string Title { get; }
    /// <summary>The ATT&amp;CK ids, "T1490".</summary>
    public string Techniques { get; }
    public ICommand OpenCommand { get; }

    private bool _passed;
    public bool Passed { get => _passed; private set => Set(ref _passed, value); }

    private int _bestPercent;
    public int BestPercent { get => _bestPercent; private set => Set(ref _bestPercent, value); }

    private string _stateText;
    /// <summary>"Not tried yet", "Not passed yet, best 55 of 100" or "Passed, best 92 of 100".</summary>
    public string StateText { get => _stateText; private set => Set(ref _stateText, value); }

    private string _stateLevel;
    public string StateLevel { get => _stateLevel; private set => Set(ref _stateLevel, value); }

    private string _actionLabel;
    /// <summary>Start, Continue or Try again.</summary>
    public string ActionLabel { get => _actionLabel; private set => Set(ref _actionLabel, value); }

    private string _automationName;
    public string AutomationName { get => _automationName; private set => Set(ref _automationName, value); }

    internal void Apply(ChallengeRecord? r)
    {
        Passed = r?.Passed == true;
        BestPercent = r?.Percent ?? 0;
        (StateText, StateLevel, ActionLabel) = r is null ? ("Not tried yet", "plain", "Start")
            : r.Passed ? ($"Passed, best {r.Percent.ToString(CultureInfo.InvariantCulture)} of 100", "safe", "Open")
            : ($"Not passed yet, best {r.Percent.ToString(CultureInfo.InvariantCulture)} of 100", "watch", "Try again");
        AutomationName = $"{ActionLabel} the rule challenge {Title}. {StateText}.";
    }
}

/// <summary>
/// One module's page: its lessons with their state, its incidents with the best grade of each and a Play button that hands the
/// incident to the Exercises page, the module exercise button with its certificate rule, and (Mastery) the rule challenges.
/// </summary>
public sealed class ModulePageViewModel : ScoutObservable
{
    private readonly LearnViewModel _owner;
    private readonly EducationModule _module;

    internal ModulePageViewModel(LearnViewModel owner, EducationModule module)
    {
        _owner = owner;
        _module = module;
        Card = owner.Home.Cards.First(c => c.Id == module.Id);
        PlayExerciseCommand = new ScoutCommand(() => _ = _owner.PlayModuleAsync(_module.Id), () => _canPlayExercise);
        BackCommand = _owner.BackCommand;
        _exerciseLabel = $"Play the whole {module.Name} module";
        _exerciseLine = "";
        _certificateLine = "";
        _lessonsHeading = "Lessons";
        _incidentsHeading = "Incidents";
        _challengesHeading = "Rule challenges";
    }

    /// <summary>The module's card on the home page (the same object): state, counts, progress, best grade, certificate.</summary>
    public LearnModuleCard Card { get; }
    public string Id => _module.Id;
    public string Name => _module.Name;
    public string Audience => _module.Audience;

    public ObservableCollection<LearnLessonRow> Lessons { get; } = new();
    public ObservableCollection<LearnIncidentRow> Incidents { get; } = new();
    /// <summary>The rule challenges, easiest first. Empty except in the Mastery module.</summary>
    public ObservableCollection<LearnChallengeRow> Challenges { get; } = new();

    public bool HasLessons => Lessons.Count > 0;
    public bool HasIncidents => Incidents.Count > 0;
    public bool HasChallenges => Challenges.Count > 0;

    private string _lessonsHeading;
    /// <summary>"Lessons: 3 of 5 passed".</summary>
    public string LessonsHeading { get => _lessonsHeading; private set => Set(ref _lessonsHeading, value); }

    private string _incidentsHeading;
    /// <summary>"Incidents: 2 of 4 played".</summary>
    public string IncidentsHeading { get => _incidentsHeading; private set => Set(ref _incidentsHeading, value); }

    private string _challengesHeading;
    /// <summary>"Rule challenges: 1 of 5 passed".</summary>
    public string ChallengesHeading { get => _challengesHeading; private set => Set(ref _challengesHeading, value); }

    // ---- the module exercise and its certificate

    /// <summary>Hands the whole module to the Exercises page (the learner presses Start there).</summary>
    public ICommand PlayExerciseCommand { get; }

    private bool _canPlayExercise;
    public bool CanPlayExercise { get => _canPlayExercise; private set { if (Set(ref _canPlayExercise, value)) ((ScoutCommand)PlayExerciseCommand).Raise(); } }

    private string _exerciseLabel;
    /// <summary>"Play the whole Beginner module", or "Play the whole Beginner module again" once it was.</summary>
    public string ExerciseLabel { get => _exerciseLabel; private set => Set(ref _exerciseLabel, value); }

    private string _exerciseLine;
    /// <summary>"4 incidents, one after the other, graded as one exercise."</summary>
    public string ExerciseLine { get => _exerciseLine; private set => Set(ref _exerciseLine, value); }

    /// <summary>The certificate rule, always shown: what earns the certificate and what does not.</summary>
    public string CertificateRule =>
        $"Playing the whole {_module.Name} module to its end earns the module certificate, whatever the grade. Playing one incident on its own never does.";

    private string _certificateLine;
    /// <summary>"Certificate earned: grade B (84%)" or "Not earned yet."</summary>
    public string CertificateLine { get => _certificateLine; private set => Set(ref _certificateLine, value); }

    public bool CertificateEarned => Card.CertificateEarned;

    /// <summary>Where the save dialog for the certificate opens: the same folder the Exercises page uses.</summary>
    public string CertificateFolder => _owner.Source.CertificateFolder;

    public ICommand BackCommand { get; }

    internal void Apply(LearnSnapshot s)
    {
        var status = s.StatusOf(_module);
        SyncRows(Lessons, status.Lessons, l => l.Lesson.Id, r => r.Id, l => new LearnLessonRow(_owner, l.Lesson), (r, l) => r.Apply(l));
        SyncRows(Incidents, status.Incidents, i => i.Incident.Number, r => r.Number, i => new LearnIncidentRow(_owner, i.Incident), (r, i) => r.Apply(i));
        SyncRows(Challenges, s.ChallengesOf(_module), c => c.Id, r => r.Id, c => new LearnChallengeRow(_owner, c), (r, c) => r.Apply(s.RecordOf(c.Id)));
        OnPropertyChanged(nameof(HasLessons));
        OnPropertyChanged(nameof(HasIncidents));
        OnPropertyChanged(nameof(HasChallenges));

        LessonsHeading = $"Lessons: {status.LessonsPassed.ToString(CultureInfo.InvariantCulture)} of {status.LessonsTotal.ToString(CultureInfo.InvariantCulture)} passed";
        IncidentsHeading = $"Incidents: {status.IncidentsDone.ToString(CultureInfo.InvariantCulture)} of {status.IncidentsTotal.ToString(CultureInfo.InvariantCulture)} played";
        ChallengesHeading = $"Rule challenges: {s.ChallengesPassed(_module).ToString(CultureInfo.InvariantCulture)} of {Challenges.Count.ToString(CultureInfo.InvariantCulture)} passed";

        CanPlayExercise = status.IncidentsTotal > 0;
        ExerciseLabel = status.CertificateIssued ? $"Play the whole {_module.Name} module again" : $"Play the whole {_module.Name} module";
        ExerciseLine = status.IncidentsTotal == 0
            ? "No incident of this module is installed, so there is no module exercise."
            : $"{LearnViewModel.Count(status.IncidentsTotal, "incident")}, one after the other, graded as one exercise.";
        CertificateLine = status.IncidentsTotal == 0 ? ""
            : status.Result is { } r ? $"Certificate earned: grade {r.Grade} ({r.Percent.ToString(CultureInfo.InvariantCulture)}%). Play the module again to beat it."
            : "Certificate not earned yet.";
        OnPropertyChanged(nameof(CertificateEarned));
    }

    /// <summary>Keeps the rows the list already has (so focus and selection stay) when the same items come back; rebuilds when they differ.</summary>
    private static void SyncRows<TItem, TRow, TKey>(ObservableCollection<TRow> rows, IReadOnlyList<TItem> items, Func<TItem, TKey> itemKey,
        Func<TRow, TKey> rowKey, Func<TItem, TRow> create, Action<TRow, TItem> apply) where TKey : notnull
    {
        bool same = rows.Count == items.Count;
        for (int i = 0; same && i < items.Count; i++) same = EqualityComparer<TKey>.Default.Equals(rowKey(rows[i]), itemKey(items[i]));
        if (!same)
        {
            rows.Clear();
            foreach (var item in items) rows.Add(create(item));
        }
        for (int i = 0; i < items.Count; i++) apply(rows[i], items[i]);
    }
}
