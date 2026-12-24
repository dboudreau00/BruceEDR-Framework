using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Input;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Education;

namespace BruceEDR.Gui.ViewModels;

/// <summary>The incidents and the rules an exercise plays, as the source read them.</summary>
public sealed record ExerciseLibrary(IReadOnlyList<ExerciseIncident> Incidents, IReadOnlyList<string> Problems, RuleSet? Rules, string RulesProblem);

/// <summary>
/// Everything the Exercises page needs from the machine: the shipped incidents and rule packs, the pseudonymous machine ID,
/// and writing the report and the certificate. The real one is Services/ExerciseSource.cs; the tests pass a fake.
/// </summary>
public interface IExerciseSource
{
    ExerciseLibrary Load();
    /// <summary>A salted hash of this PC's Windows ID (or a random stand-in): never a name or a hardware detail.</summary>
    MachineIdentity Machine();
    string Version { get; }
    /// <summary>Where the save dialogs open: Documents\BruceEDR exercises.</summary>
    string ReportFolder { get; }
    /// <summary>Writes a file; returns why it could not, or null when it was written.</summary>
    string? WriteText(string path, string text);
    string? WriteBytes(string path, byte[] bytes);
    /// <summary>
    /// Where a finished exercise is remembered (the learner's progress file, as the command line writes it). A source that keeps
    /// no progress returns null and the page remembers nothing.
    /// </summary>
    IEducationProgress? Progress => null;
}

public enum ExerciseStage { Choosing, Running, Report }

public sealed record ExerciseChoice(string Label, int? Incident, string Detail)
{
    public override string ToString() => Label;
}

/// <summary>
/// One thing to play as a whole: the starter set (<see cref="Module"/> is null) or one of the four modules. A whole module played
/// to its end earns that module's certificate.
/// </summary>
/// <param name="CardText">"4 incidents": what the choice holds, counted from the catalog.</param>
public sealed record ModuleChoice(EducationModule? Module, string Label, string CardText, string Detail, int IncidentCount)
{
    /// <summary>The module id (beginner...), or empty for the starter set.</summary>
    public string Id => Module?.Id ?? "";
    public bool IsStarterSet => Module is null;
    /// <summary>At least one incident of it is installed, so it can be played.</summary>
    public bool Available => IncidentCount > 0;
    public override string ToString() => Label;
}

/// <summary>One of the six containments, in plain words.</summary>
public sealed record ContainOption(ContainmentAction Action, string Label, bool NeedsProcess, string Hint)
{
    public override string ToString() => Label;
}

/// <summary>A process the stream showed in an incident, to pick for a containment that acts on one process.</summary>
public sealed record ProcessChoice(int Pid, string Name)
{
    public string Label => $"{Name}[{Pid.ToString(CultureInfo.InvariantCulture)}]";
    public override string ToString() => Label;
}

public sealed record MetricRow(string Name, string Value);
public sealed record GradePartRow(string Name, string Score, string HowScored, string Notes);
public sealed record WalkRow(string Time, string Who, string Text, string Rules, string Verdict, string Tone);
public sealed record IncidentReportRow(int Number, string Title, string Outcome, string Level, string Summary, IReadOnlyList<MetricRow> Facts,
    string BestContainment, string SocResponse, string Targets, IReadOnlyList<WalkRow> Walkthrough);

/// <summary>One incident on the Exercises page while it plays: its state, its timer, and the buttons to act on it.</summary>
public sealed class ExerciseIncidentRow : ScoutObservable
{
    private readonly ExercisesViewModel _owner;
    private readonly HashSet<int> _pids = new();

    internal ExerciseIncidentRow(ExercisesViewModel owner, int number)
    {
        _owner = owner;
        Number = number;
        _heading = $"Incident {number}";
        _selectedContain = ExercisesViewModel.ContainOptions[0];
        AcknowledgeCommand = new ScoutCommand(() => _owner.Act(this, LearnerActionKind.Acknowledge), () => CanAct && AcknowledgedAt is null);
        TriageCommand = new ScoutCommand(() => _owner.Act(this, LearnerActionKind.Triage), () => CanAct && !_triaged);
        ContainCommand = new ScoutCommand(() => _owner.Act(this, LearnerActionKind.Contain), () => CanAct && !_contained);
        RecoverCommand = new ScoutCommand(() => _owner.Act(this, LearnerActionKind.Recover), () => CanAct && _contained);
        FalsePositiveCommand = new ScoutCommand(() => _owner.Act(this, LearnerActionKind.MarkFalsePositive), () => CanAct && !_contained);
    }

    public int Number { get; }

    public ICommand AcknowledgeCommand { get; }
    public ICommand TriageCommand { get; }
    public ICommand ContainCommand { get; }
    public ICommand RecoverCommand { get; }
    public ICommand FalsePositiveCommand { get; }

    private string _heading;
    /// <summary>"Incident 3" while it plays: the title names the attack, so it shows only once the incident is closed.</summary>
    public string Heading { get => _heading; private set => Set(ref _heading, value); }

    private string _status = "Not started yet";
    public string Status { get => _status; private set => Set(ref _status, value); }

    private string _statusLevel = "plain";
    public string StatusLevel { get => _statusLevel; private set => Set(ref _statusLevel, value); }

    private string _timer = "";
    /// <summary>How long it has run, or how long its alert has waited for you.</summary>
    public string Timer { get => _timer; private set => Set(ref _timer, value); }

    private string _alertLine = "";
    private string _nextStep = "";
    public string NextStep { get => _nextStep; private set => Set(ref _nextStep, value); }
    public string AlertLine { get => _alertLine; private set => Set(ref _alertLine, value); }

    private bool _begun;
    public bool Begun { get => _begun; private set => Set(ref _begun, value); }

    private bool _closed;
    public bool Closed { get => _closed; private set => Set(ref _closed, value); }

    private bool _canAct;
    /// <summary>The incident has begun, is not closed, and the exercise runs.</summary>
    public bool CanAct { get => _canAct; private set => Set(ref _canAct, value); }

    private bool _contained, _triaged;
    internal TimeSpan? AcknowledgedAt { get; private set; }

    public IReadOnlyList<ContainOption> ContainOptions => ExercisesViewModel.ContainOptions;

    private ContainOption _selectedContain;
    public ContainOption SelectedContain
    {
        get => _selectedContain;
        set { if (value is not null && Set(ref _selectedContain, value)) OnPropertyChanged(nameof(ContainHint)); }
    }

    public string ContainHint => _selectedContain.NeedsProcess
        ? _selectedContain.Hint + " Pick the process: the live console shows which one did what."
        : _selectedContain.Hint;

    /// <summary>The processes the stream showed in this incident so far.</summary>
    public ObservableCollection<ProcessChoice> Processes { get; } = new();

    private ProcessChoice? _selectedProcess;
    public ProcessChoice? SelectedProcess { get => _selectedProcess; set => Set(ref _selectedProcess, value); }

    internal void AddProcess(int pid, string name)
    {
        if (pid <= 0 || !_pids.Add(pid)) return;
        Processes.Add(new ProcessChoice(pid, name.Length > 0 ? name : "pid"));
    }

    internal void Update(IncidentProgress p, TimeSpan now, bool running, bool over)
    {
        Begun = p.Begun;
        _contained = p.ContainedAt is not null;
        _triaged = p.TriagedAt is not null;
        AcknowledgedAt = p.AcknowledgedAt;
        bool closed = p.Status is IncidentStatus.Recovered or IncidentStatus.MarkedFalsePositive;
        Closed = closed;
        CanAct = running && p.Begun && !closed;
        Heading = closed || over ? $"Incident {Number}: {p.Title}" : $"Incident {Number}";
        NextStep = !CanAct ? ""
            : _contained ? "Recover the system to close this incident."
            : _triaged ? "Choose a containment action or mark harmless activity as a false positive."
            : AcknowledgedAt is not null ? "Review the console evidence, then select Triage."
            : p.FirstAlertAt is not null ? "Acknowledge the alert to record your response time."
            : "Look for unusual activity in the live console.";

        (Status, StatusLevel) = p.Status switch
        {
            IncidentStatus.Scheduled => ("Not started yet", "plain"),
            IncidentStatus.Quiet => ("Playing: no alert yet", "plain"),
            IncidentStatus.Alerted => ("Alert: waiting for you", "threat"),
            IncidentStatus.Acknowledged => ("Acknowledged", "watch"),
            IncidentStatus.Triaged => ("Triaged", "watch"),
            IncidentStatus.Contained => ("Contained", "safe"),
            IncidentStatus.Recovered => ("Recovered: closed", "safe"),
            _ => ("Marked as a false positive: closed", "safe"),
        };

        Timer = !p.Begun ? $"starts at {ExerciseStreamFormat.Clock(p.StartsAt)}"
            : closed ? $"closed at {ExerciseStreamFormat.Clock(p.RecoveryStartedAt ?? p.MarkedFalsePositiveAt ?? now)}"
            : p.FirstAlertAt is { } alert && p.AcknowledgedAt is null ? $"alert waiting {ExerciseStreamFormat.Duration(now - alert)}"
            : p.ContainedAt is { } c ? $"contained after {ExerciseStreamFormat.Duration(c - p.AttackStartsAt)}"
            : $"running {ExerciseStreamFormat.Duration(now - p.StartsAt)}";

        AlertLine = p.FirstAlert is { } a && p.FirstAlertAt is { } at
            ? $"First alert at {ExerciseStreamFormat.Clock(at)}: {(a.Verdict.Equals("Quarantine", StringComparison.OrdinalIgnoreCase) ? "CONTAIN" : a.Verdict.ToUpperInvariant())} on {a.ProcessName}[{a.Pid.ToString(CultureInfo.InvariantCulture)}], score {a.Score.ToString(CultureInfo.InvariantCulture)}"
            : p.Begun ? "No alert yet. The console window shows what is happening." : "";
        RaiseCommands();
    }

    internal void RaiseCommands()
    {
        foreach (var c in new[] { AcknowledgeCommand, TriageCommand, ContainCommand, RecoverCommand, FalsePositiveCommand }) ((ScoutCommand)c).Raise();
    }
}

/// <summary>
/// The Exercises page: the education module as a guided experience. Choose the whole set or one incident and a speed,
/// start, and the incidents play on the exercise clock through the real engine while the console window streams them.
/// You acknowledge, triage, contain (six actions), recover or mark a false positive from the page; at the end the report
/// shows the measures per incident and for the set, the walkthrough, what each measure means, the grade and its rubric,
/// with buttons to save the Markdown report and, for the whole set, the PDF certificate. Nothing on this PC is touched:
/// it is a replay, and a containment is a choice compared with the scenario's answers.
/// </summary>
public sealed class ExercisesViewModel : ScoutObservable, IDisposable
{
    public static readonly IReadOnlyList<ContainOption> ContainOptions = new[]
    {
        new ContainOption(ContainmentAction.KillProcess, "End the process", true, "Ends the process and the programs it started."),
        new ContainOption(ContainmentAction.SuspendProcess, "Freeze the process", true, "Suspends the process so it can be examined; it does nothing more while frozen."),
        new ContainOption(ContainmentAction.RemovePersistence, "Remove what it set to start again", true, "Removes the autostarts (Run values, tasks, services, Startup files) the process created."),
        new ContainOption(ContainmentAction.BlockNetwork, "Block the network to the outside", false, "Stops this computer's traffic to the internet."),
        new ContainOption(ContainmentAction.IsolateHost, "Isolate the computer", false, "Cuts the computer off from every network except the security team's."),
        new ContainOption(ContainmentAction.DisableAccount, "Disable the user account", false, "Disables the account the attacker is using."),
    };

    private readonly IExerciseSource _source;
    private readonly Action<Action> _post;
    private readonly IClock _clock;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly ConcurrentQueue<(int Incident, int Pid, string Name)> _seen = new();
    private ExerciseLibrary? _library;
    private ExerciseSession? _session;
    private ExercisePlayer? _player;
    private ExerciseReport? _report;
    private MachineIdentity? _machine;
    private CancellationTokenSource? _cts;
    private int _refreshQueued;
    private int _loading;

    public ExercisesViewModel(IExerciseSource source, Action<Action>? post = null, IClock? clock = null, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _source = source;
        _post = post ?? (a => a());
        _clock = clock ?? SystemClock.Instance;
        _delay = delay ?? ((t, ct) => Task.Delay(t, ct));
        Feed = new ConsoleFeed("Exercise");
        Speeds = new[] { 1, 2, 5, 10, 20, 50, 100 }
            .Select(n => new LabOption<int>(n == 1 ? "Real time (1x)" : $"{n} times faster", n,
                n == 1 ? "One second on the exercise clock is one second for you." : "The clock runs faster, and so does the grade's clock: it gets harder."))
            .ToList();
        _selectedSpeed = Speeds[0];
        StartCommand = new ScoutCommand(() => _ = StartAsync(), () => CanStart);
        PauseCommand = new ScoutCommand(TogglePause, () => Stage == ExerciseStage.Running);
        FinishCommand = new ScoutCommand(FinishNow, () => Stage == ExerciseStage.Running);
        NewExerciseCommand = new ScoutCommand(BackToChoosing, () => Stage == ExerciseStage.Report);
    }

    /// <summary>The live stream of the exercise, for the console window.</summary>
    public ConsoleFeed Feed { get; }

    public ICommand StartCommand { get; }
    public ICommand PauseCommand { get; }
    public ICommand FinishCommand { get; }
    public ICommand NewExerciseCommand { get; }

    private void RaiseCommands()
    {
        foreach (var c in new[] { StartCommand, PauseCommand, FinishCommand, NewExerciseCommand }) ((ScoutCommand)c).Raise();
        OnPropertyChanged(nameof(CanStart));
        OnPropertyChanged(nameof(CanSaveCertificate));
    }

    // ================================================================== choosing

    private ExerciseStage _stage = ExerciseStage.Choosing;
    public ExerciseStage Stage
    {
        get => _stage;
        private set
        {
            if (!Set(ref _stage, value)) return;
            OnPropertyChanged(nameof(IsChoosing));
            OnPropertyChanged(nameof(IsRunning));
            OnPropertyChanged(nameof(IsReport));
            RaiseCommands();
        }
    }

    public bool IsChoosing => _stage == ExerciseStage.Choosing;
    public bool IsRunning => _stage == ExerciseStage.Running;
    public bool IsReport => _stage == ExerciseStage.Report;

    private string _loadLine = "Reading the incidents...";
    public string LoadLine { get => _loadLine; private set => Set(ref _loadLine, value); }

    private string _loadLevel = "plain";
    public string LoadLevel { get => _loadLevel; private set => Set(ref _loadLevel, value); }

    public ObservableCollection<string> LoadProblems { get; } = new();

    public ObservableCollection<ExerciseChoice> Choices { get; } = new();

    private ExerciseChoice? _selectedChoice;
    public ExerciseChoice? SelectedChoice
    {
        get => _selectedChoice;
        set
        {
            if (value is null || !Set(ref _selectedChoice, value)) return;
            if (value.Incident is not null) _lastSingle = value;
            OnPropertyChanged(nameof(ChoiceDetail));
            OnPropertyChanged(nameof(FullSession));
            OnPropertyChanged(nameof(SingleSession));
            OnPropertyChanged(nameof(StartLabel));
            RaiseCommands();
        }
    }

    private ExerciseChoice? _lastSingle;
    public bool FullSession
    {
        get => SelectedChoice is { Incident: null };
        set { if (value && Choices.Count > 0) SelectedChoice = Choices[0]; }
    }
    public bool SingleSession
    {
        get => SelectedChoice?.Incident is not null;
        set { if (value && Choices.Count > 1) SelectedChoice = _lastSingle ?? Choices[1]; }
    }
    public string StartLabel => SingleSession ? $"Start incident {SelectedChoice!.Incident}"
        : _selectedModuleChoice is { IsStarterSet: false } m ? $"Start the {m.Label} module" : "Start full exercise";
    public string SessionSummary => _library is { } lib ? $"{lib.Incidents.Count} incidents" : "Loading";

    public string ChoiceDetail => FullSession && _selectedModuleChoice is { IsStarterSet: false } m ? m.Detail : _selectedChoice?.Detail ?? "";

    /// <summary>
    /// The starter set and the four modules, in that order, each with "N incidents" counted from the catalog. Shown beside the single
    /// incident list while <see cref="FullSession"/> is true (a module or the starter set); filled when the page has loaded.
    /// </summary>
    public ObservableCollection<ModuleChoice> ModuleChoices { get; } = new();

    private ModuleChoice? _selectedModuleChoice;
    /// <summary>The starter set or module that Start plays while <see cref="FullSession"/> is true. A module with no incident installed cannot start.</summary>
    public ModuleChoice? SelectedModuleChoice
    {
        get => _selectedModuleChoice;
        set
        {
            if (value is null || !Set(ref _selectedModuleChoice, value)) return;
            OnPropertyChanged(nameof(ChoiceDetail));
            OnPropertyChanged(nameof(StartLabel));
            RaiseCommands();
        }
    }

    private string _choiceNote = "";
    /// <summary>Says what the Learn page chose for the learner ("Incident 3 is chosen. Press Start when you are ready.") or why it could not.</summary>
    public string ChoiceNote { get => _choiceNote; private set => Set(ref _choiceNote, value); }

    private string _choiceNoteLevel = "plain";
    public string ChoiceNoteLevel { get => _choiceNoteLevel; private set => Set(ref _choiceNoteLevel, value); }

    public IReadOnlyList<LabOption<int>> Speeds { get; }

    private LabOption<int> _selectedSpeed;
    /// <summary>How many times faster than real time the exercise clock runs. Can change while it runs.</summary>
    public LabOption<int> SelectedSpeed
    {
        get => _selectedSpeed;
        set
        {
            if (value is null || !Set(ref _selectedSpeed, value)) return;
            if (_player is not null) _player.Speed = value.Value;
            OnPropertyChanged(nameof(SpeedHint));
        }
    }

    public string SpeedHint => _selectedSpeed.Value == 1 ? "Real time. You can pause or change speed during the exercise."
        : $"1 second advances the clock by {_selectedSpeed.Value} seconds. Your response time is graded at this speed.";

    public bool CanStart => _stage == ExerciseStage.Choosing && _library is { Incidents.Count: > 0, Rules: not null } && _selectedChoice is not null
                            && (SingleSession || _selectedModuleChoice is not { Available: false });

    /// <summary>"The whole set" is the starter set (incidents 1 to 10), which earns the certificate; the other incidents are played singly or by module.</summary>
    private static IReadOnlyList<ExerciseIncident> WholeSet(ExerciseLibrary lib)
        => ExerciseCatalog.StarterSet(lib.Incidents) is { Count: > 0 } starter ? starter : lib.Incidents;

    /// <summary>Reads the incidents and the rule packs off the UI thread, the first time the page opens.</summary>
    public async Task EnsureLoadedAsync()
    {
        if (_library is not null || Interlocked.Exchange(ref _loading, 1) == 1) return;
        try
        {
            var lib = await Task.Run(_source.Load);
            _library = lib;
            _lastSingle = null;
            OnPropertyChanged(nameof(SessionSummary));
            Choices.Clear();
            ModuleChoices.Clear();
            LoadProblems.Clear();
            foreach (var p in lib.Problems.Take(20)) LoadProblems.Add(p);
            if (lib.Incidents.Count > 0)
            {
                var whole = WholeSet(lib);
                int attacks = whole.Count(i => !i.Info.FalsePositive);
                int benign = whole.Count - attacks;
                Choices.Add(new ExerciseChoice($"The whole set: {whole.Count} incidents", null,
                    $"Investigate {attacks} attacks and {benign} false {(benign == 1 ? "alarm" : "alarms")}. Completing the full set earns the PDF certificate."));
                foreach (var i in lib.Incidents)
                    Choices.Add(new ExerciseChoice($"Incident {i.Number}: {i.Info.Title}", i.Number,
                        $"{i.Info.Difficulty} difficulty. Includes a grade and an incident report."));
                SelectedChoice = Choices[0];

                // The starter set and the four modules, each counted from the catalog.
                ModuleChoices.Add(new ModuleChoice(null, "Starter set", LabViewModel.Count(whole.Count, "incident"), Choices[0].Detail, whole.Count));
                foreach (var m in Modules.All)
                {
                    var mine = Modules.IncidentsOf(m, lib.Incidents);
                    int mineAttacks = mine.Count(i => !i.Info.FalsePositive);
                    int mineBenign = mine.Count - mineAttacks;
                    ModuleChoices.Add(new ModuleChoice(m, m.Name, LabViewModel.Count(mine.Count, "incident"),
                        mine.Count == 0
                            ? $"No incident of the {m.Name} module is installed, so it cannot be played."
                            : $"Investigate {mineAttacks} attacks and {mineBenign} false {(mineBenign == 1 ? "alarm" : "alarms")}. Playing the whole module to its end earns the {m.Name} module certificate.",
                        mine.Count));
                }
                SelectedModuleChoice = ModuleChoices[0];
            }
            if (lib.Incidents.Count == 0)
            {
                LoadLine = "The education incidents were not found or did not load, so no exercise can start. Reinstall BruceEDR to bring them back.";
                LoadLevel = "threat";
            }
            else if (lib.Rules is null)
            {
                LoadLine = "The detection rule packs did not load, so an exercise would not show what BruceEDR detects. " + lib.RulesProblem;
                LoadLevel = "threat";
            }
            else
            {
                LoadLine = $"{lib.Incidents.Count} incidents are ready." + (lib.Problems.Count > 0 ? " Some files had problems and were left out:" : "");
                LoadLevel = lib.Problems.Count > 0 ? "watch" : "safe";
            }
        }
        catch (Exception ex)
        {
            LoadLine = "The incidents could not be read: " + ex.Message;
            LoadLevel = "threat";
        }
        finally
        {
            Interlocked.Exchange(ref _loading, 0);
            RaiseCommands();
            ApplyPending();
        }
    }

    // ================================================================== what the Learn page asks for

    private int? _pendingIncident;
    private string? _pendingModule;

    /// <summary>
    /// The Learn page hands an incident over: it is chosen here, as a single incident, and the learner presses Start. Nothing starts.
    /// Before the page has loaded the choice waits for it; while a report is open it waits for New exercise; while an exercise runs
    /// it is refused. True when the incident was chosen or is waiting to be.
    /// </summary>
    public bool ChooseIncident(int number)
    {
        if (!CanChooseNow()) return false;
        _pendingIncident = number;
        _pendingModule = null;
        ApplyPending();
        return true;
    }

    /// <summary>The Learn page hands a whole module over (its id): it is chosen here and the learner presses Start. Same rules as <see cref="ChooseIncident"/>.</summary>
    public bool ChooseModule(string moduleId)
    {
        if (!CanChooseNow()) return false;
        _pendingModule = moduleId;
        _pendingIncident = null;
        ApplyPending();
        return true;
    }

    private bool CanChooseNow()
    {
        if (_stage != ExerciseStage.Running) return true;
        ChoiceNote = "An exercise is running. Finish it first, then choose again.";
        ChoiceNoteLevel = "watch";
        ActionLine = ChoiceNote;
        ActionLevel = "watch";
        return false;
    }

    private void ApplyPending()
    {
        if (_pendingIncident is null && _pendingModule is null) return;
        if (_library is null) return;                 // chosen as soon as the incidents are read
        if (_stage == ExerciseStage.Report)
        {
            ActionLine = "Save your report and certificate if you want them, then choose New exercise: the choice from the Learn page is waiting.";
            ActionLevel = "watch";
            return;                                    // a report that was not saved is not thrown away
        }
        int? incident = _pendingIncident;
        string? module = _pendingModule;
        _pendingIncident = null;
        _pendingModule = null;
        if (incident is { } n)
        {
            if (Choices.FirstOrDefault(c => c.Incident == n) is { } choice)
            {
                SelectedChoice = choice;
                (ChoiceNote, ChoiceNoteLevel) = ($"Incident {n} is chosen. Press Start when you are ready.", "safe");
            }
            else (ChoiceNote, ChoiceNoteLevel) = ($"There is no incident {n} to choose.", "watch");
        }
        else if (module is not null)
        {
            if (ModuleChoices.FirstOrDefault(m => string.Equals(m.Id, module, StringComparison.OrdinalIgnoreCase)) is not { } found)
                (ChoiceNote, ChoiceNoteLevel) = ($"There is no module '{module}' to choose.", "watch");
            else if (!found.Available)
                (ChoiceNote, ChoiceNoteLevel) = ($"The {found.Label} module has no incident installed, so it cannot be played.", "watch");
            else
            {
                SelectedModuleChoice = found;
                FullSession = true;
                (ChoiceNote, ChoiceNoteLevel) = ($"The {found.Label} module is chosen: {found.CardText}. Press Start when you are ready.", "safe");
            }
        }
    }

    // ================================================================== running

    public ObservableCollection<ExerciseIncidentRow> Incidents { get; } = new();

    private string _setClock = "+00:00:00.0";
    /// <summary>The exercise clock.</summary>
    public string SetClock { get => _setClock; private set => Set(ref _setClock, value); }

    private string _setLine = "";
    /// <summary>When the exercise ends, and how much time is left.</summary>
    public string SetLine { get => _setLine; private set => Set(ref _setLine, value); }

    private bool _paused;
    public bool Paused { get => _paused; private set { if (Set(ref _paused, value)) OnPropertyChanged(nameof(PauseLabel)); } }
    public string PauseLabel => _paused ? "Resume" : "Pause";

    private string _actionLine = "";
    /// <summary>What your last action did, or why it was refused.</summary>
    public string ActionLine { get => _actionLine; private set => Set(ref _actionLine, value); }

    private string _actionLevel = "plain";
    public string ActionLevel { get => _actionLevel; private set => Set(ref _actionLevel, value); }

    /// <summary>Starts the chosen exercise: the clock runs on a background task, and the page follows it.</summary>
    public async Task StartAsync()
    {
        if (!CanStart || _library is null || _selectedChoice is null) return;
        var lib = _library;
        // A module is played only as the whole module: ExerciseSession.ForModule, which earns the module certificate. One incident
        // is practice and never does; the starter set is played as it always was.
        var module = _selectedChoice.Incident is null ? _selectedModuleChoice?.Module : null;
        var chosen = _selectedChoice.Incident is { } n ? lib.Incidents.Where(i => i.Number == n).ToList()
            : module is not null ? Modules.IncidentsOf(module, lib.Incidents).ToList()
            : WholeSet(lib).ToList();
        if (chosen.Count == 0) return;

        var session = module is not null ? ExerciseSession.ForModule(module, lib.Incidents, lib.Rules)
            : _selectedChoice.Incident is null && ExerciseCatalog.StarterSet(lib.Incidents).Count > 0 ? ExerciseSession.ForStarterSet(lib.Incidents, lib.Rules)
            : new ExerciseSession(chosen, lib.Rules, ExerciseCatalog.StarterSetName, fullSet: _selectedChoice.Incident is null);
        _session = session;
        ChoiceNote = "";
        ProgressLine = "";
        _report = null;
        _machine = null;
        while (_seen.TryDequeue(out _)) { }
        session.LineAdded += (_, l) =>
        {
            Feed.Post(l);
            if (l.Incident > 0 && l.Pid > 0 && l.Kind is StreamLineKind.Signal or StreamLineKind.Verdict) _seen.Enqueue((l.Incident, l.Pid, l.Process));
        };
        session.StateChanged += (_, _) => RequestRefresh();

        Incidents.Clear();
        foreach (var i in chosen) Incidents.Add(new ExerciseIncidentRow(this, i.Number));
        ActionLine = "";
        Paused = false;
        Feed.Restart($"Exercise: {(_selectedChoice.Incident is null ? module is null ? "the whole set" : $"the {module.Name} module" : _selectedChoice.Label)}, {_selectedSpeed.Label.ToLowerInvariant()}. " +
                     "A replay: no monitor runs and nothing on this PC is touched.");
        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        var player = new ExercisePlayer(session, _clock, _delay, _selectedSpeed.Value);
        _player = player;
        Stage = ExerciseStage.Running;
        Refresh();

        try { await Task.Run(() => player.RunAsync(ct)); }
        catch (Exception ex)
        {
            // Not left on a running page with a clock that no longer moves: back to the choice, saying why.
            _player = null;
            _session = null;
            Incidents.Clear();
            Stage = ExerciseStage.Choosing;
            LoadLine = "The exercise stopped with an error, so it was not graded: " + ex.Message;
            LoadLevel = "threat";
            return;
        }
        _player = null;
        if (ct.IsCancellationRequested || session.State != ExerciseState.Finished) return;
        Refresh();
        await BuildReportAsync(session);
    }

    private void TogglePause()
    {
        if (_player is null) return;
        _player.Paused = !_player.Paused;
        Paused = _player.Paused;
        ActionLine = Paused ? "Paused: the exercise clock stands still. You can still act on an incident." : "Resumed.";
        ActionLevel = "plain";
    }

    /// <summary>Ends the exercise now. What was still to come plays at once, so the report shows what an unattended incident would have done.</summary>
    private void FinishNow() => _session?.Finish();

    /// <summary>A learner action from a row's button, on the UI thread. The session is thread-safe; the player keeps the clock.</summary>
    internal void Act(ExerciseIncidentRow row, LearnerActionKind kind)
    {
        var s = _session;
        if (s is null || s.State != ExerciseState.Running) return;
        ExerciseActionResult r;
        switch (kind)
        {
            case LearnerActionKind.Acknowledge: r = s.Acknowledge(row.Number); break;
            case LearnerActionKind.Triage: r = s.Triage(row.Number); break;
            case LearnerActionKind.Recover: r = s.Recover(row.Number); break;
            case LearnerActionKind.MarkFalsePositive: r = s.MarkFalsePositive(row.Number); break;
            default:
                var how = row.SelectedContain;
                if (how.NeedsProcess && row.SelectedProcess is null)
                {
                    ActionLine = $"\"{how.Label}\" acts on one process: pick it in incident {row.Number}'s process list first.";
                    ActionLevel = "watch";
                    return;
                }
                r = s.Contain(row.Number, how.Action, how.NeedsProcess ? row.SelectedProcess!.Pid : null);
                break;
        }
        ActionLine = r.Message;
        ActionLevel = r.Ok ? "safe" : "watch";
        Refresh();
    }

    private void RequestRefresh()
    {
        if (Interlocked.Exchange(ref _refreshQueued, 1) == 1) return;
        _post(() =>
        {
            Interlocked.Exchange(ref _refreshQueued, 0);
            Refresh();
        });
    }

    /// <summary>Brings the clock and every incident up to date. On the UI thread.</summary>
    internal void Refresh()
    {
        var s = _session;
        if (s is null) return;
        var now = s.Elapsed;
        bool running = s.State == ExerciseState.Running;
        SetClock = ExerciseStreamFormat.Clock(now);
        var left = s.ScheduledEnd - now;
        SetLine = running
            ? $"Ends by itself at {ExerciseStreamFormat.Clock(s.ScheduledEnd)} ({ExerciseStreamFormat.Duration(left)} left), or as soon as every incident is closed."
            : s.State == ExerciseState.Finished ? "The exercise is over." : "";
        while (_seen.TryDequeue(out var seen))
            Incidents.FirstOrDefault(r => r.Number == seen.Incident)?.AddProcess(seen.Pid, seen.Name);
        foreach (var p in s.Progress())
            Incidents.FirstOrDefault(r => r.Number == p.Number)?.Update(p, now, running, s.State == ExerciseState.Finished);
    }

    // ================================================================== the report

    private string _grade = "";
    public string Grade { get => _grade; private set => Set(ref _grade, value); }

    private string _gradeLine = "";
    public string GradeLine { get => _gradeLine; private set => Set(ref _gradeLine, value); }

    private string _gradeLevel = "plain";
    public string GradeLevel { get => _gradeLevel; private set => Set(ref _gradeLevel, value); }

    private string _reportHeadline = "";
    public string ReportHeadline { get => _reportHeadline; private set => Set(ref _reportHeadline, value); }

    public ObservableCollection<GradePartRow> GradeParts { get; } = new();
    public ObservableCollection<string> Bands { get; } = new();
    public ObservableCollection<MetricRow> SetMetrics { get; } = new();
    public ObservableCollection<IncidentReportRow> IncidentReports { get; } = new();
    public IReadOnlyList<MetricExplanation> Explanations => ExerciseReportBuilder.Glossary;
    public string Honesty => ExerciseReportBuilder.HonestyNote;

    private string _machineLine = "";
    /// <summary>The pseudonymous machine ID and what it is. Never a name.</summary>
    public string MachineLine { get => _machineLine; private set => Set(ref _machineLine, value); }

    private string _certificateLine = "";
    public string CertificateLine { get => _certificateLine; private set => Set(ref _certificateLine, value); }

    public bool CanSaveCertificate => _report is { FullSet: true } && _machine is not null;

    private string _saveLine = "";
    public string SaveLine { get => _saveLine; private set => Set(ref _saveLine, value); }

    private string _saveLevel = "plain";
    public string SaveLevel { get => _saveLevel; private set => Set(ref _saveLevel, value); }

    public string ReportFolder => _source.ReportFolder;
    public string SuggestedReportName => $"exercise-report-{Stamp()}.md";
    public string SuggestedCertificateName => $"exercise-certificate-{Stamp()}.pdf";

    private string Stamp() => _clock.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);

    private async Task BuildReportAsync(ExerciseSession session)
    {
        ActionLine = "The exercise is over. Writing your report...";
        ActionLevel = "plain";
        try
        {
            var date = DateOnly.FromDateTime(_clock.UtcNow.ToLocalTime());   // the learner's own day, not UTC's
            var (report, machine) = await Task.Run(() => (ExerciseReportBuilder.Build(session, date, _source.Version), _source.Machine()));
            _report = report;
            _machine = machine;
            ShowReport(report, machine);
            Stage = ExerciseStage.Report;
            ActionLine = "";
            await RecordProgressAsync(session, report);
        }
        catch (Exception ex)
        {
            ActionLine = "The report could not be built: " + ex.Message;
            ActionLevel = "threat";
        }
        RaiseCommands();
    }

    // ================================================================== remembering the result

    private string _progressLine = "";
    /// <summary>Whether the result of this exercise was remembered on this PC, and why not when it was not.</summary>
    public string ProgressLine { get => _progressLine; private set => Set(ref _progressLine, value); }

    private string _progressLevel = "plain";
    public string ProgressLevel { get => _progressLevel; private set => Set(ref _progressLevel, value); }

    /// <summary>The result of an exercise was written to the progress file (or could not be): the Learn page reads it again.</summary>
    public event EventHandler? ProgressRecorded;

    /// <summary>
    /// Remembers each incident's grade, and the module's when the whole module was played, once per finished exercise and off the UI
    /// thread, through the call the command line makes. One incident on its own is practice: it is remembered as that incident's
    /// grade and never as a module result.
    /// </summary>
    private async Task RecordProgressAsync(ExerciseSession session, ExerciseReport report)
    {
        var store = _source.Progress;
        if (store is null) return;
        var module = report.FullSet ? session.Module : null;
        ProgressLine = "Saving your result on this PC...";
        ProgressLevel = "plain";
        try
        {
            var (saved, error) = await Task.Run(() =>
            {
                bool ok = store.RecordReport(report, module);
                return (ok, ok ? "" : store.LastError);
            });
            (ProgressLine, ProgressLevel) = saved
                ? (module is not null ? $"Your {module.Name} module result is saved on this PC." : "Your result is saved on this PC.", "safe")
                : ($"Your progress could not be saved: {error}", "watch");
        }
        catch (Exception ex)
        {
            (ProgressLine, ProgressLevel) = ($"Your progress could not be saved: {ex.Message}", "watch");
        }
        try { ProgressRecorded?.Invoke(this, EventArgs.Empty); }
        catch (Exception) { /* a listener that fails must not undo the report */ }
    }

    private void ShowReport(ExerciseReport r, MachineIdentity machine)
    {
        var g = r.Grade;
        Grade = g.Letter;
        GradeLevel = g.Letter switch { "A" or "B" => "safe", "C" or "D" => "watch", _ => "threat" };
        GradeLine = $"{g.Percent}%, {GradeRubric.FormatPoints(g.Points)} of {g.MaxPoints} points: {g.Meaning}.";
        ReportHeadline = $"{r.SetName}{(r.FullSet ? "" : " (part of the set)")}: {LabViewModel.Count(r.Metrics.Incidents, "incident")}, " +
                         $"{ExerciseStreamFormat.Duration(r.Duration)} on the exercise clock, {r.Date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}, BruceEDR {r.Version}.";

        Replace(GradeParts, g.Parts.Select(p => new GradePartRow(p.Name,
            p.Applicable ? $"{GradeRubric.FormatPoints(p.Points)} / {p.MaxPoints}" : "not scored",
            GradeRubric.Parts.FirstOrDefault(x => x.Id == p.Id)?.HowScored ?? "",
            string.Join("\n", p.Notes))));
        Replace(Bands, GradeRubric.Bands.Select(b => b.MinPercent == 0 ? $"{b.Letter} below 60%: {b.Meaning}" : $"{b.Letter} from {b.MinPercent}%: {b.Meaning}"));

        var m = r.Metrics;
        Replace(SetMetrics, new[]
        {
            new MetricRow("Mean time to detect (MTTD)", D(m.Mttd)),
            new MetricRow("Mean time to acknowledge (MTTA)", D(m.Mtta)),
            new MetricRow("Mean time to respond (MTTR, alert to containment)", D(m.Mttr)),
            new MetricRow("Mean time to recover", D(m.MeanTimeToRecover)),
            new MetricRow("Mean dwell time", D(m.MeanDwell)),
            new MetricRow("Attacks the engine alerted on", $"{m.AttacksDetected} of {m.Attacks}"),
            new MetricRow("Attacks you contained", $"{m.AttacksContained} of {m.Attacks}"),
            new MetricRow("Attacks acted on but not contained", m.NotContained.ToString(CultureInfo.InvariantCulture)),
            new MetricRow("Missed attacks", m.Misses.ToString(CultureInfo.InvariantCulture)),
            new MetricRow("Wrong containments tried", m.WrongContainments.ToString(CultureInfo.InvariantCulture)),
            new MetricRow("False positives handled", $"{m.FalsePositivesHandled} of {m.FalsePositiveControls}"),
            new MetricRow("False positives contained", m.FalsePositivesContained.ToString(CultureInfo.InvariantCulture)),
            new MetricRow("RTO met", $"{m.RtoMet} of {m.RtoTotal}"),
            new MetricRow("RPO met (attacks that put data at risk)", $"{m.RpoMet} of {m.RpoTotal}"),
        });

        Replace(IncidentReports, r.Incidents.Select(IncidentRow));

        MachineLine = $"Machine ID {machine.Id}: a salted hash of this PC's Windows ID, which cannot be turned back into it. " +
                      "No name, user name, computer name or hardware detail is on the report or the certificate." +
                      (machine.IsRandom ? " This PC's own ID could not be read, so a random ID kept in your app data folder stands in, and the certificate says so." : "");
        CertificateLine = r.FullSet
            ? $"You played the whole {(Modules.TryParse(r.ModuleId, out var played) ? played.Name + " module" : "set")}: save your one-page PDF certificate. BruceEDR.exe --verify-certificate <file> checks it on any copy of BruceEDR."
            : "A certificate is for the whole set or a whole module. Choose \"The whole set\" or a module to earn one; this report and grade are yours to keep.";
        SaveLine = "";
    }

    private static IncidentReportRow IncidentRow(IncidentReport i)
    {
        var info = i.Info;
        var facts = new List<MetricRow>
        {
            new("Attack started", ExerciseStreamFormat.Clock(i.AttackStartsAt)),
            new("First alert", i.FirstAlert is { } a && i.FirstAlertAt is { } at
                ? $"{ExerciseStreamFormat.Clock(at)}, {(a.Verdict.Equals("Quarantine", StringComparison.OrdinalIgnoreCase) ? "CONTAIN" : a.Verdict.ToUpperInvariant())} on {a.ProcessName}[{a.Pid}]"
                : "none"),
            new("Time to detect", D(i.TimeToDetect)),
            new("Time to acknowledge", D(i.TimeToAcknowledge)),
        };
        if (!i.FalsePositiveControl)
        {
            facts.Add(new("Time to contain", D(i.TimeToContain) + (i.ContainedWith is { } c
                ? $" ({ContainOptions.First(o => o.Action == c).Label.ToLowerInvariant()}{(i.ContainedPid is { } p && ExerciseCatalog.NeedsPid(c) ? $", pid {p}" : "")})" : "")));
            facts.Add(new("Dwell time", (i.DwellOpenEnded ? "at least " : "") + D(i.DwellTime)));
            facts.Add(new("Time to recover", $"{D(i.TimeToRecover)} (RTO {ExerciseStreamFormat.Duration(info.Recovery.Rto)}: {Met(i.RtoMet)})"));
            facts.Add(new("Data lost", (i.RpoMet is null ? "none at risk" : i.DamageDone ? ExerciseStreamFormat.Duration(i.DataLossWindow) + " of work since the last good backup" : "none") +
                                       (i.RpoMet is null ? "" : $" (RPO {ExerciseStreamFormat.Duration(info.Recovery.Rpo)}: {Met(i.RpoMet)})")));
            facts.Add(new("Data left the machine", info.ExposureAt is null ? "not part of this attack" : i.DataExposed ? "yes" : "no, contained before the upload"));
        }

        var walk = i.Walkthrough.Select(w =>
        {
            if (w.ByLearner) return new WalkRow(ExerciseStreamFormat.Clock(w.At), "you", w.Event, "", "", "accent");
            string text = (w.AttackStart ? "Attack starts. " : "") + (w.Narration.Length > 0 ? w.Narration + " " : "") + "(" + w.Event + ")";
            if (w.Prevented) text = "Did not happen, you contained it first: " + text;
            string rules = string.Join(", ", w.Rules.Select(h => $"{h.RuleId} {h.Points.ToString("+0;-0;0", CultureInfo.InvariantCulture)}" + (h.Pid != w.Pid ? $" (pid {h.Pid})" : "")));
            string verdict = w.Verdict.Equals("QUARANTINE", StringComparison.OrdinalIgnoreCase) ? "CONTAIN" : w.Verdict;
            // The level names the page's colour converter knows: a stopped step is green, a verdict amber or red.
            string tone = w.Prevented ? "safe" : verdict == "CONTAIN" ? "threat" : verdict.Length > 0 ? "watch" : "plain";
            return new WalkRow(ExerciseStreamFormat.Clock(w.At), $"{w.Process}[{w.Pid}]", text, rules, verdict, tone);
        }).ToList();

        string level = i.Outcome switch
        {
            IncidentOutcome.Contained or IncidentOutcome.FalsePositiveHandled => "safe",
            IncidentOutcome.ContainedAfterWrongAction or IncidentOutcome.FalsePositiveIgnored or IncidentOutcome.NotContained => "watch",
            _ => "threat"
        };
        return new IncidentReportRow(i.Number, $"{i.Number}. {i.Title}", ExerciseReportMarkdown.OutcomeText(i.Outcome), level, info.Summary, facts,
            info.BestContainment, info.SocResponse,
            i.FalsePositiveControl ? "" : $"Recovery targets. RTO: {info.Recovery.RtoReason} RPO: {info.Recovery.RpoReason}", walk);
    }

    /// <summary>Saves the report as Markdown, off the UI thread.</summary>
    public async Task SaveReportAsync(string path)
    {
        if (_report is null || string.IsNullOrWhiteSpace(path)) return;
        var report = _report;
        string? problem;
        try { problem = await Task.Run(() => _source.WriteText(path, ExerciseReportMarkdown.Render(report))); }
        catch (Exception ex) { problem = ex.Message; }
        (SaveLine, SaveLevel) = problem is null ? ($"Report saved: {path}", "safe") : ($"The report was not saved: {problem}", "threat");
    }

    /// <summary>Saves the one-page PDF certificate, off the UI thread. Only for the whole set.</summary>
    public async Task SaveCertificateAsync(string path)
    {
        if (_report is not { FullSet: true } report || _machine is not { } machine || string.IsNullOrWhiteSpace(path)) return;
        string? problem;
        try { problem = await Task.Run(() => _source.WriteBytes(path, CertificatePdf.Write(Certificate.From(report, machine)))); }
        catch (Exception ex) { problem = ex.Message; }
        (SaveLine, SaveLevel) = problem is null
            ? ($"Certificate saved: {path}" + (machine.IsRandom ? " (its machine ID is random: this PC's own ID could not be read)." : "."), "safe")
            : ($"The certificate was not saved: {problem}", "threat");
    }

    private void BackToChoosing()
    {
        _session = null;
        _report = null;
        _machine = null;
        Incidents.Clear();
        ActionLine = "";
        SaveLine = "";
        ProgressLine = "";
        ChoiceNote = "";   // "An exercise is running" was about the one that has just been left
        Stage = ExerciseStage.Choosing;
        ApplyPending();
    }

    public void Dispose()
    {
        _cts?.Cancel();
        _cts?.Dispose();
    }

    private static string D(TimeSpan? t) => t is { } v ? ExerciseStreamFormat.Duration(v) : "none";
    private static string Met(bool? b) => b switch { true => "met", false => "missed", _ => "not scored" };

    private static void Replace<T>(ObservableCollection<T> target, IEnumerable<T> items)
    {
        target.Clear();
        foreach (var i in items) target.Add(i);
    }
}
