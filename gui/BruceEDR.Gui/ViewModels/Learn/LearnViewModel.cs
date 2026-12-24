using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Input;
using BruceEDR.Education;

namespace BruceEDR.Gui.ViewModels;

/// <summary>Which of the three levels the Learn page shows: the four modules, one module, or one lesson or challenge.</summary>
public enum LearnPage { Home, Module, Lesson, Challenge }

/// <summary>
/// What the Learn pages show at one moment: the usable lessons, incidents and challenges, the learner's progress, and the
/// four module statuses worked out from them. Rebuilt whenever the progress changes.
/// </summary>
internal sealed class LearnSnapshot
{
    public IReadOnlyList<Lesson> Lessons { get; }
    public IReadOnlyList<ExerciseIncident> Incidents { get; }
    public IReadOnlyList<RuleChallenge> Challenges { get; }
    public EducationProgress Progress { get; }
    public IReadOnlyList<ModuleStatus> Statuses { get; }
    public NextStep Next { get; }

    public LearnSnapshot(IReadOnlyList<Lesson> lessons, IReadOnlyList<ExerciseIncident> incidents, IReadOnlyList<RuleChallenge> challenges, EducationProgress progress)
    {
        Lessons = lessons;
        Incidents = incidents;
        Challenges = challenges;
        Progress = progress;
        Statuses = progress.Statuses(lessons, incidents);
        Next = progress.WhatNext(lessons, incidents);
    }

    public ModuleStatus StatusOf(EducationModule module) => Statuses.First(s => s.Module.Level == module.Level);

    /// <summary>The rule-writing challenges belong to the Mastery module.</summary>
    public static bool HasChallenges(EducationModule module) => module.Level == Difficulty.Mastery;

    public IReadOnlyList<RuleChallenge> ChallengesOf(EducationModule module)
        => HasChallenges(module) ? Challenges : Array.Empty<RuleChallenge>();

    public ChallengeRecord? RecordOf(string challengeId) => Progress.Challenges.GetValueOrDefault(challengeId);

    public int ChallengesPassed(EducationModule module) => ChallengesOf(module).Count(c => RecordOf(c.Id)?.Passed == true);
    public int ChallengesTried(EducationModule module) => ChallengesOf(module).Count(c => RecordOf(c.Id) is not null);
}

/// <summary>
/// The Learn page: four modules (Beginner, Intermediate, Advanced, Mastery), each with lessons to read, incidents to play and,
/// in Mastery, rule challenges to solve. The page has three levels the view moves between, always on one of them
/// (<see cref="Page"/>): <see cref="Home"/> (the four module cards), <see cref="Module"/> (one module's lessons, incidents and
/// challenges), and <see cref="Lesson"/> or <see cref="Challenge"/> (one lesson to read and answer, or one rule to write).
/// </summary>
/// <remarks>
/// Nothing here touches the machine itself: every read and write goes through the <see cref="ILearnSource"/> on a background
/// task, a call that grades has a time limit and can be cancelled, and a problem is a plain sentence for the view to show,
/// never an exception. Nothing plays by itself: <see cref="PlayIncidentAsync"/> and <see cref="PlayModuleAsync"/> hand the
/// choice to the Exercises page (through <see cref="PlayIncidentRequested"/> and <see cref="PlayModuleRequested"/>), where the
/// learner presses Start. A folder with a broken file shows none of its content, as the command line does, and says why.
/// </remarks>
public sealed class LearnViewModel : ScoutObservable, IDisposable
{
    /// <summary>The most a rule check may take from the page's side. The checker keeps its own, shorter, budget (30 seconds).</summary>
    public static readonly TimeSpan DefaultCheckLimit = TimeSpan.FromSeconds(45);

    /// <summary>The most grading a lesson's answers may take. It is arithmetic, so this only guards a stuck call.</summary>
    public static readonly TimeSpan LessonGradeLimit = TimeSpan.FromSeconds(10);

    private readonly ILearnSource _source;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly SemaphoreSlim _progressGate = new(1, 1);
    private readonly object _loadLock = new();
    private LearnLibrary _library = LearnLibrary.Empty;
    private LearnSnapshot _snapshot;
    private Task? _loadTask;
    private bool _loaded;

    public LearnViewModel(ILearnSource source, Func<LearnConfirmation, Task<bool>>? confirmer = null, Func<string?>? ruleFilePicker = null,
        TimeSpan? checkLimit = null)
    {
        _source = source;
        Confirmer = confirmer;
        RuleFilePicker = ruleFilePicker;
        CheckLimit = checkLimit ?? DefaultCheckLimit;
        _snapshot = new LearnSnapshot(Array.Empty<Lesson>(), Array.Empty<ExerciseIncident>(), Array.Empty<RuleChallenge>(), EducationProgress.Empty);

        Home = new LearnHomeViewModel(this);
        OpenModuleCommand = new ScoutCommand(p => _ = OpenModuleAsync(Text(p)));
        OpenLessonCommand = new ScoutCommand(p => _ = OpenLessonAsync(Text(p)));
        OpenChallengeCommand = new ScoutCommand(p => _ = OpenChallengeAsync(Text(p)));
        PlayIncidentCommand = new ScoutCommand(p => _ = PlayIncidentAsync(Number(p)));
        PlayModuleCommand = new ScoutCommand(p => _ = PlayModuleAsync(Text(p)));
        BackCommand = new ScoutCommand(GoBack, () => _page != LearnPage.Home);
        HomeCommand = new ScoutCommand(GoHome, () => _page != LearnPage.Home);
        ReloadCommand = new ScoutCommand(() => _ = ReloadAsync(), () => !_isLoading);
    }

    // ================================================================== what the view binds

    /// <summary>The four module cards and the "what next" line. Never null.</summary>
    public LearnHomeViewModel Home { get; }

    private ModulePageViewModel? _module;
    /// <summary>The module page shown or last shown; null before one was opened. Bind it while <see cref="IsModule"/>.</summary>
    public ModulePageViewModel? Module { get => _module; private set => Set(ref _module, value); }

    private LessonReaderViewModel? _lesson;
    /// <summary>The lesson shown or last shown; null before one was opened. Bind it while <see cref="IsLesson"/>.</summary>
    public LessonReaderViewModel? Lesson { get => _lesson; private set => Set(ref _lesson, value); }

    private RuleChallengePageViewModel? _challenge;
    /// <summary>The rule challenge shown or last shown; null before one was opened. Bind it while <see cref="IsChallenge"/>.</summary>
    public RuleChallengePageViewModel? Challenge { get => _challenge; private set => Set(ref _challenge, value); }

    private LearnPage _page = LearnPage.Home;
    public LearnPage Page
    {
        get => _page;
        private set
        {
            if (!Set(ref _page, value)) return;
            foreach (var n in new[] { nameof(IsHome), nameof(IsModule), nameof(IsLesson), nameof(IsChallenge), nameof(PageTitle), nameof(PageSummary), nameof(BackLabel) })
                OnPropertyChanged(n);
            RaiseCommands();
        }
    }

    public bool IsHome => _page == LearnPage.Home;
    public bool IsModule => _page == LearnPage.Module;
    public bool IsLesson => _page == LearnPage.Lesson;
    public bool IsChallenge => _page == LearnPage.Challenge;

    /// <summary>The page's heading: "Learn", a module's name with the word module, a lesson's title or a challenge's title.</summary>
    public string PageTitle => _page switch
    {
        LearnPage.Module when _module is not null => $"{_module.Name} module",
        LearnPage.Lesson when _lesson is not null => _lesson.Title,
        LearnPage.Challenge when _challenge is not null => _challenge.Title,
        _ => "Learn",
    };

    /// <summary>The one sentence under the heading that says what the page is for.</summary>
    public string PageSummary => _page switch
    {
        LearnPage.Module when _module is not null => _module.Audience,
        LearnPage.Lesson when _lesson is not null => _lesson.Summary,
        LearnPage.Challenge when _challenge is not null => "Write a detection rule for a replayed attack, and BruceEDR checks it. Nothing you write is run: it is read as data.",
        _ => "Four modules take you from reading your first alert to running a whole incident. Read a lesson, play the incidents, earn a certificate.",
    };

    /// <summary>What the Back button says: where it goes. Empty on the home page.</summary>
    public string BackLabel => _page switch
    {
        LearnPage.Module => "Back to Learn",
        LearnPage.Lesson when _lesson is not null => $"Back to the {_lesson.ModuleName} module",
        LearnPage.Challenge => $"Back to the {Modules.Of(Difficulty.Mastery).Name} module",
        _ => "",
    };

    // ---- loading

    private bool _isLoading;
    public bool IsLoading { get => _isLoading; private set { if (Set(ref _isLoading, value)) RaiseCommands(); } }

    /// <summary>True once the lessons, incidents and challenges were read (even when some did not load).</summary>
    public bool IsLoaded => _loaded;

    private string _loadLine = "Reading the lessons and incidents...";
    public string LoadLine { get => _loadLine; private set => Set(ref _loadLine, value); }

    private string _readyLine = "";
    /// <summary>"18 lessons, 23 incidents and 5 rule challenges are ready." once everything loaded, shown under the hero; empty otherwise (the notice says what went wrong).</summary>
    public string ReadyLine { get => _readyLine; private set => Set(ref _readyLine, value); }

    private string _loadLevel = "plain";
    /// <summary>plain, watch, safe or threat: how the <see cref="LoadLine"/> is coloured, with the same words the other pages use.</summary>
    public string LoadLevel { get => _loadLevel; private set => Set(ref _loadLevel, value); }

    /// <summary>The folders that did not load, with their problems, as the command line prints them. Empty when everything loaded.</summary>
    public ObservableCollection<LearnProblemGroup> ProblemGroups { get; } = new();
    public bool HasProblems => ProblemGroups.Count > 0;

    private string _noticeLine = "";
    /// <summary>A plain sentence about the last thing asked for that could not be done (an unknown lesson, a reset that was refused).</summary>
    public string NoticeLine { get => _noticeLine; private set { if (Set(ref _noticeLine, value)) OnPropertyChanged(nameof(HasNotice)); } }
    public bool HasNotice => _noticeLine.Length > 0;

    private string _noticeLevel = "plain";
    public string NoticeLevel { get => _noticeLevel; private set => Set(ref _noticeLevel, value); }

    /// <summary>Lines for the page finder (Ctrl+K): the four modules, every lesson, every rule challenge and every incident. Empty until loaded.</summary>
    public IReadOnlyList<LearnFinderEntry> FinderEntries { get; private set; } = Array.Empty<LearnFinderEntry>();

    // ---- what the host wires

    /// <summary>Asks the learner a yes or no (reset progress, show the answer). With none set, every confirmation is refused: nothing happens.</summary>
    public Func<LearnConfirmation, Task<bool>>? Confirmer { get; set; }

    /// <summary>Lets the learner pick a rule file; returns its path, or null when they cancel. The view sets it; the page never opens a dialog itself.</summary>
    public Func<string?>? RuleFilePicker { get; set; }

    /// <summary>The longest a rule check may take from the page's side.</summary>
    public TimeSpan CheckLimit { get; }

    /// <summary>The learner chose Play on an incident: the host selects the Exercises page with that incident chosen. Nothing starts.</summary>
    public event Action<int>? PlayIncidentRequested;

    /// <summary>The learner chose to play a whole module (the argument is its id): the host selects the Exercises page with it chosen.</summary>
    public event Action<string>? PlayModuleRequested;

    /// <summary>A page of Learn was opened by a command or a link: the host selects the Learn tab if it is not shown.</summary>
    public event Action? ShowRequested;

    // ---- commands the view binds (CommandParameter: an id, a module id or an incident number)

    /// <summary>Opens a module's page. CommandParameter: the module id ("beginner").</summary>
    public ICommand OpenModuleCommand { get; }
    /// <summary>Opens a lesson. CommandParameter: the lesson id.</summary>
    public ICommand OpenLessonCommand { get; }
    /// <summary>Opens a rule challenge. CommandParameter: the challenge id ("rc-01").</summary>
    public ICommand OpenChallengeCommand { get; }
    /// <summary>Hands an incident to the Exercises page. CommandParameter: the incident number.</summary>
    public ICommand PlayIncidentCommand { get; }
    /// <summary>Hands a whole module to the Exercises page. CommandParameter: the module id.</summary>
    public ICommand PlayModuleCommand { get; }
    /// <summary>One level up: lesson or challenge to its module, module to the four modules.</summary>
    public ICommand BackCommand { get; }
    public ICommand HomeCommand { get; }
    /// <summary>Reads everything again (after a repair or a reinstall).</summary>
    public ICommand ReloadCommand { get; }

    private static string Text(object? p) => Convert.ToString(p, CultureInfo.InvariantCulture) ?? "";
    private static int Number(object? p) => int.TryParse(Text(p).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : 0;

    internal void RaiseCommands()
    {
        foreach (var c in new[] { BackCommand, HomeCommand, ReloadCommand }) ((ScoutCommand)c).Raise();
    }

    // ================================================================== loading

    /// <summary>
    /// Reads the lessons, incidents and rule challenges and the progress off the UI thread, the first time the page opens. Later
    /// calls only read the progress again (cheap), so the page is current each time it is shown. Safe to call from several places.
    /// </summary>
    public Task EnsureLoadedAsync()
    {
        lock (_loadLock)
        {
            if (_loadTask is { IsCompleted: false } running) return running;
            if (_loaded) return RefreshProgressAsync();
            return _loadTask = LoadAsync();
        }
    }

    /// <summary>Waits for the first read of the lessons, incidents and challenges (starting it if nothing has); never reads the progress again.</summary>
    private Task EnsureLibraryAsync()
    {
        lock (_loadLock)
        {
            if (_loadTask is { IsCompleted: false } running) return running;
            if (_loaded) return Task.CompletedTask;
            return _loadTask = LoadAsync();
        }
    }

    /// <summary>Reads everything again from the folders and the progress file.</summary>
    public Task ReloadAsync()
    {
        lock (_loadLock)
        {
            if (_loadTask is { IsCompleted: false } running) return running;
            _loaded = false;
            return _loadTask = LoadAsync();
        }
    }

    private async Task LoadAsync()
    {
        IsLoading = true;
        LoadLine = "Reading the lessons and incidents...";
        LoadLevel = "plain";
        ReadyLine = "";
        try
        {
            var (library, progress) = await Task.Run(() => (_source.Load(), _source.Progress.Load()), _lifetime.Token);
            _library = library;
            BuildProblems(library);

            var lessons = library.LessonProblems.Count == 0 ? library.Lessons : Array.Empty<Lesson>();
            var incidents = library.IncidentProblems.Count == 0 ? library.Incidents : Array.Empty<ExerciseIncident>();
            var challenges = library.ChallengeProblems.Count == 0 ? library.Challenges : Array.Empty<RuleChallenge>();
            _snapshot = new LearnSnapshot(lessons, incidents, challenges, progress);
            BuildFinderEntries();

            if (ProblemGroups.Count == 0)
            {
                LoadLine = $"{Count(lessons.Count, "lesson")}, {Count(incidents.Count, "incident")} and {Count(challenges.Count, "rule challenge")} are ready.";
                LoadLevel = "safe";
                ReadyLine = LoadLine;
            }
            else
            {
                LoadLine = lessons.Count + incidents.Count + challenges.Count == 0
                    ? "Nothing to learn from could be loaded. The problems are listed below."
                    : "Some lessons, incidents or rule challenges did not load, so those parts are not shown. The problems are listed below.";
                LoadLevel = lessons.Count + incidents.Count + challenges.Count == 0 ? "threat" : "watch";
            }
            _loaded = true;
            Rebuild();
        }
        catch (OperationCanceledException)
        {
            // The window is closing.
        }
        catch (Exception ex)
        {
            // The source does not throw; this is for one that does. The page says so and the next visit tries again.
            LoadLine = "The lessons and incidents could not be read: " + Plain(ex);
            LoadLevel = "threat";
        }
        finally
        {
            IsLoading = false;
            OnPropertyChanged(nameof(IsLoaded));
        }
    }

    private void BuildProblems(LearnLibrary lib)
    {
        ProblemGroups.Clear();
        if (lib.LessonProblems.Count > 0) ProblemGroups.Add(LearnProblemGroup.Of("The lessons did not load, so none is shown:", lib.LessonProblems));
        if (lib.IncidentProblems.Count > 0) ProblemGroups.Add(LearnProblemGroup.Of("The education incidents did not load, so none is shown and none can be played here:", lib.IncidentProblems));
        if (lib.ChallengeProblems.Count > 0) ProblemGroups.Add(LearnProblemGroup.Of("The rule challenges did not load, so none is shown:", lib.ChallengeProblems));
        OnPropertyChanged(nameof(HasProblems));
    }

    private void BuildFinderEntries()
    {
        var list = new List<LearnFinderEntry> { new("Learn", "Page", LearnLinks.Home) };
        foreach (var m in Modules.All)
        {
            list.Add(new LearnFinderEntry($"{m.Name} module", "Module", LearnLinks.Module(m.Id)));
            foreach (var l in LessonCatalog.In(m, _snapshot.Lessons))
                list.Add(new LearnFinderEntry($"{m.Name} lesson: {l.Title}", "Lesson", LearnLinks.Lesson(l.Id)));
        }
        foreach (var c in _snapshot.Challenges)
            list.Add(new LearnFinderEntry($"Rule challenge {c.Id}: {c.Title}", "Rule challenge", LearnLinks.Challenge(c.Id)));
        foreach (var i in _snapshot.Incidents)
            list.Add(new LearnFinderEntry($"Incident {i.Number}: {i.Info.Title}", "Incident", LearnLinks.Incident(i.Number)));
        FinderEntries = list;
        OnPropertyChanged(nameof(FinderEntries));
    }

    /// <summary>Reads the progress file again (off the UI thread) and brings every card and row up to date.</summary>
    public async Task RefreshProgressAsync()
    {
        if (!_loaded) return;
        try
        {
            await _progressGate.WaitAsync(_lifetime.Token);
            try
            {
                var progress = await Task.Run(() => _source.Progress.Load(), _lifetime.Token);
                _snapshot = new LearnSnapshot(_snapshot.Lessons, _snapshot.Incidents, _snapshot.Challenges, progress);
                Rebuild();
            }
            finally { _progressGate.Release(); }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            Say("Your progress could not be read just now: " + Plain(ex), "watch");
        }
    }

    internal LearnSnapshot Snapshot => _snapshot;
    internal ILearnSource Source => _source;
    internal CancellationToken Lifetime => _lifetime.Token;

    /// <summary>The heading, the sentence under it and the Back label follow what is open, also when one lesson is replaced by the next.</summary>
    private void RaiseTitles()
    {
        OnPropertyChanged(nameof(PageTitle));
        OnPropertyChanged(nameof(PageSummary));
        OnPropertyChanged(nameof(BackLabel));
    }

    private void Rebuild()
    {
        Home.Apply(_snapshot);
        Module?.Apply(_snapshot);
        Lesson?.Apply(_snapshot);
        Challenge?.Apply(_snapshot);
        OnPropertyChanged(nameof(PageTitle));
    }

    // ================================================================== moving about

    /// <summary>Opens a module's page (loading first if the page was not opened yet). False, with <see cref="NoticeLine"/>, for an unknown module.</summary>
    public async Task<bool> OpenModuleAsync(string? moduleId)
    {
        await EnsureLibraryAsync();
        if (!_loaded) return false;
        if (!Modules.TryParse(moduleId, out var module))
        {
            Say($"There is no module '{moduleId}'. The modules are {Modules.IdList}.", "watch");
            return false;
        }
        if (Home.Cards.First(c => c.Id == module.Id).State == LearnModuleState.Unavailable)
        {
            Say($"The {module.Name} module has nothing installed yet.", "watch");
            return false;
        }
        ShowModule(module);
        return true;
    }

    /// <summary>Opens a lesson to read. Opening it counts as reading it: that is remembered on this PC.</summary>
    public async Task<bool> OpenLessonAsync(string? lessonId)
    {
        await EnsureLibraryAsync();
        if (!_loaded) return false;
        var lesson = LessonCatalog.Find(_snapshot.Lessons, lessonId);
        if (lesson is null)
        {
            Say(_library.LessonProblems.Count > 0
                ? "The lessons did not load, so no lesson can be opened. The problems are listed on the Learn page."
                : $"There is no lesson '{lessonId}'.", "watch");
            return false;
        }
        LeavePage();
        var reader = new LessonReaderViewModel(this, lesson);
        reader.Apply(_snapshot);
        Lesson = reader;
        Page = LearnPage.Lesson;
        RaiseTitles();
        Say("", "plain");
        ShowRequested?.Invoke();
        await reader.MarkReadAsync();
        return true;
    }

    /// <summary>Opens a rule challenge (Mastery).</summary>
    public async Task<bool> OpenChallengeAsync(string? challengeId)
    {
        await EnsureLibraryAsync();
        if (!_loaded) return false;
        var challenge = RuleChallengeCatalog.Find(_snapshot.Challenges, challengeId);
        if (challenge is null)
        {
            Say(_library.ChallengeProblems.Count > 0
                ? "The rule challenges did not load, so none can be opened. The problems are listed on the Learn page."
                : $"There is no rule challenge '{challengeId}'.", "watch");
            return false;
        }
        LeavePage();
        var page = new RuleChallengePageViewModel(this, challenge);
        page.Apply(_snapshot);
        if (_drafts.TryGetValue(page.Id, out var draft)) page.RuleText = draft;
        Challenge = page;
        Page = LearnPage.Challenge;
        RaiseTitles();
        Say("", "plain");
        ShowRequested?.Invoke();
        return true;
    }

    /// <summary>
    /// Hands an incident to the Exercises page, with that incident chosen (the learner presses Start there). False, with
    /// <see cref="NoticeLine"/>, for an incident that is not installed.
    /// </summary>
    public async Task<bool> PlayIncidentAsync(int number)
    {
        await EnsureLibraryAsync();
        if (!_loaded) return false;
        if (_snapshot.Incidents.All(i => i.Number != number))
        {
            Say(_library.IncidentProblems.Count > 0
                ? "The education incidents did not load, so none can be played. The problems are listed on the Learn page."
                : $"There is no incident {number.ToString(CultureInfo.InvariantCulture)}.", "watch");
            return false;
        }
        return Hand(() => PlayIncidentRequested?.Invoke(number), PlayIncidentRequested is not null);
    }

    /// <summary>Hands a whole module to the Exercises page, with that module chosen. The module needs at least one incident installed.</summary>
    public async Task<bool> PlayModuleAsync(string? moduleId)
    {
        await EnsureLibraryAsync();
        if (!_loaded) return false;
        if (!Modules.TryParse(moduleId, out var module))
        {
            Say($"There is no module '{moduleId}'. The modules are {Modules.IdList}.", "watch");
            return false;
        }
        if (Modules.IncidentsOf(module, _snapshot.Incidents).Count == 0)
        {
            Say($"The {module.Name} module has no incident installed, so there is nothing to play.", "watch");
            return false;
        }
        return Hand(() => PlayModuleRequested?.Invoke(module.Id), PlayModuleRequested is not null);
    }

    private bool Hand(Action raise, bool someoneListens)
    {
        if (!someoneListens)
        {
            Say("The Exercises page is not available here.", "watch");
            return false;
        }
        try
        {
            raise();
            Say("", "plain");
            return true;
        }
        catch (Exception ex)
        {
            Say("The Exercises page could not be opened: " + Plain(ex), "watch");
            return false;
        }
    }

    /// <summary>Opens the page an address names (see <see cref="LearnLinks"/>): a module, a lesson, a challenge, or an incident or module on the Exercises page.</summary>
    public async Task<bool> OpenTargetAsync(string? target)
    {
        if (!LearnLinks.TryParse(target, out string kind, out string key))
        {
            Say("That link does not point at a Learn page.", "watch");
            return false;
        }
        switch (kind)
        {
            case LearnLinks.KindModule: return await OpenModuleAsync(key);
            case LearnLinks.KindLesson: return await OpenLessonAsync(key);
            case LearnLinks.KindChallenge: return await OpenChallengeAsync(key);
            case LearnLinks.KindPlay: return await PlayModuleAsync(key);
            case LearnLinks.KindIncident:
                if (int.TryParse(key, NumberStyles.None, CultureInfo.InvariantCulture, out int n)) return await PlayIncidentAsync(n);
                Say($"'{key}' is not an incident number.", "watch");
                return false;
            default:
                await EnsureLibraryAsync();
                GoHome();
                ShowRequested?.Invoke();
                return true;
        }
    }

    private void ShowModule(EducationModule module)
    {
        LeavePage();
        var page = new ModulePageViewModel(this, module);
        page.Apply(_snapshot);
        Module = page;
        Page = LearnPage.Module;
        RaiseTitles();
        Say("", "plain");
        ShowRequested?.Invoke();
    }

    /// <summary>What the learner had typed per challenge: reading a lesson again must not throw a half-written rule away.</summary>
    private readonly Dictionary<string, string> _drafts = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Leaves the page that is open: a rule check still running on it is cancelled, and the rule text is kept.</summary>
    private void LeavePage()
    {
        if (_challenge is null) return;
        _drafts[_challenge.Id] = _challenge.RuleText;
        _challenge.CancelCheck();
    }

    private void GoBack()
    {
        switch (_page)
        {
            case LearnPage.Lesson when _lesson is not null: ShowModule(_lesson.Module); break;
            case LearnPage.Challenge: ShowModule(Modules.Of(Difficulty.Mastery)); break;
            case LearnPage.Module: GoHome(); break;
        }
    }

    private void GoHome()
    {
        LeavePage();
        Page = LearnPage.Home;
        Say("", "plain");
    }

    // ================================================================== helpers the pages share

    internal void Say(string line, string level)
    {
        NoticeLevel = level;
        NoticeLine = line;
    }

    /// <summary>Asks the learner a yes or no. With no confirmer wired the answer is no, so nothing is changed without being asked.</summary>
    internal async Task<bool> ConfirmAsync(LearnConfirmation question)
    {
        var ask = Confirmer;
        if (ask is null) return false;
        try { return await ask(question); }
        catch (Exception) { return false; }
    }

    /// <summary>
    /// Runs <paramref name="work"/> on a background task with a time limit and a cancellation token. The caller gets control back
    /// at the limit (with a <see cref="TimeoutException"/>) or when <paramref name="cancel"/> is set (with an
    /// <see cref="OperationCanceledException"/>); work that cannot be interrupted finishes on its own and its result is dropped.
    /// </summary>
    internal static async Task<T> RunLimitedAsync<T>(Func<CancellationToken, T> work, TimeSpan limit, CancellationToken cancel)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        stop.CancelAfter(limit);
        var token = stop.Token;
        try
        {
            return await Task.Run(() => work(token), token).WaitAsync(token);
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
        {
            throw new TimeoutException($"It took longer than {limit.TotalSeconds.ToString("0", CultureInfo.InvariantCulture)} seconds.");
        }
    }

    /// <summary>One progress write, off the UI thread, and why it failed when it did.</summary>
    internal async Task<(bool Saved, string Error)> RecordAsync(Func<IEducationProgress, bool> record)
    {
        try
        {
            return await Task.Run(() =>
            {
                var progress = _source.Progress;
                bool ok = record(progress);
                return (ok, ok ? "" : progress.LastError);
            });
        }
        catch (Exception ex)
        {
            return (false, Plain(ex));
        }
    }

    /// <summary>Remembers a result, then brings every card and row up to date. The one place a page records through.</summary>
    internal async Task<(bool Saved, string Error)> RecordAndRefreshAsync(Func<IEducationProgress, bool> record)
    {
        var outcome = await RecordAsync(record);
        await RefreshProgressAsync();
        return outcome;
    }

    internal static string Plain(Exception ex)
    {
        string m = (ex.Message ?? "").Trim();
        return m.Length == 0 ? "an unexpected problem" : m.TrimEnd('.');
    }

    internal static string Count(int n, string noun)
        => n.ToString("N0", CultureInfo.InvariantCulture) + " " + (n == 1 ? noun : noun.EndsWith('s') ? noun + "es" : noun + "s");

    public void Dispose()
    {
        _challenge?.CancelCheck();
        // Cancelled, not disposed: a call that is still on its way back may ask for the token once more, and it holds no timer.
        _lifetime.Cancel();
    }
}
