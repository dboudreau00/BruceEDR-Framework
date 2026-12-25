using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using BruceEDR.Activity;
using BruceEDR.Analysis;
using BruceEDR.Api;
using BruceEDR.Assistant;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using BruceEDR.Scout;
using BruceEDR.Gui.Services;
using BruceEDR.Telemetry;

namespace BruceEDR.Gui.ViewModels;

public sealed partial class MainViewModel : ViewModelBase, IDisposable
{
    private readonly Dispatcher _dispatcher;
    private readonly string _configPath;

    private Composition? _composition;
    private BruceHost? _host;
    private DispatcherTimer? _timer;
    private int _refreshing;   // guards against overlapping refreshes
    private bool _stopping;    // a Stop is disposing the previous engine off the UI thread
    private Task? _stopTask;
    /// <summary>What this run's start could not watch; shown in the banner until Stop.</summary>
    private IReadOnlyList<string> _coverageGaps = Array.Empty<string>();

    private GeoIpDatabase _geo = GeoIpDatabase.Empty;

    private DateTime _startedUtc;
    private long _lastSignals;          // for the events/sec estimate
    private DateTime _lastSignalsAtUtc;

    private ReplaySession? _replay;
    private Func<DetectionConfig>? _detection;
    private readonly ActivityTimeline _timeline = new();
    private DateTime _timelinePublishedUtc;
    private readonly List<double> _rateSamples = new();
    private readonly DispatcherTimer _toastTimer;

    public ObservableCollection<ThreatRow> Threats { get; } = new();
    public ObservableCollection<EventRow> Events { get; } = new();
    /// <summary>Endpoints this host has actually been observed talking to.</summary>
    public ObservableCollection<SurfaceRow> Surface { get; } = new();
    /// <summary>ATT&amp;CK techniques the loaded rules cover, and what has been seen.</summary>
    public ObservableCollection<TechniqueRow> Techniques { get; } = new();
    /// <summary>Observed destinations aggregated by country, for the network map.</summary>
    public ObservableCollection<MapMarker> Markers { get; } = new();
    /// <summary>Traffic the map cannot place (local network, IPv6, unallocated space).</summary>
    public UnplacedGroup Unplaced { get; } = new();
    /// <summary>Simplified world outline. Empty when the asset is missing; the map still draws.</summary>
    public WorldMap World { get; private set; } = WorldMap.Empty;
    public SettingsViewModel Settings { get; }
    /// <summary>The set-up stage shown before anything is monitored.</summary>
    public SetupViewModel Setup { get; }
    /// <summary>Editor for the operator watchlist; writes the same config the engine reloads.</summary>
    public WatchlistViewModel WatchlistEditor { get; }
    /// <summary>The Scout tab: exact-name tripwires with their own switch, the lockdown banner and the Scout chips on every screen.</summary>
    public ScoutViewModel Scout { get; }
    private readonly DispatcherTimer _scoutTimer;
    /// <summary>Recorded detections, replayed as a scene and explained by the configured model.</summary>
    public TriageViewModel Triage { get; }
    public AssistantSettings Assistant { get; }
    /// <summary>Where the process map, the file map and Insights get their data: this session, a saved one, or a trace.</summary>
    public ActivityHub Activity { get; }
    public ProcessMapViewModel ProcessMap { get; }
    public FileMapViewModel FileMap { get; }
    public InsightsViewModel Insights { get; }

    /// <summary>Raised for tray balloons: (title, message). Fired on containment and monitor loss.</summary>
    public event Action<string, string>? AlertRaised;

    /// <summary>
    /// The pid of the event that is raising the alert right now (read it inside the <see cref="AlertRaised"/> handler), or 0
    /// when the alert is about BruceEDR itself. A click on the balloon opens that process on the Dashboard.
    /// </summary>
    public int LastAlertPid { get; private set; }

    /// <summary>
    /// The program the alert raised right now is about (its image path, else its name), or "" when it is about BruceEDR itself. The
    /// window's AlertThrottle allows one balloon per program every few minutes by this.
    /// </summary>
    public string LastAlertProgram { get; private set; } = "";

    /// <summary>What the alert raised right now is: a verdict, what the response did, or BruceEDR's own health.</summary>
    public AlertKind LastAlertKind { get; private set; } = AlertKind.Health;

    // Events held back while the feed is paused, flushed in arrival order on resume.
    private readonly List<BruceEvent> _pendingWhilePaused = new();
    private const int FeedCap = 250;

    public MainViewModel(string configPath, UiState? ui = null)
    {
        _dispatcher = Dispatcher.CurrentDispatcher;
        _configPath = configPath;
        // What keeps a verdict from being shown comes from the administrators' folder, never from the UI state (ReviewStore).
        _review = new ReviewStore(AppPaths.MachineRoot);
        if (_review.Problem is { } unread) AppLog.Info("the reviewed verdicts were not read, so all of them are listed: " + unread);
        _setAside = new ReviewedIncidents(_review.Reviewed);
        Settings = new SettingsViewModel(configPath);
        Settings.AttachReview(_review);
        // Turning on enforce while monitoring names what is listed as "Would contain" and can leave it reported (EnforcePrompt).
        Settings.WouldContainNow = WouldContainNow;
        Settings.KeepReportedOnEnforce = keep => _host?.KeepReportedOnNextEnforce(keep);
        // Built here, filled when its tab is first opened: a look asks Windows (WMI) and must not slow the window down.
        Integrations = new IntegrationsViewModel(new IntegrationsSource(configPath, () => _composition));
        // The LEARN pages are replays: they run their own engine on a manual clock and never touch the one this app monitors with.
        Lab = new LabViewModel(new LabSource(configPath), a => _dispatcher.BeginInvoke(a), log: AppLog.Info);
        Exercises = new ExercisesViewModel(new ExerciseSource(), a => _dispatcher.BeginInvoke(a));
        // The Learn page (four modules). It never starts an exercise: Play hands an incident or a module to the Exercises page, which chooses it.
        Learn = new LearnViewModel(new LearnSource(AppPaths.DataRoot, AppLog.Info));
        Learn.PlayIncidentRequested += n => { IsSetupOpen = false; SelectedTabIndex = ExercisesTabIndex; Exercises.ChooseIncident(n); };
        Learn.PlayModuleRequested += id => { IsSetupOpen = false; SelectedTabIndex = ExercisesTabIndex; Exercises.ChooseModule(id); };
        Learn.ShowRequested += () => { IsSetupOpen = false; SelectedTabIndex = LearnTabIndex; };
        Exercises.ProgressRecorded += (_, _) => _ = Learn.RefreshProgressAsync();
        OpenLabCommand = new RelayCommand(() => { IsSetupOpen = false; SelectedTabIndex = LabTabIndex; });
        OpenExercisesCommand = new RelayCommand(() => { IsSetupOpen = false; SelectedTabIndex = ExercisesTabIndex; });

        Samples = new SampleActionsViewModel(new SampleSource(configPath, () => _composition));
        Samples.Changed += CommandManager.InvalidateRequerySuggested;
        WatchlistEditor = new WatchlistViewModel(configPath);
        // The rule counts again, so what the exception took off the Dashboard is listed again at the next refresh.
        WatchlistEditor.Exceptions.Removed += row => { if (_setAside.ForgetExcepted(row.Config.Path) > 0) SaveSetAside(); };
        Scout = new ScoutViewModel(configPath)
        {
            LogError = AppLog.Error,
            AdapterSource = new SystemAdapterSource(),
            CommandSource = new CommandFolderSource(),
        };
        Setup = new SetupViewModel(configPath);
        Setup.Load();
        if (ui is not null) Setup.AttachUiState(ui);
        Assistant = new AssistantSettings(ui, CreateKeyStore());
        Triage = new TriageViewModel(CreateTriageStore(), Assistant);
        Settings.AttachAssistant(Assistant);
        ShowStoreFallbacks();
        Activity = new ActivityHub();
        ProcessMap = new ProcessMapViewModel(Activity);
        FileMap = new FileMapViewModel(Activity);
        Insights = new InsightsViewModel(Activity);
        Activity.ShowProcess = ShowProcessOnMap;
        Activity.ShowFilesOf = ShowFilesOfProcess;
        // The screens are joined by pid: the process map, a triage scene, a Live events row and a tray balloon all end at the Dashboard.
        Activity.ShowOnDashboard = ShowProcessOnDashboard;
        Activity.CanShowOnDashboard = pid => IsLive && !Activity.IsViewing && Threats.Any(t => t.Pid == pid);
        Triage.ShowOnDashboard = ShowProcessOnDashboard;
        Triage.ShowOnMap = pid => _ = ShowPidOnMapAsync(pid);
        Triage.IsInShowingRun = item => IsLive && !Activity.IsViewing && Threats.Any(t => t.Pid == item.Pid
            && (item.Case.IncidentId.Length == 0 || t.IncidentId.Length == 0 || string.Equals(t.IncidentId, item.Case.IncidentId, StringComparison.OrdinalIgnoreCase)));
        // Settings and the watchlist edit the config file, so they work before an engine
        // exists. Opening the window builds nothing and monitors nothing.
        try
        {
            var initial = ConfigLoader.Load(configPath);
            Settings.LoadFrom(initial);
            WatchlistEditor.LoadFrom(initial);
            // A saved session can be opened before anything runs: its map shows the score a verdict would use with this config.
            Activity.TrustDiscount = Math.Max(0, initial.Detection.TrustDiscount);
            Activity.SessionsKept = initial.Telemetry.SessionsKept;
        }
        catch (Exception ex) { AppLog.Error("initial config load", ex); }

        StartCommand = new RelayCommand(StartFromSetup, () => !IsLive && !_stopping && !_starting && Setup.CanStart);
        StartReplayCommand = new RelayCommand(StartReplay,
            () => !IsLive && !_stopping && !_starting && Setup.CanStart && Setup.SelectedScenario is not null);
        SetCoverageModeCommand = new RelayCommandP(p => CoverageMode = p as string == "list" ? "list" : "matrix");
        StopCommand = new RelayCommand(StopEngine, () => IsLive);
        OpenSetupCommand = new RelayCommand(() => { _openingPagePending = false; Setup.Load(); IsSetupOpen = true; }, () => !IsLive);
        ReviewSettingsCommand = new RelayCommand(ReviewSettings);
        OpenScoutCommand = new RelayCommand(() => { IsSetupOpen = false; SelectedTabIndex = ScoutTabIndex; });
        ExploreHistoryCommand = new RelayCommand(ExploreHistory, () => !IsLive);

        // Every action names the row's process by pid AND generation: the engine refuses it once the pid belongs to
        // another process. A row whose process has ended has nothing left to suspend or end.
        ReleaseCommand = new RelayCommand(ReleaseSelected, () => HasSelection && IsRunning && !IsReplay && SelectedThreat!.CanRelease);
        SuspendCommand = new RelayCommand(() => Act((p, g) => _host!.Suspend(p, g)), () => HasSelection && IsRunning && !IsReplay && SelectedThreat!.CanSuspend);
        EndCommand     = new RelayCommand(EndSelected,                               () => HasSelection && IsRunning && !IsReplay && SelectedThreat!.CanEnd);
        AllowCommand   = new RelayCommand(AllowSelected,
            () => HasSelection && !IsReplay && Path.IsPathFullyQualified(SelectedThreat?.ImagePath ?? ""));
        // The same Allow on a Live events line: the line's own program file, the same confirmation and entry.
        AllowEventCommand = new RelayCommandP(p => { if (p is EventRow { CanAllow: true } r) AllowProgram(r.Raw.Image, r.Process, RowOf(r)); },
            p => p is EventRow { CanAllow: true } && !IsReplay);
        // The narrow answer to a false positive: one rule stops counting for one program (detection.exceptions).
        StopRuleCommand = new RelayCommand(() => { if (SelectedThreat is { } row) _ = StopRuleAsync(row); },
            () => HasSelection && !IsReplay && HasExceptableReason(SelectedThreat!));
        // A reviewed false positive leaves the list and stops keeping the header red until it does something new.
        MarkReviewedCommand = new RelayCommand(MarkSelectedReviewed, () => HasSelection && !IsReplay && CanSetAside(SelectedThreat!));
        RefreshCommand = new RelayCommand(() => _ = RefreshAsync());
        ClearEventsCommand = new RelayCommand(ClearEvents);
        TogglePauseCommand = new RelayCommand(TogglePause);
        ExportEventsCommand = new RelayCommand(ExportEvents, () => Events.Count > 0);
        ExportSurfaceCommand = new RelayCommand(ExportSurface, () => Surface.Count > 0);
        CopyReportCommand = new RelayCommand(CopyReport, () => HasSelection);
        CopyPathCommand = new RelayCommand(CopyPath, () => HasSelection);
        OpenLocationCommand = new RelayCommand(OpenLocation,
            () => HasSelection && !string.IsNullOrEmpty(SelectedThreat?.ImagePath));
        ExplainThreatCommand = new RelayCommand(ExplainSelectedInTriage, () => HasSelection);
        // The service keeps the process tree itself: with its rows there is no map here to show one on (MapTip says so).
        ShowThreatOnMapCommand = new RelayCommand(() => _ = ShowSelectedOnMapAsync(), () => HasSelection && !FollowsService);
        LookUpHashCommand = new RelayCommand(() => { if (SelectedSampleTarget is { } t) _ = Samples.LookUpAsync(t); },
            () => HasSelection && !IsReplay && Samples.CanLookUp(SelectedSampleTarget));
        SubmitSampleCommand = new RelayCommand(SubmitSelectedSample, () => HasSelection && !IsReplay && Samples.CanSubmit(SelectedSampleTarget));
        ShowProcessCommand = new RelayCommandP(p => ShowProcessOnDashboard(p switch { int pid => pid, EventRow row => row.LinkedPid, _ => 0 }),
            p => p switch { int pid => pid > 0, EventRow row => row.HasLink, _ => false });
        ClearThreatSearchCommand = new RelayCommand(() => ThreatSearch = "", () => ThreatSearch.Length > 0);
        ResetEventFilterCommand = new RelayCommand(() => { EventFilter = "ALL"; EventSearch = ""; },
            () => EventFilter != "ALL" || EventSearch.Length > 0);
        ResetSurfaceFilterCommand = new RelayCommand(() => { OnlyBeaconing = false; SurfaceSearch = ""; },
            () => OnlyBeaconing || SurfaceSearch.Length > 0);
        OpenUrlCommand = new RelayCommandP(p => OpenUrl(p as string));
        CopyEventCommand = new RelayCommandP(p => CopyEvent(p as EventRow));
        SetEventFilterCommand = new RelayCommandP(p => EventFilter = p as string ?? "ALL");
        SelectTabCommand = new RelayCommandP(p =>
        {
            if (int.TryParse(p as string, out var i)) SelectedTabIndex = Math.Clamp(i, 0, TabCount - 1);
        });

        // The default collection views are what the XAML binds to, so installing a
        // filter here filters every consumer without touching the source collections.
        _threatsView = CollectionViewSource.GetDefaultView(Threats);
        _threatsView.Filter = o => o is ThreatRow t && t.Matches(_threatSearch.Trim());
        Threats.CollectionChanged += (_, _) => RaiseFilterMatches();
        _eventsView = CollectionViewSource.GetDefaultView(Events);
        _eventsView.Filter = o => o is EventRow r && EventPasses(r);
        Events.CollectionChanged += (_, _) => RaiseFilterMatches();
        _surfaceView = CollectionViewSource.GetDefaultView(Surface);
        _surfaceView.Filter = o => o is SurfaceRow s && SurfacePasses(s);
        Surface.CollectionChanged += (_, _) => RaiseFilterMatches();

        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3.5) };
        _toastTimer.Tick += (_, _) => { _toastTimer.Stop(); ToastVisible = false; };

        // Scout answers to its own state, not the engine's refresh: the banner and chips must be right with nothing live, too.
        AttachScout(ScoutWiring.Offline(configPath));
        Scout.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(ScoutViewModel.ArmedBadge)) OnPropertyChanged(nameof(ScoutBadge));
            if (e.PropertyName is nameof(ScoutViewModel.StatusBarText) or nameof(ScoutViewModel.StatusLevel)) OnPropertyChanged(nameof(MonitorOnlyTooltip));
        };
        // Like Scout, the service is looked at whether or not this app runs an engine: "Not monitoring" is only true of the PC
        // when the service is not doing the monitoring.
        // While this window's engine runs, starts or stops, the engine lock it holds is not "another engine".
        _serviceWatcher = new ServiceWatcher(configPath) { RunsEngineHere = () => _composition is not null || _starting || _stopping };
        ShowDashboardCommand = new RelayCommand(ShowDashboard);
        OpenServiceEventsCommand = new RelayCommand(OpenServiceEvents, () => !IsLive && ServiceWatch.CanShowEvents);
        _scoutTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2.5) };
        _scoutTimer.Tick += (_, _) => { _ = Scout.RefreshStatusAsync(); _ = RefreshServiceWatchAsync(); };
        _scoutTimer.Tick += (_, _) => PollIntegrations();
        // Settings' "stop it first" line goes when the engine that blocked Clean up stops (issue 89).
        _scoutTimer.Tick += (_, _) => Settings.RefreshCleanupBusy();
        _scoutTimer.Start();
        _ = RefreshServiceWatchAsync();

        // The offline geo table is a small file read. It used to be read only when a run started, so the Network map said
        // "the geo table is missing, run tools/build-geo.py" on a perfectly good install until the first Start.
        LoadGeo();

        // Settings shows what the config could not be read as, instead of a page of zeros that Save then refuses.
        Settings.ConfigProblem = Setup.LoadError;
        Setup.Saved += ReloadEditors;
        Setup.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(SetupViewModel.LoadError)) Settings.ConfigProblem = Setup.LoadError; };

        // Coverage is a property of the rules, so it is shown before anything goes live.
        ApplyRuleCoverage(Setup.Rules, 0);
        MergeTechniques(null);
        PublishTimeline(force: true);
    }

    // The fallbacks used to be fixed names under %TEMP%, which the same user's non-elevated
    // processes can create (or turn into a junction) first. A fresh, unguessable name is
    // created by this process with its private DACL in one step, so nothing else can own it.
    private static string FreshTempFolder(string prefix) =>
        Path.Combine(Path.GetTempPath(), prefix + "-" + Guid.NewGuid().ToString("N"));

    // Why a per-user folder was refused this run (SafePaths says what to do), or null. The
    // fallback folder is new on every launch, so without this the saved key and the incident
    // library just vanished at each restart with nothing said.
    private string? _keyStoreProblem;
    private string? _triageStoreProblem;

    private ApiKeyStore CreateKeyStore()
    {
        try { return new ApiKeyStore(AppPaths.KeyRoot); }
        catch (Exception ex)
        {
            AppLog.Error("key store", ex);
            _keyStoreProblem = ex.Message;
            return new ApiKeyStore(FreshTempFolder("BruceEDR-assistant"));
        }
    }

    private TriageStore CreateTriageStore()
    {
        try { return new TriageStore(AppPaths.TriageRoot); }
        catch (Exception ex)
        {
            AppLog.Error("triage store", ex);
            _triageStoreProblem = ex.Message;
            return new TriageStore(FreshTempFolder("BruceEDR-triage"));
        }
    }

    /// <summary>Says, where the user looks first, that this run keeps nothing in the refused folders.</summary>
    private void ShowStoreFallbacks()
    {
        if (_keyStoreProblem is { } key)
            Settings.AssistantMessage = "The saved assistant key cannot be used this run: " + key +
                                        " A key saved now does not survive a restart.";
        var lost = new List<string>();
        if (_keyStoreProblem is not null) lost.Add("assistant keys");
        if (_triageStoreProblem is not null) lost.Add("incident history");
        if (lost.Count > 0)
        {
            var guidance = OperatingSystem.IsWindows() && !BruceEDR.Security.SafePaths.ProcessIsAdministrative
                ? "Open the installed BruceEDR desktop app as administrator."
                : "See the app log in Settings.";
            Setup.Message = "BruceEDR could not open storage for " + string.Join(" and ", lost) +
                            ". Temporary storage is active. Nothing saved there survives a restart. " + guidance;
        }
    }

    /// <summary>
    /// Every profile the engine raised a verdict about becomes (or refreshes) a library entry the analyst can replay later
    /// (<see cref="DashboardRows.IsIncident"/>): not one the engine lists only because its counted score reaches warn.
    /// </summary>
    private void CaptureIncidents(IReadOnlyList<ProfileSnapshot> snaps)
    {
        try
        {
            string source = IsReplay ? "Replay · " + ReplayName : "Live";
            foreach (var s in snaps)
                if (DashboardRows.IsIncident(s) && s.ReasonLog.Count > 0)
                    // The case carries the score the verdict used, as the Dashboard row does, read from the snapshot: for a trusted
                    // program the counted score is higher than the number that was compared with the contain score beside it.
                    // A verdict marked reviewed keeps its tag while the engine updates it; one that came back loses it.
                    Triage.Upsert(IncidentCase.From(s, source, IsReplay, _startedUtc, ContainAt, IsMonitorOnly)
                        with { Disposition = DispositionOf(s) }
                        with { Score = VerdictDisplay.Score(s) });
        }
        catch (Exception ex) { AppLog.Error("capture incidents", ex); }
    }

    private readonly ICollectionView _threatsView;
    private readonly ICollectionView _eventsView;
    private readonly ICollectionView _surfaceView;

    // -------------------------------------------------------------- lifecycle
    /// <summary>
    /// Builds the engine and goes live. Reached only through the Start button
    /// (<see cref="StartFromSetup"/>); opening the window never calls it.
    /// </summary>
    private async Task StartAsync()
    {
        if (_composition is not null || _stopping) return;

        // Building the engine and starting ETW can take seconds: keep the window responsive.
        StopFollowingService(clearRows: false);
        ResetFeed();
        var sink = new UiEventSink(OnEvent);
        Composition? built = null;
        bool running;
        try
        {
            _startTask = Task.Run(() =>
            {
                // Takes the one-engine-per-PC lock before anything is opened, and refuses a
                // config a standard user can change, exactly as the service and the console do.
                built = Composition.BuildForMonitoring(_configPath, EngineHolder.DesktopApp, sink);
                built.SessionDirectory = built.Config.Telemetry.SaveSessions ? AppPaths.SessionRoot : null;
                _startingBuilt = built;
                return built.Host.Start();
            });
            running = await _startTask;
        }
        catch (EngineStartRefusedException refused)
        {
            // Already in words for the person reading it (who holds the engine, what to do).
            AppLog.Info("engine start refused: " + refused.Message);
            AbandonStart(built, refused.Message);
            return;
        }
        catch (Exception ex)
        {
            AppLog.Error("engine start", ex);
            AbandonStart(built, "BruceEDR could not start its engine: " + ex.Message);
            return;
        }

        try
        {
            _startedUtc = DateTime.UtcNow;
            _lastSignalsAtUtc = _startedUtc;
            _lastSignals = 0;

            _composition = built!;
            _startingBuilt = null;
            _host = _composition.Host;
            Activity.AttachLive(_composition.Activity);
            Activity.SessionsKept = _composition.Config.Telemetry.SessionsKept;
            AttachScout(ScoutWiring.ForEngine(_composition) ?? ScoutWiring.Offline(_configPath));
            var comp = _composition;
            _detection = () => comp.Config.Detection;
            IsLive = true;
            IsMonitorOnly = _host.MonitorOnly;

            IsRunning = running;
            Monitors = _host.ActiveMonitors;

            Settings.KernelConnected = () => comp.KernelConnected;
            try { Settings.LoadFrom(_composition.Config); }
            catch (Exception ex) { AppLog.Error("settings load", ex); }

            try { WatchlistEditor.LoadFrom(_composition.Config); }
            catch (Exception ex) { AppLog.Error("watchlist load", ex); }

            ApplyRuleCoverage(_composition.Rules, _composition.Intel.Count);
            LoadGeo();

            if (!IsRunning)
            {
                // A live state that watches nothing is worse than none: go back to set-up.
                // The app is always elevated, so "run as administrator" was never the answer; the real reason (a kernel
                // session already in use, another security product holding the provider, WMI turned off) is in the log.
                AbandonStart(_composition, (_host.StartProblem.Length > 0 ? _host.StartProblem : "No telemetry source could start.")
                    + " Nothing would have been watched. The log has the details: " + AppLog.LogPath);
                return;
            }
            // A start that lost a source is not full protection: say what is not watched, and
            // keep saying it until Stop (the refresh never clears this banner).
            _coverageGaps = _host.CoverageGaps;
            if (_coverageGaps.Count > 0)
                SetProblem("Limited monitoring: " + string.Join("; ", _coverageGaps) + ".");
            else
                ClearProblem();
            AppLog.Info("Engine started. Monitors: " + Monitors +
                        (IsMonitorOnly ? " (monitor mode)" : " (ENFORCE mode)"));

            StartRefreshTimer();
        }
        catch (Exception ex)
        {
            AppLog.Error("engine start", ex);
            AbandonStart(_composition, "BruceEDR could not start its engine: " + ex.Message);
        }
    }

    // -------------------------------------------------------------- the service, while this app runs no engine
    private readonly ServiceWatcher _serviceWatcher;
    private int _readingService;
    private ServiceWatchState _serviceWatch = ServiceWatchState.NotRunning;

    /// <summary>
    /// What the BruceEDR Windows service is doing. While this app runs no engine of its own, the dashboard's empty state, the
    /// status word, the tray and the line after Stop all read it, so none of them says "nothing is being checked" while the
    /// service is monitoring this PC.
    /// </summary>
    public ServiceWatchState ServiceWatch
    {
        get => _serviceWatch;
        private set
        {
            bool wasRunning = _serviceWatch.ServiceRunning;
            if (!Set(ref _serviceWatch, value)) return;
            OnPropertyChanged(nameof(ShowIdleDetail));
            OnPropertyChanged(nameof(EmptyListNote));
            OnPropertyChanged(nameof(DashboardHealth));
            RaiseEngineElsewhere();
            RaiseRail();
            if (!_isLive) StatusText = value.Short;
            if (!_isLive) ApplyIdleReadout();
            // The set-up screen names another window or the console agent too, not only the service.
            Setup.ShowOtherEngine(value);
            // The set-up screen read the service once when it opened. Someone who follows its advice and stops the service must
            // see the notice go (and someone who starts it must see it come) without reopening the app.
            if (wasRunning != value.ServiceRunning && !_isLive) Setup.RefreshServiceState();
            FollowServiceIfItRuns();
            CommandManager.InvalidateRequerySuggested();
        }
    }

    /// <summary>Under an empty list on Live events, API surface and the Network map while no engine runs here: why it is empty. "" while live.</summary>
    public string EmptyListNote => _isLive ? "" : _serviceWatch.EmptyListNote;

    /// <summary>The paragraph under the dashboard's idle headline is shown only when there is something to add: the service runs.</summary>
    public bool ShowIdleDetail => !_isLive && _serviceWatch.HasDetail;

    /// <summary>Shows the service's events file in Explorer. It only opens a folder window; the file is the service's.</summary>
    public ICommand OpenServiceEventsCommand { get; }

    private async Task RefreshServiceWatchAsync()
    {
        if (Interlocked.Exchange(ref _readingService, 1) == 1) return;
        try
        {
            ServiceWatch = await Task.Run(_serviceWatcher.Read);
            OpenDashboardIfMonitored();
        }
        catch (Exception ex) { AppLog.Error("service state", ex); }
        finally { Interlocked.Exchange(ref _readingService, 0); }
    }

    /// <summary>What the status bar and the Dashboard say where this window has no number of its own (see <see cref="IdleReadout"/>).</summary>
    public IdleReadout Idle => _isLive ? IdleReadout.Own : IdleReadout.For(_serviceWatch);

    /// <summary>The indicator count in the status bar, which this window does not have while another engine runs.</summary>
    public string IndicatorText => !_isLive && _serviceWatch.EngineElsewhere ? IdleReadout.NotHere
        : IndicatorCount.ToString(CultureInfo.CurrentCulture);

    /// <summary>Why the maps and charts stay empty while an engine that is not this window's monitors the PC; "" otherwise.</summary>
    public string ActivityNote => _isLive ? "" : _serviceWatch.ActivityNote;

    /// <summary>The offer to show the service's events file: only where there is one.</summary>
    public bool ShowEventsButton => !_isLive && _serviceWatch.CanShowEvents;

    private void RaiseEngineElsewhere()
    {
        OnPropertyChanged(nameof(Idle));
        OnPropertyChanged(nameof(IndicatorText));
        OnPropertyChanged(nameof(ActivityNote));
        OnPropertyChanged(nameof(ShowEventsButton));
    }

    /// <summary>Puts the words of <see cref="Idle"/> where this window's engine would put its numbers.</summary>
    private void ApplyIdleReadout()
    {
        var idle = Idle;
        SignalRate = idle.Rate;
        SignalsProcessed = idle.Processed;
        LatencyP95 = idle.Latency;
        Uptime = idle.Uptime;
        Monitors = idle.Sources;
    }

    // The window opens on set-up until the first answer about the service; this is that one look, never a later one.
    private bool _openingPagePending = true;

    /// <summary>
    /// A PC the service already monitors opens on the Dashboard, not on a set-up page whose Start is refused and which greys out every
    /// other page (<see cref="SetupChoices.OpensOnSetup"/>). Not when the person asked for set-up meanwhile.
    /// </summary>
    private void OpenDashboardIfMonitored()
    {
        if (!_openingPagePending) return;
        _openingPagePending = false;
        if (SetupChoices.OpensOnSetup(_serviceWatch.ServiceRunning, Setup.HasLoadError) || _isLive || _starting || !_isSetupOpen) return;
        ShowDashboard();
    }

    private void ShowDashboard()
    {
        IsSetupOpen = false;
        SelectedTabIndex = DashboardTabIndex;
    }

    /// <summary>"Open the Dashboard" on the set-up page's notice that another engine monitors this PC.</summary>
    public ICommand ShowDashboardCommand { get; }

    private void OpenServiceEvents()
    {
        string path = _serviceWatch.EventsPath;
        if (path.Length == 0) return;
        try
        {
            string? folder = Path.GetDirectoryName(path);
            if (File.Exists(path))
            {
                var shown = DesktopOpener.ShowFile(path);
                if (!shown.Opened) LastMessage = shown.Message;
            }
            else if (folder is not null && Directory.Exists(folder))
            {
                var opened = DesktopOpener.Folder(folder);
                LastMessage = opened.Opened
                    ? "The service has not written " + Path.GetFileName(path) + " yet. Its folder is open."
                    : opened.Message;
            }
            else LastMessage = "Could not find " + path + ".";
        }
        catch (Exception ex) { AppLog.Error("open service events", ex); LastMessage = "Could not open Explorer: " + ex.Message; }
    }

    /// <summary>Hands the Scout tab the service of whichever host runs Scout now (this app's engine, or the offline one).</summary>
    private void AttachScout(IScoutService? service)
    {
        Scout.AttachService(service);
    }

    private void StartRefreshTimer()
    {
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.5) };
        _timer.Tick += (_, _) => _ = RefreshAsync();
        _timer.Start();
        _ = RefreshAsync();
    }

    /// <summary>What each reason's rule says about itself; rebuilt whenever the rules are (re)loaded.</summary>
    private ReasonExplainer _explainer = new(null);

    /// <summary>Rule coverage is fixed until a reload, so it is computed once, not per refresh.</summary>
    private void ApplyRuleCoverage(RuleSet? rules, int indicators)
    {
        try
        {
            _ruleCoverage = rules is null ? new Dictionary<string, int>() : new RuleEngine(rules).TechniqueCoverage();
            _explainer = new ReasonExplainer(rules);
            ProcessMap.Explainer = _explainer;
            RuleCount = rules?.Rules.Count ?? 0;
            RejectedRuleCount = rules?.RejectedRules ?? 0;
            IndicatorCount = indicators;
            CoveredTechniqueCount = _ruleCoverage.Count;
        }
        catch (Exception ex) { AppLog.Error("rule coverage", ex); }
    }

    /// <summary>Offline assets only: the map must never cause a network call.</summary>
    private void LoadGeo()
    {
        try
        {
            var geoDir = Path.Combine(AppContext.BaseDirectory, "intel", "geo");
            _geo = GeoIpDatabase.Load(geoDir, m => AppLog.Info("geo: " + m));
            World = WorldMap.Load(Path.Combine(geoDir, "world.txt"), m => AppLog.Info("geo: " + m));
            OnPropertyChanged(nameof(World));
            GeoReady = _geo.IsLoaded;
            // The Windows region setting stands in for "here": arcs start from it, and the map
            // says so. It is a convenience, never a measurement.
            var home = _geo.Country(RegionInfo.CurrentRegion.TwoLetterISORegionName);
            Home = home.CountryCode.Length > 0 ? new MapHome(home.CountryCode, home.Country, home.Latitude, home.Longitude) : null;
        }
        catch (Exception ex) { AppLog.Error("geo load", ex); }
    }

    private MapHome? _home;
    public MapHome? Home { get => _home; private set => Set(ref _home, value); }

    /// <summary>
    /// Plays a shipped trace through a real engine that watches nothing on this machine. The
    /// host runs in monitor mode with no monitors, and analyst actions stay off, because the
    /// pids in a trace are fiction that may collide with real processes here.
    /// </summary>
    private async void StartReplay()
    {
        var pick = Setup.SelectedScenario;
        if (IsLive || _stopping || _starting || pick is null) return;
        _starting = true;
        Setup.Message = "Starting the replay...";
        CommandManager.InvalidateRequerySuggested();
        // Reset before the session exists: its first events arrive while Start is still returning.
        PauseFollowingService();
        IsReplay = true;
        ResetFeed();
        ReplaySession? session = null;
        try
        {
            var sink = new UiEventSink(OnEvent);
            session = await Task.Run(() => ReplaySession.Start(_configPath, pick.Path, sink));
        }
        catch (Exception ex)
        {
            AppLog.Error("replay start", ex);
            Setup.Message = "The replay could not start: " + ex.Message;
        }
        finally
        {
            _starting = false;
            CommandManager.InvalidateRequerySuggested();
        }
        if (session is null)
        {
            IsReplay = false;
            FollowServiceIfItRuns();
            return;
        }

        try
        {
            _startedUtc = DateTime.UtcNow;
            _lastSignalsAtUtc = _startedUtc;
            _lastSignals = 0;

            _replay = session;
            _host = session.Host;
            Activity.AttachLive(session.Activity);
            _detection = () => session.Config.Detection;
            ReplayName = pick.Title;
            ReplayDescription = pick.Description;
            // The session judged the scenario by the lesson scores or this PC's; the banner says which, in plain words.
            ReplayScoringText = ReplayScoringWords.Sentence(session.Scoring);
            IsReplay = true;
            IsLive = true;
            IsMonitorOnly = true;
            IsRunning = true;
            Monitors = "none (replay)";
            ApplyRuleCoverage(session.Rules, session.Intel.Count);
            LoadGeo();
            ClearProblem();
            AppLog.Info($"Replay started: {pick.Name}");

            StartRefreshTimer();
            Setup.Message = "";
            IsSetupOpen = false;
            SelectedTabIndex = DashboardTabIndex;
        }
        catch (Exception ex)
        {
            AppLog.Error("replay start", ex);
            _replay = null;
            _host = null;
            IsReplay = false;
            IsLive = false;
            IsRunning = false;
            try { session.Dispose(); } catch (Exception dex) { AppLog.Error("replay dispose", dex); }
            Setup.Message = "The replay could not start: " + ex.Message;
            FollowServiceIfItRuns();
        }
    }

    /// <summary>Tears down a half-started engine, off the UI thread, so a retry starts clean.</summary>
    private void AbandonStart(Composition? comp, string why)
    {
        _startingBuilt = null;   // disposed below
        _composition = null;
        _host = null;
        _detection = null;
        Settings.KernelConnected = null;
        try { _timer?.Stop(); } catch (Exception ex) { AppLog.Error("timer stop", ex); }
        _timer = null;
        if (comp is not null)
        {
            _stopping = true;
            _stopTask = Task.Run(() =>
            {
                try { comp.Dispose(); }
                catch (Exception ex) { AppLog.Error("abandon start", ex); }
                _dispatcher.BeginInvoke(() =>
                {
                    _stopping = false;
                    CommandManager.InvalidateRequerySuggested();
                });
            });
        }
        IsRunning = false;
        IsLive = false;
        Monitors = "not started";
        ResetLiveViews();
        IsSetupOpen = true;
        Setup.Message = why;
        SetProblem(why);
        // StartAsync stopped following the service; IsLive never changed, so nothing else would start it again.
        FollowServiceIfItRuns();
        if (FollowsService) ClearProblem();
    }

    private bool _starting;
    // The engine being started, so that closing the window meanwhile still stops what it opens.
    private Task<bool>? _startTask;
    private volatile Composition? _startingBuilt;

    /// <summary>The Start button: save the set-up choices, confirm enforce mode, go live.</summary>
    private async void StartFromSetup()
    {
        if (IsLive || _stopping || _starting) return;
        Setup.Message = "";
        var problem = Setup.ValidateThresholds();
        if (problem is not null)
        {
            Setup.Message = "Not saved. " + problem;
            return;
        }
        // Refused before anything is written: a running engine reads the saved file within seconds, so a Start that was then refused
        // had already switched it to enforce mode, with the app saying only that it could not start.
        if (EngineGuard.IsHeld())
        {
            Setup.Message = "Not started, and nothing was saved. " + EngineGuard.HeldMessage(EngineGuard.CurrentHolder());
            return;
        }
        if (Setup.Enforce && !SetupViewModel.ConfirmEnforceMode("Start in enforce mode")) return;
        if (!Setup.Save()) return;

        _starting = true;
        Setup.Message = "Starting...";
        CommandManager.InvalidateRequerySuggested();
        try { await StartAsync(); }
        catch (Exception ex) { AppLog.Error("start", ex); }      // async void: nothing may escape
        finally
        {
            _starting = false;
            CommandManager.InvalidateRequerySuggested();
        }
        if (!IsLive) return;
        Setup.Message = "";
        IsSetupOpen = false;
        SelectedTabIndex = DashboardTabIndex;
    }

    /// <summary>
    /// Stopping or closing never resumes what BruceEDR suspended, so a frozen process would
    /// stay frozen with nothing left to release it. Offer to resume those first. Returns
    /// false when the operator chooses to keep monitoring.
    /// </summary>
    public bool ConfirmLeavingFrozen(string title) => ConfirmLeavingFrozen(title, out _);

    private bool ConfirmLeavingFrozen(string title, out string reminder)
    {
        reminder = string.Empty;
        var host = _host;
        if (host is null) return true;
        List<(int Pid, string Name, long Generation)> frozen;
        bool answered;
        try
        {
            answered = host.TryListProfiles(onlyContained: false, out var snaps);
            frozen = answered
                ? snaps.Where(p => p.SuspendedByAnalyst && !p.Terminated && !p.Exited).Select(p => (p.Pid, p.ProcessName, p.Generation)).ToList()
                // The engine did not answer: an empty list here is NOT "nothing is frozen". Fall
                // back to what the dashboard last showed as suspended.
                : Threats.Where(t => t.State == "Suspended").Select(t => (t.Pid, t.Name, t.Generation)).ToList();
        }
        catch (Exception ex) { AppLog.Error("list suspended", ex); answered = false; frozen = new(); }

        if (!answered) reminder = CleanupWording.SuspensionReminder(null);
        if (!answered && frozen.Count == 0)
        {
            var go = MessageBox.Show(
                "BruceEDR could not check for suspended processes: the detection engine did not answer.\n\n" +
                "Any process it suspended stays suspended after it stops. " + CleanupWording.AfterStop + "\n\n" +
                "Stop anyway?",
                title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
            return go == MessageBoxResult.Yes;
        }
        if (frozen.Count == 0) return true;

        var answer = MessageBox.Show(
            $"BruceEDR has {frozen.Count} process(es) suspended, and stopping does not resume them.\n\n" +
            (answered ? "" : "(The engine did not answer, so this is the list the dashboard last showed.)\n\n") +
            "Yes: resume them (and lift their firewall blocks), then stop.\n" +
            "No: stop and leave them suspended.\n" +
            "Cancel: keep monitoring.",
            title, MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel);
        if (answer == MessageBoxResult.Cancel) return false;
        if (answered && answer == MessageBoxResult.No) reminder = CleanupWording.SuspensionReminder(frozen.Count);
        if (answer == MessageBoxResult.Yes)
        {
            // Resume verifies the process really runs again; whatever stayed frozen is reported
            // here, not only in gui.log, so nobody is left with a hung program and no hint why.
            var stillFrozen = new List<string>();
            foreach (var (pid, name, generation) in frozen)
            {
                var r = host.Resume(pid, generation);
                AppLog.Info($"resume pid {pid} before stopping: {(r.Ok ? r.Message : "FAILED: " + r.Message)}");
                if (!r.Ok) stillFrozen.Add($"pid {pid} {name}: {r.Message}");
            }
            if (answered) reminder = CleanupWording.SuspensionReminder(stillFrozen.Count);
            if (stillFrozen.Count > 0)
                MessageBox.Show(
                    "These processes could not be resumed and stay suspended after BruceEDR stops:\n\n" +
                    string.Join("\n", stillFrozen) +
                    "\n\nTo resume one, open Resource Monitor (resmon), CPU tab, right-click it and choose Resume " +
                    "Process, or restart that program.",
                    title, MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        return true;
    }

    /// <summary>Clears what the previous engine showed, so a stopped app shows no stale state.</summary>
    private void ResetLiveViews()
    {
        try
        {
            SelectedThreat = null;
            Threats.Clear();
            ActionNoticeText = "";
            Surface.Clear();
            Markers.Clear();
            ContainedCount = FlaggedCount = 0;
            EndpointCount = TotalEndpointCount = BeaconCount = 0;
            HiddenEndpointCount = PlaintextCount = MappedCount = 0;
            Unplaced.Set(0, 0);
            SignalRate = "0/s";
            SignalsProcessed = "0";
            LatencyP95 = "n/a";
            DroppedSignals = 0;
            DroppedBuffers = 0;
            DashboardHealth = null;
            Uptime = "0s";
            RateHistory = Array.Empty<double>();
            RuleCount = RejectedRuleCount = IndicatorCount = CoveredTechniqueCount = ObservedTechniqueCount = 0;
            // Zeros are this window's numbers; while another engine runs they would read as that engine doing nothing.
            if (!_isLive) ApplyIdleReadout();
        }
        catch (Exception ex) { AppLog.Error("reset views", ex); }
    }

    /// <summary>Hands over from set-up to the full Settings tab without starting anything.</summary>
    private void ReviewSettings()
    {
        if (!IsLive && Setup.HasLoadError)
        {
            // Nothing can be saved over a broken file; Settings still offers "Open config file".
            IsSetupOpen = false;
            SelectedTabIndex = SettingsTabIndex;
            return;
        }
        // Saving here writes the mode too, so enforce gets the same question as Start.
        if (!IsLive && !SaveSetupChoices()) return;
        IsSetupOpen = false;
        SelectedTabIndex = SettingsTabIndex;
    }

    /// <summary>
    /// Saves what the set-up page shows, asking first where that turns enforce mode on; declined keeps monitor mode and saves the rest.
    /// False when nothing was saved, and Setup.Message says why.
    /// </summary>
    private bool SaveSetupChoices()
    {
        var problem = Setup.ValidateThresholds();
        if (problem is not null)
        {
            Setup.Message = "Not saved. " + problem;
            return false;
        }
        if (Setup.Enforce && !Setup.EnforceOnDisk)
        {
            // While the service monitors, it re-arms what it has reported as soon as it reads the file: the question says so.
            var targets = WouldContainNow();
            if (targets.ByService)
            {
                if (SetupViewModel.ConfirmEnforceByService("Turn on enforce mode", targets.WouldContain) == EnforceChoice.AllowFirst)
                {
                    Setup.Message = EnforcePrompt.NothingSaved;
                    return false;
                }
            }
            else if (!SetupViewModel.ConfirmEnforceMode("Turn on enforce mode")) Setup.Enforce = false;
        }
        return Setup.Save();
    }

    /// <summary>
    /// What the service install saves first: the choices on the open set-up page, which it used to start without. Null when they are
    /// in the config (or set-up is not open), else why not.
    /// </summary>
    private string? SaveChoicesForService()
    {
        if (!ShowSetup) return null;
        if (Setup.HasLoadError) return Setup.LoadError;
        Setup.Message = "";
        return SaveSetupChoices() ? null : Setup.Message;
    }

    /// <summary>
    /// Settings and the watchlist are read again after set-up wrote the file. Left alone, their next Save put the old values back.
    /// </summary>
    private void ReloadEditors()
    {
        try
        {
            var cfg = ConfigLoader.Load(_configPath);
            Settings.LoadFrom(cfg);
            WatchlistEditor.LoadFrom(cfg);
            Activity.SessionsKept = cfg.Telemetry.SessionsKept;
        }
        catch (Exception ex) { AppLog.Error("settings reload", ex); }
    }

    /// <summary>
    /// Stops monitoring and returns to set-up. Disposing the engine stops the ETW sessions
    /// and joins its threads, which can take a moment, so it runs off the UI thread.
    /// </summary>
    private void StopEngine()
    {
        IDisposable? comp = (IDisposable?)_composition ?? _replay;
        if (comp is null || _stopping) return;
        bool wasReplay = IsReplay;
        string reminder = string.Empty;
        if (!wasReplay && !ConfirmLeavingFrozen("Stop monitoring", out reminder)) return;
        _stopping = true;
        // Where the time goes when Stop or End replay feels slow: one line in the app log per stop, step by step.
        var stopClock = System.Diagnostics.Stopwatch.StartNew();
        var stopSteps = new List<string>();
        void Step(string name) { stopSteps.Add($"{name} {stopClock.ElapsedMilliseconds} ms"); stopClock.Restart(); }
        try { _timer?.Stop(); } catch (Exception ex) { AppLog.Error("timer stop", ex); }
        _timer = null;
        Activity.Freeze();   // the run's picture stays on the maps and charts until the next one starts
        Step("freeze");
        _composition = null;
        _replay = null;
        _host = null;
        _detection = null;
        IsRunning = false;
        IsReplay = false;
        IsLive = false;
        Monitors = "not started";
        Settings.KernelConnected = null;
        AttachScout(ScoutWiring.Offline(_configPath));
        Step("scout");
        _coverageGaps = Array.Empty<string>();
        ClearProblem();
        StatusLevel = "off";
        StatusText = _serviceWatch.Short;
        ResetLiveViews();
        Step("reset views");
        Setup.Load();
        Step("set-up");
        ApplyRuleCoverage(Setup.Rules, 0);
        MergeTechniques(null);
        Step("coverage");
        Setup.Message = wasReplay ? "Ending the replay..." : "Stopping...";
        IsSetupOpen = true;
        Triage.FlushSaves();
        Step("triage saves");
        var uiDone = System.Diagnostics.Stopwatch.StartNew();

        _stopTask = Task.Run(() =>
        {
            var disposeClock = System.Diagnostics.Stopwatch.StartNew();
            try { comp.Dispose(); }
            catch (Exception ex) { AppLog.Error("engine stop", ex); }
            long disposeMs = disposeClock.ElapsedMilliseconds;
            _dispatcher.BeginInvoke(() =>
            {
                _stopping = false;
                Activity.RefreshSessions();
                // True of this app. Whether the PC is being monitored is the service's answer, read fresh below.
                Setup.Message = (wasReplay ? "Replay ended. " : "Stopped. ") + _serviceWatch.IdleSentence + reminder;
                _ = RefreshServiceWatchAsync();
                // The set-up screen used to look the same whether the run was kept or lost.
                if (comp is Composition stopped && stopped.LastSessionSaveError is { } notSaved)
                    Setup.Message += " This run was not saved, so Explore history will not show it: " + notSaved;
                if (comp is Composition finished)
                    foreach (var warning in finished.ForwardingWarnings)
                    {
                        Setup.Message += " " + warning;
                        AppLog.Info(warning);
                    }
                AppLog.Info(wasReplay ? "Replay ended by the operator." : "Engine stopped by the operator.");
                // The screen's own share shows as the gap between the last step and "back on screen".
                AppLog.Info($"stop timings: {string.Join(", ", stopSteps)}, engine stop {disposeMs} ms, back on screen after {uiDone.ElapsedMilliseconds} ms");
                CommandManager.InvalidateRequerySuggested();
            });
        });
    }

    /// <summary>
    /// The window failed the same way again and again (see App): stop monitoring at once,
    /// without questions, and return the processes the dashboard last showed as suspended, which
    /// stay suspended, so the app can say so before it closes.
    /// </summary>
    public IReadOnlyList<string> StopAfterFailure()
    {
        var frozen = new List<string>();
        try { frozen.AddRange(Threats.Where(t => t.State == "Suspended").Select(t => $"pid {t.Pid} {t.Name}")); }
        catch (Exception ex) { AppLog.Error("list suspended after failure", ex); }
        try { _timer?.Stop(); } catch (Exception ex) { AppLog.Error("timer stop", ex); }
        _timer = null;
        IDisposable? comp = (IDisposable?)_composition ?? _replay;
        _composition = null;
        _replay = null;
        _host = null;
        if (comp is not null)
        {
            _stopping = true;
            _stopTask = Task.Run(() =>
            {
                try { comp.Dispose(); }
                catch (Exception ex) { AppLog.Error("stop after failure", ex); }
            });
        }
        return frozen;
    }

    public void Dispose()
    {
        try { _scoutTimer.Stop(); } catch (Exception ex) { AppLog.Error("scout timer stop", ex); }
        try { _toastTimer.Stop(); } catch (Exception ex) { AppLog.Error("toast timer stop", ex); }
        try { StopFollowingService(clearRows: false); DropPausedFeed(); } catch (Exception ex) { AppLog.Error("service feed stop", ex); }
        try { _timer?.Stop(); } catch (Exception ex) { AppLog.Error("timer stop", ex); }
        // A Stop still in flight must finish, or its ETW sessions could outlive the app.
        try { _stopTask?.Wait(TimeSpan.FromSeconds(20)); } catch (Exception ex) { AppLog.Error("stop wait", ex); }
        // So must a Start: its event tracing sessions went on in Windows after the app had exited.
        try { _startTask?.Wait(TimeSpan.FromSeconds(20)); } catch (Exception ex) { AppLog.Error("start wait", ex); }
        try { (_composition ?? _startingBuilt)?.Dispose(); } catch (Exception ex) { AppLog.Error("dispose", ex); }
        try { _replay?.Dispose(); } catch (Exception ex) { AppLog.Error("dispose replay", ex); }
        try { Triage.CancelAll(); } catch (Exception ex) { AppLog.Error("triage shutdown", ex); }
        try { Lab.Dispose(); Exercises.Dispose(); Learn.Dispose(); } catch (Exception ex) { AppLog.Error("learn pages shutdown", ex); }
    }

    // -------------------------------------------------------------- commands
    public ICommand ReleaseCommand { get; }
    public ICommand SuspendCommand { get; }
    public ICommand EndCommand { get; }
    public ICommand RefreshCommand { get; }
    public ICommand ClearEventsCommand { get; }
    public ICommand TogglePauseCommand { get; }
    public ICommand ExportEventsCommand { get; }
    public ICommand ExportSurfaceCommand { get; }
    public ICommand CopyReportCommand { get; }
    public ICommand CopyPathCommand { get; }
    public ICommand OpenLocationCommand { get; }
    public ICommand ExplainThreatCommand { get; }
    public ICommand ShowThreatOnMapCommand { get; }
    /// <summary>Opens a process (a pid, or a Live events row) on the Dashboard.</summary>
    public ICommand ShowProcessCommand { get; }
    public ICommand ClearThreatSearchCommand { get; }
    public ICommand ResetEventFilterCommand { get; }
    public ICommand ResetSurfaceFilterCommand { get; }
    public ICommand OpenUrlCommand { get; }
    public ICommand CopyEventCommand { get; }
    public ICommand SetEventFilterCommand { get; }
    public ICommand SelectTabCommand { get; }
    /// <summary>Opens the Scout tab from the set-up screen without starting anything.</summary>
    public ICommand OpenScoutCommand { get; }
    public ICommand StartCommand { get; }
    public ICommand StopCommand { get; }
    public ICommand OpenSetupCommand { get; }
    public ICommand ReviewSettingsCommand { get; }
    /// <summary>Leaves set-up for the process map, with the newest saved run open, to look at an earlier run without starting anything.</summary>
    public ICommand ExploreHistoryCommand { get; }
    public ICommand StartReplayCommand { get; }
    public ICommand SetCoverageModeCommand { get; }

    /// <summary>Stop scoring the selected program and take it off the list, through an allow entry on the watchlist.</summary>
    public ICommand AllowCommand { get; }

    /// <summary>Allow from a Live events line (the parameter is its <see cref="EventRow"/>).</summary>
    public ICommand AllowEventCommand { get; }

    /// <summary>The tooltip of every Allow control for the selected row: what it does, or why it is off.</summary>
    public string AllowHint => ProgramAllow.Hint(_selected is not null, _isReplay, _selected?.ImagePath ?? "", _selected?.Name ?? "");

    /// <summary>"Stop one rule for this program...": the dialog card that writes one detection.exceptions entry.</summary>
    public ICommand StopRuleCommand { get; }

    /// <summary>The tooltip of the "Stop one rule" items: what it does, or why it is off for the selected row.</summary>
    public string StopRuleHint => _selected is null ? "Select a process first."
        : _isReplay ? "Actions are off during a replay. These processes are not on this machine."
        : !HasExceptableReason(_selected) ? $"{_selected.Name} scored by no rule an exception can name."
        : "One rule stops counting for this program; every other rule keeps watching it. Undo it on the Watchlist tab.";

    private static bool HasExceptableReason(ThreatRow row)
        => row.ReasonRows.Any(r => r.Detail.Points > 0 && r.Detail.RuleId.Length > 0
                                   && !r.Detail.RuleId.StartsWith("watchlist:", StringComparison.OrdinalIgnoreCase));

    /// <summary>The Dashboard row of a Live events line's process, when it has one.</summary>
    private ThreatRow? RowOf(EventRow line)
        => Threats.FirstOrDefault(t => t.Pid == line.LinkedPid && string.Equals(t.ImagePath, line.Raw.Image, StringComparison.OrdinalIgnoreCase));

    private void AllowSelected()
    {
        var row = SelectedThreat;
        if (row is null || !Path.IsPathFullyQualified(row.ImagePath)) return;
        AllowProgram(row.ImagePath, row.Name, row);
    }

    /// <summary>
    /// The Allow action wherever it is offered: one confirmation that says how the program will be named (ProgramAllow), one entry
    /// in the config. A program that runs whatever it is given is never allowed as a whole: stopping one rule is offered instead.
    /// </summary>
    private void AllowProgram(string imagePath, string name, ThreatRow? row) => _ = AllowProgramAsync(imagePath, name, row);

    private async Task AllowProgramAsync(string imagePath, string name, ThreatRow? row)
    {
        try
        {
            // Off the window's thread: an unsigned program is named by its hash, and its file can be up to 1 GB.
            var plan = await Task.Run(() => ProgramAllow.Plan(imagePath, name, DiskProgramFacts.Instance, DateTime.Now));
            if (plan.IsHost)
            {
                if (row is null || !HasExceptableReason(row))
                {
                    ShowActionNotice(name, false, plan.Refusal + (row is null ? " Open it on the Dashboard to stop one of its rules." : ""));
                    return;
                }
                var instead = MessageBox.Show(plan.Refusal + "\n\nChoose the rule to stop for it now?",
                    "Allow program", MessageBoxButton.YesNo, MessageBoxImage.Information, MessageBoxResult.Yes);
                if (instead == MessageBoxResult.Yes) _ = StopRuleAsync(row);
                return;
            }
            if (plan.Entry is null)
            {
                ShowActionNotice(name, false, plan.Refusal);
                return;
            }
            var res = MessageBox.Show(
                $"Allow {name}?\n\n{imagePath}\n\n" +
                $"BruceEDR stops scoring this program and takes it off the list. It is allowed {plan.How}. Do this only for " +
                "software you installed and trust. You can undo it on the Watchlist tab.",
                "Allow program", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
            if (res != MessageBoxResult.Yes) return;

            var (ok, message) = WatchlistEditor.AllowProgram(plan, name);
            ShowActionNotice(name, ok, message);
            if (!ok) return;
            // Off the list now; the engine drops it too once the reloaded watchlist reaches it.
            _justAllowed[imagePath] = DateTime.UtcNow;
            foreach (var other in Threats.Where(t => string.Equals(t.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase)).ToList())
                Threats.Remove(other);
            if (SelectedThreat is { } selected && string.Equals(selected.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase))
                SelectedThreat = null;
        }
        catch (Exception ex) { AppLog.Error("allow program", ex); ShowActionNotice(name, false, "Not allowed: " + ex.Message); }
    }

    /// <summary>
    /// "Stop one rule for this program": the dialog card offers the rules the process scored by and names the program the way the
    /// exception rules demand (RuleExceptionEditor); the entry goes into bruce.config.json, which the engine reloads and applies to
    /// running processes. A row the exception takes under the warn score leaves the list, as an allowed one does.
    /// </summary>
    private async Task StopRuleAsync(ThreatRow row)
    {
        try
        {
            var target = new ExceptionTarget
            {
                ProcessName = row.Name,
                ImagePath = row.ImagePath,
                ParentImagePath = BruceEDR.Security.ProgramHosts.IsHost(row.Name) || BruceEDR.Security.ProgramHosts.IsHost(row.ImagePath)
                    ? await ParentImageOfAsync(row) : "",
                CommandLine = row.CommandLine,
                Score = row.Score,
                WarnAt = WarnAt,
                Reasons = row.ReasonRows.Select(r => (r.Detail.RuleId, r.Detail.Points, r.Detail.Text)).ToArray(),
                StoreRules = row.ReasonRows.Where(r => DetectionExceptionList.IsAboutStores(r.Detail.RuleId, r.Detail.Text, r.Detail.Techniques))
                                           .Select(r => r.Detail.RuleId).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            };
            var editor = await Task.Run(() => new RuleExceptionEditor(target, _configPath, DiskProgramFacts.Instance, DateTime.Now));
            if (!editor.HasRules)
            {
                ShowActionNotice(row.Name, false, editor.NoRulesReason);
                return;
            }
            if (!await Views.RuleExceptionDialog.ShowAsync(Application.Current?.MainWindow, editor)) return;
            ShowActionNotice(row.Name, true, editor.SavedMessage);
            WatchlistEditor.ReloadExceptions();
            if (editor.RemainingScore < WarnAt && Threats.Contains(row) && !row.CanRelease)
            {
                _setAside.Mark(row.IncidentId, row.Generation, row.ImagePath, row.Techniques,
                    row.ReasonRows.Where(r => r.Detail.Points > 0).Select(r => r.Detail.RuleId), ReviewedIncidents.Excepted, DateTime.UtcNow);
                SaveSetAside();
                if (ReferenceEquals(SelectedThreat, row)) SelectedThreat = null;
                Threats.Remove(row);
            }
        }
        catch (Exception ex) { AppLog.Error("stop one rule", ex); ShowActionNotice(row.Name, false, "Not saved: " + ex.Message); }
    }

    /// <summary>
    /// The full image path of the program that started the row's process, from this run's process tree (the activity model), or "" when
    /// it is not known (it started before monitoring, or the run is not live). Only a suggestion: the dialog lets the person change it.
    /// </summary>
    private async Task<string> ParentImageOfAsync(ThreatRow row)
    {
        var model = _composition?.Activity;
        if (model is null) return "";
        try
        {
            var snap = await Task.Run(model.Snapshot);
            var me = snap.Processes.Where(p => p.Pid == row.Pid && string.Equals(p.Image, row.ImagePath, StringComparison.OrdinalIgnoreCase))
                                   .OrderByDescending(p => p.StartUtc).FirstOrDefault();
            if (me is null || me.ParentId == 0) return "";
            string parent = snap.Processes.FirstOrDefault(p => p.Id == me.ParentId)?.Image ?? "";
            return Path.IsPathFullyQualified(parent) ? parent : "";
        }
        catch (Exception ex) { AppLog.Error("parent image", ex); return ""; }
    }

    // Verdicts the person set aside: excepted under the warn score, or marked reviewed (a false positive). They stay off the list
    // and out of the header while they score nothing new (ReviewedIncidents), and are kept across a restart (ReviewStore).
    private readonly ReviewedIncidents _setAside;
    private readonly ReviewStore _review;

    private string DispositionOf(ProfileSnapshot s)
        => _setAside.ReasonFor(s.IncidentId, s.Generation) == ReviewedIncidents.FalsePositive ? IncidentCase.FalsePositive : "";

    /// <summary>Keeps the list for the next start. Returns what to say when that failed, or "".</summary>
    private string SaveSetAside()
    {
        if (_review.SaveReviewed(_setAside.Saved) is not { } problem) return "";
        AppLog.Info("the reviewed verdicts were not saved: " + problem);
        return " This holds until the app closes, because the list could not be saved: " + problem;
    }

    /// <summary>"Mark reviewed (false positive)": the row leaves the list and the header, and its incident is tagged in triage.</summary>
    public ICommand MarkReviewedCommand { get; }

    /// <summary>The tooltip of the "Mark reviewed" items: what it does, or why it is off for the selected row.</summary>
    public string MarkReviewedHint => _selected is null ? "Select a process first."
        : _isReplay ? "Actions are off during a replay. These processes are not on this machine."
        : !CanSetAside(_selected) ? $"BruceEDR holds {_selected.Name} ({_selected.State}). Release it first, then mark it reviewed."
        : "You checked it and it is harmless: take it off the list and tag its incident a false positive. It comes back if the program does something new.";

    /// <summary>A row BruceEDR holds (it froze it, or blocked its network) stays listed, so Release stays one click away.</summary>
    private static bool CanSetAside(ThreatRow row) => row.State is not ("Suspended" or "Contained" or "Not contained" or "Terminated");

    private void MarkSelectedReviewed()
    {
        var row = SelectedThreat;
        if (row is null || !CanSetAside(row)) return;
        try
        {
            _setAside.Mark(row.IncidentId, row.Generation, row.ImagePath, row.Techniques,
                row.ReasonRows.Where(r => r.Detail.Points > 0).Select(r => r.Detail.RuleId), ReviewedIncidents.FalsePositive, DateTime.UtcNow);
            string notKept = SaveSetAside();
            int tagged = Triage.SetDisposition(row.IncidentId, row.ImagePath, IncidentCase.FalsePositive);
            ShowActionNotice(row.Name, true, "Marked reviewed as a false positive" + (tagged > 0 ? ", and its incident is tagged so in Incident triage" : "") +
                                             ". It comes back if the program does something new." + notKept);
            SelectedThreat = null;
            Threats.Remove(row);
            _ = RefreshAsync();   // the header and the counts follow at once
        }
        catch (Exception ex) { AppLog.Error("mark reviewed", ex); ShowActionNotice(row.Name, false, "Not marked: " + ex.Message); }
    }

    /// <summary>The verdicts to list: all but the ones set aside that have done nothing new. Never one BruceEDR may hold.</summary>
    private IReadOnlyList<ProfileSnapshot> WithoutSetAside(IReadOnlyList<ProfileSnapshot> snaps)
    {
        _setAsideNow = Array.Empty<ProfileSnapshot>();
        if (_setAside.Count == 0) return snaps;
        var listed = new List<ProfileSnapshot>(snaps.Count);
        var hidden = new List<ProfileSnapshot>();
        bool forgot = false;
        foreach (var s in snaps)
        {
            if (!ReviewedIncidents.MayHold(s, IsMonitorOnly))
            {
                var state = _setAside.Check(s);
                if (state == ReviewState.Hidden) { hidden.Add(s); continue; }
                forgot |= state == ReviewState.CameBack;
            }
            listed.Add(s);
        }
        _setAsideNow = hidden;
        if (forgot) SaveSetAside();
        return listed;
    }

    // The verdicts the last refresh kept off the list: switching to enforce re-arms them too, so the question names them.
    private IReadOnlyList<ProfileSnapshot> _setAsideNow = Array.Empty<ProfileSnapshot>();

    /// <summary>
    /// The running processes enforce mode would contain the next time they act, for the enforce question: the rows listed as "Would
    /// contain", and the ones set aside here that are. While the service is the engine, the rows that are its: it re-arms them when it
    /// reads the saved config. None while nothing monitors, or during a replay.
    /// </summary>
    private EnforceTargets WouldContainNow()
    {
        if (_isReplay || (!_isLive && !_serviceWatch.ServiceRunning)) return EnforceTargets.None;
        var listed = Threats.Where(t => t.State == "Would contain" && !t.Ended).Select(t => $"{t.Name} (pid {t.Pid})");
        var setAside = _setAsideNow.Where(s => s.Contained && s.ContainmentSkipped && s.WouldNotContain.Length == 0 && !s.Exited && !s.Terminated)
                                   .Select(s => $"{s.ProcessName} (pid {s.Pid}, set aside on the Dashboard)");
        // Set aside verdicts are this app's engine's; with the service there are none here.
        return new EnforceTargets((_isLive ? listed.Concat(setAside) : listed).ToArray(), ByService: !_isLive);
    }

    private void EndSelected()
    {
        var row = SelectedThreat;
        if (row is null) return;
        try
        {
            var res = MessageBox.Show(
                $"End process pid {row.Pid} ({row.Name}) and its child tree?\nThis cannot be undone.",
                "Confirm end process", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (res == MessageBoxResult.Yes) Act((p, g) => _host!.Kill(p, g));
        }
        catch (Exception ex) { AppLog.Error("confirm end", ex); }
    }

    private void Act(Func<int, long, ActionResult> action)
    {
        var row = SelectedThreat;
        var host = _host;
        if (row is null || host is null) return;
        if (IsReplay)
        {
            LastMessage = "Actions are off during a replay. These processes are not on this machine.";
            return;
        }
        int pid = row.Pid;
        long generation = row.Generation;
        string name = row.Name;

        _ = Task.Run(() =>
        {
            ActionResult r;
            try { r = action(pid, generation); }
            catch (Exception ex) { AppLog.Error("action", ex); r = ActionResult.Fail(ex.Message); }

            _dispatcher.BeginInvoke(() =>
            {
                try
                {
                    ShowActionNotice(name, r.Ok, r.Message);
                    _ = RefreshAsync();
                    _ = ShowVaultFilesAsync();   // a release points at the files it left in the vault
                }
                catch (Exception ex) { AppLog.Error("action-continuation", ex); }
            });
        });
    }

    private void CopyReport()
    {
        var row = SelectedThreat;
        if (row is null) return;
        try { Clipboard.SetText(row.ToReport()); LastMessage = "Incident report copied."; }
        catch (Exception ex) { AppLog.Error("copy report", ex); LastMessage = "Clipboard is busy. Try again."; }
    }

    private void CopyPath()
    {
        var row = SelectedThreat;
        if (row is null || string.IsNullOrEmpty(row.ImagePath)) return;
        try { Clipboard.SetText(row.ImagePath); LastMessage = "Image path copied."; }
        catch (Exception ex) { AppLog.Error("copy path", ex); LastMessage = "Clipboard is busy. Try again."; }
    }

    private void OpenLocation()
    {
        var path = SelectedThreat?.ImagePath;
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            var shown = DesktopOpener.ShowFile(path);
            if (!shown.Opened) LastMessage = shown.Message;
        }
        catch (Exception ex) { AppLog.Error("open location", ex); LastMessage = "Could not open Explorer: " + ex.Message; }
    }

    private void CopyEvent(EventRow? row)
    {
        if (row is null) return;
        try { Clipboard.SetText(row.ToClipboardLine()); LastMessage = "Event copied."; }
        catch (Exception ex) { AppLog.Error("copy event", ex); LastMessage = "Clipboard is busy. Try again."; }
    }

    private void OpenUrl(string? url)
    {
        // Only MITRE technique pages and the guides ever reach this; still, never open an
        // arbitrary scheme from a row payload.
        if (string.IsNullOrEmpty(url) || !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return;
        try
        {
            var opened = DesktopOpener.Address(url);
            if (!opened.Opened) LastMessage = opened.Message;
        }
        catch (Exception ex) { AppLog.Error("open url", ex); }
    }

    // -------------------------------------------------------------- event feed
    private void OnEvent(BruceEvent e)
    {
        try
        {
            _dispatcher.BeginInvoke(() =>
            {
                try
                {
                    _timeline.Record(e.Level, e.TimeUtc);
                    TotalEvents++;
                    if (SelectedTabIndex != EventsTabIndex && e.Level is "QUARANTINE" or "WARN" or "ERROR")
                    {
                        UnreadAlerts++;
                        if (e.Level is "QUARANTINE" or "ERROR") UnreadLevel = "threat";
                    }
                    PublishTimeline(force: false);

                    // A replay's verdicts are about processes that are not on this machine. The
                    // verdict only says a threat was DETECTED; "contained" comes from the response's
                    // own closing line, which says whether the process was really frozen. The
                    // verdict balloon used to say "Threat contained" even when the playbook only
                    // logged, the guard refused, or the suspend failed.
                    LastAlertPid = EventReason.PidOf(e.Pid, e.Message);
                    LastAlertProgram = !string.IsNullOrWhiteSpace(e.Image) ? e.Image : e.Process ?? "";
                    // The line that closes a containment comes after its files were moved to the vault.
                    if (e.Trigger is BruceEDR.Response.ResponseManager.ContainedTrigger or BruceEDR.Response.ResponseManager.NotContainedTrigger
                        && e.Pid == SelectedThreat?.Pid) _ = ShowVaultFilesAsync();
                    LastAlertKind = e.Level == "QUARANTINE" ? AlertKind.Detection : AlertKind.Response;
                    if (e.Level == "QUARANTINE" && !IsReplay)
                        AlertRaised?.Invoke(IsMonitorOnly ? "Threat detected (monitor only)" : "Threat detected",
                            e.Pid > 0 ? $"pid {e.Pid} {e.Process}: {(EventReason.Top(e.Reasons, isUpdate: false) is { Length: > 0 } why ? why : string.IsNullOrEmpty(e.Trigger) ? e.Message : e.Trigger)}" : e.Message);
                    else if (e.Level == "ACTION" && !IsReplay && e.Trigger == BruceEDR.Response.ResponseManager.ContainedTrigger)
                        AlertRaised?.Invoke("Threat contained", e.Message);
                    else if (e.Level == "ACTION" && !IsReplay && e.Trigger == BruceEDR.Response.ResponseManager.NotContainedTrigger)
                        AlertRaised?.Invoke("Threat NOT contained", e.Message);

                    if (IsPaused)
                    {
                        _pendingWhilePaused.Add(e);
                        // A paused feed must not hoard unbounded history; keep the newest.
                        if (_pendingWhilePaused.Count > FeedCap) _pendingWhilePaused.RemoveAt(0);
                        PendingCount = _pendingWhilePaused.Count;
                        return;
                    }
                    InsertEvent(e);
                }
                catch (Exception ex) { AppLog.Error("event insert", ex); }
            });
        }
        catch (Exception ex) { AppLog.Error("event dispatch", ex); }
    }

    private void InsertEvent(BruceEvent e)
    {
        Events.Insert(0, new EventRow(e));
        BumpCount(e.Level, +1);
        while (Events.Count > FeedCap)
        {
            BumpCount(Events[^1].Level, -1);
            Events.RemoveAt(Events.Count - 1);
        }
    }

    private void ClearEvents()
    {
        try
        {
            Events.Clear();
            _pendingWhilePaused.Clear();
            PendingCount = 0;
            CountAll = CountQuarantine = CountWarn = CountAction = CountInfo = CountError = 0;
            UnreadAlerts = 0;
            UnreadLevel = "watch";
        }
        catch (Exception ex) { AppLog.Error("clear events", ex); }
    }

    /// <summary>A new session starts with an empty feed, chart and counters.</summary>
    private void ResetFeed()
    {
        ClearEvents();
        _timeline.Clear();
        _rateSamples.Clear();
        RateHistory = Array.Empty<double>();
        TotalEvents = 0;
        ResetLiveViews();
        PublishTimeline(force: true);
    }

    private void TogglePause()
    {
        IsPaused = !IsPaused;
        if (!IsPaused)
        {
            foreach (var e in _pendingWhilePaused) InsertEvent(e);
            _pendingWhilePaused.Clear();
            PendingCount = 0;
        }
    }

    private void BumpCount(string level, int delta)
    {
        CountAll += delta;
        switch (level)
        {
            case "QUARANTINE": CountQuarantine += delta; break;
            case "WARN": CountWarn += delta; break;
            case "ACTION": CountAction += delta; break;
            case "ERROR": CountError += delta; break;
            default: CountInfo += delta; break;
        }
    }

    private bool EventPasses(EventRow r)
    {
        if (_eventFilter != "ALL" && !string.Equals(r.Level, _eventFilter, StringComparison.Ordinal))
            return false;
        var needle = _eventSearch.Trim();
        return needle.Length == 0 || r.SearchText.Contains(needle, StringComparison.OrdinalIgnoreCase);
    }

    private bool SurfacePasses(SurfaceRow s)
    {
        if (OnlyBeaconing && !s.Beaconing) return false;
        var needle = _surfaceSearch.Trim();
        return needle.Length == 0
            || s.Endpoint.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || s.Process.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || s.Address.Contains(needle, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------- export
    private void ExportEvents()
    {
        try
        {
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Export events (current filter)",
                FileName = $"bruceedr-events-{DateTime.Now:yyyyMMdd-HHmmss}",
                Filter = "CSV file (*.csv)|*.csv|JSON file (*.json)|*.json",
            };
            if (dlg.ShowDialog() != true) return;

            var rows = _eventsView.Cast<EventRow>().ToArray();
            if (dlg.FileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                var json = JsonSerializer.Serialize(rows.Select(r => r.Raw),
                    new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(dlg.FileName, json);
            }
            else
            {
                var sb = new StringBuilder();
                sb.AppendLine("time_utc,level,category,pid,process,score,trigger,message,techniques,rule_ids,incident_id");
                foreach (var r in rows)
                {
                    var e = r.Raw;
                    sb.AppendLine(string.Join(',',
                        e.TimeUtc.ToString("o", CultureInfo.InvariantCulture), Csv(e.Level), Csv(e.Category),
                        e.Pid.ToString(CultureInfo.InvariantCulture), Csv(e.Process),
                        e.Score.ToString(CultureInfo.InvariantCulture), Csv(e.Trigger), Csv(e.Message),
                        Csv(string.Join(';', e.Techniques)), Csv(string.Join(';', e.RuleIds)), Csv(e.IncidentId)));
                }
                File.WriteAllText(dlg.FileName, sb.ToString());
            }
            LastMessage = $"Exported {rows.Length} event(s).";
        }
        catch (Exception ex) { AppLog.Error("export events", ex); LastMessage = "Export failed: " + ex.Message; }
    }

    private void ExportSurface()
    {
        try
        {
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Export observed endpoints",
                FileName = $"bruceedr-surface-{DateTime.Now:yyyyMMdd-HHmmss}",
                Filter = "CSV file (*.csv)|*.csv",
            };
            if (dlg.ShowDialog() != true) return;

            var rows = _surfaceView.Cast<SurfaceRow>().ToArray();
            var sb = new StringBuilder();
            sb.AppendLine("pid,process,host,address,port,scheme,connections,beaconing,trusted,last_seen");
            foreach (var s in rows)
                sb.AppendLine(string.Join(',',
                    s.Pid.ToString(CultureInfo.InvariantCulture), Csv(s.Process), Csv(s.Host), Csv(s.Address),
                    s.Port.ToString(CultureInfo.InvariantCulture), Csv(s.Scheme),
                    s.Connections.ToString(CultureInfo.InvariantCulture),
                    s.Beaconing ? "true" : "false", s.Trusted ? "true" : "false", Csv(s.LastSeen)));
            File.WriteAllText(dlg.FileName, sb.ToString());
            LastMessage = $"Exported {rows.Length} endpoint(s).";
        }
        catch (Exception ex) { AppLog.Error("export surface", ex); LastMessage = "Export failed: " + ex.Message; }
    }

    private static string Csv(string s)
        => s.Contains(',') || s.Contains('"') || s.Contains('\n')
            ? "\"" + s.Replace("\"", "\"\"") + "\""
            : s;

    // -------------------------------------------------------------- activity views
    /// <summary>Lays the engine's scores over the process tree, keeps the sidebar badges current, and refreshes the views that are on screen.</summary>
    private void FeedActivity(IReadOnlyList<ProfileSnapshot> snaps)
    {
        var model = _composition?.Activity ?? _replay?.Activity;
        if (model is null) return;
        try
        {
            model.ApplyProfiles(snaps, ContainAt, IsMonitorOnly);
            var counts = model.Counters;
            ProcessMapBadge = counts.Flagged;
            FileMapBadge = counts.Melted;
        }
        catch (Exception ex) { AppLog.Error("activity scores", ex); }
        _ = Activity.RefreshAsync(IsActivityTab(SelectedTabIndex));
    }

    private void ExploreHistory()
    {
        Activity.RefreshSessions();
        IsSetupOpen = false;
        SelectedTabIndex = ProcessMapTabIndex;
        // Nothing is running, so open the newest saved run rather than an empty screen.
        if (!Activity.IsViewing && Activity.Snapshot.IsEmpty && Activity.Sessions.Count > 0)
            Activity.OpenSession(Activity.Sessions[0]);
    }

    /// <summary>Jumps to the process map with this process (a node id) selected.</summary>
    private void ShowProcessOnMap(int processId)
    {
        SelectedTabIndex = ProcessMapTabIndex;
        ProcessMap.Select(processId);
    }

    /// <summary>Jumps to the file map showing only what this process (a node id) did to files.</summary>
    private void ShowFilesOfProcess(int processId)
    {
        SelectedTabIndex = FileMapTabIndex;
        FileMap.SetFocus(processId);
    }

    private void ExplainSelectedInTriage()
    {
        var row = SelectedThreat;
        if (row is null) return;
        SelectedTabIndex = TriageTabIndex;
        IncidentCase? wanted;
        try { wanted = CaseOf(row); }
        catch (Exception ex) { AppLog.Error("explain threat lookup", ex); wanted = null; }
        var match = wanted is null ? null : CaseLookup.Find(Triage.Incidents, i => i.Case, wanted);
        if (match is null && wanted is not null)
        {
            // Asked for by hand, so it is kept again even if it was deleted earlier.
            Triage.Restore(wanted.Key);
            Triage.Upsert(wanted);
            match = CaseLookup.Find(Triage.Incidents, i => i.Case, wanted);
        }
        if (match is null)
        {
            LastMessage = "Incident triage has no recorded steps for this process.";
            return;
        }
        Triage.SelectedIncident = match;
        Triage.OpenScene(match, 1);
    }

    /// <summary>
    /// The case of a Dashboard row, from the engine that made the row: this window's, or the service's verdict lines. Null when that
    /// engine no longer lists it, or recorded no reason for it.
    /// </summary>
    private IncidentCase? CaseOf(ThreatRow row)
    {
        var titles = RuleTitles();
        var snaps = _host?.ListProfiles(onlyContained: false)
                    ?? _serviceFeed?.Book.Snapshots(id => titles.TryGetValue(id, out var title) ? title : null);
        var s = snaps?.FirstOrDefault(p => p.Pid == row.Pid && p.Generation == row.Generation);
        if (s is null || s.ReasonLog.Count == 0) return null;
        string source = IsReplay ? "Replay · " + ReplayName : "Live";
        var started = _host is null ? _followedSinceUtc : _startedUtc;
        return IncidentCase.From(s, source, IsReplay, started, ContainAt, IsMonitorOnly)
            with { Disposition = DispositionOf(s) }
            with { Score = VerdictDisplay.Score(s) };
    }

    private Task ShowSelectedOnMapAsync() => SelectedThreat is { } row ? ShowPidOnMapAsync(row.Pid) : Task.CompletedTask;

    private async Task ShowPidOnMapAsync(int pid)
    {
        if (pid <= 0) return;
        SelectedTabIndex = ProcessMapTabIndex;
        await Activity.RefreshAsync(true);
        ProcessMap.SelectPid(pid);
    }

    /// <summary>
    /// The one place every screen sends a pid to: the Dashboard row for it is selected and shown, because the
    /// Dashboard has the buttons that act on a process. A process nobody flagged has no row (or its row is gone),
    /// so it goes to the Process map, which lists every process.
    /// </summary>
    public void ShowProcessOnDashboard(int pid)
    {
        if (pid <= 0) return;
        // A tray notification reaches here with set-up still open, which would cover the process just asked for.
        IsSetupOpen = false;
        var row = Threats.FirstOrDefault(t => t.Pid == pid);
        if (row is null)
        {
            _ = ShowPidOnMapAsync(pid);
            return;
        }
        // A filter typed earlier must not hide the row that was just asked for.
        if (_threatSearch.Trim().Length > 0 && !row.Matches(_threatSearch.Trim())) ThreatSearch = "";
        SelectedTabIndex = DashboardTabIndex;
        SelectedThreat = row;
    }

    // -------------------------------------------------------------- refresh
    private async Task RefreshAsync()
    {
        var host = _host;
        if (host is null) return;
        if (Interlocked.Exchange(ref _refreshing, 1) == 1) return;   // skip if one is already running
        try
        {
            IReadOnlyList<ProfileSnapshot> snaps;
            bool answered;
            try
            {
                (answered, snaps) = await Task.Run(() =>
                    host.TryListProfiles(onlyContained: false, out var list) ? (true, list) : (false, list));
            }
            catch (Exception ex) { AppLog.Error("list profiles", ex); answered = false; snaps = Array.Empty<ProfileSnapshot>(); }
            if (!ReferenceEquals(host, _host)) return;   // stopped meanwhile: do not repaint stale state
            if (!answered)
            {
                // No answer is not "no threats". The rows keep what the engine last said, and the
                // status says the engine is not answering instead of turning green.
                UpdateStats(host);
                ShowEngineHealth(host, engineAnswered: false);
                StatusLevel = "threat";
                StatusText = "Engine not responding";
                return;
            }

            // Settings can switch the mode live, so follow the host rather than the start value.
            IsMonitorOnly = host.MonitorOnly;
            var detection = _detection?.Invoke();
            if (detection is not null)
            {
                WarnAt = detection.WarnThreshold;
                ContainAt = detection.QuarantineThreshold;
                // The engine takes this off a trusted program's score each time it decides; the rows show the score it decided on.
                _trustDiscount = Math.Max(0, detection.TrustDiscount);
                Activity.TrustDiscount = _trustDiscount;
            }
            // MergeThreats lists all but what was set aside by hand (an exception that took it under the warn score, a review) while it
            // scores nothing new, and what no longer reaches warn while nothing holds it, and returns what it listed: the counts and the
            // header below follow the list. The incident library and the maps still get every verdict.
            var every = snaps;
            snaps = MergeThreats(every);
            CaptureIncidents(every);
            FeedActivity(every);

            IReadOnlyList<SurfaceEndpoint> endpoints;
            try { endpoints = await Task.Run(() => host.SurfaceEndpoints()); }
            catch (Exception ex) { AppLog.Error("surface", ex); endpoints = Array.Empty<SurfaceEndpoint>(); }
            if (!ReferenceEquals(host, _host)) return;
            MergeSurface(endpoints);
            // The engine's own thread answers this: asked from here it held the window still while that thread was busy.
            var observed = await Task.Run(host.ObservedTechniques);
            if (!ReferenceEquals(host, _host)) return;
            MergeTechniques(observed);

            // Real containment and what monitor mode only reported are counted apart: after a
            // switch to enforce, a skipped one must never be shown as contained.
            int contained = snaps.Count(s => s.Contained && !s.Terminated && !s.ContainmentSkipped);
            int wouldContain = snaps.Count(s => s.Contained && !s.Terminated && s.ContainmentSkipped);
            // The "WOULD CONTAIN" tile counts only what enforce mode would really contain; a verdict it would refuse or only log
            // is still a detection (the status below counts it) but is not promised as a containment.
            ContainedCount = IsMonitorOnly ? VerdictDisplay.WouldContainCount(snaps) : contained;
            FlaggedCount = snaps.Count;
            // Counts what is actually on screen, so the header, the map and the tray agree.
            // TotalEndpointCount keeps the true figure.
            EndpointCount = Math.Min(endpoints.Count, SurfaceDisplayCap);
            TotalEndpointCount = endpoints.Count;
            BeaconCount = endpoints.Count(e => e.Beaconing);
            PlaintextCount = Surface.Count(r => r.IsPlaintext);
            UpdateStats(host);
            UpdateReplayProgress();
            PublishTimeline(force: true);

            var health = ShowEngineHealth(host, engineAnswered: true);
            if (!IsRunning)
            {
                StatusLevel = "off";
                StatusText = "Not monitoring";
            }
            else if (health.NotMonitoring)
            {
                // A blind agent is never "All clear", whatever the (stale) rows say.
                StatusLevel = "threat";
                StatusText = "Not monitoring: a telemetry source stopped";
                RaiseBadges();
            }
            else
            {
                StatusLevel = contained + wouldContain > 0 ? "threat"
                            : snaps.Count > 0 ? "watch"
                            : health.Partial ? "watch"
                            : "none";
                StatusText = StatusLevel == "threat" ? (contained > 0 ? "Threat contained" : "Threat detected")
                           : snaps.Count > 0 ? "Watching activity"
                           : DashboardHealth?.NeedsAttention == true || health.HasOutputProblem ? "Needs attention"
                           : health.Partial ? "Monitoring partly down"
                           : "All clear";
                RaiseBadges();
            }
        }
        catch (Exception ex) { AppLog.Error("refresh", ex); }
        finally { Interlocked.Exchange(ref _refreshing, 0); }
    }

    private string _lastHealthAlert = "";
    private DashboardHealth? _dashboardHealth;
    /// <summary>
    /// The Dashboard's health row: this app's engine's while it runs (none during a replay), the service's while this app runs no
    /// engine and the service does (issue 88: the row was missing then), and none when nothing runs.
    /// </summary>
    public DashboardHealth? DashboardHealth
    {
        get => _isLive ? _dashboardHealth : _serviceWatch.Health;
        private set { if (Set(ref _dashboardHealth, value)) RaiseRail(); }
    }

    /// <summary>
    /// Puts what the engine is not seeing in the banner: an engine that does not answer, a
    /// telemetry source that stopped (or is restarting), and what this start could not watch.
    /// A new problem also raises the tray balloon once. Returns whether nothing at all is being
    /// monitored, and whether part of it is down.
    /// </summary>
    private (bool NotMonitoring, bool Partial, bool HasOutputProblem) ShowEngineHealth(BruceHost host, bool engineAnswered)
    {
        try
        {
            var stats = host.StatsSnapshot();
            var lines = new List<string>();
            bool notMonitoring = false;
            if (!engineAnswered || !stats.EngineAlive)
            {
                notMonitoring = !stats.EngineAlive;
                lines.Add(stats.EngineAlive
                    ? "The detection engine is not responding, so the list below is the last one it gave. It may be busy " +
                      "containing something; if this stays, Stop and Start again."
                    : "The detection engine has stopped, so nothing new is being scored. Stop and Start again to recover.");
            }
            if (stats.NotMonitoringReason is { } blind)
            {
                notMonitoring = true;
                if (stats.EngineAlive)
                    lines.Add($"Monitoring stopped: {blind}. Stop and Start again to recover.");
            }
            var down = stats.MonitorHealth.Where(h => !h.Alive && (stats.NotMonitoringReason is null || !h.Core)).ToList();
            foreach (var h in down) lines.Add(h.Problem + ".");
            // Detection still works, but what it finds is not being kept: a learner looking at an
            // empty incidents.jsonl or SIEM must be able to see why.
            foreach (var p in stats.SinkProblems) lines.Add("Events are being lost: " + p + ".");
            DashboardHealth = !IsReplay && IsLive && _composition is { } comp
                ? new DashboardHealth(BruceEDR.Response.SuspendLedger.Health, BruceEDR.Security.AvBridgeNotice.Queue(), comp.Config.Integrations.Scan.ScansOnVerdict)
                    { BridgeInstalled = BridgeCommand.Installed }
                : null;
            if (DashboardHealth?.RecoveryWarning is { } warning) lines.Add(warning);
            _coverageGaps = host.CoverageGaps;   // a monitor that restarts can come back on a weaker source
            if (_coverageGaps.Count > 0)
                lines.Add("Limited monitoring: " + string.Join("; ", _coverageGaps) + ".");

            string text = string.Join(" ", lines);
            if (text.Length == 0)
            {
                ClearProblem();
                _lastHealthAlert = "";
            }
            else
            {
                SetProblem(text);
                // Coverage gaps are known at Start; a balloon is for what changed since.
                string alertKey = string.Join("|", lines.Take(lines.Count - (_coverageGaps.Count > 0 ? 1 : 0)));
                if (alertKey.Length > 0 && alertKey != _lastHealthAlert && !IsReplay)
                {
                    LastAlertPid = 0;   // about the agent itself: a click on the balloon only brings the window forward
                    LastAlertProgram = "";
                    LastAlertKind = AlertKind.Health;
                    AlertRaised?.Invoke(notMonitoring ? "BruceEDR is not monitoring" : "BruceEDR needs attention",
                        lines[0]);
                }
                _lastHealthAlert = alertKey;
            }
            return (notMonitoring, lines.Count > 0 || DashboardHealth?.HasDrops == true, stats.SinkProblems.Count > 0);
        }
        catch (Exception ex)
        {
            AppLog.Error("engine health", ex);
            return (false, true, false);
        }
    }

    private void UpdateStats(BruceHost host)
    {
        try
        {
            var s = host.StatsSnapshot();
            Throughput = host.Stats();

            var now = DateTime.UtcNow;
            var dt = (now - _lastSignalsAtUtc).TotalSeconds;
            if (dt >= 1)
            {
                var rate = (s.SignalsProcessed - _lastSignals) / dt;
                SignalRate = rate >= 100 ? $"{rate:F0}/s" : $"{rate:F1}/s";
                _lastSignals = s.SignalsProcessed;
                _lastSignalsAtUtc = now;
                _rateSamples.Add(Math.Max(0, rate));
                if (_rateSamples.Count > 40) _rateSamples.RemoveAt(0);
                RateHistory = _rateSamples.ToArray();
            }

            SignalsProcessed = s.SignalsProcessed.ToString("N0", CultureInfo.CurrentCulture);
            DroppedSignals = s.SignalsDropped + s.EventsLost;   // lost before or after the queue: neither was scored
            DroppedBuffers = s.BuffersLost;
            LatencyP95 = s.LatencyP95Ms >= 100 ? $"{s.LatencyP95Ms:F0} ms" : $"{s.LatencyP95Ms:F1} ms";

            var up = now - _startedUtc;
            Uptime = up.TotalHours >= 1 ? $"{(int)up.TotalHours}h {up.Minutes:D2}m"
                   : up.TotalMinutes >= 1 ? $"{up.Minutes}m {up.Seconds:D2}s"
                   : $"{up.Seconds}s";
            RaiseRail();
        }
        catch (Exception ex) { AppLog.Error("stats", ex); }
    }

    // Programs just allowed from the dashboard, kept off the list until the reloaded watchlist reaches the
    // engine (a second or two), so a refresh in between does not put them back.
    private readonly Dictionary<string, DateTime> _justAllowed = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Brings the Dashboard list in line with <paramref name="snaps"/> and returns the verdicts it lists. Every source of rows goes
    /// through here (this app's engine, a replay, the service's incident log), so this is where a program just allowed, a verdict set
    /// aside by hand that has scored nothing new (Mark reviewed, or an exception that took it under the warn score), and a row that no
    /// longer reaches warn while nothing holds its process (<see cref="DashboardRows"/>), are kept off the list.
    /// </summary>
    private IReadOnlyList<ProfileSnapshot> MergeThreats(IReadOnlyList<ProfileSnapshot> snaps)
    {
        try
        {
            if (_justAllowed.Count > 0)
            {
                var now = DateTime.UtcNow;
                foreach (var stale in _justAllowed.Where(kv => now - kv.Value > TimeSpan.FromSeconds(15)).Select(kv => kv.Key).ToList())
                    _justAllowed.Remove(stale);
                snaps = snaps.Where(s => !_justAllowed.ContainsKey(s.ImagePath)).ToList();
            }
            snaps = WithoutSetAside(snaps);
            // A row whose verdict no longer reaches warn, and whose process nothing holds, leaves too: the engine lists a process by
            // its counted score, so a trusted program the discount took under warn stayed at "Ended, score 25" (issue 131).
            snaps = DashboardRows.Listed(snaps, WarnAt);
            foreach (var s in snaps)
            {
                // By generation, not pid: a pid that passed to another process is another row, and a process that
                // ended keeps its own row (marked Ended) instead of turning into the next one.
                var row = Threats.FirstOrDefault(r => r.Generation == s.Generation);
                if (row is null) Threats.Add(new ThreatRow(s, ContainAt, IsMonitorOnly, _explainer));
                else row.Update(s, ContainAt, IsMonitorOnly, _explainer);
            }
            for (int i = Threats.Count - 1; i >= 0; i--)
                if (!snaps.Any(s => s.Generation == Threats[i].Generation))
                {
                    if (ReferenceEquals(Threats[i], SelectedThreat)) SelectedThreat = null;
                    Threats.RemoveAt(i);
                }
            VaultFollowsState();
            // A row's state can change under the selection (suspended, released, ended): the buttons follow it.
            CommandManager.InvalidateRequerySuggested();
        }
        catch (Exception ex) { AppLog.Error("merge", ex); }
        return snaps;
    }

    private void MergeSurface(IReadOnlyList<SurfaceEndpoint> endpoints)
    {
        try
        {
            // Beaconing first, then busiest: the row an analyst most needs stays at the top
            // instead of scrolling away as ordinary traffic accumulates.
            var ordered = endpoints
                .OrderByDescending(e => e.Beaconing)
                .ThenByDescending(e => e.Connections)
                .Take(SurfaceDisplayCap)
                .ToArray();

            // The cap is a display bound, not a measurement. Anything it drops is reported
            // rather than silently missing -- a destination absent from the map is exactly
            // what an analyst must not be misled about.
            HiddenEndpointCount = Math.Max(0, endpoints.Count - ordered.Length);

            foreach (var e in ordered)
            {
                var row = Surface.FirstOrDefault(r => r.Key == e.Key);
                if (row is null) Surface.Add(new SurfaceRow(e, _geo));
                else row.Update(e, _geo);
            }
            for (int i = Surface.Count - 1; i >= 0; i--)
                if (!ordered.Any(e => e.Key == Surface[i].Key))
                    Surface.RemoveAt(i);

            double busiest = Math.Max(1, Surface.Count == 0 ? 1 : Surface.Max(r => r.Connections));
            foreach (var r in Surface) r.Share = 100.0 * r.Connections / busiest;

            MergeMarkers();
        }
        catch (Exception ex) { AppLog.Error("merge surface", ex); }
    }

    /// <summary>
    /// Folds the observed endpoints into one marker per country. Markers are kept as stable
    /// objects across refreshes so a hover highlight survives the 1.5 s tick -- rebuilding
    /// the collection would drop the highlight out from under the analyst's cursor.
    /// </summary>
    private void MergeMarkers()
    {
        try
        {
            var placed = new Dictionary<string, List<SurfaceRow>>(StringComparer.OrdinalIgnoreCase);
            int local = 0, unknown = 0;

            foreach (var row in Surface)
            {
                if (row.Geo.IsPrivate) { local++; continue; }
                if (row.Geo.CountryCode.Length == 0) { unknown++; continue; }

                if (!placed.TryGetValue(row.Geo.CountryCode, out var bucket))
                    placed[row.Geo.CountryCode] = bucket = new List<SurfaceRow>();
                bucket.Add(row);
            }

            Unplaced.Set(local, unknown);

            foreach (var kv in placed)
            {
                var marker = Markers.FirstOrDefault(m => m.CountryCode == kv.Key);
                if (marker is null)
                {
                    var g = kv.Value[0].Geo;
                    marker = new MapMarker(g.CountryCode, g.Country, g.Latitude, g.Longitude);
                    Markers.Add(marker);
                }
                // Worst-first, so the tooltip's truncated list shows what matters.
                kv.Value.Sort((a, b) =>
                {
                    int s = Rank(b.Severity).CompareTo(Rank(a.Severity));
                    return s != 0 ? s : b.Connections.CompareTo(a.Connections);
                });
                marker.Update(kv.Value);
            }

            for (int i = Markers.Count - 1; i >= 0; i--)
                if (!placed.ContainsKey(Markers[i].CountryCode))
                    Markers.RemoveAt(i);

            MappedCount = placed.Count;
        }
        catch (Exception ex) { AppLog.Error("merge markers", ex); }
    }

    private static int Rank(string severity) => severity switch
    {
        "threat" => 2,
        "watch" => 1,
        _ => 0,
    };

    /// <summary>
    /// Highlights a marker and every endpoint row folded into it (or clears the highlight
    /// when <paramref name="marker"/> is null). This is the two-way hover link between the
    /// map and the endpoint list.
    /// </summary>
    public void HighlightMarker(MapMarker? marker)
    {
        try
        {
            foreach (var m in Markers) m.IsHighlighted = ReferenceEquals(m, marker);
            foreach (var r in Surface)
                r.IsHighlighted = marker is not null && marker.Endpoints.Contains(r);
            HoveredMarker = marker;
        }
        catch (Exception ex) { AppLog.Error("highlight marker", ex); }
    }

    /// <summary>Highlights the marker that owns an endpoint row, for hovering the list side.</summary>
    public void HighlightEndpoint(SurfaceRow? row)
    {
        try
        {
            if (row is null) { HighlightMarker(null); return; }
            var marker = Markers.FirstOrDefault(m => m.Endpoints.Contains(row));
            foreach (var m in Markers) m.IsHighlighted = ReferenceEquals(m, marker);
            foreach (var r in Surface) r.IsHighlighted = ReferenceEquals(r, row);
            HoveredMarker = marker;
        }
        catch (Exception ex) { AppLog.Error("highlight endpoint", ex); }
    }

    // With no rules and nothing seen the technique list is empty both before and after, so "nothing changed" was true
    // for ever and the matrix was never built: Coverage showed "0 of 0" over a blank panel.
    private bool _matrixBuilt;

    private void MergeTechniques(IReadOnlyDictionary<string, int>? seen)
    {
        try
        {
            var observed = seen ?? new Dictionary<string, int>();
            var covered = _ruleCoverage;

            var ids = new SortedSet<string>(covered.Keys, StringComparer.OrdinalIgnoreCase);
            foreach (var id in observed.Keys) ids.Add(id);

            var rows = ids
                .Select(id => new TechniqueRow(id,
                    covered.TryGetValue(id, out var r) ? r : 0,
                    observed.TryGetValue(id, out var o) ? o : 0))
                .OrderBy(t => Array.IndexOf(AttackCatalog.Tactics, t.Tactic))
                .ThenByDescending(t => t.Observed)
                .ThenBy(t => t.Id, StringComparer.Ordinal)
                .ToArray();

            // The technique list is small and changes rarely, so a straight rebuild is
            // simpler than a diff and cheap enough at the 1.5 s refresh cadence.
            if (_matrixBuilt && rows.Length == Techniques.Count &&
                rows.Zip(Techniques).All(p => p.First.Id == p.Second.Id && p.First.Observed == p.Second.Observed))
                return;

            Techniques.Clear();
            foreach (var t in rows) Techniques.Add(t);
            CoveredTechniqueCount = covered.Count;
            ObservedTechniqueCount = rows.Count(t => t.Observed > 0);
            BuildMatrix(covered, observed);
            _matrixBuilt = true;
        }
        catch (Exception ex) { AppLog.Error("merge techniques", ex); }
    }

    /// <summary>
    /// Every catalogued technique by tactic, so gaps show as plainly as coverage. Observed
    /// techniques the catalogue does not know still get a column rather than vanishing.
    /// </summary>
    private void BuildMatrix(IReadOnlyDictionary<string, int> covered, IReadOnlyDictionary<string, int> observed)
    {
        var byTactic = AttackCatalog.ByTactic();
        var columns = new List<TacticColumn>();
        foreach (var tactic in AttackCatalog.Tactics)
        {
            if (!byTactic.TryGetValue(tactic, out var list) || list.Count == 0) continue;
            columns.Add(new TacticColumn(tactic, list
                .Select(t => new MatrixCell(t.Id, t.Name, t.Url,
                    covered.TryGetValue(t.Id, out var r) ? r : 0,
                    observed.TryGetValue(t.Id, out var o) ? o : 0))
                .ToArray()));
        }
        var unknown = covered.Keys.Concat(observed.Keys)
            .Where(id => !AttackCatalog.IsKnown(id))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(id => new MatrixCell(id.ToUpperInvariant(), "(not in the bundled catalogue)", AttackCatalog.Lookup(id).Url,
                covered.TryGetValue(id, out var r) ? r : 0, observed.TryGetValue(id, out var o) ? o : 0))
            .ToArray();
        if (unknown.Length > 0) columns.Add(new TacticColumn("Other", unknown));
        TacticColumns = columns;
        CatalogTechniqueCount = columns.Sum(c => c.Cells.Count);
        CoveragePercent = CatalogTechniqueCount == 0 ? 0 : 100.0 * columns.Sum(c => c.Covered) / CatalogTechniqueCount;
    }

    private void PublishTimeline(bool force)
    {
        var now = DateTime.UtcNow;
        if (!force && now - _timelinePublishedUtc < TimeSpan.FromMilliseconds(400)) return;
        _timelinePublishedUtc = now;
        var buckets = _timeline.Snapshot(now);
        TimelineBuckets = buckets;
        EventHistory = buckets.Skip(buckets.Length - 40).Select(b => (double)b.Total).ToArray();
        // The same slices, kept as lines for the "Would contain" and "Flagged" cards: how many contain verdicts, and verdicts plus warnings.
        VerdictHistory = buckets.Skip(buckets.Length - 40).Select(b => (double)b.Threat).ToArray();
        FlaggedHistory = buckets.Skip(buckets.Length - 40).Select(b => (double)(b.Threat + b.Warn)).ToArray();
    }

    private void UpdateReplayProgress()
    {
        var r = _replay;
        if (r is null) return;
        ReplayProgress = r.Total == 0 ? 100 : 100.0 * r.Fed / r.Total;
        ReplayDetail = r.Completion.IsCompleted
            ? $"{ReplayName} · finished"
            : $"{ReplayName} · {r.Fed} of {r.Total}";
        ReplayFinished = r.Completion.IsCompleted;
    }

    private void RaiseRail()
    {
        OnPropertyChanged(nameof(NeedsReview));
        OnPropertyChanged(nameof(RailStatus));
        OnPropertyChanged(nameof(RailDetail));
        OnPropertyChanged(nameof(RailStatusTip));
    }

    private void RaiseBadges()
    {
        OnPropertyChanged(nameof(DashboardBadgeLevel));
    }

    // -------------------------------------------------------------- state
    private IReadOnlyDictionary<string, int> _ruleCoverage = new Dictionary<string, int>();
    private ThreatRow? _selected;
    public ThreatRow? SelectedThreat
    {
        get => _selected;
        set { if (Set(ref _selected, value)) { OnPropertyChanged(nameof(HasSelection)); OnPropertyChanged(nameof(AllowHint)); OnPropertyChanged(nameof(StopRuleHint)); OnPropertyChanged(nameof(MarkReviewedHint)); Samples?.Select(SelectedSampleTarget); CommandManager.InvalidateRequerySuggested(); } }
    }
    public bool HasSelection => _selected is not null;

    private bool _isRunning;
    public bool IsRunning
    {
        get => _isRunning;
        set { if (Set(ref _isRunning, value)) { CommandManager.InvalidateRequerySuggested(); RaiseRail(); } }
    }

    private bool _isReplay;
    /// <summary>True while a recorded trace drives the engine instead of this machine.</summary>
    public bool IsReplay
    {
        get => _isReplay;
        private set
        {
            if (!Set(ref _isReplay, value)) return;
            OnPropertyChanged(nameof(StopLabel));
            OnPropertyChanged(nameof(ActionsEnabled));
            OnPropertyChanged(nameof(AllowHint));
            OnPropertyChanged(nameof(StopRuleHint));
            OnPropertyChanged(nameof(MarkReviewedHint));
            RaiseRail();
            CommandManager.InvalidateRequerySuggested();
        }
    }
    public bool ActionsEnabled => !_isReplay;
    public string StopLabel => _isReplay ? "End replay" : "Stop monitoring";

    private string _replayName = "";
    public string ReplayName { get => _replayName; private set => Set(ref _replayName, value); }

    private string _replayDescription = "";
    /// <summary>The scenario's own paragraph: what happens in it and what to look at, shown in the replay banner.</summary>
    public string ReplayDescription
    {
        get => _replayDescription;
        private set { if (Set(ref _replayDescription, value)) OnPropertyChanged(nameof(HasReplayDescription)); }
    }
    public bool HasReplayDescription => _replayDescription.Length > 0;

    private string _replayScoringText = "";
    /// <summary>Whose scores judge the replay that is playing (the lessons', or this PC's), shown in the replay banner.</summary>
    public string ReplayScoringText
    {
        get => _replayScoringText;
        private set { if (Set(ref _replayScoringText, value)) OnPropertyChanged(nameof(HasReplayScoring)); }
    }
    public bool HasReplayScoring => _replayScoringText.Length > 0;

    private string _replayDetail = "";
    public string ReplayDetail { get => _replayDetail; private set { if (Set(ref _replayDetail, value)) RaiseRail(); } }

    private double _replayProgress;
    public double ReplayProgress { get => _replayProgress; private set => Set(ref _replayProgress, value); }

    private bool _replayFinished;
    public bool ReplayFinished { get => _replayFinished; private set => Set(ref _replayFinished, value); }

    public bool NeedsReview => _isLive && !_isReplay && (HasProblem || DashboardHealth?.NeedsAttention == true);
    public string RailStatus => _isReplay ? "Replay" : _isLive
        ? NeedsReview ? "Needs attention" : _isRunning ? "Monitoring" : "Starting"
        : _serviceWatch.RailShort;
    public string RailDetail => _isReplay ? _replayDetail
                              : _isLive ? $"{(_isMonitorOnly ? "monitor only" : "enforcing")} · up {_uptime}"
                              : ShowSetup ? "set-up open" : "";
    /// <summary>The whole state for the rail card's tooltip: the rail line itself is shortened to fit.</summary>
    public string RailStatusTip => _isReplay || _isLive ? RailStatus : _serviceWatch.Short;

    // ---- charts ----
    private ActivityBucket[] _timelineBuckets = Array.Empty<ActivityBucket>();
    public ActivityBucket[] TimelineBuckets { get => _timelineBuckets; private set => Set(ref _timelineBuckets, value); }

    private double[] _eventHistory = Array.Empty<double>();
    public double[] EventHistory { get => _eventHistory; private set => Set(ref _eventHistory, value); }

    private double[] _verdictHistory = Array.Empty<double>();
    public double[] VerdictHistory { get => _verdictHistory; private set => Set(ref _verdictHistory, value); }

    private double[] _flaggedHistory = Array.Empty<double>();
    public double[] FlaggedHistory { get => _flaggedHistory; private set => Set(ref _flaggedHistory, value); }

    private double[] _rateHistory = Array.Empty<double>();
    public double[] RateHistory { get => _rateHistory; private set => Set(ref _rateHistory, value); }

    private long _totalEvents;
    /// <summary>Every event since start; the feed itself keeps only the newest few hundred.</summary>
    public long TotalEvents { get => _totalEvents; private set => Set(ref _totalEvents, value); }

    private int _trustDiscount;
    private int _warnAt = 40;
    public int WarnAt { get => _warnAt; private set => Set(ref _warnAt, value); }

    private int _containAt = 70;
    public int ContainAt { get => _containAt; private set => Set(ref _containAt, value); }

    // ---- nav badges ----
    // Tab identities: the position of each TabItem in MainWindow.xaml. These never change once a release has shipped them,
    // because a saved tab position and every shortcut name one. What the rail shows, and in which group and order, is a
    // separate list (RailLayout). A new page is appended at the end and gets the next number.
    public const int TriageTabIndex = 0;
    public const int ProcessMapTabIndex = 1;
    public const int FileMapTabIndex = 2;
    public const int DashboardTabIndex = 3;
    public const int EventsTabIndex = 4;
    public const int InsightsTabIndex = 5;
    public const int LabTabIndex = 8;
    public const int ExercisesTabIndex = 9;
    public const int ScoutTabIndex = 11;
    public const int IntegrationsTabIndex = 13;
    public const int SettingsTabIndex = 14;
    public const int LearnTabIndex = 15;
    // 6: the Learn hub was appended. A position saved under 5 (3.9.3) names the same page under 6 (see TabLayouts.Restore).
    public const int TabLayoutVersion = 6;

    private static bool IsActivityTab(int i) => i is ProcessMapTabIndex or FileMapTabIndex or InsightsTabIndex;

    private int _processMapBadge, _fileMapBadge;
    /// <summary>Processes the engine has scored, on the process map's sidebar entry.</summary>
    public int ProcessMapBadge { get => _processMapBadge; private set => Set(ref _processMapBadge, value); }
    /// <summary>Programs that removed themselves, on the file map's sidebar entry.</summary>
    public int FileMapBadge { get => _fileMapBadge; private set => Set(ref _fileMapBadge, value); }

    private int _unreadAlerts;
    /// <summary>Warn and quarantine events that arrived while the feed was not on screen.</summary>
    public int UnreadAlerts { get => _unreadAlerts; private set => Set(ref _unreadAlerts, value); }

    private string _unreadLevel = "watch";
    public string UnreadLevel { get => _unreadLevel; private set => Set(ref _unreadLevel, value); }

    public string DashboardBadgeLevel => _containedCount > 0 ? "threat" : "watch";

    private int _plaintextCount;
    public int PlaintextCount { get => _plaintextCount; private set => Set(ref _plaintextCount, value); }

    // ---- coverage matrix ----
    private IReadOnlyList<TacticColumn> _tacticColumns = Array.Empty<TacticColumn>();
    public IReadOnlyList<TacticColumn> TacticColumns { get => _tacticColumns; private set => Set(ref _tacticColumns, value); }

    private int _catalogTechniqueCount;
    public int CatalogTechniqueCount { get => _catalogTechniqueCount; private set => Set(ref _catalogTechniqueCount, value); }

    private double _coveragePercent;
    public double CoveragePercent
    {
        get => _coveragePercent;
        private set { if (Set(ref _coveragePercent, value)) OnPropertyChanged(nameof(CoveragePercentRounded)); }
    }
    public int CoveragePercentRounded => (int)Math.Round(_coveragePercent);

    private string _coverageMode = "matrix";
    public string CoverageMode
    {
        get => _coverageMode;
        set { if (Set(ref _coverageMode, value)) OnPropertyChanged(nameof(IsMatrixMode)); }
    }
    public bool IsMatrixMode => _coverageMode == "matrix";

    // ---- toast ----
    private string _toastText = "";
    public string ToastText { get => _toastText; private set => Set(ref _toastText, value); }

    private bool _toastVisible;
    public bool ToastVisible { get => _toastVisible; private set => Set(ref _toastVisible, value); }

    private bool _toastIsError;
    public bool ToastIsError { get => _toastIsError; private set => Set(ref _toastIsError, value); }

    private bool _isLive;
    /// <summary>True while an engine exists, between Start and Stop.</summary>
    public bool IsLive
    {
        get => _isLive;
        private set
        {
            if (!Set(ref _isLive, value)) return;
            OnPropertyChanged(nameof(ShowSetup));
            OnPropertyChanged(nameof(ShowStartPrompt));
            OnPropertyChanged(nameof(TabsEnabled));
            OnPropertyChanged(nameof(ShowIdleDetail));
            OnPropertyChanged(nameof(EmptyListNote));
            OnPropertyChanged(nameof(DashboardHealth));
            RaiseEngineElsewhere();
            RaiseRail();
            FollowServiceIfItRuns();
            CommandManager.InvalidateRequerySuggested();
        }
    }

    private bool _isSetupOpen = true;
    public bool IsSetupOpen
    {
        get => _isSetupOpen;
        set
        {
            if (!Set(ref _isSetupOpen, value)) return;
            OnPropertyChanged(nameof(ShowSetup));
            OnPropertyChanged(nameof(RailDetail));
            OnPropertyChanged(nameof(ShowStartPrompt));
            OnPropertyChanged(nameof(TabsEnabled));
        }
    }
    /// <summary>The tabs under the set-up panel must not be reachable by keyboard or screen reader.</summary>
    public bool TabsEnabled => !ShowSetup;
    /// <summary>The set-up and start screen covers the app whenever nothing is live.</summary>
    public bool ShowSetup => !_isLive && _isSetupOpen;
    /// <summary>Not live while the operator browses settings: offer the way back to Start.</summary>
    public bool ShowStartPrompt => !_isLive && !_isSetupOpen;

    private bool _isMonitorOnly = true;
    public bool IsMonitorOnly
    {
        get => _isMonitorOnly;
        private set
        {
            if (!Set(ref _isMonitorOnly, value)) return;
            OnPropertyChanged(nameof(ModeText));
            OnPropertyChanged(nameof(MonitorOnlyTooltip));
            OnPropertyChanged(nameof(ContainedLabel));
            RaiseRail();
        }
    }
    public string ModeText => _isMonitorOnly ? "MONITOR ONLY" : "ENFORCING";

    /// <summary>
    /// What the mode pill means. Monitor only is about the detection engine; Scout has its own switch and rules the operator armed
    /// there still act, so the pill must not read as "nothing can happen to this PC".
    /// </summary>
    public string MonitorOnlyTooltip => _isMonitorOnly
        ? "Monitor only: detections are logged. Scout rules you armed still act."
        : "Enforcing: the response playbook acts on detections by itself.";

    /// <summary>Rules armed now, on the Scout sidebar entry.</summary>
    public int ScoutBadge => Scout.ArmedBadge;

    private static readonly string s_appVersion = FormatVersion(typeof(MainViewModel).Assembly.GetName().Version);
    /// <summary>Product version for the sidebar, from the assembly (set once in Directory.Build.props).</summary>
    public string AppVersion => s_appVersion;

    /// <summary>This PC's name, on the card at the bottom of the rail.</summary>
    public string MachineName { get; } = Environment.MachineName;

    private static string FormatVersion(Version? v) => v is null ? "" : $"v{v.Major}.{v.Minor}.{Math.Max(v.Build, 0)}";
    public string ContainedLabel => _isMonitorOnly ? "WOULD CONTAIN" : "CONTAINED";

    private string _monitors = "not started";
    public string Monitors { get => _monitors; set => Set(ref _monitors, value); }

    private int _containedCount;
    public int ContainedCount { get => _containedCount; set { if (Set(ref _containedCount, value)) OnPropertyChanged(nameof(DashboardBadgeLevel)); } }

    private int _flaggedCount;
    public int FlaggedCount { get => _flaggedCount; set => Set(ref _flaggedCount, value); }

    /// <summary>Most rows the surface table and map will hold, so a busy host cannot flood the UI.</summary>
    public const int SurfaceDisplayCap = 300;

    private int _endpointCount;
    /// <summary>Endpoints currently displayed (capped at <see cref="SurfaceDisplayCap"/>).</summary>
    public int EndpointCount { get => _endpointCount; set => Set(ref _endpointCount, value); }

    private int _totalEndpointCount;
    /// <summary>Every endpoint observed, including those the display cap hides.</summary>
    public int TotalEndpointCount { get => _totalEndpointCount; set => Set(ref _totalEndpointCount, value); }

    private int _hiddenEndpointCount;
    public int HiddenEndpointCount
    {
        get => _hiddenEndpointCount;
        set { if (Set(ref _hiddenEndpointCount, value)) OnPropertyChanged(nameof(HasHiddenEndpoints)); }
    }
    public bool HasHiddenEndpoints => _hiddenEndpointCount > 0;

    private int _beaconCount;
    public int BeaconCount { get => _beaconCount; set => Set(ref _beaconCount, value); }

    private int _ruleCount;
    public int RuleCount { get => _ruleCount; set => Set(ref _ruleCount, value); }

    private int _rejectedRuleCount;
    /// <summary>Rules the packs held that were refused when they loaded, and so are not running.</summary>
    public int RejectedRuleCount
    {
        get => _rejectedRuleCount;
        set { if (Set(ref _rejectedRuleCount, value)) OnPropertyChanged(nameof(HasRejectedRules)); }
    }
    public bool HasRejectedRules => _rejectedRuleCount > 0;

    private int _coveredTechniqueCount;
    public int CoveredTechniqueCount { get => _coveredTechniqueCount; set => Set(ref _coveredTechniqueCount, value); }

    private int _observedTechniqueCount;
    public int ObservedTechniqueCount { get => _observedTechniqueCount; set => Set(ref _observedTechniqueCount, value); }

    private int _indicatorCount;
    public int IndicatorCount
    {
        get => _indicatorCount;
        set { if (Set(ref _indicatorCount, value)) OnPropertyChanged(nameof(IndicatorText)); }
    }

    private string _throughput = "";
    public string Throughput { get => _throughput; set => Set(ref _throughput, value); }

    private string _statusText = "Not monitoring";
    public string StatusText { get => _statusText; set => Set(ref _statusText, value); }

    private string _statusLevel = "off";   // off (nothing live) | none (all clear) | watch | threat
    public string StatusLevel { get => _statusLevel; set => Set(ref _statusLevel, value); }

    // ---- the result of the last analyst action ----
    // A toast for 3.5 s was drawn over the very buttons that were just pressed, and a partial failure looked like
    // success. The result is kept on screen beside the buttons until the next action replaces it.
    private string _actionNoticeText = "";
    /// <summary>When, which process and what happened, for the last Suspend, Release, End or Allow. "" before the first.</summary>
    public string ActionNoticeText
    {
        get => _actionNoticeText;
        private set { if (Set(ref _actionNoticeText, value)) OnPropertyChanged(nameof(HasActionNotice)); }
    }
    public bool HasActionNotice => _actionNoticeText.Length > 0;

    private string _actionNoticeLevel = "done";
    /// <summary>done | warning | failed: how the notice is drawn.</summary>
    public string ActionNoticeLevel { get => _actionNoticeLevel; private set => Set(ref _actionNoticeLevel, value); }

    private void ShowActionNotice(string process, bool ok, string message)
    {
        ActionNoticeLevel = ActionNotice.Classify(ok, message) switch
        {
            NoticeLevel.Failed => "failed",
            NoticeLevel.Warning => "warning",
            _ => "done",
        };
        ActionNoticeText = ActionNotice.Line(DateTime.Now, process, message);
    }

    private string _lastMessage = "";
    /// <summary>Outcome of a small action (copy, export, open); shown as a toast. Analyst actions use <see cref="ActionNoticeText"/>.</summary>
    public string LastMessage
    {
        get => _lastMessage;
        set
        {
            // Shown also when the words are the same as last time: a copy that failed twice looked like it worked the second time.
            _lastMessage = value;
            OnPropertyChanged(nameof(LastMessage));
            if (string.IsNullOrEmpty(value)) return;
            ToastText = value;
            ToastIsError = value.StartsWith("Error", StringComparison.OrdinalIgnoreCase)
                        || value.Contains("failed", StringComparison.OrdinalIgnoreCase)
                        || value.StartsWith("Could not", StringComparison.OrdinalIgnoreCase)
                        || value.Contains("no longer exists", StringComparison.OrdinalIgnoreCase)
                        || value.StartsWith("Clipboard is busy", StringComparison.OrdinalIgnoreCase)
                        || value.StartsWith("Actions are off", StringComparison.OrdinalIgnoreCase);
            ToastVisible = true;
            _toastTimer.Stop();
            _toastTimer.Start();
        }
    }

    // ---- status bar ----
    private string _signalRate = "0/s";
    public string SignalRate { get => _signalRate; set => Set(ref _signalRate, value); }

    private string _signalsProcessed = "0";
    public string SignalsProcessed { get => _signalsProcessed; set => Set(ref _signalsProcessed, value); }

    private long _droppedSignals;
    public long DroppedSignals
    {
        get => _droppedSignals;
        set { if (Set(ref _droppedSignals, value)) DroppedChanged(); }
    }

    private long _droppedBuffers;
    /// <summary>Whole buffers of events Windows threw away. Never added to the number of events: how many were in them is not known.</summary>
    public long DroppedBuffers
    {
        get => _droppedBuffers;
        set { if (Set(ref _droppedBuffers, value)) DroppedChanged(); }
    }

    public bool HasDroppedSignals => _droppedSignals > 0 || _droppedBuffers > 0;
    public string DroppedText => DroppedEvents.Text(_droppedSignals, _droppedBuffers);
    public string DroppedHint => DroppedEvents.Hint(_droppedBuffers);

    private void DroppedChanged()
    {
        OnPropertyChanged(nameof(HasDroppedSignals));
        OnPropertyChanged(nameof(DroppedText));
        OnPropertyChanged(nameof(DroppedHint));
    }

    private string _latencyP95 = "n/a";
    public string LatencyP95 { get => _latencyP95; set => Set(ref _latencyP95, value); }

    private string _uptime = "0s";
    public string Uptime { get => _uptime; set { if (Set(ref _uptime, value)) RaiseRail(); } }

    // ---- feed filtering ----
    private bool _isPaused;
    public bool IsPaused
    {
        get => _isPaused;
        set { if (Set(ref _isPaused, value)) OnPropertyChanged(nameof(PauseLabel)); }
    }

    private int _pendingCount;
    public int PendingCount
    {
        get => _pendingCount;
        set { if (Set(ref _pendingCount, value)) OnPropertyChanged(nameof(PauseLabel)); }
    }

    public string PauseLabel => !IsPaused ? "Pause"
                              : PendingCount > 0 ? $"Resume ({PendingCount})"
                              : "Resume";

    private string _eventFilter = "ALL";
    public string EventFilter
    {
        get => _eventFilter;
        set { if (Set(ref _eventFilter, value)) { _eventsView.Refresh(); RaiseFilterMatches(); } }
    }

    private string _eventSearch = "";
    public string EventSearch
    {
        get => _eventSearch;
        set { if (Set(ref _eventSearch, value)) { _eventsView.Refresh(); RaiseFilterMatches(); } }
    }

    private string _threatSearch = "";
    public string ThreatSearch
    {
        get => _threatSearch;
        set { if (Set(ref _threatSearch, value)) { _threatsView.Refresh(); RaiseFilterMatches(); } }
    }

    private string _surfaceSearch = "";
    public string SurfaceSearch
    {
        get => _surfaceSearch;
        set { if (Set(ref _surfaceSearch, value)) { _surfaceView.Refresh(); RaiseFilterMatches(); } }
    }

    private bool _onlyBeaconing;
    public bool OnlyBeaconing
    {
        get => _onlyBeaconing;
        set { if (Set(ref _onlyBeaconing, value)) { _surfaceView.Refresh(); RaiseFilterMatches(); } }
    }

    public bool HasNoMatchingThreats => Threats.Count > 0 && _threatsView.IsEmpty;
    public bool HasNoMatchingEvents => Events.Count > 0 && _eventsView.IsEmpty;
    public bool HasNoMatchingSurface => Surface.Count > 0 && _surfaceView.IsEmpty;

    private void RaiseFilterMatches()
    {
        OnPropertyChanged(nameof(HasNoMatchingThreats));
        OnPropertyChanged(nameof(HasNoMatchingEvents));
        OnPropertyChanged(nameof(HasNoMatchingSurface));
        CommandManager.InvalidateRequerySuggested();
    }

    // ---- severity chip counts ----
    private int _countAll;
    public int CountAll { get => _countAll; set => Set(ref _countAll, value); }
    private int _countQuarantine;
    public int CountQuarantine { get => _countQuarantine; set => Set(ref _countQuarantine, value); }
    private int _countWarn;
    public int CountWarn { get => _countWarn; set => Set(ref _countWarn, value); }
    private int _countAction;
    public int CountAction { get => _countAction; set => Set(ref _countAction, value); }
    private int _countInfo;
    public int CountInfo { get => _countInfo; set => Set(ref _countInfo, value); }
    private int _countError;
    public int CountError { get => _countError; set => Set(ref _countError, value); }

    // ---- network map ----
    private bool _geoReady;
    /// <summary>False when the offline geo table is missing; the view says so instead of lying.</summary>
    public bool GeoReady
    {
        get => _geoReady;
        set { if (Set(ref _geoReady, value)) OnPropertyChanged(nameof(GeoMissing)); }
    }
    public bool GeoMissing => !_geoReady;

    private int _mappedCount;
    /// <summary>Distinct countries currently plotted.</summary>
    public int MappedCount { get => _mappedCount; set => Set(ref _mappedCount, value); }

    private MapMarker? _hoveredMarker;
    public MapMarker? HoveredMarker
    {
        get => _hoveredMarker;
        set { if (Set(ref _hoveredMarker, value)) OnPropertyChanged(nameof(HasHoveredMarker)); }
    }
    public bool HasHoveredMarker => _hoveredMarker is not null;

    /// <summary>Number of nav items, so shortcut clamping and saved state agree with the XAML.</summary>
    public const int TabCount = 16;

    private int _selectedTabIndex;
    public int SelectedTabIndex
    {
        get => _selectedTabIndex;
        set
        {
            if (!Set(ref _selectedTabIndex, value)) return;
            if (value == EventsTabIndex) { UnreadAlerts = 0; UnreadLevel = "watch"; }
            if (IsActivityTab(value)) _ = Activity.RefreshAsync(true);
            if (value == IntegrationsTabIndex) { _integrationsSawEngine = _composition is not null; _ = Integrations.RefreshAsync(); }
            if (value == LabTabIndex) _ = Lab.EnsureRulesAsync();
            if (value == ExercisesTabIndex) _ = Exercises.EnsureLoadedAsync();
            if (value == LearnTabIndex) _ = Learn.EnsureLoadedAsync();
        }
    }

    // -------------------------------------------------------------- the LEARN pages
    /// <summary>Replay a recording or a scenario against the chosen rules. Reads and replays off the UI thread; see the class.</summary>
    public LabViewModel Lab { get; }

    /// <summary>Timed incident response practice with an end report, a grade and a certificate; see the class.</summary>
    public ExercisesViewModel Exercises { get; }

    /// <summary>The four modules (lessons, incidents, rule challenges); see the class. Play on an incident or a module chooses it on the Exercises page.</summary>
    public LearnViewModel Learn { get; }

    public ICommand OpenLabCommand { get; }
    public ICommand OpenExercisesCommand { get; }

    // -------------------------------------------------------------- sample lookup and submission
    /// <summary>"Look up hash" and "Submit sample..." on the selected dashboard row. The behaviour is in the view model (tested).</summary>
    public SampleActionsViewModel Samples { get; }
    public ICommand LookUpHashCommand { get; }
    public ICommand SubmitSampleCommand { get; }

    private SampleTarget? SelectedSampleTarget
        => _selected is { } r ? new SampleTarget(r.Pid, r.Generation, r.Name, r.ImagePath, r.IncidentId, r.Score) : null;

    /// <summary>Reads the file, shows the confirmation, and uploads only when the person presses Submit.</summary>
    private async void SubmitSelectedSample()
    {
        if (SelectedSampleTarget is not { } target) return;
        try
        {
            var prompt = await Samples.PrepareSubmitAsync(target);
            if (prompt is null) return;
            if (!await Views.SubmitSampleDialog.ConfirmAsync(Application.Current?.MainWindow, prompt.Title, prompt.Text))
            {
                Samples.Cancelled(prompt);
                return;
            }
            await Samples.SubmitAsync(prompt);
        }
        catch (Exception ex) { AppLog.Error("submit sample", ex); }
    }

    // -------------------------------------------------------------- the Integrations page
    /// <summary>The antivirus beside BruceEDR, the scanners it can ask, and the outputs. Reads off the UI thread; see the class.</summary>
    public IntegrationsViewModel Integrations { get; }

    /// <summary>How old what the Integrations page shows may get while the page is open. A look asks Windows (WMI), so not every tick.</summary>
    private static readonly TimeSpan IntegrationsRefresh = TimeSpan.FromSeconds(30);
    private bool _integrationsSawEngine;

    /// <summary>On the window's timer: only while the page is open, at once when an engine started or stopped, else when the look is stale.</summary>
    private void PollIntegrations()
    {
        if (SelectedTabIndex != IntegrationsTabIndex) return;
        bool engine = _composition is not null;
        if (engine != _integrationsSawEngine)
        {
            _integrationsSawEngine = engine;
            _ = Integrations.RefreshAsync();
        }
        else _ = Integrations.RefreshIfStaleAsync(IntegrationsRefresh);
    }

    // problem banner
    private bool _hasProblem;
    public bool HasProblem { get => _hasProblem; set { if (Set(ref _hasProblem, value)) RaiseRail(); } }

    private string _problemText = "";
    public string ProblemText { get => _problemText; set => Set(ref _problemText, value); }

    private void SetProblem(string message)
    {
        ProblemText = message;
        HasProblem = true;
        // "Not monitoring" is about this app's engine. With no engine here, the service may still be monitoring the PC.
        StatusText = _isLive ? "Not monitoring" : _serviceWatch.Short;
        StatusLevel = "threat";
    }

    private void ClearProblem()
    {
        HasProblem = false;
        ProblemText = "";
    }
}
