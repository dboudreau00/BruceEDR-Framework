using System.Windows.Input;
using System.Windows.Threading;
using BruceEDR.Detection;
using BruceEDR.Gui.Services;

namespace BruceEDR.Gui.ViewModels;

// The window while the BruceEDR service is the engine (usage review U5). It used to show nothing the service found. It now follows
// the service's event log (ServiceFeed) and hands every line to OnEvent, the handler this app's own engine feeds, so Live events,
// the counters and the verdict balloon (AlertRaised) work the same; the service's verdicts become Dashboard rows through MergeThreats,
// the code that builds rows from this app's engine, so whatever acts on a row (Allow and the rest) acts on these too. Kept in its own
// file: MainViewModel.cs only calls in from the ServiceWatch and IsLive setters and from Dispose.
public sealed partial class MainViewModel
{
    private ServiceFeed? _serviceFeed;
    private DispatcherTimer? _serviceFeedTimer;
    private int _pollingService;
    private DateTime _followedSinceUtc;   // stands for the start of the run in the key of a triage case made from the service's rows
    private RuleSet? _titlesFrom;
    private Dictionary<string, string> _ruleTitles = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>True while this window follows the service's event log: the service is the engine and this app runs none.</summary>
    public bool FollowsService => _serviceFeed is not null;

    /// <summary>
    /// True while this app's own engine monitors this PC (not a replay, which watches nothing here). Closing the window then stops
    /// monitoring, so the window asks first (ClosePrompt). False again the moment Stop, or a stop after repeated failures, lets go.
    /// </summary>
    public bool EngineLiveHere => _composition is not null;

    /// <summary>What the Dashboard's three process buttons say: how to act, and why they are off while the service owns the rows.</summary>
    public string SuspendTip => FollowsService ? ServiceControls.Suspend(_serviceWatch.ServiceName) : ServiceControls.SuspendLive;
    public string ReleaseTip => FollowsService ? ServiceControls.Release(_serviceWatch.ServiceName) : ServiceControls.ReleaseLive;
    public string EndTip => FollowsService ? ServiceControls.End(_serviceWatch.ServiceName) : ServiceControls.EndLive;
    /// <summary>What "Show on process map" does, and why it is off while the service owns the rows.</summary>
    public string MapTip => FollowsService
        ? $"Off while the {_serviceWatch.ServiceName} service monitors: it keeps the process tree itself, so it is not on the map here"
        : "Show on map: jump to this process in the Process map";
    /// <summary>The line above the buttons while the rows are the service's.</summary>
    public string ServiceControlsNote => ServiceControls.Note(_serviceWatch.ServiceName);

    /// <summary>Follows the service's log while it is the engine and this app runs none, and stops when either changes.</summary>
    private void FollowServiceIfItRuns()
    {
        if (_isReplay && !_isLive) return;   // a replay is starting: the feed stays paused until it is over, or failed
        if (!_isLive && !_serviceWatch.ServiceRunning) DropPausedFeed();   // the service stopped during the replay: its rows are old
        string path = _serviceWatch.EventsPath;
        bool want = !_isLive && _serviceWatch.ServiceRunning && path.Length > 0;
        if (_serviceFeed is { } feed && (!want || !string.Equals(feed.Path, path, StringComparison.OrdinalIgnoreCase)))
            StopFollowingService(clearRows: !_isLive);
        if (want && _serviceFeed is null) StartFollowingService(path);
        _runMode?.Refresh();
    }

    // -------------------------------------------------------------- monitor even when this app is closed (usage review U6)
    private RunModeViewModel? _runMode;

    /// <summary>The "When BruceEDR monitors" card on the set-up page and in Settings: installs the service from the app.</summary>
    public RunModeViewModel RunMode => _runMode ??= CreateRunMode();

    private RunModeViewModel CreateRunMode()
    {
        var installer = new ServiceInstaller(new AgentRunner(),
            elevated: OperatingSystem.IsWindows() && BruceEDR.Security.SafePaths.ProcessIsAdministrative,
            writeRisk: BruceEDR.Driver.KernelPolicy.WriteRisk,
            findLink: BruceEDR.Security.SafePaths.FindLink);
        return new RunModeViewModel(installer, AppContext.BaseDirectory, _configPath)
        {
            Confirm = async live => await Views.ChoiceCard.AskAsync(System.Windows.Application.Current?.MainWindow, RunModeViewModel.Title,
                RunModeViewModel.ConfirmText(live), RunModeViewModel.ConfirmLabels, defaultIndex: 0, cancelIndex: 1) == 0,
            SaveChoices = SaveChoicesForService,
            StopEngine = StopEngineForServiceAsync,
            StartEngine = StartEngineAgainAsync,
            ServiceChanged = RefreshServiceWatchAsync,
            ServiceRunning = () => _serviceWatch.ServiceRunning,
            EngineLiveHere = () => EngineLiveHere,
            Log = AppLog.Info,
            // Check this PC: the doctor's own checks, read-only, run in this app (usage review U18).
            RunCheck = () => PcCheck.Run(_configPath, AppContext.BaseDirectory, new BruceEDR.Hosting.WindowsDoctorSystem(), BruceEDR.Hosting.Doctor.Checks),
            ShowReport = report => Views.PcCheckCard.ShowAsync(System.Windows.Application.Current?.MainWindow, report),
        };
    }

    // -------------------------------------------------------------- the companions' states (usage review U3, U11, U14)
    private CompanionStatesViewModel? _companions;
    private DispatcherTimer? _companionTimer;

    /// <summary>The Forwarder's and the antivirus bridge's states, from their files; looked at again every few seconds.</summary>
    public CompanionStatesViewModel Companions => _companions ??= CreateCompanions();

    private CompanionStatesViewModel CreateCompanions()
    {
        var states = new CompanionStatesViewModel(
            installed: name => BruceEDR.Companions.CompanionPassThrough.Find(name, AppContext.BaseDirectory) is not null,
            running: name => BruceEDR.Companions.CompanionStatusFile.Read(name).Running);
        _companionTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        _companionTimer.Tick += (_, _) => states.Refresh();
        _companionTimer.Start();
        return states;
    }

    // -------------------------------------------------------------- vaulted files of the selected process (usage review U12)
    private VaultFilesViewModel? _vault;

    /// <summary>The inspector's "In the vault" section for the selected process.</summary>
    public VaultFilesViewModel Vault => _vault ??= CreateVault();

    private VaultFilesViewModel CreateVault()
    {
        var vault = new VaultFilesViewModel
        {
            Confirm = async files => await Views.ChoiceCard.AskAsync(System.Windows.Application.Current?.MainWindow, VaultFiles.ConfirmTitle,
                VaultFiles.ConfirmText(files), VaultFiles.ConfirmLabels, defaultIndex: 0, cancelIndex: 0) == VaultFiles.RestoreIndex,
            Log = AppLog.Info,
        };
        // The section follows the selection, like the rest of the inspector, from the row selected now on.
        PropertyChanged += (_, e) => { if (e.PropertyName == nameof(SelectedThreat)) _ = ShowVaultFilesAsync(); };
        _vault = vault;
        _ = ShowVaultFilesAsync();
        return vault;
    }

    private async Task ShowVaultFilesAsync()
    {
        if (_vault is not { } vault) return;
        var row = SelectedThreat;
        _vaultShownFor = row?.State ?? "";
        try
        {
            if (row is null || IsReplay) vault.Clear();
            else await vault.ShowAsync(VaultAccess(), row.Pid, row.StartUtc, _serviceWatch.ServiceName);
        }
        catch (Exception ex) { AppLog.Error("vault files", ex); }
    }

    // The state the selected row had when its files were listed: containment moves files after the row was selected.
    private string _vaultShownFor = "";

    /// <summary>The rows were read again: the selected one may have been contained, released or ended since its files were listed.</summary>
    private void VaultFollowsState()
    {
        if (_vault is not null && (SelectedThreat?.State ?? "") != _vaultShownFor) _ = ShowVaultFilesAsync();
    }

    // One object per vault: the section keeps what a restore said only while it is given the same one.
    private (object Of, IVaultAccess Access)? _vaultAccess;

    private IVaultAccess AccessTo(object of, Func<IVaultAccess> open)
    {
        if (_vaultAccess is not { } known || !known.Of.Equals(of)) _vaultAccess = known = (of, open());
        return known.Access;
    }

    /// <summary>The vault of this app's engine (list and restore), the service's (list only, from its manifest), or none.</summary>
    private IVaultAccess? VaultAccess()
    {
        if (_composition?.Vault is { } own) return AccessTo(own, () => new EngineVault(own));
        if (FollowsService && _serviceWatcher.Current().VaultDirectory is { Length: > 0 } folder) return AccessTo(folder, () => new ServiceVault(folder));
        return null;
    }

    /// <summary>Release, and when the process has files in the vault, a line saying so and where Restore files is.</summary>
    private void ReleaseSelected()
    {
        var row = SelectedThreat;
        if (row is null) return;
        int pid = row.Pid;
        var start = row.StartUtc;
        var vault = VaultAccess();
        Act((p, g) =>
        {
            var released = _host!.Resume(p, g);
            if (!released.Ok || vault is not { CanRestore: true }) return released;
            int files;
            try { files = VaultFiles.Of(vault.List(), pid, start).Count; }
            catch (Exception) { return released; }
            if (files == 0) return released;
            string message = released.Message.TrimEnd('.') + ". " + VaultFiles.ReleaseOffer(files);
            return released.Incomplete ? BruceEDR.Core.ActionResult.Partial(message) : BruceEDR.Core.ActionResult.Success(message);
        });
    }

    /// <summary>
    /// Stops this app's engine before the service starts (one engine per PC, or the service would refuse to start) and waits until
    /// it has let go. False when it still runs: its question about suspended processes was answered Cancel.
    /// </summary>
    private async Task<bool> StopEngineForServiceAsync()
    {
        if (!EngineLiveHere) return true;
        StopEngine();
        if (EngineLiveHere) return false;
        if (_stopTask is { } stopping)
        {
            try { await stopping; }
            catch (Exception ex) { AppLog.Error("stop before installing the service", ex); }
        }
        return true;
    }

    /// <summary>The service install failed after this app's engine was stopped for it: the engine runs again as it did before.</summary>
    private async Task<bool> StartEngineAgainAsync()
    {
        if (IsLive || _stopping || _starting) return IsLive;
        _starting = true;
        CommandManager.InvalidateRequerySuggested();
        try { await StartAsync(); }
        finally
        {
            _starting = false;
            CommandManager.InvalidateRequerySuggested();
        }
        if (!IsLive) return false;
        IsSetupOpen = false;
        LastMessage = "The service was not installed; monitoring in this app has started again. Settings, When BruceEDR monitors, says why.";
        return true;
    }

    private void StartFollowingService(string path)
    {
        try
        {
            ApplyServiceSettings(_serviceWatcher.Current());
            // The feed a replay paused keeps its place in the log and its rows: what the service found meanwhile arrives now.
            if (_pausedServiceFeed is { } paused && string.Equals(paused.Path, path, StringComparison.OrdinalIgnoreCase))
            {
                _pausedServiceFeed = null;
                ResetFeed();   // the replay's recorded lines are not the service's
                _serviceFeed = paused;
            }
            else
            {
                DropPausedFeed();
                _followedSinceUtc = DateTime.UtcNow;
                _serviceFeed = new ServiceFeed(path, OnEvent);
            }
            _serviceFeedTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _serviceFeedTimer.Tick += (_, _) => _ = PollServiceAsync();
            _serviceFeedTimer.Start();
            // The first poll goes to the end of the log: what the service wrote before this window looked is not news.
            _ = PollServiceAsync();
            AppLog.Info("Following the service's event log: " + path);
        }
        catch (Exception ex) { AppLog.Error("follow the service", ex); }
        RaiseServiceMode();
    }

    // Kept but not read while a replay plays. It used to be thrown away, and a new follower starts at the end of the log: the rows
    // were gone after the replay, and a verdict the service wrote during it was never shown or notified.
    private ServiceFeed? _pausedServiceFeed;

    private void PauseFollowingService()
    {
        if (_serviceFeed is not { } feed) return;
        try { _serviceFeedTimer?.Stop(); } catch (Exception ex) { AppLog.Error("service feed timer", ex); }
        _serviceFeedTimer = null;
        _serviceFeed = null;
        _pausedServiceFeed = feed;
        RaiseServiceMode();
    }

    private void DropPausedFeed()
    {
        var paused = _pausedServiceFeed;
        _pausedServiceFeed = null;
        try { paused?.Dispose(); } catch (Exception ex) { AppLog.Error("stop following the service", ex); }
    }

    private void StopFollowingService(bool clearRows)
    {
        try { _serviceFeedTimer?.Stop(); } catch (Exception ex) { AppLog.Error("service feed timer", ex); }
        _serviceFeedTimer = null;
        var feed = _serviceFeed;
        _serviceFeed = null;
        if (feed is not null)
        {
            if (feed.Skipped > 0) AppLog.Info($"service event log: {feed.Skipped} line(s) were not events and were skipped");
            try { feed.Dispose(); } catch (Exception ex) { AppLog.Error("stop following the service", ex); }
        }
        if (clearRows)
        {
            // The service stopped: its rows would be a stale picture. Live events keep what arrived, as after Stop.
            SelectedThreat = null;
            Threats.Clear();
            ContainedCount = FlaggedCount = 0;
        }
        RaiseServiceMode();
    }

    private void RaiseServiceMode()
    {
        OnPropertyChanged(nameof(FollowsService));
        OnPropertyChanged(nameof(SuspendTip));
        OnPropertyChanged(nameof(ReleaseTip));
        OnPropertyChanged(nameof(EndTip));
        OnPropertyChanged(nameof(MapTip));
        OnPropertyChanged(nameof(ServiceControlsNote));
        CommandManager.InvalidateRequerySuggested();
    }

    /// <summary>The rows are worded and coloured with the service's own mode, thresholds and discount, from the config it reads.</summary>
    private void ApplyServiceSettings(ServiceWatchSettings s)
    {
        WarnAt = s.WarnAt;
        ContainAt = s.ContainAt;
        _trustDiscount = s.TrustDiscount;
        Activity.TrustDiscount = s.TrustDiscount;
        IsMonitorOnly = s.MonitorOnly;
    }

    /// <summary>
    /// One poll: reads what the service wrote (off the UI thread; each line goes to OnEvent, as this app's engine's events do), then
    /// lays the service's verdicts over the Dashboard. A program allowed here leaves the rows: the service stops scoring it once it has
    /// read the config again, and its old lines stay in the book until they are forgotten.
    /// </summary>
    private async Task PollServiceAsync()
    {
        var feed = _serviceFeed;
        if (feed is null || Interlocked.Exchange(ref _pollingService, 1) == 1) return;
        try
        {
            var allowed = _justAllowed.Keys.ToList();
            var titles = RuleTitles();
            var settings = await Task.Run(() =>
            {
                foreach (var image in allowed) feed.Book.Forget(image);
                feed.Poll();
                feed.Book.LookForEnded(ProcessProbe.Look, DateTime.UtcNow);
                return _serviceWatcher.Current();
            });
            if (!ReferenceEquals(feed, _serviceFeed) || _isLive) return;   // stopped, or an engine of this app's took over meanwhile
            ApplyServiceSettings(settings);
            var snaps = feed.Book.Snapshots(id => titles.TryGetValue(id, out var title) ? title : null);
            MergeThreats(snaps);
            // Counted from what the list shows, so a row taken off it (allowed, reviewed) is not counted either.
            var shown = snaps.Where(s => Threats.Any(t => t.Generation == s.Generation)).ToList();
            ContainedCount = IsMonitorOnly ? VerdictDisplay.WouldContainCount(shown)
                                           : shown.Count(s => s.Contained && !s.Terminated && !s.ContainmentSkipped);
            FlaggedCount = shown.Count;
            RaiseBadges();
        }
        catch (Exception ex) { AppLog.Error("service events", ex); }
        finally { Interlocked.Exchange(ref _pollingService, 0); }
    }

    /// <summary>Rule titles by id, from the rule packs set-up loaded (the ones the service loads): a reason names its rule by them.</summary>
    private Dictionary<string, string> RuleTitles()
    {
        var rules = Setup.Rules;
        if (ReferenceEquals(rules, _titlesFrom)) return _ruleTitles;
        var titles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in rules?.Rules ?? Array.Empty<DetectionRule>())
            if (!string.IsNullOrWhiteSpace(rule.Title)) titles[rule.Id] = rule.Title;
        _titlesFrom = rules;
        return _ruleTitles = titles;
    }
}
