using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Education;
using BruceEDR.Gui.Services;
using BruceEDR.Replay;
using BruceEDR.Security;

namespace BruceEDR.Gui.ViewModels;

/// <summary>A shipped replay trace offered on the set-up screen.</summary>
public sealed class ScenarioInfo
{
    public string Path { get; }
    public string Name { get; }
    public string Title { get; }
    public string Description { get; }
    public int Signals { get; }
    public TimeSpan Duration { get; }
    /// <summary>True for the education false-positive control, which is a benign trace though its name does not say so.</summary>
    public bool IsControl { get; init; }
    public bool IsBenign => IsControl || Name.Contains("benign", StringComparison.OrdinalIgnoreCase);
    public string Kind => IsBenign ? "Benign" : "Attack";
    public string Facts => $"{Signals} signals · {FormatDuration(Duration)} recorded · plays in about " +
                           $"{FormatDuration(TimeSpan.FromSeconds(Duration.TotalSeconds / Hosting.ReplaySession.SpeedFor(Duration)))}";

    public ScenarioInfo(string path, string name, string description, int signals, TimeSpan duration)
    {
        Path = path;
        Name = name;
        Title = name.Length == 0 ? System.IO.Path.GetFileNameWithoutExtension(path)
              : char.ToUpperInvariant(name[0]) + name[1..].Replace('-', ' ');
        Description = description;
        Signals = signals;
        Duration = duration;
    }

    private static string FormatDuration(TimeSpan t)
        => t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes}m {t.Seconds:D2}s" : $"{Math.Max(1, (int)Math.Round(t.TotalSeconds))} s";
}

/// <summary>Clickable signing-authority chip discovered during the baseline scan.</summary>
public sealed class BaselinePublisherRow : ViewModelBase
{
    private readonly Action<BaselinePublisherRow> _onToggle;
    private bool _isTrusted;

    public BaselinePublisherRow(BaselinePublisher pub, bool isTrusted, Action<BaselinePublisherRow> onToggle)
    {
        Name = pub.Name;
        AdminInstalledCount = pub.AdminInstalledCount;
        TotalCount = pub.TotalCount;
        VerifiedAdminInstall = pub.VerifiedAdminInstall;
        _isTrusted = isTrusted;
        _onToggle = onToggle;
        TogglePublisherCommand = new RelayCommand(() => _onToggle(this));
    }

    public string Name { get; }
    public int AdminInstalledCount { get; }
    public int TotalCount { get; }
    public bool VerifiedAdminInstall { get; }

    public string ChipLabel => $"{Name} ({TotalCount})";
    public string ChipTooltip => VerifiedAdminInstall
        ? $"{Name}: {AdminInstalledCount} admin-installed binary(s), {TotalCount} total on this PC. Click to toggle in Trusted publishers."
        : $"{Name}: {TotalCount} user-space binary(s) on this PC. Click to toggle in Trusted publishers.";

    public bool IsTrusted
    {
        get => _isTrusted;
        internal set => Set(ref _isTrusted, value);
    }

    public ICommand TogglePublisherCommand { get; }
}

/// <summary>One discovered process or installed program offered for Trusted / Default / Untrusted selection.</summary>
public sealed class BaselineItemRow : ViewModelBase
{
    private readonly BaselineEntry _entry;
    private readonly Action _onChanged;
    private BaselineTrustChoice _choice;
    private BaselineTrustChoice _loadedChoice;

    public BaselineItemRow(BaselineEntry entry, BaselineTrustChoice initialChoice, Action onChanged)
    {
        _entry = entry;
        _choice = initialChoice;
        _loadedChoice = initialChoice;
        _onChanged = onChanged;

        SetTrustedCommand = new RelayCommand(
            () => { if (CanMarkTrusted) Choice = Choice == BaselineTrustChoice.Trusted ? BaselineTrustChoice.Default : BaselineTrustChoice.Trusted; },
            () => CanMarkTrusted || Choice == BaselineTrustChoice.Trusted);
        SetDefaultCommand = new RelayCommand(() => Choice = BaselineTrustChoice.Default);
        SetUntrustedCommand = new RelayCommand(
            () => { if (CanMarkUntrusted) Choice = Choice == BaselineTrustChoice.Untrusted ? BaselineTrustChoice.Default : BaselineTrustChoice.Untrusted; },
            () => CanMarkUntrusted);
    }

    internal BaselineEntry Entry => _entry;
    internal BaselineTrustChoice LoadedChoice => _loadedChoice;
    internal void CommitLoadedChoice() => _loadedChoice = _choice;

    public string DisplayName => _entry.DisplayName;
    public string ProcessName => _entry.ProcessName;
    public string ImagePath => _entry.ImagePath;
    public string SourceBadge => _entry.SourceBadge;
    public string TreeSummary => _entry.TreeSummary;
    public string SignatureSummary => _entry.SignatureSummary;
    public bool Signed => _entry.Signed;
    public bool IsRunning => _entry.IsRunning;
    public bool IsInstalledApp => _entry.IsInstalledApp;
    public bool ProtectedSystem => _entry.ProtectedSystem;
    public bool CanMarkUntrusted => !_entry.ProtectedSystem;
    /// <summary>A program that runs scripts is never allowed as a whole (BaselineEntry.RunsScripts).</summary>
    public bool CanMarkTrusted => !_entry.RunsScripts;

    public string TrustedTooltip => _entry.RunsScripts
        ? $"{_entry.ProcessName} runs whatever script it is given, so allowing it would stop BruceEDR scoring every script on this PC. " +
          "Stop one rule for it from the Dashboard instead."
        : "Allowed: BruceEDR never scores this program. Named by its path where only administrators write; elsewhere by its path " +
          "and publisher, or by its SHA-256 if it is unsigned.";

    public string UntrustedTooltip => _entry.ProtectedSystem
        ? "Core signed Windows system process; cannot be marked untrusted."
        : "Mark untrusted: adds a watchlist containment rule (reported in monitor mode, contained in enforce mode).";

    public BaselineTrustChoice Choice
    {
        get => _choice;
        set
        {
            if (value == BaselineTrustChoice.Untrusted && _entry.ProtectedSystem) return;
            if (value == BaselineTrustChoice.Trusted && _entry.RunsScripts) return;
            if (!Set(ref _choice, value)) return;
            OnPropertyChanged(nameof(IsTrustedChoice));
            OnPropertyChanged(nameof(IsDefaultChoice));
            OnPropertyChanged(nameof(IsUntrustedChoice));
            _onChanged();
        }
    }

    public bool IsTrustedChoice => _choice == BaselineTrustChoice.Trusted;
    public bool IsDefaultChoice => _choice == BaselineTrustChoice.Default;
    public bool IsUntrustedChoice => _choice == BaselineTrustChoice.Untrusted;

    public bool Matches(string query, string filter)
    {
        bool passesFilter = filter switch
        {
            "RUNNING" => _entry.IsRunning,
            "APPS" => _entry.IsInstalledApp,
            "UNSIGNED" => !_entry.Signed,
            "MARKED" => _choice != BaselineTrustChoice.Default,
            _ => true
        };
        if (!passesFilter) return false;
        if (query.Length == 0) return true;

        return _entry.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase)
            || _entry.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase)
            || _entry.Publisher.Contains(query, StringComparison.OrdinalIgnoreCase)
            || _entry.ImagePath.Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    public ICommand SetTrustedCommand { get; }
    public ICommand SetDefaultCommand { get; }
    public ICommand SetUntrustedCommand { get; }
}

/// <summary>
/// The set-up stage shown before the engine exists. It only reads and writes
/// bruce.config.json; nothing here can touch a process. Going live is a separate,
/// explicit Start on <see cref="MainViewModel"/>.
/// </summary>
public sealed class SetupViewModel : ViewModelBase
{
    private readonly string _configPath;
    private readonly Dispatcher _dispatcher;
    private readonly ICollectionView _baselineView;
    private UiState? _ui;
    private bool _syncingPublishers;
    // The publishers the first-start scan put in the box, kept on screen across a replay, Stop and reopening set-up
    // until the user saves them or takes them out.
    private readonly PublisherProposal _proposal = new();
    private bool _loadingPublishers;

    public SetupViewModel(string configPath)
    {
        _configPath = configPath;
        _dispatcher = Dispatcher.CurrentDispatcher;

        ScanBaselineCommand = new RelayCommand(() => _ = ScanBaselineAsync(autoPrepopulatePublishers: false), () => !IsScanningBaseline && CanStart);
        TrustVerifiedPublishersCommand = new RelayCommand(TrustAllVerifiedPublishers, () => DiscoveredPublishers.Count > 0);
        TrustSignedAppsCommand = new RelayCommand(TrustSignedNonSystemApps, () => BaselineItems.Count > 0);
        ResetBaselineChoicesCommand = new RelayCommand(ResetBaselineChoices, () => TrustedItemCount > 0 || UntrustedItemCount > 0);
        SetUpAgainCommand = new RelayCommand(SetUpAgain, () => !IsScanningBaseline && LoadError.Length == 0);
        SetBaselineFilterCommand = new RelayCommandP(p => BaselineFilter = (p as string) ?? "ALL");

        _baselineView = CollectionViewSource.GetDefaultView(BaselineItems);
        _baselineView.Filter = o => o is BaselineItemRow row && row.Matches(_baselineSearch.Trim(), _baselineFilter);
    }

    public string ConfigPath => _configPath;

    public ObservableCollection<BaselinePublisherRow> DiscoveredPublishers { get; } = new();
    public ObservableCollection<BaselineItemRow> BaselineItems { get; } = new();

    public ICommand ScanBaselineCommand { get; }
    /// <summary>Puts the set-up choices back to a fresh install's, without uninstalling. Asks first; the config is backed up.</summary>
    public ICommand SetUpAgainCommand { get; }
    public ICommand TrustVerifiedPublishersCommand { get; }
    public ICommand TrustSignedAppsCommand { get; }
    public ICommand ResetBaselineChoicesCommand { get; }
    public ICommand SetBaselineFilterCommand { get; }

    /// <summary>
    /// Attaches persisted UI state and automatically runs the initial process-tree + installed-apps
    /// scan in the background. On very first launch, verified admin-installed signing authorities
    /// are pre-populated into <see cref="Publishers"/> automatically.
    /// </summary>
    public void AttachUiState(UiState ui)
    {
        _ui = ui;
        bool firstStart = !ui.BaselineInitialized;
        _ = ScanBaselineAsync(autoPrepopulatePublishers: firstStart);
    }

    /// <summary>
    /// Re-reads the config from disk. A file that exists but cannot be parsed blocks Start,
    /// the same way the console refuses to start on a truncated config.
    /// </summary>
    public void Load()
    {
        if (Scenarios.Count == 0) LoadScenarios();
        DetectionConfig detection;
        WatchlistEntryConfig[] watchlistEntries;
        try
        {
            var c = ConfigLoader.Load(_configPath);
            _readWithMistake = ConfigLoader.EditProblem(c, _configPath, BruceConfig.ScoutRulesSetting) is not null;
            _mistypedNames = c.MistypedNames;
            // What was chosen here and not saved yet stays on screen (SetupChoices.AfterRead).
            Enforce = SetupChoices.AfterRead(Enforce, _loadedEnforce, c.Response.IsEnforcing);
            _loadedEnforce = c.Response.IsEnforcing;
            _loadingPublishers = true;
            try { Publishers = _loadedPublishers = string.Join(Environment.NewLine, c.Allowlist.Publishers); }
            finally { _loadingPublishers = false; }
            // What the scan proposed and the user has not saved yet stays in the box, still unsaved.
            if (!_proposal.IsEmpty) Publishers = _proposal.ApplyTo(Publishers);
            RaisePublisherRow();
            WarnThreshold = SetupChoices.AfterRead(WarnThreshold, _loadedWarn, c.Detection.WarnThreshold);
            _loadedWarn = c.Detection.WarnThreshold;
            QuarantineThreshold = SetupChoices.AfterRead(QuarantineThreshold, _loadedQuarantine, c.Detection.QuarantineThreshold);
            _loadedQuarantine = c.Detection.QuarantineThreshold;
            string profile = MonitoringProfiles.Normalize(c.Detection.Profile);
            Profile = SetupChoices.AfterRead(Profile, _loadedProfile, profile);
            _loadedProfile = profile;
            detection = c.Detection;
            watchlistEntries = c.Watchlist.Entries ?? Array.Empty<WatchlistEntryConfig>();
            LoadError = "";
            ReadServiceState(c.Service.ServiceName, c.Response.IsEnforcing);
            ConfigNotes = string.Join(Environment.NewLine, c.Issues.Select(i => "- " + i.Message));
        }
        catch (Exception ex)
        {
            LoadError = "bruce.config.json could not be read: " + ex.Message;
            ConfigNotes = "";
            return;
        }

        // Refresh existing trust states if baseline items were already scanned.
        if (BaselineItems.Count > 0)
        {
            foreach (var item in BaselineItems)
            {
                var inferred = BaselineScanner.InferExistingChoice(item.Entry, watchlistEntries);
                var shown = item.Choice;
                bool unsaved = shown != item.LoadedChoice;
                item.Choice = inferred;
                item.CommitLoadedChoice();
                if (unsaved) item.Choice = shown;
            }
            UpdateBaselineSelectionCounts();
        }
        SyncPublisherChips();

        // A rules-folder problem is not a config problem: the engine starts without packs.
        try { DescribeRules(detection); }
        catch (Exception ex)
        {
            RulesMissing = true;
            RulesSummary = "The detection rules folder could not be read: " + ex.Message;
        }
    }

    /// <summary>
    /// Whether the BruceEDR Windows service is running. Read each time set-up is shown: an upgrade puts the service back, so
    /// "nothing is being monitored" was untrue of the PC while the service did the monitoring.
    /// </summary>
    private void ReadServiceState(string serviceName, bool enforce)
    {
        _serviceNameRead = serviceName;
        _serviceEnforceRead = enforce;
        bool running = false;
        try
        {
            using var sc = new System.ServiceProcess.ServiceController(string.IsNullOrWhiteSpace(serviceName) ? "BruceEDR" : serviceName);
            running = sc.Status == System.ServiceProcess.ServiceControllerStatus.Running;
        }
        catch (Exception) { /* no such service, or no permission to ask: treat as not running */ }
        string name = string.IsNullOrWhiteSpace(serviceName) ? "BruceEDR" : serviceName;
        ServiceNotice = BruceEDR.Activity.ServiceNotice.Describe(running, enforce, name);
        SetupHeadline = BruceEDR.Activity.ServiceNotice.Headline(running, name);
        ServiceNoticeTitle = $"The {name} service is already monitoring this PC";
        ServiceNoticeText = "Only one engine can run at a time, so Start here is refused while it runs. " +
                            "Replaying a recorded attack needs no engine and works now.";
        if (running || _otherEngine is not { } other) return;
        ServiceNotice = other.Detail;
        SetupHeadline = ServiceNoticeTitle = other.Headline;
        ServiceNoticeText = "Only one engine can run at a time, so Start here is refused while it does.";
    }

    // Another window of this app or the console agent, while it has this PC; null otherwise.
    private ServiceWatchState? _otherEngine;

    /// <summary>
    /// Called with every new answer about who monitors this PC: a second window said "Nothing is being monitored yet" while the first
    /// one monitored from the notification area.
    /// </summary>
    public void ShowOtherEngine(ServiceWatchState state)
    {
        var other = state.Kind == ServiceWatchKind.OtherEngine ? state : null;
        if (Equals(other, _otherEngine)) return;
        _otherEngine = other;
        RefreshServiceState();
    }

    private string _serviceNoticeTitle = "";
    public string ServiceNoticeTitle { get => _serviceNoticeTitle; private set => Set(ref _serviceNoticeTitle, value); }
    private string _serviceNoticeText = "";
    public string ServiceNoticeText { get => _serviceNoticeText; private set => Set(ref _serviceNoticeText, value); }

    private string _serviceNameRead = "";
    private bool _serviceEnforceRead;

    /// <summary>
    /// Asks again whether the service runs, with the name and mode the last load read. Called when the service starts or stops
    /// while the set-up screen is open, so its notice and headline follow the service instead of the moment the app opened.
    /// </summary>
    public void RefreshServiceState() => ReadServiceState(_serviceNameRead, _serviceEnforceRead);

    private string _serviceNotice = "";
    /// <summary>"" when the service is not running; else why Start is refused and what to do.</summary>
    public string ServiceNotice
    {
        get => _serviceNotice;
        private set { if (Set(ref _serviceNotice, value)) OnPropertyChanged(nameof(HasServiceNotice)); }
    }
    public bool HasServiceNotice => _serviceNotice.Length > 0;

    private string _setupHeadline = "Nothing is being monitored yet.";
    public string SetupHeadline { get => _setupHeadline; private set => Set(ref _setupHeadline, value); }

    public async Task ScanBaselineAsync(bool autoPrepopulatePublishers)
    {
        if (IsScanningBaseline) return;
        IsScanningBaseline = true;
        BaselineSummary = "Scanning running process tree, installed applications and digital signatures...";
        CommandManager.InvalidateRequerySuggested();

        try
        {
            var result = await Task.Run(() => BaselineScanner.Scan());
            WatchlistEntryConfig[] existingWatchlist = Array.Empty<WatchlistEntryConfig>();
            try { existingWatchlist = ConfigLoader.Load(_configPath).Watchlist.Entries ?? Array.Empty<WatchlistEntryConfig>(); }
            catch { }

            await _dispatcher.InvokeAsync(() => ApplyScanResult(result, existingWatchlist, autoPrepopulatePublishers));
        }
        catch (Exception ex)
        {
            AppLog.Error("baseline scan", ex);
            BaselineSummary = "Baseline scan could not complete: " + ex.Message;
        }
        finally
        {
            IsScanningBaseline = false;
            CommandManager.InvalidateRequerySuggested();
        }
    }

    internal void ApplyScanResult(BaselineScanResult result, IReadOnlyList<WatchlistEntryConfig> existingWatchlist, bool autoPrepopulatePublishers)
    {
        if (autoPrepopulatePublishers)
        {
            // Shown in the box and kept there until saved; the first start is over only once they are (or there were none).
            _proposal.Propose(result.Publishers.Where(p => p.VerifiedAdminInstall).Select(p => p.Name), Publishers);
            if (!_proposal.IsEmpty) Publishers = _proposal.ApplyTo(Publishers);
            else MarkBaselineInitialized();
            RaisePublisherRow();
        }

        var activePubs = new HashSet<string>(SplitLines(Publishers), StringComparer.OrdinalIgnoreCase);
        DiscoveredPublishers.Clear();
        foreach (var p in result.Publishers)
            DiscoveredPublishers.Add(new BaselinePublisherRow(p, activePubs.Contains(p.Name), TogglePublisherChip));

        BaselineItems.Clear();
        foreach (var entry in result.Entries)
        {
            var choice = BaselineScanner.InferExistingChoice(entry, existingWatchlist);
            BaselineItems.Add(new BaselineItemRow(entry, choice, OnBaselineItemChanged));
        }

        int unsignedCount = result.Entries.Count(e => !e.Signed && !e.SignatureUnverified);
        int unverifiedCount = result.Entries.Count(e => e.SignatureUnverified);
        BaselineSummary = $"{result.Entries.Count} unique programs ({result.RunningProcessCount} live processes, " +
                          $"{result.InstalledAppCount} installed apps, {unsignedCount} unsigned" +
                          (unverifiedCount > 0 ? $", {unverifiedCount} whose signature could not be verified" : "") + ") · " +
                          $"{result.Publishers.Count} signing authorit{(result.Publishers.Count == 1 ? "y" : "ies")}.";

        OnPropertyChanged(nameof(HasBaselineItems));
        OnPropertyChanged(nameof(HasDiscoveredPublishers));
        UpdateBaselineSelectionCounts();
        _baselineView.Refresh();
        CommandManager.InvalidateRequerySuggested();
    }

    private void MarkBaselineInitialized()
    {
        if (_ui is null || _ui.BaselineInitialized) return;
        _ui.BaselineInitialized = true;
        _ui.Save();
    }

    private void TrustAllVerifiedPublishers()
    {
        var list = SplitLines(Publishers).ToList();
        var seen = new HashSet<string>(list, StringComparer.OrdinalIgnoreCase);
        int added = 0;
        foreach (var chip in DiscoveredPublishers)
        {
            if (!chip.VerifiedAdminInstall) continue;
            if (seen.Add(chip.Name))
            {
                list.Add(chip.Name);
                added++;
            }
        }
        if (added > 0)
        {
            Publishers = string.Join(Environment.NewLine, list);
            Message = $"Added {added} verified signing authorit{(added == 1 ? "y" : "ies")} to Trusted publishers.";
        }
        else
        {
            Message = "All verified admin-installed signing authorities are already listed.";
        }
    }

    private void TogglePublisherChip(BaselinePublisherRow chip)
    {
        var list = SplitLines(Publishers).ToList();
        int idx = list.FindIndex(x => string.Equals(x, chip.Name, StringComparison.OrdinalIgnoreCase));
        if (idx >= 0)
            list.RemoveAt(idx);
        else
            list.Add(chip.Name);

        Publishers = string.Join(Environment.NewLine, list);
    }

    private void SyncPublisherChips()
    {
        if (_syncingPublishers || DiscoveredPublishers.Count == 0) return;
        _syncingPublishers = true;
        try
        {
            var active = new HashSet<string>(SplitLines(_publishers), StringComparer.OrdinalIgnoreCase);
            foreach (var chip in DiscoveredPublishers)
                chip.IsTrusted = active.Contains(chip.Name);
        }
        finally { _syncingPublishers = false; }
    }

    private void TrustSignedNonSystemApps()
    {
        int count = 0;
        foreach (var row in BaselineItems)
        {
            if (row.ProtectedSystem || !row.Signed) continue;
            if (row.Entry.Publisher.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase)) continue;
            // Shells, script engines and interpreters are signed too, and allowing one would stop scoring every script on the PC.
            if (row.Entry.RunsScripts) continue;
            if (row.Choice != BaselineTrustChoice.Trusted)
            {
                row.Choice = BaselineTrustChoice.Trusted;
                count++;
            }
        }
        Message = count > 0
            ? $"Marked {count} signed third-party app{(count == 1 ? "" : "s")} Allowed (never scored). Programs that run scripts are left out."
            : "All discovered signed third-party apps are already marked Allowed. Programs that run scripts are left out.";
    }

    private void ResetBaselineChoices()
    {
        foreach (var row in BaselineItems)
            row.Choice = BaselineTrustChoice.Default;
        Message = "Cleared per-program Trusted/Untrusted overrides (the trusted-publisher list is unchanged).";
    }

    private void OnBaselineItemChanged()
    {
        UpdateBaselineSelectionCounts();
        if (_baselineFilter == "MARKED") _baselineView.Refresh();
        CommandManager.InvalidateRequerySuggested();
    }

    private void UpdateBaselineSelectionCounts()
    {
        TrustedItemCount = BaselineItems.Count(r => r.Choice == BaselineTrustChoice.Trusted);
        UntrustedItemCount = BaselineItems.Count(r => r.Choice == BaselineTrustChoice.Untrusted);
        OnPropertyChanged(nameof(BaselineSelectionSummary));
    }

    private bool _loadedEnforce;
    private string _loadedPublishers = "";
    private int _loadedWarn, _loadedQuarantine;
    private string _loadedProfile = MonitoringProfiles.Aggressive;

    /// <summary>What the file says now, as opposed to what is ticked on screen.</summary>
    public bool EnforceOnDisk => _loadedEnforce;

    /// <summary>What is on screen counts as read, so the next <see cref="Load"/> shows the file: after a save or a reset.</summary>
    private void CommitShown()
    {
        _loadedEnforce = Enforce;
        _loadedWarn = WarnThreshold;
        _loadedQuarantine = QuarantineThreshold;
        _loadedProfile = Profile;
        foreach (var item in BaselineItems) item.CommitLoadedChoice();
    }

    private bool HasBaselineChanges => BaselineItems.Any(r => r.Choice != r.LoadedChoice);

    private bool IsDirty
        => Enforce != _loadedEnforce
        || WarnThreshold != _loadedWarn
        || QuarantineThreshold != _loadedQuarantine
        || Profile != _loadedProfile
        || !_proposal.ToSave(Publishers).SequenceEqual(SplitLines(_loadedPublishers))
        || HasBaselineChanges;

    /// <summary>The config would silently clamp these, so say what is wrong before saving.</summary>
    public string? ValidateThresholds()
    {
        if (WarnThreshold < 1 || WarnThreshold > 99) return "Warn at score must be between 1 and 99.";
        if (QuarantineThreshold <= WarnThreshold) return "Contain at score must be higher than warn at score.";
        if (QuarantineThreshold > 100) return "Contain at score cannot be above 100.";
        return null;
    }

    // The two scores and the publishers are written together, so one that only replaced a mistake would go over its correction.
    private bool _readWithMistake;
    private IReadOnlyList<string> _mistypedNames = Array.Empty<string>();

    /// <summary>
    /// Writes the set-up choices back (read-modify-write, like Settings). Unchanged choices
    /// are not written: a read-only file would
    /// otherwise block Start for nothing. False on failure.
    /// </summary>
    public bool Save()
    {
        if (LoadError.Length > 0) return false;
        var problem = ValidateThresholds();
        if (problem is not null)
        {
            Message = "Not saved. " + problem;
            return false;
        }
        if (!IsDirty) return true;
        try
        {
            // A mistake in a Scout rule stays as typed, and Start runs without that rule: it must not keep the PC from being monitored.
            var onDisk = ConfigLoader.LoadToEdit(_configPath, BruceConfig.ScoutRulesSetting);
            if (_readWithMistake || SetupChoices.NameCorrected(_mistypedNames, onDisk.MistypedNames))
            {
                Load();
                Message = "Not saved. " + SetupChoices.CorrectedHere;
                return false;
            }
            // Only what was chosen here: the file may have been corrected or changed since this page read it, and a page that still
            // shows "monitor" must not turn an enforcing PC off by saving something else.
            if (Enforce != _loadedEnforce) onDisk.Response.Mode = Enforce ? ResponseModes.Enforce : ResponseModes.Monitor;
            // The scan's proposals only once they were seen (the review page, or the tick on the set-up page): until then they are
            // left out and stay proposed.
            if (!_proposal.ToSave(Publishers).SequenceEqual(SplitLines(_loadedPublishers))) onDisk.Allowlist.Publishers = _proposal.ToSave(Publishers);
            if (WarnThreshold != _loadedWarn || QuarantineThreshold != _loadedQuarantine)
            {
                onDisk.Detection.WarnThreshold = WarnThreshold;
                onDisk.Detection.QuarantineThreshold = QuarantineThreshold;
            }
            if (Profile != _loadedProfile) onDisk.Detection.Profile = Profile;

            if (HasBaselineChanges && BaselineItems.Count > 0)
            {
                // Only the programs marked here just now: every other rule in the list is written back as the operator wrote it.
                var changed = BaselineItems.Where(r => r.Choice != r.LoadedChoice).Select(r => (r.Entry, r.Choice)).ToList();
                onDisk.Watchlist.Entries = BaselineScanner.MergeWatchlistEntries(onDisk.Watchlist.Entries, changed);

                // A new mark needs the list to be on. Taking one back must not switch on a list the operator turned off.
                if (changed.Any(c => c.Choice != BaselineTrustChoice.Default))
                    onDisk.Watchlist.Enabled = true;
            }

            ConfigLoader.Save(onDisk, _configPath);
            // The scan's publishers are in the config now, as the user saw them: the first start is over.
            if (_proposal.Saved(onDisk.Allowlist.Publishers)) MarkBaselineInitialized();
            CommitShown();
            Load();   // show any clamping the save applied
            if (onDisk.SaveNote.Length > 0) Message = "Saved." + onDisk.SaveNote;
            Saved?.Invoke();
            return LoadError.Length == 0;
        }
        catch (Exception ex)
        {
            // A broken file used to surface as the loader's whole refusal text; say what is
            // wrong with it and the two ways out.
            Message = ex.InnerException is System.Text.Json.JsonException json
                ? $"bruce.config.json is not valid JSON ({json.Message}). Fix it with Open config file, or delete it " +
                  "to start from defaults. Nothing was saved."
                : "Could not save the settings: " + ex.Message;
            return false;
        }
    }

    /// <summary>
    /// Asks, then resets the choices this screen makes to a fresh install's (see <see cref="SetupReset"/>), backs the
    /// config up, and scans again as on a first start. Yes keeps the programs already marked trusted or untrusted; No clears those marks too.
    /// </summary>
    private void SetUpAgain()
    {
        var answer = MessageBox.Show(
            "Set up BruceEDR again?\n\n" +
            "The response mode, monitoring profile, scores and trusted publishers go back to how a new install starts, " +
            "and the scan of what is installed runs again. Your telemetry, Assistant, API and watchlist rules are not touched. " +
            "A dated copy of the current config is saved beside it first.\n\n" +
            "Yes: keep the programs you marked trusted or untrusted.\n" +
            "No: clear those marks too.\n" +
            "Cancel: change nothing.",
            "Set up again", MessageBoxButton.YesNoCancel, MessageBoxImage.Question, MessageBoxResult.Cancel);
        if (answer == MessageBoxResult.Cancel) return;

        try
        {
            var result = SetupReset.Run(_configPath, clearTrustMarks: answer == MessageBoxResult.No);
            if (_ui is not null) { _ui.BaselineInitialized = false; _ui.Save(); }
            BaselineItems.Clear();
            CommitShown();   // the reset threw the choices away: show the file's
            Load();
            Saved?.Invoke();
            _ = ScanBaselineAsync(autoPrepopulatePublishers: true);
            Message = (result.TrustEntriesRemoved > 0
                ? $"Set up again, and {result.TrustEntriesRemoved} trust mark{(result.TrustEntriesRemoved == 1 ? "" : "s")} cleared. The old config is saved as {Path.GetFileName(result.BackupPath)}."
                : $"Set up again. The old config is saved as {Path.GetFileName(result.BackupPath)}.") + result.SaveNote;
        }
        catch (Exception ex)
        {
            AppLog.Error("set up again", ex);
            Message = "Not reset: " + ex.Message;
        }
    }

    private void DescribeRules(DetectionConfig d)
    {
        Rules = null;
        if (!d.EnableRuleEngine)
        {
            RulesSummary = "Rule packs are turned off in the config; only built-in detections will run.";
            RulesMissing = true;
            return;
        }
        string dir = Path.IsPathRooted(d.RulesPath) ? d.RulesPath : Path.Combine(AppContext.BaseDirectory, d.RulesPath);
        int packs = Directory.Exists(dir) ? Directory.GetFiles(dir, "*.json", SearchOption.AllDirectories).Length : 0;
        RulesMissing = packs == 0;
        string? loadError = null;
        if (packs > 0)
        {
            try { Rules = RuleEngine.LoadDirectory(dir); }
            catch (Exception ex) { Rules = null; loadError = ex.Message; }
        }
        int rules = Rules?.Rules.Count ?? 0;
        int rejected = Rules?.RejectedRules ?? 0;
        string refused = rejected > 0 ? $" {rejected} rule{(rejected == 1 ? " was" : "s were")} refused and will not run; the event feed says why." : "";
        // A refused rule is a detection that is not running: show the line as a caution, not as good news.
        if (rejected > 0) RulesMissing = true;
        RulesSummary = packs == 0
            ? $"No detection rule packs were found in {dir}. Only built-in detections will run."
            : loadError is not null
                ? $"{packs} detection rule pack{(packs == 1 ? "" : "s")} found, but they could not be loaded: {loadError}"
                : rules > 0
                    ? $"{rules} detection rules in {packs} pack{(packs == 1 ? "" : "s")}." + refused
                    : $"{packs} detection rule pack{(packs == 1 ? "" : "s")} found, but no rule in them could be loaded." +
                      (rejected > 0 ? refused : " Run BruceEDR.exe --selftest to see why.");

        // The Sigma rules run beside the packs, read the way the agent reads them (a file a standard user can change is not loaded).
        bool sigmaOff = string.IsNullOrWhiteSpace(d.SigmaRulesPath);
        string sigmaDir = sigmaOff ? "" : Path.IsPathRooted(d.SigmaRulesPath) ? d.SigmaRulesPath : Path.Combine(AppContext.BaseDirectory, d.SigmaRulesPath);
        BruceEDR.Detection.Sigma.SigmaLoadResult? sigma = null;
        if (!sigmaOff && Directory.Exists(sigmaDir))
        {
            try { sigma = BruceEDR.Detection.Sigma.SigmaLoader.LoadDirectory(sigmaDir, BruceEDR.Driver.KernelPolicy.WriteRisk); }
            catch (Exception ex) { AppLog.Error("read sigma rules", ex); }
        }
        var (sigmaText, sigmaCaution) = RuleSummary.Sigma(sigma, sigmaDir, sigmaOff);
        RulesSummary += sigmaText;
        if (sigmaCaution) RulesMissing = true;
        if (sigma is { LoadedCount: > 0 }) Rules = BruceEDR.Detection.Sigma.SigmaLoader.Merge(Rules ?? RuleSet.Empty, sigma);
    }

    /// <summary>Rules as the engine would load them, for the coverage view before going live.</summary>
    public RuleSet? Rules { get; private set; }

    public IReadOnlyList<ScenarioInfo> Scenarios { get; private set; } = Array.Empty<ScenarioInfo>();

    private ScenarioInfo? _selectedScenario;
    public ScenarioInfo? SelectedScenario { get => _selectedScenario; set => Set(ref _selectedScenario, value); }
    public bool HasScenarios => Scenarios.Count > 0;

    /// <summary>Under the list: which scores a replay is judged by (the lessons' for a scenario file, this PC's for a Windows event recording you add).</summary>
    public string ReplayScoringNote => ReplayScoringWords.SetupNote;

    private static bool IsEducationIncident(string path)
        => string.Equals(Path.GetFileName(Path.GetDirectoryName(path)), "education", StringComparison.OrdinalIgnoreCase);

    private void LoadScenarios()
    {
        var found = new List<ScenarioInfo>();
        try
        {
            string dir = Path.Combine(AppContext.BaseDirectory, "Replay", "scenarios");
            if (Directory.Exists(dir))
                // .jsonl scenarios, and Windows event recordings (.evtx, Sysmon .xml, .json or .zip exports) put beside them.
                foreach (var file in ReplayLoader.FindShipped(dir))
                {
                    try
                    {
                        var t = ReplayLoader.LoadScenario(file);
                        if (t.Events.Count > 0) found.Add(new ScenarioInfo(file, t.Name, t.Description, t.Events.Count, t.Duration) { IsControl = IsEducationIncident(file) && ExerciseCatalog.Load(file, out _)?.Info.FalsePositive == true });
                    }
                    catch { }
                }
        }
        catch { }
        // The shipped scenarios first, then the education incidents in their own folder; benign ones last within each group.
        Scenarios = found.OrderBy(s => IsEducationIncident(s.Path)).ThenBy(s => s.IsBenign).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToArray();
        SelectedScenario = Scenarios.FirstOrDefault(s => s.Name == _selectedScenario?.Name) ?? Scenarios.FirstOrDefault();
        OnPropertyChanged(nameof(Scenarios));
        OnPropertyChanged(nameof(HasScenarios));
    }

    /// <summary>
    /// The one place enforce mode is confirmed, from set-up and from Settings alike.
    /// Defaults to No so Enter cannot arm it by accident.
    /// </summary>
    internal static bool ConfirmEnforceMode(string title)
        => ConfirmEnforceMode(title, Array.Empty<string>()) == EnforceChoice.Confirmed;

    /// <summary>
    /// The same confirmation while monitoring, when processes are listed as "Would contain": it names them and asks what switching
    /// should do to them (EnforcePrompt). Cancel, the default, saves nothing.
    /// </summary>
    internal static EnforceChoice ConfirmEnforceMode(string title, IReadOnlyList<string> wouldContain)
    {
        bool listed = wouldContain.Count > 0;
        var answer = listed
            ? MessageBox.Show(EnforcePrompt.WithRunning(wouldContain), title, MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel)
            : MessageBox.Show(EnforcePrompt.Plain(), title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        return EnforcePrompt.Map(listed, answer switch
        {
            MessageBoxResult.Yes => PromptAnswer.Yes,
            MessageBoxResult.No => PromptAnswer.No,
            _ => PromptAnswer.Cancel,
        });
    }

    /// <summary>The confirmation while the BruceEDR service is the engine (EnforcePrompt.ByService). No, the default, saves nothing.</summary>
    internal static EnforceChoice ConfirmEnforceByService(string title, IReadOnlyList<string> wouldContain)
        => EnforcePrompt.MapByService(
            MessageBox.Show(EnforcePrompt.ByService(wouldContain), title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
                == MessageBoxResult.Yes ? PromptAnswer.Yes : PromptAnswer.No);

    /// <summary>Raised after this screen wrote the config file, so the pages that hold their own copy read it again.</summary>
    public event Action? Saved;

    private static string[] SplitLines(string s)
        => s.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    // -------- bound fields --------
    private bool _enforce;
    public bool Enforce
    {
        get => _enforce;
        set { if (Set(ref _enforce, value)) OnPropertyChanged(nameof(Monitor)); }
    }
    /// <summary>Bound to the "Monitor only" card. Unchecking it (by picking Enforce) is a no-op here.</summary>
    public bool Monitor
    {
        get => !_enforce;
        set { if (value) Enforce = false; }
    }

    private string _publishers = "";
    public string Publishers
    {
        get => _publishers;
        set
        {
            if (!Set(ref _publishers, value)) return;
            // A proposed publisher the user took out of the box (or unticked) is not put back.
            if (!_loadingPublishers) _proposal.UserEdited(value);
            SyncPublisherChips();
            RaisePublisherRow();
        }
    }

    /// <summary>
    /// The "Trusted publishers" row of the set-up page: who is trusted now and, until they were seen, the publishers the first-start
    /// scan found, by name (PublisherProposal.Describe).
    /// </summary>
    public string PublisherSummary => _proposal.Describe(Publishers);

    /// <summary>The scan proposed publishers that are not saved yet: the row shows the tick that trusts them.</summary>
    public bool HasProposedPublishers => !_proposal.IsEmpty;

    public string TrustProposedLabel => _proposal.Pending.Count == 1
        ? "Trust this publisher found on this PC"
        : $"Trust these {_proposal.Pending.Count} publishers found on this PC";

    /// <summary>The tick on the row: the proposed publishers are saved with Start only when it is ticked or the review page was opened.</summary>
    public bool TrustProposedPublishers
    {
        get => _proposal.Accepted;
        set
        {
            if (_proposal.Accepted == value) return;
            _proposal.Accept(value);
            RaisePublisherRow();
        }
    }

    /// <summary>The review page was opened: the proposed publishers were seen, and Start saves them.</summary>
    public void MarkPublishersSeen()
    {
        if (_proposal.IsEmpty || _proposal.Accepted) return;
        _proposal.Accept();
        RaisePublisherRow();
    }

    private void RaisePublisherRow()
    {
        OnPropertyChanged(nameof(PublisherSummary));
        OnPropertyChanged(nameof(HasProposedPublishers));
        OnPropertyChanged(nameof(TrustProposedLabel));
        OnPropertyChanged(nameof(TrustProposedPublishers));
    }

    private string _profile = MonitoringProfiles.Aggressive;
    /// <summary>The monitoring profile id: <c>aggressive</c> or <c>neutral</c>. Picking one fills the two scores from its preset.</summary>
    public string Profile
    {
        get => _profile;
        private set
        {
            if (!Set(ref _profile, MonitoringProfiles.Normalize(value))) return;
            OnPropertyChanged(nameof(IsAggressive));
            OnPropertyChanged(nameof(IsNeutral));
        }
    }
    public IReadOnlyList<MonitoringProfiles.Preset> Profiles => MonitoringProfiles.All;
    /// <summary>Bound to the Aggressive card.</summary>
    public bool IsAggressive { get => Profile == MonitoringProfiles.Aggressive; set { if (value) SelectProfile(MonitoringProfiles.Aggressive); } }
    /// <summary>Bound to the Neutral card.</summary>
    public bool IsNeutral { get => Profile == MonitoringProfiles.Neutral; set { if (value) SelectProfile(MonitoringProfiles.Neutral); } }

    /// <summary>Chooses a profile and fills the scores from it. The scores stay editable afterwards.</summary>
    public void SelectProfile(string id)
    {
        var preset = MonitoringProfiles.Get(id);
        if (Profile == preset.Id) return;
        Profile = preset.Id;
        WarnThreshold = preset.WarnAt;
        QuarantineThreshold = preset.ContainAt;
    }

    private int _warn; public int WarnThreshold { get => _warn; set => Set(ref _warn, value); }
    private int _quar; public int QuarantineThreshold { get => _quar; set => Set(ref _quar, value); }

    private bool _isScanningBaseline;
    public bool IsScanningBaseline { get => _isScanningBaseline; private set => Set(ref _isScanningBaseline, value); }

    public bool HasBaselineItems => BaselineItems.Count > 0;
    public bool HasDiscoveredPublishers => DiscoveredPublishers.Count > 0;

    private string _baselineSummary = "Scan your running process tree and installed programs to pre-trust apps or flag untrusted ones.";
    public string BaselineSummary { get => _baselineSummary; private set => Set(ref _baselineSummary, value); }

    private int _trustedItemCount;
    public int TrustedItemCount { get => _trustedItemCount; private set => Set(ref _trustedItemCount, value); }

    private int _untrustedItemCount;
    public int UntrustedItemCount { get => _untrustedItemCount; private set => Set(ref _untrustedItemCount, value); }

    public string BaselineSelectionSummary => (_trustedItemCount, _untrustedItemCount) switch
    {
        (0, 0) => "Mark specific processes or installed programs Allowed (never scored) or Untrusted (contained on sight).",
        (> 0, 0) => $"{_trustedItemCount} marked Allowed (saved to the watchlist as never scored when monitoring starts).",
        (0, > 0) => $"{_untrustedItemCount} marked Untrusted (saved to the watchlist as contain on sight when monitoring starts).",
        _ => $"{_trustedItemCount} marked Allowed (never scored) · {_untrustedItemCount} marked Untrusted (contain on sight), saved to the watchlist on start."
    };

    private string _baselineSearch = "";
    public string BaselineSearch
    {
        get => _baselineSearch;
        set
        {
            if (Set(ref _baselineSearch, value))
                _baselineView.Refresh();
        }
    }

    private string _baselineFilter = "ALL";
    public string BaselineFilter
    {
        get => _baselineFilter;
        set
        {
            string norm = (value ?? "ALL").ToUpperInvariant();
            if (!Set(ref _baselineFilter, norm)) return;
            OnPropertyChanged(nameof(FilterAll));
            OnPropertyChanged(nameof(FilterRunning));
            OnPropertyChanged(nameof(FilterApps));
            OnPropertyChanged(nameof(FilterUnsigned));
            OnPropertyChanged(nameof(FilterMarked));
            _baselineView.Refresh();
        }
    }

    public bool FilterAll => _baselineFilter == "ALL";
    public bool FilterRunning => _baselineFilter == "RUNNING";
    public bool FilterApps => _baselineFilter == "APPS";
    public bool FilterUnsigned => _baselineFilter == "UNSIGNED";
    public bool FilterMarked => _baselineFilter == "MARKED";

    private string _rulesSummary = ""; public string RulesSummary { get => _rulesSummary; set => Set(ref _rulesSummary, value); }
    private bool _rulesMissing; public bool RulesMissing { get => _rulesMissing; set => Set(ref _rulesMissing, value); }

    private string _loadError = "";
    public string LoadError
    {
        get => _loadError;
        set
        {
            if (!Set(ref _loadError, value)) return;
            OnPropertyChanged(nameof(HasLoadError));
            OnPropertyChanged(nameof(CanStart));
            CommandManager.InvalidateRequerySuggested();
        }
    }
    public bool HasLoadError => _loadError.Length > 0;

    private string _configNotes = "";
    /// <summary>
    /// What the loader changed or ignored in a config it could read: a mistyped setting, a value that was
    /// out of range, a null section. One line each. Empty for a clean file. It does not block Start.
    /// </summary>
    public string ConfigNotes
    {
        get => _configNotes;
        set { if (Set(ref _configNotes, value)) OnPropertyChanged(nameof(HasConfigNotes)); }
    }
    public bool HasConfigNotes => _configNotes.Length > 0;
    public bool CanStart => _loadError.Length == 0;

    private string _message = "";
    public string Message
    {
        get => _message;
        set
        {
            if (!Set(ref _message, value)) return;
            OnPropertyChanged(nameof(HasMessage));
            OnPropertyChanged(nameof(MessageIsError));
        }
    }
    public bool HasMessage => _message.Length > 0;
    public bool MessageIsError => _message.StartsWith("Not saved", StringComparison.Ordinal)
                               || _message.StartsWith("No monitor", StringComparison.Ordinal)
                               || _message.Contains("could not", StringComparison.OrdinalIgnoreCase);
}
