using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Input;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Gui.Services;
using BruceEDR.Response;

namespace BruceEDR.Gui.ViewModels;

public sealed class SettingsViewModel : ViewModelBase
{
    private readonly string _configPath;
    private BruceConfig _config = new();
    // What this page read: see SetupChoices.Stale.
    private bool _readWithMistake, _loadedEnforce;
    private IReadOnlyList<string> _mistypedNames = Array.Empty<string>();
    private UiState? _ui;

    public SettingsViewModel(string configPath)
    {
        _configPath = configPath;
        SaveCommand = new RelayCommand(Save, () => !HasConfigProblem);
        ReloadCommand = new RelayCommand(ReloadFromDisk);
        OpenLogCommand = new RelayCommand(() => OpenFile(AppLog.LogPath));
        OpenConfigCommand = new RelayCommand(() => OpenFile(_configPath));
        RemoveFirewallRulesCommand = new RelayCommand(RemoveFirewallRules, () => !_cleaning);
        SaveAssistantKeyCommand = new RelayCommandP(SaveAssistantKey);
        RemoveAssistantKeyCommand = new RelayCommand(RemoveAssistantKey, () => Assistant?.HasKey == true);
        TestAssistantCommand = new RelayCommand(TestAssistant, () => !_testing && Assistant?.HasKey == true);
        ToggleAssistantCommand = new RelayCommand(() => AssistantOpen = !AssistantOpen);
        SetWebhookSecretCommand = new RelayCommandP(SetWebhookSecret);
    }

    /// <summary>
    /// The PasswordBox is passed in so the webhook's secret never sits in a bindable string property. It goes straight to the
    /// protected file (<see cref="BruceEDR.Telemetry.WebhookSecret.Write"/>); the config only ever names that file.
    /// </summary>
    private void SetWebhookSecret(object? p)
    {
        if (p is not System.Windows.Controls.PasswordBox box) return;
        string secret = box.Password;
        box.Clear();
        if (Outputs.SetSecret(secret)) AppLog.Info("webhook secret: written to the protected file");
    }

    private bool _cleaning;

    // The busy line is a reading of who held the engine lock when Clean up was pressed. It is read again while it is on screen
    // (issue 89), so it goes when that engine stops instead of staying red until the button is pressed again.
    private string _busyShown = "";

    /// <summary>Called every few seconds by the window. Does nothing unless the busy line is on screen.</summary>
    public void RefreshCleanupBusy()
    {
        if (_busyShown.Length == 0) return;
        if (_cleaning || FirewallMessage != _busyShown) { _busyShown = ""; return; }   // a clean-up or its result replaced it
        var holder = EngineGuard.CurrentHolder();
        string? now = CleanupWording.BusyNow(_busyShown, holder is not null || EngineGuard.IsHeld(), holder);
        if (now is null) return;
        _busyShown = now;
        FirewallFailed = now.Length > 0;
        FirewallMessage = now;
    }

    /// <summary>
    /// Outbound blocks stay in Windows Firewall, and suspended processes stay suspended, after BruceEDR stops; this is
    /// the one-click way back, the same two steps as BruceEDR.exe --cleanup. Runs off the UI thread (COM + netsh).
    /// </summary>
    private async void RemoveFirewallRules()
    {
        // Avoid prompting for an operation we already know cannot start. The worker acquires the lock
        // after confirmation in case monitoring started while the dialog was open.
        if (EngineGuard.IsHeld())
        {
            FirewallFailed = true;
            FirewallMessage = _busyShown = CleanupWording.Busy(EngineGuard.CurrentHolder());
            return;
        }
        _cleaning = true;
        CommandManager.InvalidateRequerySuggested();
        try
        {
            var preview = await Task.Run(SuspendLedger.Preview);
            var answer = MessageBox.Show(CleanupWording.Confirmation(preview), CleanupWording.ActionName,
                MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
            if (answer != MessageBoxResult.Yes) return;
            FirewallFailed = false;
            FirewallMessage = "Cleaning up firewall rules and recorded suspensions...";
            var (firewall, resumed) = await Task.Run(SuspendLedger.Cleanup);
            AppLog.Info("cleanup: firewall: " + firewall.Message + "; suspended processes: " + resumed.Message);
            FirewallFailed = !firewall.Ok || !resumed.Ok;
            FirewallMessage = CleanupWording.Result(firewall, resumed);
        }
        catch (Exception ex)
        {
            FirewallFailed = true;
            FirewallMessage = "Cleanup incomplete. " + ex.Message;
            AppLog.Error("cleanup", ex);
        }
        finally
        {
            _cleaning = false;
            CommandManager.InvalidateRequerySuggested();
        }
    }

    /// <summary>Incident triage assistant settings, shared with the triage view.</summary>
    public AssistantSettings? Assistant { get; private set; }

    public void AttachAssistant(AssistantSettings assistant)
    {
        Assistant = assistant;
        assistant.PropertyChanged += (_, _) => OnPropertyChanged(nameof(AssistantStatus));
        OnPropertyChanged(nameof(Assistant));
        OnPropertyChanged(nameof(AssistantStatus));
    }

    private bool _assistantOpen;
    /// <summary>The section is folded away until asked for.</summary>
    public bool AssistantOpen { get => _assistantOpen; set => Set(ref _assistantOpen, value); }

    public string AssistantStatus => Assistant is null ? ""
        : Assistant.HasKey ? $"A {Assistant.ProviderName} key is saved, encrypted for this Windows account."
        : $"No {Assistant.ProviderName} key saved.";

    private string _assistantMessage = "";
    public string AssistantMessage { get => _assistantMessage; set => Set(ref _assistantMessage, value); }

    private bool _assistantMessageIsError;
    public bool AssistantMessageIsError { get => _assistantMessageIsError; set => Set(ref _assistantMessageIsError, value); }

    /// <summary>The PasswordBox is passed in so the key never sits in a bindable string property.</summary>
    private void SaveAssistantKey(object? p)
    {
        if (Assistant is null || p is not System.Windows.Controls.PasswordBox box) return;
        string key = box.Password.Trim();
        box.Clear();
        if (key.Length < 8 || key.Any(char.IsWhiteSpace))
        {
            AssistantMessageIsError = true;
            AssistantMessage = "That does not look like an API key.";
            return;
        }
        try
        {
            Assistant.Keys.Save(Assistant.Provider, key);
            Assistant.RaiseKey();
            OnPropertyChanged(nameof(AssistantStatus));
            AssistantMessageIsError = false;
            AssistantMessage = "Key saved.";
        }
        catch (Exception ex)
        {
            AppLog.Error("save key", ex);
            AssistantMessageIsError = true;
            AssistantMessage = "The key could not be saved: " + ex.Message;
        }
    }

    private void RemoveAssistantKey()
    {
        if (Assistant is null) return;
        try
        {
            Assistant.Keys.Delete(Assistant.Provider);
            Assistant.RaiseKey();
            OnPropertyChanged(nameof(AssistantStatus));
            if (Assistant.HasKey)
            {
                AssistantMessageIsError = true;
                AssistantMessage = "The key could not be removed.";
                return;
            }
            AssistantMessageIsError = false;
            AssistantMessage = "Key removed.";
        }
        catch (Exception ex)
        {
            AppLog.Error("remove key", ex);
            AssistantMessageIsError = true;
            AssistantMessage = "The key could not be removed: " + ex.Message;
        }
    }

    private bool _testing;

    /// <summary>One tiny request to prove the key, model and network path work.</summary>
    private async void TestAssistant()
    {
        if (Assistant is null || _testing) return;
        string? key = Assistant.Keys.Load(Assistant.Provider);
        if (string.IsNullOrEmpty(key)) { AssistantMessageIsError = true; AssistantMessage = "Save a key first."; return; }
        _testing = true;
        CommandManager.InvalidateRequerySuggested();
        AssistantMessageIsError = false;
        AssistantMessage = $"Asking {Assistant.Vendor}...";
        var probe = new BruceEDR.Assistant.IncidentCase
        {
            Key = "settings-test",
            ProcessName = "notepad.exe",
            State = "Flagged",
            Steps = new[] { new BruceEDR.Assistant.IncidentStep { Number = 1, Title = "Connection test, not a real event", Stage = "Other" } },
        };
        var request = new BruceEDR.Assistant.TriageRequest(Assistant.Provider, Assistant.Model, key, BruceEDR.Assistant.Personas.Get("soc"), probe, true);
        key = null;
        try
        {
            var r = await Task.Run(() => new BruceEDR.Assistant.TriageNarrator().GenerateAsync(request, _ => { }, CancellationToken.None));
            AssistantMessageIsError = r.Error.Length > 0;
            AssistantMessage = r.Error.Length > 0 ? r.Error : r.Refused ? "The model declined the test." : $"{Assistant.Vendor} answered. The assistant is ready.";
        }
        catch (Exception ex)
        {
            AssistantMessageIsError = true;
            AssistantMessage = "The test failed: " + ex.Message;
        }
        finally
        {
            _testing = false;
            CommandManager.InvalidateRequerySuggested();
        }
    }

    /// <summary>Wire the persisted interface preferences (owned by the window).</summary>
    public void AttachUiState(UiState ui)
    {
        _ui = ui;
        _minimizeToTray = ui.MinimizeToTray;
        OnPropertyChanged(nameof(MinimizeToTray));
    }

    private ReviewStore? _review;

    /// <summary>Wires the switch for detection notifications to the file only administrators can write.</summary>
    public void AttachReview(ReviewStore review)
    {
        _review = review;
        _showDetectionNotifications = review.ShowDetectionNotifications;
        OnPropertyChanged(nameof(ShowDetectionNotifications));
    }

    private bool _showDetectionNotifications = true;
    /// <summary>Tray balloons for new detections (MainWindow's AlertThrottle reads it). Saved at once, like the tray switch.</summary>
    public bool ShowDetectionNotifications
    {
        get => _showDetectionNotifications;
        set
        {
            if (!Set(ref _showDetectionNotifications, value)) return;
            if (_review?.SaveShowDetectionNotifications(value) is not { } problem) return;
            AppLog.Info("the notification switch was not saved: " + problem);
            SaveFailed = true;
            SaveMessage = "The notification switch holds until the app closes. It could not be saved: " + problem;
        }
    }

    /// <summary>Interface preference, saved immediately — no Save button round-trip.</summary>
    private bool _minimizeToTray = true;
    public bool MinimizeToTray
    {
        get => _minimizeToTray;
        set
        {
            if (!Set(ref _minimizeToTray, value)) return;
            if (_ui is null) return;
            _ui.MinimizeToTray = value;
            _ui.Save();
        }
    }

    private void OpenFile(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                SaveFailed = true;
                SaveMessage = $"File does not exist yet: {Path.GetFileName(path)}";
                return;
            }
            var shown = DesktopOpener.ShowFile(path);
            if (shown.Opened) return;
            SaveFailed = true;
            SaveMessage = shown.Message;
        }
        catch (Exception ex)
        {
            AppLog.Error("open file", ex);
            SaveFailed = true;
            SaveMessage = "Could not open Explorer: " + ex.Message;
        }
    }

    private void ReloadFromDisk()
    {
        try
        {
            LoadFrom(ConfigLoader.Load(_configPath));
            // The file reads now, so the banner and the Save that it turned off no longer apply.
            ConfigProblem = "";
            SaveFailed = false;
            SaveMessage = "Reloaded from disk.";
        }
        catch (Exception ex)
        {
            AppLog.Error("settings reload", ex);
            SaveFailed = true;
            SaveMessage = "Reload failed: " + ex.Message;
        }
    }

    public ICommand SaveCommand { get; }

    private string _configProblem = "";
    /// <summary>Why bruce.config.json could not be read ("" when it can). Every field below is then a default, not what the file says, and Save is off.</summary>
    public string ConfigProblem
    {
        get => _configProblem;
        set
        {
            if (!Set(ref _configProblem, value ?? "")) return;
            OnPropertyChanged(nameof(HasConfigProblem));
            System.Windows.Input.CommandManager.InvalidateRequerySuggested();
        }
    }
    public bool HasConfigProblem => _configProblem.Length > 0;
    public ICommand ReloadCommand { get; }
    public ICommand OpenLogCommand { get; }
    public ICommand OpenConfigCommand { get; }
    public ICommand RemoveFirewallRulesCommand { get; }
    public ICommand SaveAssistantKeyCommand { get; }
    public ICommand RemoveAssistantKeyCommand { get; }
    public ICommand TestAssistantCommand { get; }
    public ICommand ToggleAssistantCommand { get; }
    public ICommand SetWebhookSecretCommand { get; }

    public void LoadFrom(BruceConfig c)
    {
        _config = c;
        _readWithMistake = ConfigLoader.EditProblem(c, _configPath, BruceConfig.ScoutRulesSetting) is not null;
        _mistypedNames = c.MistypedNames;
        Enforce = _loadedEnforce = c.Response.IsEnforcing;
        WarnThreshold = c.Detection.WarnThreshold;
        QuarantineThreshold = c.Detection.QuarantineThreshold;
        TrustDiscount = c.Detection.TrustDiscount;
        CorrelationWindowSeconds = c.Detection.CorrelationWindowSeconds;
        AutoKill = c.Detection.AutoKill;
        UseYara = string.Equals(c.Detection.MemoryScanEngine, "yara", StringComparison.OrdinalIgnoreCase);
        KernelBlocking = c.Detection.KernelBlocking;

        Publishers = string.Join(Environment.NewLine, c.Allowlist.Publishers);
        Thumbprints = string.Join(Environment.NewLine, c.Allowlist.Thumbprints);
        AllowSubjectMatch = c.Allowlist.AllowSubjectMatch;
        CheckRevocation = c.Allowlist.CheckRevocation;

        Outputs.LoadFrom(c.Telemetry);

        SaveMessage = "";
    }

    /// <summary>The config would silently clamp these, so say what is wrong before saving.</summary>
    private string? ValidateThresholds()
    {
        if ((_warnTyped.Problem("Warn at score") ?? _quarTyped.Problem("Contain at score")
             ?? _trustTyped.Problem("Trusted-signer discount") ?? _windowTyped.Problem("Correlation window")) is { } typed)
            return typed;
        if (WarnThreshold < 1 || WarnThreshold > 99) return "Warn at score must be between 1 and 99.";
        if (QuarantineThreshold <= WarnThreshold) return "Contain at score must be higher than warn at score.";
        if (QuarantineThreshold > 100) return "Contain at score cannot be above 100.";
        if (TrustDiscount < 0) return "The trusted-signer discount cannot be negative.";
        if (CorrelationWindowSeconds < 1) return "The correlation window must be at least 1 second.";
        return Outputs.Problem();
    }

    private bool _saveFailed;
    public bool SaveFailed { get => _saveFailed; private set => Set(ref _saveFailed, value); }

    private void Save()
    {
        var problem = ValidateThresholds();
        if (problem is not null)
        {
            SaveFailed = true;
            SaveMessage = "Not saved. " + problem;
            return;
        }
        SaveFailed = false;
        try
        {
            // Read-modify-write against the file. The Watchlist editor holds its own
            // config object loaded from the same path, so writing this editor's snapshot
            // wholesale would silently roll back entries it had already saved.
            var onDisk = ConfigLoader.LoadToEdit(_configPath);
            _readWithMistake |= SetupChoices.NameCorrected(_mistypedNames, onDisk.MistypedNames);
            if (SetupChoices.Stale(_readWithMistake, Enforce, _loadedEnforce, onDisk.Response.IsEnforcing) is { } stale)
            {
                SaveFailed = true;
                SaveMessage = "Not saved. " + stale;
                return;
            }
            // Declining enforce keeps monitor mode; the rest of the edits are still saved. While monitoring, the question names the
            // processes listed as "Would contain" and asks what switching should do to them (EnforcePrompt).
            bool declined = false;
            int leftReported = 0;
            if (Enforce && !onDisk.Response.IsEnforcing)
            {
                var targets = WouldContainNow?.Invoke() ?? EnforceTargets.None;
                var running = targets.WouldContain;
                // The service cannot be told to leave what it reported alone, so its question has two answers only.
                switch (targets.ByService ? SetupViewModel.ConfirmEnforceByService("Turn on enforce mode", running)
                                          : SetupViewModel.ConfirmEnforceMode("Turn on enforce mode", running))
                {
                    case EnforceChoice.AllowFirst:
                        SaveMessage = EnforcePrompt.NothingSaved;
                        return;
                    case EnforceChoice.Declined:
                        declined = true;
                        break;
                    case EnforceChoice.LeaveReported:
                        leftReported = running.Count;
                        break;
                }
            }
            if (declined) Enforce = false;
            onDisk.Response.Mode = Enforce ? ResponseModes.Enforce : ResponseModes.Monitor;
            onDisk.Detection.WarnThreshold = WarnThreshold;
            onDisk.Detection.QuarantineThreshold = QuarantineThreshold;
            onDisk.Detection.TrustDiscount = TrustDiscount;
            onDisk.Detection.CorrelationWindowSeconds = CorrelationWindowSeconds;
            onDisk.Detection.AutoKill = AutoKill;
            onDisk.Detection.MemoryScanEngine = UseYara ? "yara" : "builtin";
            onDisk.Detection.KernelBlocking = KernelBlocking;

            onDisk.Allowlist.Publishers = SplitLines(Publishers);
            onDisk.Allowlist.Thumbprints = SplitLines(Thumbprints);
            onDisk.Allowlist.AllowSubjectMatch = AllowSubjectMatch;
            onDisk.Allowlist.CheckRevocation = CheckRevocation;

            // The editor writes the transport it was given back (udp, tcp or tls). A switch that only knew "TCP or not"
            // used to stand here and turned a tls setting into udp on every save: encrypted forwarding became plain text.
            Outputs.ApplyTo(onDisk.Telemetry);

            // The engine re-reads the file a moment after it is written; tell it first, and take it back if the write fails.
            if (leftReported > 0) KeepReportedOnEnforce?.Invoke(true);
            try { ConfigLoader.Save(onDisk, _configPath); }
            catch
            {
                if (leftReported > 0) KeepReportedOnEnforce?.Invoke(false);
                throw;
            }
            // reflect any clamping the save applied
            _config = onDisk;
            LoadFrom(_config);
            // Kernel blocking only "applies live" when this engine has the driver: it admits the
            // BruceEDR service only, so from the desktop app it never does.
            bool kernelLive = KernelConnected?.Invoke() == true;
            SaveMessage = (declined
                ? "Saved, still in monitor mode: enforce mode was not turned on."
                : leftReported > 0 ? EnforcePrompt.LeftReported(leftReported)
                : KernelBlocking && !kernelLive
                    ? "Saved. Response mode, thresholds and allowlist apply live; alert forwarding applies within a few seconds; the scan engine takes effect on restart. " +
                      "Kernel blocking is NOT active here: the BruceFilter driver is not connected to this engine (it only " +
                      "talks to the BruceEDR service, and must be loaded)."
                    : "Saved. Response mode, thresholds, kernel blocking and allowlist apply live; alert forwarding applies within a few seconds; the scan engine takes effect on restart.") + onDisk.SaveNote;
        }
        catch (Exception ex)
        {
            SaveFailed = true;
            SaveMessage = "Save failed: " + ex.Message;
        }
    }

    private static string[] SplitLines(string s)
        => s.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    // -------- bound fields --------
    private int _warn;
    private readonly TypedNumber _warnTyped = new();
    public int WarnThreshold
    {
        get => _warn;
        set { _warnTyped.Forget(); Set(ref _warn, value); OnPropertyChanged(nameof(WarnThresholdText)); }
    }
    public string WarnThresholdText { get => _warnTyped.Text(_warn); set { if (_warnTyped.Take(value, out int n)) WarnThreshold = n; } }
    private int _quar;
    private readonly TypedNumber _quarTyped = new();
    public int QuarantineThreshold
    {
        get => _quar;
        set { _quarTyped.Forget(); Set(ref _quar, value); OnPropertyChanged(nameof(QuarantineThresholdText)); }
    }
    public string QuarantineThresholdText { get => _quarTyped.Text(_quar); set { if (_quarTyped.Take(value, out int n)) QuarantineThreshold = n; } }
    private int _trust;
    private readonly TypedNumber _trustTyped = new();
    public int TrustDiscount
    {
        get => _trust;
        set { _trustTyped.Forget(); Set(ref _trust, value); OnPropertyChanged(nameof(TrustDiscountText)); }
    }
    public string TrustDiscountText { get => _trustTyped.Text(_trust); set { if (_trustTyped.Take(value, out int n)) TrustDiscount = n; } }
    private int _window;
    private readonly TypedNumber _windowTyped = new();
    public int CorrelationWindowSeconds
    {
        get => _window;
        set { _windowTyped.Forget(); Set(ref _window, value); OnPropertyChanged(nameof(CorrelationWindowSecondsText)); }
    }
    public string CorrelationWindowSecondsText { get => _windowTyped.Text(_window); set { if (_windowTyped.Take(value, out int n)) CorrelationWindowSeconds = n; } }
    private bool _enforce; public bool Enforce { get => _enforce; set => Set(ref _enforce, value); }
    private bool _autoKill; public bool AutoKill { get => _autoKill; set => Set(ref _autoKill, value); }
    private bool _useYara; public bool UseYara { get => _useYara; set => Set(ref _useYara, value); }
    private bool _kernelBlocking; public bool KernelBlocking { get => _kernelBlocking; set => Set(ref _kernelBlocking, value); }

    /// <summary>Whether the running engine has the BruceFilter driver; null while nothing runs. Set by the main view model.</summary>
    public Func<bool>? KernelConnected { get; set; }

    /// <summary>The running processes the Dashboard lists as "Would contain" ("name (pid N)"); empty while nothing runs. Set by the main view model.</summary>
    public Func<EnforceTargets>? WouldContainNow { get; set; }

    /// <summary>Tells the running engine to leave the reported processes alone at the next switch to enforce (false withdraws it).</summary>
    public Action<bool>? KeepReportedOnEnforce { get; set; }

    private string _publishers = ""; public string Publishers { get => _publishers; set => Set(ref _publishers, value); }
    private string _thumbprints = ""; public string Thumbprints { get => _thumbprints; set => Set(ref _thumbprints, value); }
    private bool _allowSubject = true; public bool AllowSubjectMatch { get => _allowSubject; set => Set(ref _allowSubject, value); }
    private bool _checkRevocation; public bool CheckRevocation { get => _checkRevocation; set => Set(ref _checkRevocation, value); }

    /// <summary>The "Alert forwarding" fields (telemetry.syslog and telemetry.webhook). Plain C#, so its load and save are tested.</summary>
    public OutputsEditor Outputs { get; } = new();

    private string _saveMessage = ""; public string SaveMessage { get => _saveMessage; set => Set(ref _saveMessage, value); }
    private string _firewallMessage = "";
    public string FirewallMessage
    {
        get => _firewallMessage;
        set => Set(ref _firewallMessage, value);
    }
    private bool _firewallFailed;
    public bool FirewallFailed
    {
        get => _firewallFailed;
        private set => Set(ref _firewallFailed, value);
    }
}
