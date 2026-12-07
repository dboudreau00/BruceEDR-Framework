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
    }

    private bool _cleaning;

    /// <summary>
    /// Outbound blocks stay in Windows Firewall after BruceEDR stops; this is the one-click
    /// way back when an app lost its network access. Runs off the UI thread (COM + netsh).
    /// </summary>
    private void RemoveFirewallRules()
    {
        var answer = MessageBox.Show(
            "This deletes every outbound firewall block BruceEDR added, and lifts host isolation " +
            "if BruceEDR put it in place. Any process BruceEDR cut off the network gets its " +
            "network access back.\n\nRemove BruceEDR's firewall rules?",
            "Remove BruceEDR firewall rules", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;

        _cleaning = true;
        CommandManager.InvalidateRequerySuggested();
        FirewallMessage = "Removing firewall rules...";
        Task.Run(() => FirewallCleanup.RemoveAll(new Logger())).ContinueWith(t =>
        {
            var r = t.IsCompletedSuccessfully ? t.Result
                  : ActionResult.Fail(t.Exception?.GetBaseException().Message ?? "cleanup failed");
            AppLog.Info("firewall cleanup: " + r.Message);
            FirewallMessage = (r.Ok ? "Done: " : "Not finished: ") + r.Message;
            _cleaning = false;
            CommandManager.InvalidateRequerySuggested();
        }, TaskScheduler.FromCurrentSynchronizationContext());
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
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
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

    public void LoadFrom(BruceConfig c)
    {
        _config = c;
        Enforce = c.Response.IsEnforcing;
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

        SyslogEnabled = c.Telemetry.Syslog.Enabled;
        SyslogHost = c.Telemetry.Syslog.Host;
        SyslogPort = c.Telemetry.Syslog.Port;
        SyslogTcp = string.Equals(c.Telemetry.Syslog.Protocol, "tcp", StringComparison.OrdinalIgnoreCase);
        WebhookEnabled = c.Telemetry.Webhook.Enabled;
        WebhookUrl = c.Telemetry.Webhook.Url;

        SaveMessage = "";
    }

    /// <summary>The config would silently clamp these, so say what is wrong before saving.</summary>
    private string? ValidateThresholds()
    {
        if (WarnThreshold < 1 || WarnThreshold > 99) return "Warn at score must be between 1 and 99.";
        if (QuarantineThreshold <= WarnThreshold) return "Contain at score must be higher than warn at score.";
        if (QuarantineThreshold > 100) return "Contain at score cannot be above 100.";
        if (TrustDiscount < 0) return "The trusted-signer discount cannot be negative.";
        if (CorrelationWindowSeconds < 1) return "The correlation window must be at least 1 second.";
        if (SyslogEnabled && (SyslogPort < 1 || SyslogPort > 65535)) return "Syslog port must be between 1 and 65535.";
        if (WebhookEnabled && (!Uri.TryCreate(WebhookUrl.Trim(), UriKind.Absolute, out var u) ||
            (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps)))
            return "Webhook URL must be a full http:// or https:// address when webhook forwarding is on.";
        return null;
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
            var onDisk = ConfigLoader.Load(_configPath);
            // Declining enforce keeps monitor mode; the rest of the edits are still saved.
            bool declined = Enforce && !onDisk.Response.IsEnforcing && !SetupViewModel.ConfirmEnforceMode("Turn on enforce mode");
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

            onDisk.Telemetry.Syslog.Enabled = SyslogEnabled;
            onDisk.Telemetry.Syslog.Host = SyslogHost;
            onDisk.Telemetry.Syslog.Port = SyslogPort;
            onDisk.Telemetry.Syslog.Protocol = SyslogTcp ? "tcp" : "udp";
            onDisk.Telemetry.Webhook.Enabled = WebhookEnabled;
            onDisk.Telemetry.Webhook.Url = WebhookUrl;

            ConfigLoader.Save(onDisk, _configPath);
            // reflect any clamping the save applied
            _config = onDisk;
            LoadFrom(_config);
            // Kernel blocking only "applies live" when this engine has the driver: it admits the
            // BruceEDR service only, so from the desktop app it never does.
            bool kernelLive = KernelConnected?.Invoke() == true;
            SaveMessage = declined
                ? "Saved, still in monitor mode: enforce mode was not turned on."
                : KernelBlocking && !kernelLive
                    ? "Saved. Response mode, thresholds and allowlist apply live; scan engine and telemetry take effect on restart. " +
                      "Kernel blocking is NOT active here: the BruceFilter driver is not connected to this engine (it only " +
                      "talks to the BruceEDR service, and must be loaded)."
                    : "Saved. Response mode, thresholds, kernel blocking and allowlist apply live; scan engine and telemetry take effect on restart.";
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
    private int _warn; public int WarnThreshold { get => _warn; set => Set(ref _warn, value); }
    private int _quar; public int QuarantineThreshold { get => _quar; set => Set(ref _quar, value); }
    private int _trust; public int TrustDiscount { get => _trust; set => Set(ref _trust, value); }
    private int _window; public int CorrelationWindowSeconds { get => _window; set => Set(ref _window, value); }
    private bool _enforce; public bool Enforce { get => _enforce; set => Set(ref _enforce, value); }
    private bool _autoKill; public bool AutoKill { get => _autoKill; set => Set(ref _autoKill, value); }
    private bool _useYara; public bool UseYara { get => _useYara; set => Set(ref _useYara, value); }
    private bool _kernelBlocking; public bool KernelBlocking { get => _kernelBlocking; set => Set(ref _kernelBlocking, value); }

    /// <summary>Whether the running engine has the BruceFilter driver; null while nothing runs. Set by the main view model.</summary>
    public Func<bool>? KernelConnected { get; set; }

    private string _publishers = ""; public string Publishers { get => _publishers; set => Set(ref _publishers, value); }
    private string _thumbprints = ""; public string Thumbprints { get => _thumbprints; set => Set(ref _thumbprints, value); }
    private bool _allowSubject = true; public bool AllowSubjectMatch { get => _allowSubject; set => Set(ref _allowSubject, value); }
    private bool _checkRevocation; public bool CheckRevocation { get => _checkRevocation; set => Set(ref _checkRevocation, value); }

    private bool _syslogEnabled; public bool SyslogEnabled { get => _syslogEnabled; set => Set(ref _syslogEnabled, value); }
    private string _syslogHost = "127.0.0.1"; public string SyslogHost { get => _syslogHost; set => Set(ref _syslogHost, value); }
    private int _syslogPort = 514; public int SyslogPort { get => _syslogPort; set => Set(ref _syslogPort, value); }
    private bool _syslogTcp; public bool SyslogTcp { get => _syslogTcp; set => Set(ref _syslogTcp, value); }
    private bool _webhookEnabled; public bool WebhookEnabled { get => _webhookEnabled; set => Set(ref _webhookEnabled, value); }
    private string _webhookUrl = ""; public string WebhookUrl { get => _webhookUrl; set => Set(ref _webhookUrl, value); }

    private string _saveMessage = ""; public string SaveMessage { get => _saveMessage; set => Set(ref _saveMessage, value); }
    private string _firewallMessage = "";
    public string FirewallMessage
    {
        get => _firewallMessage;
        set { if (Set(ref _firewallMessage, value)) OnPropertyChanged(nameof(FirewallFailed)); }
    }
    public bool FirewallFailed => _firewallMessage.StartsWith("Not finished:", StringComparison.Ordinal);
}
