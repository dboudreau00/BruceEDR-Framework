using System.Collections.ObjectModel;
using System.IO;
using System.Windows.Input;
using BruceEDR.Configuration;
using BruceEDR.Telemetry;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj), so loading and saving the
// output settings is tested by running it.

/// <summary>One extra webhook request header on the Settings page. Never a secret: the config check refuses one that looks like a credential.</summary>
public sealed class OutputHeaderRow : ScoutObservable
{
    private string _name = "";
    public string Name { get => _name; set => Set(ref _name, value ?? ""); }

    private string _value = "";
    public string Value { get => _value; set => Set(ref _value, value ?? ""); }

    /// <summary>A row that was added and never filled in. It is left out of the save without a word.</summary>
    public bool IsBlank => _name.Trim().Length == 0 && _value.Trim().Length == 0;
}

/// <summary>One finding of the config check about the fields as they stand now.</summary>
public sealed record OutputIssueRow
{
    public OutputIssueRow(string text, bool isError) { Text = text; IsError = isError; }
    public string Text { get; }
    public bool IsError { get; }
    public string Level => IsError ? "threat" : "watch";
    public string Word => IsError ? "Fix" : "Note";
}

/// <summary>A button that fills in the text a product wants before the secret.</summary>
public sealed record SecretPrefixPreset
{
    public SecretPrefixPreset(string label, string prefix, string hint) { Label = label; Prefix = prefix; Hint = hint; }
    public string Label { get; }
    public string Prefix { get; }
    public string Hint { get; }
}

/// <summary>
/// The "Alert forwarding" fields of the Settings page: <c>telemetry.syslog</c> and <c>telemetry.webhook</c>. It reads them
/// from a config and writes them back onto the config that was just read from disk; a setting this screen does not show
/// is left exactly as the file has it. The webhook's secret is never a field here: the page holds only where the secret
/// is kept (a protected file or the name of an environment variable).
/// </summary>
public sealed class OutputsEditor : ScoutObservable
{
    public const string Udp = "udp";
    public const string Tcp = "tcp";
    public const string Tls = "tls";

    public const string SecretNone = "no secret";
    public const string SecretFromFile = "a protected file";
    public const string SecretFromEnv = "an environment variable";

    private readonly Func<string, string?> _writeSecret;
    private readonly Func<string, bool> _secretFileExists;
    private bool _loading;

    /// <param name="writeSecret">Writes the secret to the protected default file and returns null, or why it could not. Tests pass a fake.</param>
    /// <param name="secretFileExists">Whether the configured secret file is there. Tests pass a fake.</param>
    public OutputsEditor(Func<string, string?>? writeSecret = null, Func<string, bool>? secretFileExists = null)
    {
        _writeSecret = writeSecret ?? (secret => WebhookSecret.Write(secret));
        _secretFileExists = secretFileExists ?? DefaultFileExists;
        AddHeaderCommand = new ScoutCommand(AddHeader);
        RemoveHeaderCommand = new ScoutCommand(p => { if (p is OutputHeaderRow row) RemoveHeader(row); });
        UsePrefixCommand = new ScoutCommand(p => { if (p is SecretPrefixPreset preset) UsePrefix(preset); });
        Headers.CollectionChanged += (_, _) => Changed();
    }

    private static bool DefaultFileExists(string configured)
    {
        try { return File.Exists(WebhookSecret.ResolveFile(configured)); }
        catch (Exception) { return false; }
    }

    // -------------------------------------------------------------- syslog
    /// <summary>The syslog transports, in the order the picker lists them.</summary>
    public IReadOnlyList<string> SyslogProtocols { get; } = new[] { Udp, Tcp, Tls };

    private bool _syslogEnabled;
    public bool SyslogEnabled { get => _syslogEnabled; set { if (Set(ref _syslogEnabled, value)) Changed(); } }

    private string _syslogHost = "127.0.0.1";
    public string SyslogHost { get => _syslogHost; set { if (Set(ref _syslogHost, value ?? "")) Changed(); } }

    private int _syslogPort = 514;
    private readonly TypedNumber _portTyped = new();
    public int SyslogPort
    {
        get => _syslogPort;
        set
        {
            _portTyped.Forget();
            if (Set(ref _syslogPort, value)) Changed();
            OnPropertyChanged(nameof(SyslogPortText));
        }
    }

    /// <summary>The port box.</summary>
    public string SyslogPortText
    {
        get => _portTyped.Text(_syslogPort);
        set { if (_portTyped.Take(value, out int port)) SyslogPort = port; else Changed(); }
    }

    private string _syslogProtocol = Udp;
    /// <summary>udp, tcp or tls. A word that is none of the three is not taken, so the picker can never save one.</summary>
    public string SyslogProtocol
    {
        get => _syslogProtocol;
        set
        {
            string? known = Known(SyslogProtocols, value);
            if (known is null || !Set(ref _syslogProtocol, known)) return;
            OnPropertyChanged(nameof(IsTls));
            OnPropertyChanged(nameof(SyslogProtocolNote));
            Changed();
        }
    }

    public bool IsTls => _syslogProtocol == Tls;

    /// <summary>What the chosen transport means for someone who has not met syslog before.</summary>
    public string SyslogProtocolNote => _syslogProtocol switch
    {
        Tls => "TLS: encrypted, and the server's certificate is checked. The usual port is 6514.",
        Tcp => "TCP: not encrypted. The server must accept the connection. The usual port is 514.",
        _ => "UDP: not encrypted, and nothing confirms that an event arrived. The usual port is 514.",
    };

    private string _syslogAppName = "BruceEDR";
    /// <summary>The name in the syslog header: 1 to 48 printable characters without a space.</summary>
    public string SyslogAppName { get => _syslogAppName; set { if (Set(ref _syslogAppName, value ?? "")) Changed(); } }

    private bool _tlsValidate = true;
    public bool TlsValidateCertificate
    {
        get => _tlsValidate;
        set { if (Set(ref _tlsValidate, value)) { OnPropertyChanged(nameof(TlsValidateWarning)); Changed(); } }
    }

    /// <summary>Said beside the switch while certificate checking is off and no certificate is pinned.</summary>
    public string TlsValidateWarning => !_tlsValidate && _tlsFingerprint.Trim().Length == 0
        ? "Off: events are still encrypted, but any server can pose as yours. To accept one self-signed certificate safely, leave this on or paste the certificate's SHA-256 fingerprint below."
        : "";

    private string _tlsServerName = "";
    public string TlsServerName { get => _tlsServerName; set { if (Set(ref _tlsServerName, value ?? "")) Changed(); } }

    private string _tlsFingerprint = "";
    public string TlsCertificateSha256
    {
        get => _tlsFingerprint;
        set { if (Set(ref _tlsFingerprint, value ?? "")) { OnPropertyChanged(nameof(TlsValidateWarning)); Changed(); } }
    }

    // -------------------------------------------------------------- webhook
    private bool _webhookEnabled;
    public bool WebhookEnabled { get => _webhookEnabled; set { if (Set(ref _webhookEnabled, value)) Changed(); } }

    private string _webhookUrl = "";
    public string WebhookUrl { get => _webhookUrl; set { if (Set(ref _webhookUrl, value ?? "")) Changed(); } }

    /// <summary>Extra request headers that are not secrets (a routing or tenant header).</summary>
    public ObservableCollection<OutputHeaderRow> Headers { get; } = new();
    public ICommand AddHeaderCommand { get; }
    public ICommand RemoveHeaderCommand { get; }

    private void AddHeader()
    {
        var row = new OutputHeaderRow();
        row.PropertyChanged += (_, _) => Changed();
        Headers.Add(row);
    }

    private void RemoveHeader(OutputHeaderRow row) => Headers.Remove(row);

    private string _secretHeader = "";
    /// <summary>The header that carries the secret, for example Authorization. Empty sends no secret header.</summary>
    public string SecretHeader { get => _secretHeader; set { if (Set(ref _secretHeader, value ?? "")) Changed(); } }

    private string _secretPrefix = "";
    /// <summary>Text put before the secret in the header value. Its trailing space matters and is kept.</summary>
    public string SecretPrefix { get => _secretPrefix; set { if (Set(ref _secretPrefix, value ?? "")) Changed(); } }

    public IReadOnlyList<SecretPrefixPreset> PrefixPresets { get; } = new[]
    {
        new SecretPrefixPreset("Splunk", "Splunk ", "Splunk HTTP Event Collector: Authorization: Splunk <token>"),
        new SecretPrefixPreset("Bearer", "Bearer ", "A bearer token: Authorization: Bearer <token>"),
        new SecretPrefixPreset("ApiKey", "ApiKey ", "Elasticsearch: Authorization: ApiKey <key>"),
        new SecretPrefixPreset("None", "", "The secret is the whole header value"),
    };
    public ICommand UsePrefixCommand { get; }

    private void UsePrefix(SecretPrefixPreset preset)
    {
        SecretPrefix = preset.Prefix;
        // The three named products all carry the secret in Authorization; an empty header would send no secret at all.
        if (preset.Prefix.Length > 0 && SecretHeader.Trim().Length == 0) SecretHeader = "Authorization";
    }

    public IReadOnlyList<string> SecretSources { get; } = new[] { SecretNone, SecretFromFile, SecretFromEnv };

    private string _secretSource = SecretNone;
    /// <summary>Where the secret is kept. The secret itself is never typed into a field that is saved to the config.</summary>
    public string SecretSource
    {
        get => _secretSource;
        set
        {
            string? known = Known(SecretSources, value);
            if (known is null || !Set(ref _secretSource, known)) return;
            OnPropertyChanged(nameof(IsSecretFile));
            OnPropertyChanged(nameof(IsSecretEnv));
            OnPropertyChanged(nameof(SecretSourceNote));
            Changed();
        }
    }

    public bool IsSecretFile => _secretSource == SecretFromFile;
    public bool IsSecretEnv => _secretSource == SecretFromEnv;

    private string _secretFile = "";
    public string SecretFile
    {
        get => _secretFile;
        set { if (Set(ref _secretFile, value ?? "")) { OnPropertyChanged(nameof(SecretSourceNote)); Changed(); } }
    }

    private string _secretEnv = "";
    /// <summary>The NAME of an environment variable. Never the secret.</summary>
    public string SecretEnv { get => _secretEnv; set { if (Set(ref _secretEnv, value ?? "")) Changed(); } }

    /// <summary>What the chosen source means and, for a file, whether it is there. The file's content is never read here.</summary>
    public string SecretSourceNote
    {
        get
        {
            if (IsSecretEnv)
                return "Write the variable's name, never the secret. The agent reads its environment when it starts, and a machine-wide " +
                       "variable can be read by every user of this PC: a protected file is the safer place.";
            if (!IsSecretFile) return "No secret header is sent.";
            string path = _secretFile.Trim();
            if (path.Length == 0) return "No file is named yet. \"Set secret\" below creates one that only SYSTEM and Administrators can read, and fills in its path.";
            return _secretFileExists(path)
                ? "The file is there. What it holds is never shown or read by this page."
                : "This file does not exist yet. \"Set secret\" below creates the protected default file and fills in its path.";
        }
    }

    private string _secretMessage = "";
    public string SecretMessage { get => _secretMessage; private set => Set(ref _secretMessage, value); }

    private bool _secretMessageIsError;
    public bool SecretMessageIsError { get => _secretMessageIsError; private set => Set(ref _secretMessageIsError, value); }

    /// <summary>
    /// Writes <paramref name="secret"/> to the protected default file (SYSTEM and Administrators only) and points the
    /// fields at it. The secret is handed straight to the writer: it is not kept in this object and never reaches the
    /// config. Returns true when it was written.
    /// </summary>
    public bool SetSecret(string? secret)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            SecretMessageIsError = true;
            SecretMessage = "Type or paste the secret first. Only the token or key itself, without a prefix such as \"Splunk \" or \"Bearer \".";
            return false;
        }
        string? problem;
        try { problem = _writeSecret(secret); }
        catch (Exception ex) { problem = ex.Message; }
        if (problem is not null)
        {
            SecretMessageIsError = true;
            SecretMessage = "The secret was not saved: " + problem;
            return false;
        }
        SecretSource = SecretFromFile;
        SecretFile = WebhookSecret.DefaultFile;
        OnPropertyChanged(nameof(SecretSourceNote));   // the path may be the same as before, and the file is there now
        SecretMessageIsError = false;
        SecretMessage = $"Saved to {WebhookSecret.DefaultFile}, which only SYSTEM and Administrators can read. " +
                        "Now press Save changes so the config names the file; the Forwarder uses it a few seconds later.";
        return true;
    }

    private bool _allowSecretOverHttp;
    public bool AllowSecretOverHttp
    {
        get => _allowSecretOverHttp;
        set { if (Set(ref _allowSecretOverHttp, value)) { OnPropertyChanged(nameof(HttpWarning)); Changed(); } }
    }

    /// <summary>The warning that stands under the switch for as long as it is on.</summary>
    public string HttpWarning => _allowSecretOverHttp
        ? "On: the secret header is also sent over plain http to another machine, where anyone on the network path can read it. Use an https:// address wherever the receiver offers one."
        : "";

    public IReadOnlyList<string> Envelopes { get; } = new[] { WebhookEnvelopes.None, WebhookEnvelopes.SplunkHec };

    private string _envelope = WebhookEnvelopes.None;
    /// <summary>none (the event as telemetry.format renders it) or splunk-hec (wrapped for Splunk's HTTP Event Collector).</summary>
    public string Envelope
    {
        get => _envelope;
        set
        {
            string? known = Known(Envelopes, value);
            if (known is null || !Set(ref _envelope, known)) return;
            OnPropertyChanged(nameof(IsHec));
            Changed();
        }
    }

    public bool IsHec => _envelope == WebhookEnvelopes.SplunkHec;

    private string _hecSourcetype = "";
    public string HecSourcetype { get => _hecSourcetype; set { if (Set(ref _hecSourcetype, value ?? "")) Changed(); } }

    private string _hecSource = "bruceedr";
    public string HecSource { get => _hecSource; set { if (Set(ref _hecSource, value ?? "")) Changed(); } }

    private string _hecIndex = "";
    public string HecIndex { get => _hecIndex; set { if (Set(ref _hecIndex, value ?? "")) Changed(); } }

    // -------------------------------------------------------------- what the config check says about the fields
    /// <summary>
    /// What <see cref="OutputSettings.Settle"/>, the check the agent runs on the config, says about the fields as they
    /// stand now: the same words the agent's log would carry, before anything is saved.
    /// </summary>
    public ObservableCollection<OutputIssueRow> Issues { get; } = new();
    public bool HasIssues => Issues.Count > 0;

    private void Changed()
    {
        if (_loading) return;
        var found = new List<ConfigIssue>();
        try
        {
            var copy = new TelemetryConfig();
            ApplyTo(copy);
            OutputSettings.Settle(copy, found);
        }
        catch (Exception ex) { found.Add(new ConfigIssue(ConfigSeverity.Error, "the output settings could not be checked: " + ex.Message)); }

        var rows = found.Select(i => new OutputIssueRow(i.Message, i.IsError)).ToList();
        if (rows.SequenceEqual(Issues)) return;
        Issues.Clear();
        foreach (var row in rows) Issues.Add(row);
        OnPropertyChanged(nameof(HasIssues));
    }

    /// <summary>Shows what <paramref name="t"/> holds.</summary>
    public void LoadFrom(TelemetryConfig t)
    {
        _loading = true;
        try
        {
            var s = t.Syslog;
            SyslogEnabled = s.Enabled;
            SyslogHost = s.Host;
            SyslogPort = s.Port;
            // Set through the field so a word the picker does not know still shows as the default, udp, as the agent reads it.
            _syslogProtocol = Known(SyslogProtocols, s.Protocol) ?? Udp;
            OnPropertyChanged(nameof(SyslogProtocol));
            OnPropertyChanged(nameof(IsTls));
            OnPropertyChanged(nameof(SyslogProtocolNote));
            SyslogAppName = s.AppName;
            TlsValidateCertificate = s.TlsValidateCertificate;
            TlsServerName = s.TlsServerName;
            TlsCertificateSha256 = s.TlsCertificateSha256;

            var w = t.Webhook;
            WebhookEnabled = w.Enabled;
            WebhookUrl = w.Url;
            Headers.Clear();
            foreach (var h in w.Headers ?? Array.Empty<WebhookHeaderConfig>())
            {
                if (h is null) continue;
                var row = new OutputHeaderRow { Name = h.Name ?? "", Value = h.Value ?? "" };
                row.PropertyChanged += (_, _) => Changed();
                Headers.Add(row);
            }
            SecretHeader = w.SecretHeader;
            SecretPrefix = w.SecretPrefix;
            SecretFile = w.SecretFile;
            SecretEnv = w.SecretEnv;
            // The agent uses the file when both are set, so that is the source the picker shows.
            _secretSource = (w.SecretFile ?? "").Trim().Length > 0 ? SecretFromFile
                          : (w.SecretEnv ?? "").Trim().Length > 0 ? SecretFromEnv : SecretNone;
            OnPropertyChanged(nameof(SecretSource));
            OnPropertyChanged(nameof(IsSecretFile));
            OnPropertyChanged(nameof(IsSecretEnv));
            OnPropertyChanged(nameof(SecretSourceNote));
            AllowSecretOverHttp = w.AllowSecretOverHttp;
            _envelope = Known(Envelopes, w.Envelope) ?? WebhookEnvelopes.None;
            OnPropertyChanged(nameof(Envelope));
            OnPropertyChanged(nameof(IsHec));
            HecSourcetype = w.HecSourcetype;
            HecSource = w.HecSource;
            HecIndex = w.HecIndex;
            SecretMessage = "";
            SecretMessageIsError = false;
        }
        finally { _loading = false; }
        Changed();
    }

    /// <summary>
    /// What stands in the way of a save, in plain words, or null. Every finding the config check calls an error stops
    /// the save: the agent would drop or replace that value, so saving it would write a setting that is not used.
    /// </summary>
    public string? Problem()
    {
        if (_portTyped.Problem("Syslog port") is { } typed) return typed;
        if (SyslogPort < 1 || SyslogPort > 65535) return "Syslog port must be between 1 and 65535.";
        if (WebhookEnabled && (!Uri.TryCreate(WebhookUrl.Trim(), UriKind.Absolute, out var u) ||
            (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps)))
            return "Webhook URL must be a full http:// or https:// address when webhook forwarding is on.";
        Changed();
        return Issues.FirstOrDefault(i => i.IsError) is { } error ? "Alert forwarding: " + error.Text + "." : null;
    }

    /// <summary>Writes the fields onto <paramref name="t"/>, the telemetry section just read from disk.</summary>
    public void ApplyTo(TelemetryConfig t)
    {
        var s = t.Syslog;
        s.Enabled = SyslogEnabled;
        s.Host = SyslogHost;
        s.Port = SyslogPort;
        s.Protocol = SyslogProtocol;
        s.AppName = SyslogAppName;
        s.TlsValidateCertificate = TlsValidateCertificate;
        s.TlsServerName = TlsServerName;
        s.TlsCertificateSha256 = TlsCertificateSha256;

        var w = t.Webhook;
        w.Enabled = WebhookEnabled;
        w.Url = WebhookUrl;
        w.Headers = Headers.Where(h => !h.IsBlank).Select(h => new WebhookHeaderConfig { Name = h.Name, Value = h.Value }).ToArray();
        w.SecretHeader = SecretHeader;
        w.SecretPrefix = SecretPrefix;
        // One source is written, the one the picker shows; the other is cleared so the file never names two.
        w.SecretFile = IsSecretFile ? SecretFile : "";
        w.SecretEnv = IsSecretEnv ? SecretEnv : "";
        w.AllowSecretOverHttp = AllowSecretOverHttp;
        w.Envelope = Envelope;
        w.HecSourcetype = HecSourcetype;
        w.HecSource = HecSource;
        w.HecIndex = HecIndex;
    }

    private static string? Known(IReadOnlyList<string> words, string? value)
        => words.FirstOrDefault(p => string.Equals(p, (value ?? "").Trim(), StringComparison.OrdinalIgnoreCase));
}
