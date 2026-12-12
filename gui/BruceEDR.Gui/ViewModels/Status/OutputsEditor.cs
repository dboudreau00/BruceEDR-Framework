using BruceEDR.Configuration;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj), so loading and saving the
// output settings is tested by running it.

/// <summary>
/// The "Alert forwarding" fields of the Settings page: <c>telemetry.syslog</c> and <c>telemetry.webhook</c>. It reads them
/// from a config and writes them back onto the config that was just read from disk; a setting this screen does not show
/// is left exactly as the file has it.
/// </summary>
public sealed class OutputsEditor : ScoutObservable
{
    public const string Udp = "udp";
    public const string Tcp = "tcp";
    public const string Tls = "tls";

    /// <summary>The syslog transports, in the order the picker lists them.</summary>
    public IReadOnlyList<string> SyslogProtocols { get; } = new[] { Udp, Tcp, Tls };

    private bool _syslogEnabled;
    public bool SyslogEnabled { get => _syslogEnabled; set => Set(ref _syslogEnabled, value); }

    private string _syslogHost = "127.0.0.1";
    public string SyslogHost { get => _syslogHost; set => Set(ref _syslogHost, value ?? ""); }

    private int _syslogPort = 514;
    public int SyslogPort { get => _syslogPort; set => Set(ref _syslogPort, value); }

    private string _syslogProtocol = Udp;
    /// <summary>udp, tcp or tls. A word that is none of the three is not taken, so the picker can never save one.</summary>
    public string SyslogProtocol
    {
        get => _syslogProtocol;
        set
        {
            string? known = SyslogProtocols.FirstOrDefault(p => string.Equals(p, (value ?? "").Trim(), StringComparison.OrdinalIgnoreCase));
            if (known is null || !Set(ref _syslogProtocol, known)) return;
            OnPropertyChanged(nameof(IsTls));
            OnPropertyChanged(nameof(SyslogProtocolNote));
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

    private bool _webhookEnabled;
    public bool WebhookEnabled { get => _webhookEnabled; set => Set(ref _webhookEnabled, value); }

    private string _webhookUrl = "";
    public string WebhookUrl { get => _webhookUrl; set => Set(ref _webhookUrl, value ?? ""); }

    /// <summary>Shows what <paramref name="t"/> holds.</summary>
    public void LoadFrom(TelemetryConfig t)
    {
        SyslogEnabled = t.Syslog.Enabled;
        SyslogHost = t.Syslog.Host;
        SyslogPort = t.Syslog.Port;
        // Set through the field so a word the picker does not know still shows as the default, udp, as the agent reads it.
        _syslogProtocol = SyslogProtocols.FirstOrDefault(p => string.Equals(p, (t.Syslog.Protocol ?? "").Trim(), StringComparison.OrdinalIgnoreCase)) ?? Udp;
        OnPropertyChanged(nameof(SyslogProtocol));
        OnPropertyChanged(nameof(IsTls));
        OnPropertyChanged(nameof(SyslogProtocolNote));
        WebhookEnabled = t.Webhook.Enabled;
        WebhookUrl = t.Webhook.Url;
    }

    /// <summary>What stands in the way of a save, in plain words, or null.</summary>
    public string? Problem()
    {
        if (SyslogEnabled && (SyslogPort < 1 || SyslogPort > 65535)) return "Syslog port must be between 1 and 65535.";
        if (WebhookEnabled && (!Uri.TryCreate(WebhookUrl.Trim(), UriKind.Absolute, out var u) ||
            (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps)))
            return "Webhook URL must be a full http:// or https:// address when webhook forwarding is on.";
        return null;
    }

    /// <summary>Writes the fields onto <paramref name="t"/>, the telemetry section just read from disk.</summary>
    public void ApplyTo(TelemetryConfig t)
    {
        t.Syslog.Enabled = SyslogEnabled;
        t.Syslog.Host = SyslogHost;
        t.Syslog.Port = SyslogPort;
        t.Syslog.Protocol = SyslogProtocol;
        t.Webhook.Enabled = WebhookEnabled;
        t.Webhook.Url = WebhookUrl;
    }
}
