using BruceEDR.Configuration;

namespace BruceEDR.Telemetry;

/// <summary>
/// Checks the <c>telemetry.syslog</c> settings the way the rest of the config is
/// checked: nothing is changed without an issue that names the setting and says what is used instead.
/// </summary>
public static class OutputSettings
{
    /// <summary>The registered port for syslog over TLS (RFC 5425).</summary>
    public const int SyslogTlsPort = 6514;

    public static void Settle(TelemetryConfig t, ICollection<ConfigIssue>? issues)
    {
        void Warn(string m) => issues?.Add(new ConfigIssue(ConfigSeverity.Warning, m));
        void Error(string m) => issues?.Add(new ConfigIssue(ConfigSeverity.Error, m));

        var s = t.Syslog;
        s.Host = (s.Host ?? "").Trim();
        s.AppName = string.IsNullOrWhiteSpace(s.AppName) ? "BruceEDR" : s.AppName.Trim();
        s.TlsServerName = (s.TlsServerName ?? "").Trim();
        bool tls = s.Protocol == "tls";
        if (s.Port is < 1 or > 65535)
        {
            int fallback = tls ? SyslogTlsPort : 514;
            Error($"'telemetry.syslog.port' is {s.Port}, outside 1 to 65535; using {fallback}");
            s.Port = fallback;
        }
        // The syslog header is space separated, so a space in the app name would shift every field after it.
        if (s.AppName.Any(c => c <= ' ' || c > '~') || s.AppName.Length > 48)
        {
            Error($"'telemetry.syslog.appName' is '{Printable(s.AppName)}', which is not 1 to 48 printable characters without a space; using 'BruceEDR'");
            s.AppName = "BruceEDR";
        }
        string pin = NormalizeFingerprint(s.TlsCertificateSha256);
        if (pin.Length > 0 && !IsSha256Hex(pin))
        {
            Error("'telemetry.syslog.tlsCertificateSha256' is not a SHA-256 fingerprint (64 hex characters); it is ignored and the " +
                  "server's certificate is checked against the roots this PC trusts");
            pin = "";
        }
        s.TlsCertificateSha256 = pin;
        if (s.Enabled)
        {
            if (s.Host.Length == 0) Warn("'telemetry.syslog.host' is empty while syslog is enabled; nothing can be sent");
            if (tls && !s.TlsValidateCertificate && pin.Length == 0)
                Warn("'telemetry.syslog.tlsValidateCertificate' is false: events are encrypted, but any server can pose as yours. " +
                     "To accept one self-signed certificate safely, set 'telemetry.syslog.tlsCertificateSha256' instead");
            if (tls && s.Port == 514)
                Warn($"'telemetry.syslog.port' is 514 with protocol 'tls'; syslog over TLS normally listens on {SyslogTlsPort}");
        }
    }

    /// <summary>A fingerprint as people paste it ("AB:CD ...", "ab cd") reduced to upper-case hex.</summary>
    internal static string NormalizeFingerprint(string? text)
        => new string((text ?? "").Where(c => c is not (':' or ' ' or '-' or '\t')).ToArray()).ToUpperInvariant();

    private static bool IsSha256Hex(string s) => s.Length == 64 && s.All(Uri.IsHexDigit);

    private static string Printable(string s)
        => new string(s.Take(64).Select(c => c < 0x20 || c == 0x7F ? '?' : c).ToArray());
}

/// <summary>
/// Builds the syslog sink from the config, with the TLS checks the config asks for.
/// </summary>
public static class OutputSinks
{
    public static SyslogSink Syslog(SyslogConfig c, IEventFormatter formatter)
        => new(c.Host, c.Port, c.Protocol, c.AppName, IsNative(formatter) ? null : formatter.Format,
            new SyslogTlsOptions
            {
                ValidateCertificate = c.TlsValidateCertificate,
                ServerName = c.TlsServerName ?? "",
                CertificateSha256 = OutputSettings.NormalizeFingerprint(c.TlsCertificateSha256),
            });

    private static bool IsNative(IEventFormatter f) => string.Equals(f.Name, "native", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The syslog TLS settings that differ between two configs. The sink is built once at start, so a hot reload
    /// cannot apply these: the host names them so nobody believes it did.
    /// </summary>
    public static IReadOnlyList<string> RestartRequiredChanges(TelemetryConfig old, TelemetryConfig next)
    {
        var changed = new List<string>();
        void Text(string name, string? a, string? b) { if (!string.Equals(a ?? "", b ?? "", StringComparison.Ordinal)) changed.Add(name); }
        void Flag(string name, bool a, bool b) { if (a != b) changed.Add(name); }

        Flag("telemetry.syslog.tlsValidateCertificate", old.Syslog.TlsValidateCertificate, next.Syslog.TlsValidateCertificate);
        Text("telemetry.syslog.tlsServerName", old.Syslog.TlsServerName, next.Syslog.TlsServerName);
        Text("telemetry.syslog.tlsCertificateSha256", old.Syslog.TlsCertificateSha256, next.Syslog.TlsCertificateSha256);
        return changed;
    }
}
