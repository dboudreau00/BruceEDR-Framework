using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using BruceEDR.Configuration;

namespace BruceEDR.Telemetry;

/// <summary>
/// Checks the <c>telemetry.syslog</c> and <c>telemetry.webhook</c> settings the way the rest of the config is
/// checked: nothing is changed without an issue that names the setting and says what is used instead.
/// </summary>
public static class OutputSettings
{
    /// <summary>The registered port for syslog over TLS (RFC 5425).</summary>
    public const int SyslogTlsPort = 6514;

    /// <summary>Headers the HTTP client owns: setting one from the config would break the request, or smuggle a second one.</summary>
    private static readonly string[] ReservedHeaders =
    {
        "Host", "Content-Length", "Content-Type", "Content-Encoding", "Transfer-Encoding", "Connection", "Upgrade",
        "Expect", "TE", "Trailer", "Keep-Alive", "Proxy-Connection",
    };

    /// <summary>Parts of a header name that mean its value is a credential, which must not sit in the config file.</summary>
    private static readonly string[] CredentialWords =
    {
        "authorization", "cookie", "token", "secret", "password", "passwd", "api-key", "apikey", "api_key",
        "credential", "signature",
    };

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

        var w = t.Webhook;
        w.Url = (w.Url ?? "").Trim();
        w.SecretHeader = (w.SecretHeader ?? "").Trim();
        w.SecretPrefix ??= "";
        w.SecretEnv = (w.SecretEnv ?? "").Trim();
        w.SecretFile = (w.SecretFile ?? "").Trim();
        w.HecSourcetype = (w.HecSourcetype ?? "").Trim();
        w.HecSource = (w.HecSource ?? "").Trim();
        w.HecIndex = (w.HecIndex ?? "").Trim();

        if (w.Headers is null)
        {
            Warn("'telemetry.webhook.headers' is null; no extra headers are sent");
            w.Headers = Array.Empty<WebhookHeaderConfig>();
        }
        var kept = new List<WebhookHeaderConfig>(w.Headers.Length);
        foreach (var h in w.Headers)
        {
            if (h is null) continue;
            string name = (h.Name ?? "").Trim();
            h.Name = name;
            h.Value = (h.Value ?? "").Trim();
            if (!IsHeaderName(name))
                Error($"'telemetry.webhook.headers' has the name '{Printable(name)}', which is not a valid header name; it is not sent");
            else if (HasControl(h.Value))
                Error($"'telemetry.webhook.headers' entry '{name}' has a control character in its value; it is not sent");
            else if (ReservedHeaders.Contains(name, StringComparer.OrdinalIgnoreCase))
                Error($"'telemetry.webhook.headers' entry '{name}' is a header the HTTP client sets itself; it is not sent");
            else if (LooksLikeCredential(name))
                Error($"'telemetry.webhook.headers' entry '{name}' looks like a credential. The config file can be read by every user " +
                      "of this PC, so it is not sent from there: name it in 'telemetry.webhook.secretHeader' and keep its value in " +
                      "'secretFile' (BruceEDR.exe --set-webhook-secret) or 'secretEnv'");
            else if (kept.Any(k => string.Equals(k.Name, name, StringComparison.OrdinalIgnoreCase)))
                Error($"'telemetry.webhook.headers' names '{name}' more than once; only the first is sent");
            else
                kept.Add(h);
        }
        w.Headers = kept.ToArray();

        if (w.SecretHeader.Length > 0)
        {
            if (!IsHeaderName(w.SecretHeader) || ReservedHeaders.Contains(w.SecretHeader, StringComparer.OrdinalIgnoreCase))
            {
                Error($"'telemetry.webhook.secretHeader' is '{Printable(w.SecretHeader)}', which is not a header that can carry a secret; " +
                      "no secret header is sent");
                w.SecretHeader = "";
            }
            else
            {
                if (w.Headers.Any(h => string.Equals(h.Name, w.SecretHeader, StringComparison.OrdinalIgnoreCase)))
                {
                    Error($"'telemetry.webhook.headers' also names the secret header '{w.SecretHeader}'; the entry in 'headers' is not sent");
                    w.Headers = w.Headers.Where(h => !string.Equals(h.Name, w.SecretHeader, StringComparison.OrdinalIgnoreCase)).ToArray();
                }
                if (HasControl(w.SecretPrefix))
                {
                    Error("'telemetry.webhook.secretPrefix' has a control character in it; using no prefix");
                    w.SecretPrefix = "";
                }
                if (w.SecretFile.Length == 0 && w.SecretEnv.Length == 0)
                    Warn($"'telemetry.webhook.secretHeader' is '{w.SecretHeader}' but neither 'secretFile' nor 'secretEnv' says where its " +
                         "value comes from; the webhook sends nothing until one does");
                else if (w.SecretFile.Length > 0 && w.SecretEnv.Length > 0)
                    Warn("'telemetry.webhook.secretFile' and 'secretEnv' are both set; the file is used");
            }
        }
        else if (w.SecretFile.Length > 0 || w.SecretEnv.Length > 0 || w.SecretPrefix.Length > 0)
        {
            Warn("'telemetry.webhook.secretFile', 'secretEnv' or 'secretPrefix' is set but 'secretHeader' is empty, so no secret is sent");
        }
        if (w.SecretEnv.Length > 0 && (w.SecretEnv.Contains('=') || HasControl(w.SecretEnv) || w.SecretEnv.Contains(' ')))
        {
            Error("'telemetry.webhook.secretEnv' is not the name of an environment variable (write the variable's name there, " +
                  "never the secret itself); it is ignored");
            w.SecretEnv = "";
        }
        if (w.AllowSecretOverHttp && w.Enabled && w.SecretHeader.Length > 0 &&
            w.Url.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            Warn("'telemetry.webhook.allowSecretOverHttp' is true and the URL is http://: the secret header crosses the network " +
                 "unencrypted, where anyone on the path can read it");

        if (HasControl(w.HecSourcetype)) { Error("'telemetry.webhook.hecSourcetype' has a control character in it; using the default"); w.HecSourcetype = ""; }
        if (HasControl(w.HecSource)) { Error("'telemetry.webhook.hecSource' has a control character in it; using 'bruceedr'"); w.HecSource = "bruceedr"; }
        if (HasControl(w.HecIndex)) { Error("'telemetry.webhook.hecIndex' has a control character in it; using the token's default index"); w.HecIndex = ""; }
    }

    /// <summary>The sourcetype a Splunk HEC envelope carries: the configured one, else <c>bruceedr:&lt;format&gt;</c>.</summary>
    public static string HecSourcetype(WebhookConfig w, string formatName)
        => string.IsNullOrWhiteSpace(w.HecSourcetype) ? "bruceedr:" + formatName.ToLowerInvariant() : w.HecSourcetype.Trim();

    /// <summary>A fingerprint as people paste it ("AB:CD ...", "ab cd") reduced to upper-case hex.</summary>
    internal static string NormalizeFingerprint(string? text)
        => new string((text ?? "").Where(c => c is not (':' or ' ' or '-' or '\t')).ToArray()).ToUpperInvariant();

    private static bool IsSha256Hex(string s) => s.Length == 64 && s.All(Uri.IsHexDigit);

    /// <summary>An RFC 9110 token: what a header name may be.</summary>
    internal static bool IsHeaderName(string name)
        => name.Length is > 0 and <= 128 &&
           name.All(c => c is > ' ' and < (char)127 && "\"(),/:;<=>?@[\\]{}".IndexOf(c) < 0);

    internal static bool LooksLikeCredential(string headerName)
    {
        string n = headerName.ToLowerInvariant();
        return CredentialWords.Any(w => n.Contains(w, StringComparison.Ordinal));
    }

    private static bool HasControl(string? s) => s is not null && s.Any(c => c < 0x20 || c == 0x7F);

    private static string Printable(string s)
        => new string(s.Take(64).Select(c => c < 0x20 || c == 0x7F ? '?' : c).ToArray());
}

/// <summary>
/// Reads the webhook's secret from where the config says it is. It is never in the config file itself, which every
/// user of the PC can read: it is in a file only SYSTEM and Administrators can read (the mechanism the control
/// token and the vault key use, <see cref="BruceEDR.Security.SecretFiles"/>), or in an environment variable.
/// </summary>
public static class WebhookSecret
{
    /// <summary>Longest secret accepted. A token or key is far shorter; a larger file is the wrong file.</summary>
    internal const int MaxBytes = 8192;

    /// <summary>Where <c>--set-webhook-secret</c> writes: beside the control token, in the agent's protected data folder.</summary>
    public static string DefaultFile =>
        Path.Combine(Environment.GetEnvironmentVariable("ProgramData") ?? @"C:\ProgramData", "BruceEDR", "webhook.secret");

    /// <summary>The full path of <c>telemetry.webhook.secretFile</c>; a relative one is beside the agent.</summary>
    public static string ResolveFile(string configured)
        => Path.IsPathRooted(configured) ? Path.GetFullPath(configured) : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, configured));

    /// <summary>
    /// The secret, or null with <paramref name="problem"/> saying why there is none. Returns an empty string, and no
    /// problem, when the config asks for no secret header at all. <paramref name="fileRisk"/> and
    /// <paramref name="environment"/> are test seams.
    /// </summary>
    public static string? Read(WebhookConfig w, out string? problem,
        Func<string, string?>? fileRisk = null, Func<string, string?>? environment = null)
    {
        problem = null;
        if (string.IsNullOrWhiteSpace(w.SecretHeader)) return "";

        if (!string.IsNullOrWhiteSpace(w.SecretFile))
        {
            string path;
            try { path = ResolveFile(w.SecretFile.Trim()); }
            catch (Exception ex) { problem = $"telemetry.webhook.secretFile is not a valid path ({ex.Message})"; return null; }
            if (BruceEDR.Security.SafePaths.FindLink(path) is { } link)
            {
                problem = $"the secret file {path} is reached through a link ({link}), so it is not read";
                return null;
            }
            if (!File.Exists(path))
            {
                problem = $"the secret file {path} does not exist. Create it from an administrator prompt with: BruceEDR.exe --set-webhook-secret";
                return null;
            }
            try
            {
                // Opened before its permissions are judged: an account that may not open it at all (a console that is
                // not elevated) is told to elevate, not that the file is unsafe.
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                if ((fileRisk ?? FileRisk)(path) is { } risk)
                {
                    problem = $"the secret file {path} is not private ({risk}), so it is not used. Create it again from an " +
                              "administrator prompt with: BruceEDR.exe --set-webhook-secret";
                    return null;
                }
                if (fs.Length > MaxBytes) { problem = $"the secret file {path} is larger than {MaxBytes} bytes; that is not a token"; return null; }
                var buffer = new byte[(int)fs.Length];
                int read = 0;
                while (read < buffer.Length)
                {
                    int n = fs.Read(buffer, read, buffer.Length - read);
                    if (n <= 0) break;
                    read += n;
                }
                return Clean(Encoding.UTF8.GetString(buffer, 0, read), "the secret file " + path, out problem);
            }
            catch (UnauthorizedAccessException)
            {
                problem = $"the secret file {path} cannot be read by this account. Only SYSTEM and Administrators can read it: " +
                          "run this from an administrator prompt (the installed service runs as SYSTEM and can read it)";
                return null;
            }
            catch (Exception ex) when (ex is IOException or System.Security.SecurityException)
            {
                problem = $"the secret file {path} could not be read ({ex.GetType().Name}: {ex.Message})";
                return null;
            }
        }

        if (!string.IsNullOrWhiteSpace(w.SecretEnv))
        {
            string name = w.SecretEnv.Trim();
            string? value = (environment ?? Environment.GetEnvironmentVariable)(name);
            if (string.IsNullOrWhiteSpace(value))
            {
                problem = $"the environment variable {name} (telemetry.webhook.secretEnv) is not set for this process. A service " +
                          "reads its environment when it starts: set the variable for the machine, then restart the service";
                return null;
            }
            return Clean(value, "the environment variable " + name, out problem);
        }

        problem = $"telemetry.webhook.secretHeader is '{w.SecretHeader}' but neither secretFile nor secretEnv says where the secret is";
        return null;
    }

    private static string? Clean(string raw, string source, out string? problem)
    {
        problem = null;
        // A text editor adds a byte order mark and a line end; neither is part of a token.
        string secret = raw.Trim().Trim('\uFEFF').Trim();
        if (secret.Length == 0) { problem = source + " is empty"; return null; }
        if (secret.Any(c => c < 0x20 || c == 0x7F))
        {
            problem = source + " holds more than one line or a control character; a header value is one line";
            return null;
        }
        return secret;
    }

    /// <summary>
    /// Null when only SYSTEM, Administrators and TrustedInstaller can change or read <paramref name="path"/>, else
    /// who else can. The write half is the check the config file and the safe-process lists pass
    /// (<see cref="BruceEDR.Driver.KernelPolicy.WriteRiskOfNearest"/>).
    /// </summary>
    internal static string? FileRisk(string path)
    {
        if (!OperatingSystem.IsWindows()) return null;
        return BruceEDR.Driver.KernelPolicy.WriteRiskOfNearest(path) ?? ReadRisk(path, allowCurrentUser: false);
    }

    /// <summary>Who, beside the administrative accounts, the file's permissions let read it; null when nobody.</summary>
    internal static string? ReadRisk(string path, bool allowCurrentUser)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            SecurityIdentifier? me = null;
            if (allowCurrentUser) { using var id = WindowsIdentity.GetCurrent(); me = id.User; }
            var security = new FileInfo(path).GetAccessControl();
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                if (rule.IdentityReference is not SecurityIdentifier sid) continue;
                if (BruceEDR.Security.SafePaths.IsAdministrative(sid) || sid.Value == "S-1-3-4" || (me is not null && sid.Equals(me))) continue;
                if ((rule.FileSystemRights & FileSystemRights.ReadData) != 0)
                    return "it can be read by " + Describe(sid);
            }
            return null;
        }
        catch (Exception ex) { return $"its permissions could not be read ({ex.GetType().Name})"; }
    }

    private static string Describe(SecurityIdentifier sid)
    {
        try { return sid.Translate(typeof(NTAccount)).Value; }
        catch (Exception) { return sid.Value; }
    }

    /// <summary>
    /// Writes <paramref name="secret"/> to <paramref name="path"/> (the default place when null) so that only SYSTEM
    /// and Administrators can read it, replacing an older one. Returns null, or why it could not.
    /// </summary>
    public static string? Write(string secret, string? path = null)
    {
        string? clean = Clean(secret, "the secret", out string? problem);
        if (clean is null) return problem;
        if (Encoding.UTF8.GetByteCount(clean) > MaxBytes) return $"the secret is longer than {MaxBytes} bytes";
        try
        {
            string full = path is null ? DefaultFile : Path.GetFullPath(path);
            // The folder is created private and a user-owned one is refused, as for the control token beside it.
            BruceEDR.Security.SafePaths.RequirePrivateDirectory(Path.GetDirectoryName(full)!, requireAdministrativeOwner: true);
            BruceEDR.Security.SafePaths.ReplacePrivateFile(full, Encoding.UTF8.GetBytes(clean + Environment.NewLine));
            return null;
        }
        catch (Exception ex) { return ex.Message; }
    }
}

/// <summary>
/// Builds the off-box sinks from the config. The agent and <c>--test-outputs</c> both build them here, so the test
/// sends exactly what the agent would: the same format, headers, secret, envelope, TLS checks and host restriction.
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

    public static WebhookSink Webhook(WebhookConfig c, IEventFormatter formatter)
        => Webhook(c, formatter, Environment.MachineName, null, null);

    /// <summary>Test seam: the host name the envelope carries, the two <see cref="WebhookSecret.Read"/> seams, and DNS.</summary>
    internal static WebhookSink Webhook(WebhookConfig c, IEventFormatter formatter, string hostName,
        Func<string, string?>? fileRisk, Func<string, string?>? environment, Func<string, System.Net.IPAddress[]>? resolve = null)
    {
        bool cef = string.Equals(formatter.Name, "cef", StringComparison.OrdinalIgnoreCase);
        string? secret = WebhookSecret.Read(c, out string? secretProblem, fileRisk, environment);
        bool hec = string.Equals(c.Envelope, WebhookEnvelopes.SplunkHec, StringComparison.OrdinalIgnoreCase);
        string sourcetype = OutputSettings.HecSourcetype(c, formatter.Name);
        var options = new WebhookOptions
        {
            Headers = (c.Headers ?? Array.Empty<WebhookHeaderConfig>())
                .Where(h => h is not null && !string.IsNullOrWhiteSpace(h.Name))
                .Select(h => new KeyValuePair<string, string>(h.Name.Trim(), h.Value ?? "")).ToArray(),
            SecretHeader = (c.SecretHeader ?? "").Trim(),
            SecretPrefix = c.SecretPrefix ?? "",
            Secret = secret ?? "",
            SecretProblem = secretProblem,
            AllowSecretOverHttp = c.AllowSecretOverHttp,
            Envelope = hec ? (e, rendered) => SplunkHec.Wrap(e, rendered, !cef, hostName, c.HecSource ?? "", sourcetype, c.HecIndex ?? "") : null,
            EnvelopeName = hec ? "Splunk HEC (sourcetype " + sourcetype + ")" : "",
        };
        Func<BruceEvent, string>? render = IsNative(formatter) ? null : formatter.Format;
        string contentType = cef ? "text/plain" : "application/json";
        return resolve is null
            ? new WebhookSink(c.Url, render, contentType, options)
            : new WebhookSink(c.Url, render, contentType, resolve, options);
    }

    private static bool IsNative(IEventFormatter f) => string.Equals(f.Name, "native", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The syslog TLS and webhook header, secret and envelope settings that differ between two configs. The sinks are
    /// built once at start, so a hot reload cannot apply these: the host names them so nobody believes it did.
    /// (The secret itself is read at start too: after changing the secret file, restart the agent.)
    /// </summary>
    public static IReadOnlyList<string> RestartRequiredChanges(TelemetryConfig old, TelemetryConfig next)
    {
        var changed = new List<string>();
        void Text(string name, string? a, string? b) { if (!string.Equals(a ?? "", b ?? "", StringComparison.Ordinal)) changed.Add(name); }
        void Flag(string name, bool a, bool b) { if (a != b) changed.Add(name); }

        Flag("telemetry.syslog.tlsValidateCertificate", old.Syslog.TlsValidateCertificate, next.Syslog.TlsValidateCertificate);
        Text("telemetry.syslog.tlsServerName", old.Syslog.TlsServerName, next.Syslog.TlsServerName);
        Text("telemetry.syslog.tlsCertificateSha256", old.Syslog.TlsCertificateSha256, next.Syslog.TlsCertificateSha256);

        static string Headers(WebhookConfig w) => string.Join("\n", (w.Headers ?? Array.Empty<WebhookHeaderConfig>())
            .Where(h => h is not null).Select(h => h.Name + ": " + h.Value));
        var ow = old.Webhook; var nw = next.Webhook;
        Text("telemetry.webhook.headers", Headers(ow), Headers(nw));
        Text("telemetry.webhook.secretHeader", ow.SecretHeader, nw.SecretHeader);
        Text("telemetry.webhook.secretPrefix", ow.SecretPrefix, nw.SecretPrefix);
        Text("telemetry.webhook.secretFile", ow.SecretFile, nw.SecretFile);
        Text("telemetry.webhook.secretEnv", ow.SecretEnv, nw.SecretEnv);
        Flag("telemetry.webhook.allowSecretOverHttp", ow.AllowSecretOverHttp, nw.AllowSecretOverHttp);
        Text("telemetry.webhook.envelope", ow.Envelope, nw.Envelope);
        Text("telemetry.webhook.hecSourcetype", ow.HecSourcetype, nw.HecSourcetype);
        Text("telemetry.webhook.hecSource", ow.HecSource, nw.HecSource);
        Text("telemetry.webhook.hecIndex", ow.HecIndex, nw.HecIndex);
        return changed;
    }
}

/// <summary>
/// The body Splunk's HTTP Event Collector takes at <c>/services/collector/event</c>: the event under
/// <c>"event"</c>, and beside it the metadata Splunk indexes it under. The time is the event's own, in seconds
/// since 1970 with milliseconds, so Splunk does not have to find a timestamp inside the event.
/// </summary>
public static class SplunkHec
{
    /// <param name="rendered">The event as the configured format renders it.</param>
    /// <param name="renderedIsJson">True for native, ECS and OCSF (sent as a JSON object); false for CEF (sent as a string).</param>
    public static string Wrap(BruceEvent e, string rendered, bool renderedIsJson, string host, string source, string sourcetype, string index)
        => SchemaUtil.WriteObject(w =>
        {
            long ms = SchemaUtil.UnixMs(e.TimeUtc);
            if (ms > 0) w.WriteNumber("time", ms / 1000m);
            if (host.Length > 0) w.WriteString("host", host);
            if (source.Length > 0) w.WriteString("source", source);
            if (sourcetype.Length > 0) w.WriteString("sourcetype", sourcetype);
            if (index.Length > 0) w.WriteString("index", index);
            w.WritePropertyName("event");
            if (renderedIsJson && IsJsonObject(rendered)) w.WriteRawValue(rendered, skipInputValidation: true);
            else w.WriteStringValue(rendered);
        });

    private static bool IsJsonObject(string text)
    {
        try { using var doc = JsonDocument.Parse(text); return doc.RootElement.ValueKind == JsonValueKind.Object; }
        catch (JsonException) { return false; }
    }
}
