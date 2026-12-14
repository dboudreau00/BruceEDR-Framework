using System.Text.Json;
using BruceEDR.Configuration;

namespace BruceEDR.Telemetry;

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

    /// <param name="baseDirectory">The folder a relative <c>secretFile</c> is read from: the agent's, which is not the Forwarder's own.</param>
    public static WebhookSink Webhook(WebhookConfig c, IEventFormatter formatter, string? baseDirectory = null)
        => Webhook(c, formatter, Environment.MachineName, null, null, null, baseDirectory);

    /// <summary>Test seam: the host name the envelope carries, the two <see cref="WebhookSecret.Read"/> seams, and DNS.</summary>
    internal static WebhookSink Webhook(WebhookConfig c, IEventFormatter formatter, string hostName,
        Func<string, string?>? fileRisk, Func<string, string?>? environment, Func<string, System.Net.IPAddress[]>? resolve = null,
        string? baseDirectory = null)
    {
        bool cef = string.Equals(formatter.Name, "cef", StringComparison.OrdinalIgnoreCase);
        string? secret = WebhookSecret.Read(c, out string? secretProblem, fileRisk, environment, baseDirectory);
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
