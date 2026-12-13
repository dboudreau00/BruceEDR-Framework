using BruceEDR.Configuration;

namespace BruceEDR.Telemetry;

/// <summary>
/// Sends one clearly marked test event through every output the config switches on, and says per output what
/// happened. It builds the sinks with <see cref="OutputSinks"/>, as the agent does, so a pass here means the
/// agent's own events will arrive. It never sends to an output that is off, never writes a test line into the
/// incident file or the audit chain, and starts no monitor.
/// </summary>
public static class OutputTester
{
    /// <summary>
    /// Runs the test. <paramref name="resolvePath"/> turns a config-relative path into a full one; <paramref name="baseDirectory"/> is the
    /// folder a relative <c>telemetry.webhook.secretFile</c> is read from (null: beside this program).
    /// </summary>
    public static IReadOnlyList<OutputTestResult> Run(BruceConfig config, BruceEvent testEvent, Func<string, string> resolvePath, string? baseDirectory = null)
    {
        var t = config.Telemetry;
        var formatter = EventFormatters.Resolve(t.Format);
        var results = new List<OutputTestResult>();

        string jsonl = resolvePath(t.JsonlPath);
        try
        {
            JsonlSink.CheckWritable(jsonl);
            results.Add(new("event log", jsonl, OutputTestStatus.Ok,
                "The file can be written. No test line was added to it, so the incident history stays as it is."));
        }
        catch (Exception ex)
        {
            results.Add(new("event log", jsonl, OutputTestStatus.Failed, ex.Message,
                "Check telemetry.jsonlPath: the folder must exist and the account the agent runs as must be able to write there."));
        }

        results.Add(new("audit log", resolvePath(t.AuditPath), OutputTestStatus.NotTested,
            "Not written to by this test: only the running agent may append to the tamper-evident chain. " +
            "To check it, use 'verify' in the analyst console or GET /api/v1/audit/verify."));

        results.Add(Syslog(t.Syslog, formatter, testEvent));
        results.Add(Webhook(t.Webhook, formatter, testEvent, baseDirectory));
        return results;
    }

    private static OutputTestResult Syslog(SyslogConfig c, IEventFormatter formatter, BruceEvent e)
    {
        string where = $"{c.Protocol} {c.Host}:{c.Port}";
        if (!c.Enabled)
            return new("syslog", where, OutputTestStatus.Off, "telemetry.syslog.enabled is false; nothing was sent.");
        if (string.IsNullOrWhiteSpace(c.Host))
            return new("syslog", where, OutputTestStatus.Failed, "telemetry.syslog.host is empty.", "Write the syslog server's name or address there.");

        using var sink = OutputSinks.Syslog(c, formatter);
        string? error = sink.SendNow(e);
        if (error is not null)
            return new("syslog", where, OutputTestStatus.Failed, error, SyslogAdvice(c, error));

        string sent = $"Sent 1 test event as an RFC 5424 message, payload format {formatter.Name}. ";
        string detail = c.Protocol switch
        {
            "tls" => sent + "The TLS handshake succeeded and " +
                     (c.TlsCertificateSha256.Length > 0 ? "the server presented the pinned certificate. "
                         : c.TlsValidateCertificate ? "the server's certificate was validated. "
                         : "the server's certificate was NOT checked (tlsValidateCertificate is false). ") +
                     "Syslog has no acknowledgement, so confirm on the server that the event arrived.",
            "tcp" => sent + "The server accepted the connection. It is not encrypted, and syslog has no " +
                     "acknowledgement, so confirm on the server that the event arrived.",
            _ => sent + "UDP gives no answer at all: this only shows the datagram left this PC. Confirm on the server that it arrived.",
        };
        return new("syslog", where, OutputTestStatus.Ok, detail);
    }

    private static OutputTestResult Webhook(WebhookConfig c, IEventFormatter formatter, BruceEvent e, string? baseDirectory)
    {
        if (!c.Enabled)
            return new("webhook", "(off)", OutputTestStatus.Off, "telemetry.webhook.enabled is false; nothing was sent.");
        if (string.IsNullOrWhiteSpace(c.Url))
            return new("webhook", "(no URL)", OutputTestStatus.Failed, "telemetry.webhook.url is empty, so the agent sends nothing to a webhook.",
                "Write the full https:// address of the receiver there.");

        using var sink = OutputSinks.Webhook(c, formatter, baseDirectory);
        string where = sink.Health.Name["webhook ".Length..];
        string? error = sink.SendNow(e);
        if (error is not null)
            return new("webhook", where, OutputTestStatus.Failed, error, WebhookAdvice(c, error));
        return new("webhook", where, OutputTestStatus.Ok,
            $"Sent 1 test event by HTTP POST, payload format {formatter.Name}; {sink.Describe()}. The server answered HTTP {sink.LastStatusCode}.");
    }

    internal static string SyslogAdvice(SyslogConfig c, string error)
    {
        if (error.Contains("refused by BruceEDR", StringComparison.Ordinal))
            return "The server answered, but its certificate was not accepted; the reason above says which setting to change. " +
                   "Nothing was sent.";
        if (error.Contains("handshake", StringComparison.OrdinalIgnoreCase))
            return "The port answered but did not complete a TLS 1.2 or 1.3 handshake. Check that the port is the server's TLS " +
                   $"syslog listener (normally {OutputSettings.SyslogTlsPort}), not its plain TCP one.";
        if (c.Protocol == "udp")
            return "Check telemetry.syslog.host: the name must resolve from this PC.";
        return "Nothing accepted the connection. Check the host and port, that the syslog server is listening on " +
               $"{c.Protocol.ToUpperInvariant()} there, and the firewall on both machines.";
    }

    internal static string WebhookAdvice(WebhookConfig c, string error)
    {
        bool Has(string s) => error.Contains(s, StringComparison.OrdinalIgnoreCase);
        if (Has("the webhook is not sending"))
            return "Nothing was sent. Fix what the line above names, then run this test again.";
        if (Has("HTTP 401") || Has("HTTP 403"))
            return "The server refused the credentials. Check the secret (BruceEDR.exe --set-webhook-secret), " +
                   "telemetry.webhook.secretHeader and secretPrefix: Splunk HEC wants the header Authorization and the prefix " +
                   "\"Splunk \", Elasticsearch wants Authorization and \"ApiKey \". A prefix needs its trailing space.";
        if (Has("HTTP 404"))
            return "The server is there but the path is not. Splunk HEC listens at /services/collector/event; Elasticsearch takes " +
                   "documents at /<data stream or index>/_doc.";
        if (Has("HTTP 400"))
            return "The server did not accept the body. Check that telemetry.format and telemetry.webhook.envelope are what it " +
                   "expects: Splunk HEC needs the envelope \"splunk-hec\"; Elasticsearch needs format \"ecs\" and no envelope.";
        if (Has("HTTP 5"))
            return "The server had a problem of its own. Look at its logs; the request reached it.";
        if (Has("certificate") || Has("SSL") || Has("TLS"))
            return "This PC does not trust the server's certificate. Import the server's CA certificate into the Local Machine " +
                   "'Trusted Root Certification Authorities' store, or give the server a certificate from a CA Windows trusts. " +
                   "The webhook never switches certificate checks off.";
        if (Has("not a valid http"))
            return "telemetry.webhook.url must be a full address that starts with https:// (or http://).";
        if (Has("safety policy"))
            return "The request was stopped before it left this PC by the agent's outbound rules (see the reason above). The " +
                   "webhook only ever talks to the host in telemetry.webhook.url and does not follow redirects.";
        if (Has("timed out") || Has("timeout") || Has("canceled"))
            return "No answer within 10 seconds. Check the host and port, and the firewall on both machines.";
        return "The server could not be reached. Check the host name and port in telemetry.webhook.url, that the receiver is " +
               "running, and the firewall on both machines.";
    }
}
