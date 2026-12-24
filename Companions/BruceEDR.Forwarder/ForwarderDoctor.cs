using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Telemetry;

namespace BruceEDR.ForwarderExe;

/// <summary>
/// <c>BruceEDR.Forwarder.exe --doctor</c>: whether this PC is ready to send events to a SIEM. It reads the config, the secret file's
/// permissions and the status file, and sends nothing (no DNS lookup, no connection): <c>--test-outputs</c> is the command that sends
/// one test event. Exit code 0 ready, 1 warnings, 2 problems.
/// </summary>
internal static class ForwarderDoctor
{
    public static int Run(TextWriter output, string configPath, string installDirectory,
        Func<string, string?>? secretFileRisk = null, Func<string, string?>? environment = null, CompanionPaths? paths = null,
        Func<string, string?>? configWriteRisk = null)
    {
        int worst = 0;
        void Say(string tag, string text, string? fix = null, int level = 0)
        {
            worst = Math.Max(worst, level);
            output.WriteLine($"[{tag}] {text}");
            if (fix is not null) output.WriteLine("       What to do: " + fix);
        }
        void Ok(string text) => Say(" OK ", text);
        void Info(string text, string? fix = null) => Say("INFO", text, fix);
        void Warn(string text, string? fix = null) => Say("WARN", text, fix, 1);
        void Problem(string text, string? fix = null) => Say("FAIL", text, fix, 2);

        output.WriteLine("BruceEDR Forwarder doctor (reads only: it sends nothing and changes nothing)");
        output.WriteLine($"Config: {configPath}");
        output.WriteLine();

        // The config decides where events go, so a file a standard user can change is not used (the service refuses it too).
        if (ConfigLoader.TrustProblem(configPath, configWriteRisk) is { } trust)
        {
            Problem($"The config is not protected ({trust}), so the Forwarder does not start on it: anyone who can change it could aim your events, and the webhook's secret, at a server of their choosing.",
                $"From an administrator prompt: icacls \"{configPath}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *S-1-5-32-545:R");
            return worst;
        }
        BruceConfig config;
        var notes = new List<string>();
        try { config = ConfigLoader.Load(configPath, notes.Add); }
        catch (Exception ex)
        {
            Problem($"The config cannot be used: {ex.Message}", "Fix bruce.config.json (BruceEDR.exe --doctor says what is wrong with it).");
            return worst;
        }
        foreach (var n in notes) Info("config: " + n);

        var t = config.Telemetry;
        Ok($"The config is readable and only administrators can change it. Events are formatted as '{EventFormatters.Resolve(t.Format).Name}' (telemetry.format).");

        bool any = false;
        if (t.Syslog.Enabled)
        {
            any = true;
            if (string.IsNullOrWhiteSpace(t.Syslog.Host))
                Problem("Syslog is on but telemetry.syslog.host is empty, so nothing is sent.", "Set telemetry.syslog.host to your collector, or turn syslog off.");
            else
            {
                Ok($"Syslog is on: {t.Syslog.Host}:{t.Syslog.Port} over {t.Syslog.Protocol}.");
                if (t.Syslog.Protocol == "udp") Info("UDP gives no answer, so a lost datagram is never noticed.", "Use tcp or tls if you need to know that events arrive.");
                if (t.Syslog.Protocol == "tls" && !t.Syslog.TlsValidateCertificate && string.IsNullOrEmpty(t.Syslog.TlsCertificateSha256))
                    Warn("syslog over TLS does not check the server's certificate, so any server can pose as yours.",
                        "Pin the certificate with telemetry.syslog.tlsCertificateSha256, or turn telemetry.syslog.tlsValidateCertificate back on.");
            }
        }
        if (t.Webhook.Enabled)
        {
            any = true;
            WebhookChecks(t.Webhook, installDirectory, secretFileRisk, environment, Ok, Info, Warn, Problem);
        }
        if (!any)
            Info("No SIEM output is switched on (telemetry.syslog.enabled and telemetry.webhook.enabled are false), so the Forwarder has nothing to send.",
                "To send events to a SIEM, see telemetry.syslog and telemetry.webhook in bruce.config.json (docs/SIEM.md has a recipe per product).");
        else
            Info("This check sent nothing, so it does not know whether the server answers.", "BruceEDR.Forwarder.exe --test-outputs sends one marked test event to each output that is on.");

        // The Forwarder itself, and whether the core's door is there to listen at.
        var reading = CompanionStatusFile.Read(paths ?? CompanionPaths.Machine, CompanionNames.Forwarder);
        output.WriteLine();
        output.WriteLine(CompanionStatusFile.Describe(CompanionNames.Forwarder, reading));
        if (reading.Running && reading.Status is { } s)
        {
            if (s.Hub != "connected") Warn("The Forwarder is running but is not connected to the core, so it receives no events.", "Start BruceEDR (the core). The Forwarder connects by itself within 30 seconds.");
            if (!string.IsNullOrWhiteSpace(s.LastProblem)) Warn("The Forwarder reports a problem: " + s.LastProblem);
        }
        else if (any)
            Info("The Forwarder is not running now.", "BruceEDR.Forwarder.exe --install (administrator) installs and starts its service, or use --console to try it in this window.");
        if (!config.Companions.Hub.Enabled)
            Warn("companions.hub.enabled is false, so the core opens no door and the Forwarder receives no events.", "Set companions.hub.enabled to true in bruce.config.json and restart BruceEDR.");

        output.WriteLine();
        output.WriteLine(worst == 0 ? "Result: ready." : worst == 1 ? "Result: ready, with warnings." : "Result: not ready; fix the lines marked FAIL.");
        return worst;
    }

    private static void WebhookChecks(WebhookConfig w, string installDirectory, Func<string, string?>? secretFileRisk, Func<string, string?>? environment,
        Action<string> ok, Action<string, string?> info, Action<string, string?> warn, Action<string, string?> problem)
    {
        if (string.IsNullOrWhiteSpace(w.Url))
        {
            problem("The webhook is on but telemetry.webhook.url is empty, so nothing is sent.", "Set telemetry.webhook.url, or turn the webhook off.");
            return;
        }
        if (!Uri.TryCreate(w.Url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            problem("The webhook is on but telemetry.webhook.url is not a web address.", "Use a full https:// address.");
            return;
        }
        if (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback)
            warn($"The webhook sends to {uri.Host} over plain http: anyone on the path can read the events.", "Use an https:// address.");
        else
            ok($"The webhook is on and sends to {uri.Host}.");

        if (uri.UserInfo.Length > 0)
            warn("telemetry.webhook.url holds a user name or password. Every user of this PC can read the config file." +
                 (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback && !w.AllowSecretOverHttp ? " It is not sent, because the address is plain http." : ""),
                "Take it out of the address. Set telemetry.webhook.secretHeader to Authorization and telemetry.webhook.secretPrefix to \"Basic \", then store the base64 form of user:password with BruceEDR.Forwarder.exe --set-webhook-secret as administrator.");

        string header = (w.SecretHeader ?? "").Trim();
        if (header.Length == 0)
        {
            info("The webhook sends no secret header.", "If the receiver wants a token (Splunk HEC, an API key): set telemetry.webhook.secretHeader, then run BruceEDR.Forwarder.exe --set-webhook-secret as administrator.");
            return;
        }
        bool fromFile = !string.IsNullOrWhiteSpace(w.SecretFile);
        string where = fromFile ? $"the file {w.SecretFile.Trim()} (telemetry.webhook.secretFile)"
            : !string.IsNullOrWhiteSpace(w.SecretEnv) ? $"the environment variable {w.SecretEnv.Trim()} (telemetry.webhook.secretEnv)"
            : "nowhere: neither telemetry.webhook.secretFile nor telemetry.webhook.secretEnv is set";

        // The file's own permissions, said separately: a secret that anyone on the PC can read is no secret.
        if (fromFile)
        {
            try
            {
                string path = WebhookSecret.ResolveFile(w.SecretFile.Trim(), installDirectory);
                if (File.Exists(path) && (secretFileRisk ?? WebhookSecret.FileRisk)(path) is { } risk)
                    problem($"The secret file {path} is not private ({risk}), so the Forwarder does not use it.",
                        "Create it again from an administrator prompt with: BruceEDR.Forwarder.exe --set-webhook-secret");
            }
            catch (Exception ex) { warn($"The secret file's permissions could not be checked ({ex.GetType().Name}).", null); }
        }
        string? why;
        WebhookSecret.Read(w, out why, secretFileRisk, environment, installDirectory);
        if (why is null) ok($"The webhook's secret for the '{header}' header can be read from {where}. Its value is not shown.");
        else if (fromFile && why.Contains("cannot be read by this account", StringComparison.Ordinal))
            info($"Not checked: the webhook's secret is in {where}, which only SYSTEM and administrators may read.", "Run this from an administrator prompt to check it.");
        else
            problem($"The webhook is to send a secret in the '{header}' header, but the secret cannot be used: {why}. The Forwarder sends nothing to the webhook until it can.",
                fromFile || string.IsNullOrWhiteSpace(w.SecretEnv)
                    ? "From an administrator prompt: BruceEDR.Forwarder.exe --set-webhook-secret (it stores the secret where only SYSTEM and administrators can read it and prints the path to put in telemetry.webhook.secretFile). The Forwarder notices the change by itself."
                    : $"Set the variable {w.SecretEnv.Trim()} for the machine and restart the Forwarder service, or use a secret file instead.");

        if (uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback)
        {
            if (w.AllowSecretOverHttp)
                warn($"The '{header}' secret is sent to {uri.Host} over plain http (telemetry.webhook.allowSecretOverHttp is true): anyone on the path can read it and reuse it.",
                    "Use an https:// address and set telemetry.webhook.allowSecretOverHttp back to false.");
            else
                problem($"The webhook address is plain http, so the Forwarder refuses to send the '{header}' secret to {uri.Host} and sends nothing to the webhook.",
                    "Use an https:// address. Only on a lab network where that is acceptable: set telemetry.webhook.allowSecretOverHttp to true.");
        }
    }
}
