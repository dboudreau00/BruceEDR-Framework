using BruceEDR.Companions;
using BruceEDR.Configuration;

namespace BruceEDR.Telemetry;

/// <summary>
/// Since 3.9 the core writes its own incident log and audit chain and nothing more: the syslog and webhook outputs are sent by the
/// Forwarder companion. A config that switches one on while the Forwarder is not running would otherwise look as if it worked, so the
/// core says so once when it starts and once on each reload.
/// </summary>
public static class ForwarderNotice
{
    /// <summary>Where the notice and the doctor tell a person to go.</summary>
    public const string Fix = "Add the Forwarder feature with the BruceEDR installer, or run BruceEDR.Forwarder.exe --install from an administrator prompt (docs/COMPANIONS.md).";

    /// <summary>True when the config switches on an output only the Forwarder can send.</summary>
    public static bool OutputsWanted(TelemetryConfig t)
        => t.Syslog.Enabled || (t.Webhook.Enabled && !string.IsNullOrWhiteSpace(t.Webhook.Url));

    /// <summary>
    /// The sentence to log, or null when nothing needs saying: no SIEM output is on, or the Forwarder is running. Pure, so a test can
    /// give it any reading of the status file.
    /// </summary>
    public static string? Message(TelemetryConfig t, CompanionStatusReading forwarder)
    {
        if (!OutputsWanted(t) || forwarder.Running) return null;
        var on = new List<string>();
        if (t.Syslog.Enabled) on.Add("syslog");
        if (t.Webhook.Enabled && !string.IsNullOrWhiteSpace(t.Webhook.Url)) on.Add("webhook");
        return $"{string.Join(" and ", on)} (telemetry) {(on.Count == 1 ? "is" : "are")} sent by the Forwarder companion, which is not running, " +
               $"so nothing is being sent there. {Fix}";
    }

    /// <summary>Test seam: how the Forwarder's status file is read. Null reads this PC's.</summary>
    internal static Func<CompanionStatusReading>? StatusReader { get; set; }

    /// <summary>Logs <see cref="Message"/> as one Info event. Reads only the Forwarder's status file, and only when an output is on.</summary>
    public static void Log(TelemetryConfig t, Action<string> info, Func<CompanionStatusReading>? read = null)
    {
        if (!OutputsWanted(t)) return;
        try
        {
            if (Message(t, (read ?? StatusReader ?? (() => CompanionStatusFile.Read(CompanionNames.Forwarder)))()) is { } message) info(message);
        }
        catch { /* a notice must never stop the engine from starting */ }
    }
}
