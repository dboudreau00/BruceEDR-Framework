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

    /// <summary>
    /// What keeps events from syslog or the webhook now, as the Forwarder's status file says, or null when they are being sent or no such
    /// output is on. The core sends nothing itself, so a status that lists only the core's own logs said all is well over a dead output.
    /// </summary>
    public static string? Problem(TelemetryConfig t)
    {
        if (!OutputsWanted(t)) return null;
        CompanionStatusReading reading;
        try { reading = (StatusReader ?? (() => CompanionStatusFile.Read(CompanionNames.Forwarder)))(); }
        catch (Exception ex) { return $"the Forwarder's status could not be read ({ex.GetType().Name}), so nobody knows whether events reach syslog or the webhook"; }
        if (reading.Freshness == CompanionFreshness.Unreadable)
            return $"the Forwarder's status could not be read ({reading.Problem}), so nobody knows whether events reach syslog or the webhook";
        if (Message(t, reading) is { } notRunning) return notRunning;
        if (reading.Status is { } s && !string.IsNullOrWhiteSpace(s.LastProblem)) return "the Forwarder reports: " + s.LastProblem;
        if (reading.Status is { State: CompanionStates.Degraded }) return "the Forwarder reports that something it should do is not working";
        return reading.Status is { Hub: not "connected" } ? "the Forwarder is running but not connected to the core, so nothing is being sent" : null;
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
