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

    /// <summary>What to do when the Forwarder is installed and stopped.</summary>
    public const string StartFix = "Start it from an administrator prompt: sc start BruceEDRForwarder (BruceEDR.Forwarder.exe --doctor says what it needs).";

    /// <summary>
    /// How long an installed Forwarder is given to start before the notice: its service starts after the core's at boot, on purpose, and
    /// its status file is still the one from before the restart.
    /// </summary>
    public static readonly TimeSpan StartGrace = TimeSpan.FromMinutes(5);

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
        bool installed = forwarder.Freshness == CompanionFreshness.Stale;
        return $"{string.Join(" and ", on)} (telemetry) {(on.Count == 1 ? "is" : "are")} sent by the Forwarder companion, which is {(installed ? "installed and " : "")}not running, " +
               $"so nothing is being sent there. {(installed ? StartFix : Fix)}";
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

    /// <summary>
    /// Says <see cref="Message"/> as one Info event: at once when the Forwarder is not installed or its status cannot be read, and after
    /// <paramref name="grace"/> (<see cref="StartGrace"/>) when it is installed and not running, if it is still not running then. Returns
    /// the later look, which the composition ends when it stops or reloads; null when there is none. <paramref name="config"/> is read
    /// again at the later look. Reads only the Forwarder's status file, and only when an output is on. Never throws: a notice must never
    /// stop the engine from starting.
    /// </summary>
    public static IDisposable? Start(Func<TelemetryConfig> config, Action<string> info, Func<CompanionStatusReading>? read = null, TimeSpan? grace = null)
    {
        try
        {
            var t = config();
            if (!OutputsWanted(t)) return null;
            var reader = read ?? StatusReader ?? (() => CompanionStatusFile.Read(CompanionNames.Forwarder));
            var forwarder = reader();
            if (forwarder.Freshness == CompanionFreshness.Stale) return new LaterLook(config, info, reader, grace ?? StartGrace);
            if (Message(t, forwarder) is { } message) info(message);
        }
        catch { /* a notice must never stop the engine from starting */ }
        return null;
    }

    /// <summary>The look after the grace time. Once it is disposed it never logs.</summary>
    private sealed class LaterLook : IDisposable
    {
        private readonly object _gate = new();
        private readonly Timer _timer;
        private bool _done;

        public LaterLook(Func<TelemetryConfig> config, Action<string> info, Func<CompanionStatusReading> read, TimeSpan after)
        {
            _timer = new Timer(_ =>
            {
                lock (_gate)
                {
                    if (_done) return;
                    _done = true;
                    try { if (Message(config(), read()) is { } message) info(message); }
                    catch { /* a notice must never break the engine */ }
                }
            }, null, after, Timeout.InfiniteTimeSpan);
        }

        public void Dispose()
        {
            lock (_gate) _done = true;
            _timer.Dispose();
        }
    }
}
