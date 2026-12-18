using BruceEDR.Companions;
using BruceEDR.Core;
using BruceEDR.Response;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

public sealed partial class Composition
{
    /// <summary>
    /// Closes the companion hub, before the engine and the sinks go, and tells the incident file the number of the last event of
    /// this run (<see cref="HubStopLine"/>) and which events a companion that
    /// follows the stream had not been handed by then (#90): the Forwarder had not sent them to the SIEM, the antivirus bridge had
    /// not given their verdicts a second opinion. The records are written by the host's stop, with its own, so they are counted in
    /// its "shutdown complete" line and bound by the same time limit. The hub stops first, so none of this reaches a companion.
    /// </summary>
    internal void StopCompanionHub()
    {
        var hub = CompanionHub;
        if (hub is null) return;
        bool listening = false;
        try { listening = hub.Listening; } catch { }
        try { hub.Dispose(); } catch { }
        // A run that no companion connected to has no numbers anyone needs: its start line was never written either (U14).
        if (!listening || !hub.AnyConnected) return;
        try
        {
            // After the stop: it hands a companion the events it had not had before it says goodbye, so what each one had been
            // handed is only known once the goodbyes are said (taken before, every stop looked like events had been lost).
            var after = hub.Status();
            long last = after.Seq;
            Log.Info(HubStopLine(after, last));
            foreach (var record in UndeliveredAtStop(after, last)) Host.AddShutdownRecord(record);
        }
        catch (Exception ex) { Log.Error("companion hub: what was not handed over at the stop could not be recorded", ex); }
    }

    /// <summary>
    /// The number of the last event of this run and how far each companion that follows the stream had been handed it. With the
    /// next run's first number (<see cref="StartCompanionHub"/>) it tells which numbers of a gap reported after a restart were events.
    /// </summary>
    internal static string HubStopLine(CompanionHubStatus before, long last)
    {
        var followers = before.Clients.Where(c => c.Subscribed).ToList();
        string handed = followers.Count == 0
            ? "no companion was following the event stream"
            : string.Join("; ", followers.Select(c =>
                c.LastSentSeq >= last ? $"the {CompanionLabel(c.Name)} had been handed every event"
                : c.LastSentSeq > 0 ? $"the {CompanionLabel(c.Name)} had been handed events up to number {c.LastSentSeq}"
                : $"the {CompanionLabel(c.Name)} had been handed none since it connected"));
        return $"companion hub stopped after event number {last}: {handed}";
    }

    /// <summary>
    /// One record for each companion that follows the event stream and had not been handed every event up to <paramref name="last"/>,
    /// the number of the last event of this run. <paramref name="before"/> is the hub's status after it stopped, with the companions that had said goodbye. A count is
    /// "up to": the events a companion sent itself are never handed back to it, and the last ones may have gone out as it closed.
    /// A companion that had been handed nothing yet is left out: where it started to follow the stream is not known here.
    /// </summary>
    internal static IReadOnlyList<BruceEvent> UndeliveredAtStop(CompanionHubStatus before, long last)
        => before.Clients
            .Where(c => c.Subscribed && c.LastSentSeq > 0 && c.LastSentSeq < last)
            .Select(c => new BruceEvent
            {
                Level = "WARN", Category = "system", Trigger = BruceHost.UnconfirmedAtShutdownTrigger,
                Message = $"Events numbered {c.LastSentSeq + 1} to {last} (up to {last - c.LastSentSeq}) had not been handed to the " +
                          $"{CompanionLabel(c.Name)} when BruceEDR stopped, so {MissedEffect(c.Name)}. They are the last events of this " +
                          $"run in this file. After the next start the {CompanionLabel(c.Name)} reports them as a gap."
            })
            .ToList();

    private static string CompanionLabel(string name) => name switch
    {
        CompanionNames.Forwarder => "Forwarder",
        CompanionNames.AvBridge => "antivirus bridge",
        _ => $"companion '{name}'"
    };

    private static string MissedEffect(string name) => name switch
    {
        CompanionNames.Forwarder => "they may not have reached the SIEM",
        CompanionNames.AvBridge => "the verdicts among them may have had no antivirus second opinion",
        _ => "it may not have seen them"
    };

    /// <summary>
    /// At the start of an engine, after a crash or a stop in the middle of a release: one record for each process whose release
    /// (resume) an earlier run began and never wrote the result of (#90). Whether it is still suspended is not known, so
    /// <c>--cleanup</c> leaves it alone; the record says what is known and what to do. Nothing is resumed here.
    /// </summary>
    internal static void ReportInterruptedReleases(Logger log)
    {
        if (SuspendLedger.FilePath is not { } path) return;
        List<SuspendRecord>? records;
        try { records = SuspendLedger.ReadSettled(path); }
        catch { return; }
        foreach (var r in (records ?? new List<SuspendRecord>()).Where(r => r.ReleasePending).Take(BruceHost.MaxShutdownRecords))
        {
            DateTime? started = null;
            try { started = DateTime.FromFileTimeUtc(r.Created); } catch { }
            log.Warn(new BruceEvent
            {
                Category = "response", Trigger = BruceHost.UnconfirmedAtShutdownTrigger,
                Pid = r.Pid, Process = r.Name, ProcessStartUtc = started,
                Reasons = new[] { $"suspended at {r.SuspendedUtc:yyyy-MM-dd HH:mm:ss} UTC", $"suspends on record: {r.Count}" },
                Message = $"pid {r.Pid} ({r.Name}): an earlier run of BruceEDR began to release (resume) this process and stopped " +
                          "before it wrote the result, so whether it is still suspended is not known. BruceEDR.exe --cleanup leaves it " +
                          "alone: look at it in Task Manager or Resource Monitor, then resume or end it yourself."
            });
        }
    }
}
