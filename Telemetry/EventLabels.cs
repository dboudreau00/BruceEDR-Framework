namespace BruceEDR.Telemetry;

/// <summary>
/// The words the desktop app puts on an event's level. The level itself (QUARANTINE, WARN, ...) is what is
/// written to incidents.jsonl and forwarded to a SIEM, so it stays; only the label a learner reads changes.
/// </summary>
public static class EventLabels
{
    /// <summary>The trigger the engine appends to a verdict raised for a process that already had one.</summary>
    public const string IncidentUpdateSuffix = "(incident update)";

    /// <summary>
    /// "QUARANTINE" is the wire name of the engine's contain verdict: the score reached the contain score. It is a
    /// decision, not an action (in monitor mode nothing is done, and the quarantine vault is a different thing), so
    /// the screen says what it is. A later event for the same process is further evidence, not a new decision.
    /// </summary>
    public static string Level(string? level, string? trigger)
    {
        bool update = trigger is not null && trigger.EndsWith(IncidentUpdateSuffix, StringComparison.Ordinal);
        return level switch
        {
            "QUARANTINE" => "CONTAIN VERDICT",
            "WARN" when update => "UPDATE",
            "WARN" => "WARN",
            "ACTION" => "ACTION",
            "ERROR" => "ERROR",
            _ => "INFO",
        };
    }
}
