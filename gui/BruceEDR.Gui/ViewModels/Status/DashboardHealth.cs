using BruceEDR.Response;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// The Dashboard's health row. With this app's own engine it is built from cached counts, never the file, on a UI refresh; while
/// the service is the engine it is read from the files, off the UI thread, with the service's state (<see cref="ServiceWatch.ServiceHealth"/>).
/// </summary>
public sealed record DashboardHealth(RecoveryHealth Recovery, (int Pending, long Dropped)? Queue, bool Automatic)
{
    /// <summary>
    /// Whether the antivirus bridge companion is installed. The queue is the bridge's: without it the row said "Antivirus queue
    /// unavailable" on every install that left the feature out, so the queue part of the row is not shown then (usage review U14).
    /// </summary>
    public bool BridgeInstalled { get; init; } = true;
    public bool HasDrops => Queue?.Dropped > 0;
    public bool NeedsAttention => RecoveryWarning is not null || HasDrops;
    public string? RecoveryWarning => Recovery.Problem is { } problem
        ? $"Recovery records may be incomplete. {problem}"
        : Recovery.PendingReview > 0
            ? $"{Recovery.PendingReview} interrupted release(s) need manual review. Cleanup will skip them."
            : Recovery.HighVolume ? "High recovery record count. Review suspended processes before stopping." : null;
    public string RecoveryText => Recovery.Problem is null
        ? Recovery.Records == 1 ? "1 suspension on record" : $"{Recovery.Records:N0} suspensions on record" : "Check recovery records";
    /// <summary>The row's tooltip: what needs looking at when the row turns amber, otherwise what the count is.</summary>
    public string RecoveryTip => RecoveryWarning ?? "Saved process identities for cleanup. Some processes may have exited.";
    public string ScanText => Queue is { } q
        ? $"{(Automatic ? "Antivirus" : "Automatic scans off")}   {q.Pending:N0} queued   /   {q.Dropped:N0} dropped"
        : "Antivirus queue unavailable";
}
