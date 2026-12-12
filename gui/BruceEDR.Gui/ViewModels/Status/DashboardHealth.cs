using BruceEDR.Response;

namespace BruceEDR.Gui.ViewModels;

/// <summary>Local live engine only. Read cached counts, never the file, on a UI refresh.</summary>
public sealed record DashboardHealth(RecoveryHealth Recovery, (int Pending, long Dropped)? Queue, bool Automatic)
{
    public bool HasDrops => Queue?.Dropped > 0;
    public bool NeedsAttention => RecoveryWarning is not null || HasDrops;
    public string? RecoveryWarning => Recovery.Problem is { } problem
        ? $"Recovery records may be incomplete. {problem}"
        : Recovery.PendingReview > 0
            ? $"{Recovery.PendingReview} interrupted release(s) need manual review. Cleanup will skip them."
            : Recovery.HighVolume ? "High recovery record count. Review suspended processes before stopping." : null;
    public string RecoveryText => Recovery.Problem is null
        ? Recovery.Records == 1 ? "1 suspension on record" : $"{Recovery.Records:N0} suspensions on record" : "Check recovery records";
    public string ScanText => Queue is { } q
        ? $"{(Automatic ? "Antivirus" : "Automatic scans off")}   {q.Pending:N0} queued   /   {q.Dropped:N0} dropped"
        : "Antivirus queue unavailable";
}
