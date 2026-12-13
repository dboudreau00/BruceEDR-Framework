using BruceEDR.Companions;
using BruceEDR.Telemetry;

namespace BruceEDR.Security.Scan;

/// <summary>
/// The process a scan or a lookup is about, as the antivirus bridge knows it: what the core's verdict event or the core's scan request
/// carries. The bridge has no engine and no profile, so a process is named by its pid together with its start time (a pid passes to
/// the next process soon after one exits).
/// </summary>
public sealed record ScanSubject
{
    public int Pid { get; init; }
    /// <summary>When the process started, when the core saw its start. Null for a process that was already running when monitoring began.</summary>
    public DateTime? ProcessStartUtc { get; init; }
    public string ProcessName { get; init; } = "";
    public string ImagePath { get; init; } = "";
    public string IncidentId { get; init; } = "";
    public int Score { get; init; }
    public int ParentPid { get; init; }
    /// <summary>SHA-256 of the program file at the verdict, when the core had computed it; "" otherwise.</summary>
    public string Sha256 { get; init; } = "";

    /// <summary>Pid and start time as one value, so two processes with the same pid are two subjects.</summary>
    public (int Pid, long StartTicks) Key => (Pid, ProcessStartUtc?.ToUniversalTime().Ticks ?? 0);

    /// <summary>True for an event the core wrote when a process reached a verdict (warn or quarantine). Nothing a companion sent is one.</summary>
    public static bool IsVerdict(BruceEvent e)
        => e.Source is null && e.Category == "detection" && e.Level is "WARN" or "QUARANTINE" && e.Pid > 0;

    public static ScanSubject From(BruceEvent e) => new()
    {
        Pid = e.Pid, ProcessStartUtc = e.ProcessStartUtc, ProcessName = e.Process, ImagePath = e.Image, IncidentId = e.IncidentId,
        Score = e.Score, ParentPid = e.ParentPid, Sha256 = e.Sha256
    };

    public static ScanSubject From(RequestMessage r) => new()
    {
        Pid = r.Pid, ProcessStartUtc = r.ProcessStartUtc, ProcessName = r.ProcessName, ImagePath = r.ImagePath, IncidentId = r.IncidentId
    };
}
