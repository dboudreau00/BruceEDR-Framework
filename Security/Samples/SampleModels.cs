using System.Globalization;
using BruceEDR.Security.Scan;
namespace BruceEDR.Security.Samples;
/// <summary>What one lookup or upload came to.</summary>
public enum SampleOutcome
{
    /// <summary>At least the configured number of engines call the file malicious.</summary>
    Detected,
    /// <summary>The service knows the file and fewer engines than the threshold flag it. Not proof that it is harmless.</summary>
    NotFlagged,
    /// <summary>The service has never seen this file. Unknown, not clean.</summary>
    Unknown,
    /// <summary>An upload was taken, and its analysis had not finished within the time limit.</summary>
    Pending,
    /// <summary>BruceEDR did not send anything: the service is off, has no key, an upload is not allowed, a limit is reached.</summary>
    Refused,
    /// <summary>The request was sent and did not get a usable answer.</summary>
    Failed,
}

/// <summary>What a lookup or an upload found, as it is recorded on the incident and shown.</summary>
public sealed record SampleReport
{
    public SampleService Service { get; init; }
    /// <summary>Upper-case hex, as the rest of BruceEDR writes hashes.</summary>
    public string Sha256 { get; init; } = "";
    public SampleOutcome Outcome { get; init; }
    /// <summary>Engines that call the file malicious.</summary>
    public int Malicious { get; init; }
    /// <summary>Engines that call it suspicious (not counted towards the threshold).</summary>
    public int Suspicious { get; init; }
    /// <summary>Engines that gave a verdict (malicious, suspicious, harmless or undetected); timeouts and failures are not counted.</summary>
    public int Answered { get; init; }
    /// <summary>The service's suggested label, for example "trojan.cobaltstrike"; "" when it has none.</summary>
    public string Label { get; init; } = "";
    /// <summary>Family names, most common first.</summary>
    public IReadOnlyList<string> Families { get; init; } = Array.Empty<string>();
    public DateTime? FirstSeenUtc { get; init; }
    /// <summary>The service's own page for the hash; "" for a refusal.</summary>
    public string Link { get; init; } = "";
    /// <summary>What happened, in a sentence or two. Never holds the key.</summary>
    public string Detail { get; init; } = "";
    /// <summary>The file itself was sent.</summary>
    public bool Uploaded { get; init; }
    /// <summary>Points added to the process; 0 when none were.</summary>
    public int PointsAdded { get; init; }

    /// <summary>The engine count as people read it: "12 of 70 engines flag it as malicious".</summary>
    public string EngineLine()
    {
        string line = $"{Malicious} of {Answered} engine{(Answered == 1 ? "" : "s")} flag it as malicious";
        if (Suspicious > 0) line += $" ({Suspicious} more call it suspicious)";
        return line;
    }

    /// <summary>One plain line for the row, the console and the event.</summary>
    public string Summary()
    {
        string name = SampleServices.Name(Service);
        string label = Label.Length > 0 ? $", labelled {Label}" : "";
        string families = Families.Count > 0 ? $", family {string.Join(", ", Families)}" : "";
        string seen = FirstSeenUtc is { } f ? $", first seen {f.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}" : "";
        return Outcome switch
        {
            SampleOutcome.Detected => $"{name}: DETECTED. {EngineLine()}{label}{families}{seen}.",
            SampleOutcome.NotFlagged => $"{name}: {EngineLine()}{label}{families}{seen}. Too few to count, and not proof that it is harmless.",
            SampleOutcome.Unknown => $"{name} has never seen this file. That is unknown, not clean.",
            SampleOutcome.Pending => $"{name}: the file was taken, and its analysis had not finished. {Detail}",
            SampleOutcome.Refused => $"Not sent to {name}: {Detail}",
            _ => $"{name} did not give an answer: {Detail}",
        };
    }
}
/// <summary>What a lookup or an upload is about: a hash, and where known the file and the process it belongs to.</summary>
public sealed record SampleSubject
{
    /// <summary>Upper-case hex. Required for a lookup; for an upload, the hash the person confirmed.</summary>
    public string Sha256 { get; init; } = "";
    /// <summary>The file, for an upload and for the record; "" for a bare hash.</summary>
    public string FilePath { get; init; } = "";
    public int Pid { get; init; }
    /// <summary>Not used by the antivirus bridge, which names a process by pid and start time; kept so a caller that sets it still compiles.</summary>
    public long Generation { get; init; }
    public string ProcessName { get; init; } = "";
    public string IncidentId { get; init; } = "";
    public int Score { get; init; }
    public int ParentPid { get; init; }
    public DateTime? ProcessStartUtc { get; init; }

    public static SampleSubject From(ScanSubject s, string sha256) => new()
    {
        Sha256 = sha256, FilePath = s.ImagePath, Pid = s.Pid, ProcessName = s.ProcessName,
        IncidentId = s.IncidentId, Score = s.Score, ParentPid = s.ParentPid, ProcessStartUtc = s.ProcessStartUtc,
    };
}

/// <summary>A service's state as the Integrations page and the doctor show it.</summary>
public enum SampleServiceState
{
    /// <summary>Switched off in the config: nothing is sent.</summary>
    Off,
    /// <summary>Switched on, and the key cannot be read (the problem says why): nothing is sent.</summary>
    NoKey,
    /// <summary>Switched on with a readable, private key.</summary>
    Ready,
    /// <summary>This version cannot reach the service at all (UnpacMe).</summary>
    NotAvailable,
}
