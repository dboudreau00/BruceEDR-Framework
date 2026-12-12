namespace BruceEDR.Security.Scan;

/// <summary>What one scanner said about one file.</summary>
public enum ScanOutcome
{
    /// <summary>The scanner looked at the file and found nothing. Not proof that the file is harmless.</summary>
    Clean,
    /// <summary>The scanner calls the file malicious. <see cref="ScanResult.ThreatName"/> is its name for it.</summary>
    Detected,
    /// <summary>The scanner did not look at the file. <see cref="ScanResult.Reason"/> says why (off, not installed, too large, timed out, refused).</summary>
    NotScanned,
    /// <summary>The scanner ran and failed, or answered something that is neither clean nor a detection.</summary>
    Error
}

/// <summary>One scanner's answer about one file. Made through the four factory methods so every answer carries its reason.</summary>
public sealed record ScanResult
{
    /// <summary>The scanner's <see cref="IFileScanner.Name"/>.</summary>
    public string Provider { get; init; } = "";
    public ScanOutcome Outcome { get; init; }
    /// <summary>The scanner's name for what it found; "" unless <see cref="Outcome"/> is Detected.</summary>
    public string ThreatName { get; init; } = "";
    /// <summary>Why the file was not scanned or what went wrong, in plain words; a short note for Clean and Detected.</summary>
    public string Reason { get; init; } = "";
    public TimeSpan Duration { get; init; }

    public static ScanResult Clean(string provider, string note = "") => new() { Provider = provider, Outcome = ScanOutcome.Clean, Reason = note };
    public static ScanResult Detected(string provider, string threatName, string note = "")
        => new() { Provider = provider, Outcome = ScanOutcome.Detected, ThreatName = Tidy(threatName, 120), Reason = note };
    public static ScanResult NotScanned(string provider, string reason) => new() { Provider = provider, Outcome = ScanOutcome.NotScanned, Reason = Tidy(reason, 400) };
    public static ScanResult Error(string provider, string reason) => new() { Provider = provider, Outcome = ScanOutcome.Error, Reason = Tidy(reason, 400) };

    /// <summary>The answer in a few words: "clean", "DETECTED as X", "not scanned (why)", "error (what)".</summary>
    public string Describe() => Outcome switch
    {
        ScanOutcome.Clean => "clean",
        ScanOutcome.Detected => "DETECTED as " + ThreatName,
        ScanOutcome.NotScanned => "not scanned (" + Reason + ")",
        _ => "error (" + Reason + ")"
    };

    /// <summary>A scanner's own words are shown to people and sent to every sink: one line, no control characters, capped.</summary>
    internal static string Tidy(string? text, int max)
    {
        string one = string.Join(" ", (text ?? "").Split(new[] { '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        one = new string(one.Where(c => !char.IsControl(c)).ToArray());
        return one.Length > max ? one[..max] + "..." : one;
    }
}

/// <summary>What a scanner is and whether it can answer right now. This is what a settings page lists.</summary>
public sealed record ScannerInfo
{
    public string Name { get; init; } = "";
    /// <summary>One of <see cref="ScannerKinds"/>.</summary>
    public string Kind { get; init; } = "";
    /// <summary>Switched on in the config.</summary>
    public bool Enabled { get; init; }
    /// <summary>Switched on and usable on this machine now: the program is there and passes the file check, or an AMSI provider is registered.</summary>
    public bool Available { get; init; }
    /// <summary>One sentence: which product answers, where the program is, or why it cannot be used and what to do.</summary>
    public string Detail { get; init; } = "";
}

public static class ScannerKinds
{
    public const string Amsi = "amsi";
    public const string Defender = "defender";
    public const string External = "external";
}

/// <summary>
/// Something that can be asked whether one file is malicious: the Windows Antimalware Scan Interface, Microsoft
/// Defender's command line tool, or a configured command line scanner. A scanner only reads. It never changes,
/// moves, deletes or uploads the file, and it never throws: every failure is an answer with a reason.
/// </summary>
public interface IFileScanner
{
    /// <summary>The name its answers are filed under ("AMSI", "Microsoft Defender", or the configured name).</summary>
    string Name { get; }

    /// <summary>Whether it is switched on and can answer on this machine right now. Reads only; starts nothing.</summary>
    ScannerInfo Describe();

    /// <summary>Scans the file at <paramref name="filePath"/> (a full path). Blocks for at most the scanner's timeout.</summary>
    ScanResult Scan(string filePath, CancellationToken cancel);
}

/// <summary>Every scanner's answer about one file.</summary>
public sealed record FileScanReport
{
    public string FilePath { get; init; } = "";
    /// <summary>SHA-256 of the file as it was read for the scan, upper-case hex; "" when it could not be read.</summary>
    public string Sha256 { get; init; } = "";
    public long FileBytes { get; init; }
    public IReadOnlyList<ScanResult> Results { get; init; } = Array.Empty<ScanResult>();

    /// <summary>
    /// The answers as one: Detected when any scanner detected it (one detection is enough, a clean answer from another
    /// does not cancel it); else Clean when at least one scanner looked and none failed; else Error when one failed;
    /// else NotScanned.
    /// </summary>
    public ScanOutcome Overall =>
        Results.Any(r => r.Outcome == ScanOutcome.Detected) ? ScanOutcome.Detected
        : Results.Any(r => r.Outcome == ScanOutcome.Error) ? ScanOutcome.Error
        : Results.Any(r => r.Outcome == ScanOutcome.Clean) ? ScanOutcome.Clean
        : ScanOutcome.NotScanned;

    /// <summary>The detections, in scanner order.</summary>
    public IReadOnlyList<ScanResult> Detections => Results.Where(r => r.Outcome == ScanOutcome.Detected).ToArray();

    /// <summary>"AMSI: clean; Microsoft Defender: DETECTED as X".</summary>
    public string Summary() => Results.Count == 0 ? "no scanner is switched on" : string.Join("; ", Results.Select(r => r.Provider + ": " + r.Describe()));
}
