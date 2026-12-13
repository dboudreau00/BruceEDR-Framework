using BruceEDR.Companions;
using BruceEDR.Configuration;

namespace BruceEDR.Security;

/// <summary>
/// Since 3.9 the core asks no antivirus, reads no Microsoft Defender log and looks nothing up at VirusTotal: the antivirus bridge
/// companion (BruceEDR.AvBridge.exe) does, and tells the core what it found over the local pipe. The core, the doctor and the
/// desktop app read the bridge's status file to say what is happening; this class is the one place that turns it into words.
/// </summary>
public static class AvBridgeNotice
{
    /// <summary>Where the notice and the doctor tell a person to go.</summary>
    public const string Fix = "Add the AvBridge feature with the BruceEDR installer, or run BruceEDR.AvBridge.exe --install from an administrator prompt (docs/COMPANIONS.md).";

    /// <summary>The separator between the bridge's three parts in its status line.</summary>
    public const string DetailSeparator = " | ";
    public const string DefenderPart = "defender: ";
    public const string ScanPart = "scan: ";
    public const string SamplesPart = "samples: ";

    /// <summary>What the config asks the bridge for, in words: empty when nothing needs it.</summary>
    public static IReadOnlyList<string> Wanted(IntegrationsConfig i)
    {
        var on = new List<string>();
        if (i.Scan.ScansOnVerdict) on.Add("the antivirus second opinion on a verdict");
        if (i.DefenderEvents.Enabled) on.Add("Microsoft Defender's detections");
        if (i.Samples.VirusTotal.Enabled && i.Samples.VirusTotal.LookupOnVerdict) on.Add("the VirusTotal hash lookup on a verdict");
        return on;
    }

    /// <summary>
    /// The sentence to log when the engine starts or reloads, or null when nothing needs saying: nothing is switched on, or the bridge is
    /// running. Pure, so a test can give it any reading of the status file.
    /// </summary>
    public static string? Message(IntegrationsConfig i, CompanionStatusReading bridge)
    {
        var on = Wanted(i);
        if (on.Count == 0 || bridge.Running) return null;
        return $"{string.Join(", ", on)} {(on.Count == 1 ? "is" : "are")} done by the antivirus bridge companion, which is not running, so " +
               $"{(on.Count == 1 ? "it does" : "they do")} not happen. {Fix}";
    }

    /// <summary>Test seam: how the bridge's status file is read. Null reads this PC's.</summary>
    internal static Func<CompanionStatusReading>? StatusReader { get; set; }

    public static CompanionStatusReading Read() => (StatusReader ?? (() => CompanionStatusFile.Read(CompanionNames.AvBridge)))();

    /// <summary>Logs <see cref="Message"/> as one Info event. Reads only the bridge's status file. Never throws.</summary>
    public static void Log(IntegrationsConfig i, Action<string> info, Func<CompanionStatusReading>? read = null)
    {
        try
        {
            if (Wanted(i).Count == 0) return;
            if (Message(i, (read ?? Read)()) is { } message) info(message);
        }
        catch { /* a notice must never stop the engine from starting */ }
    }

    /// <summary>Scan counters while the bridge is running, or null if unknown.</summary>
    public static (int Pending, long Dropped)? Queue()
    {
        var bridge = Read();
        if (!bridge.Running || bridge.Status?.Counters is not { } counts ||
            !counts.TryGetValue("scansPending", out var pending)) return null;
        return ((int)Math.Clamp(pending, 0, int.MaxValue), counts.GetValueOrDefault("scansDropped"));
    }

    public static string? Part(string? detail, string prefix)
    {
        foreach (var piece in (detail ?? "").Split(DetailSeparator, StringSplitOptions.RemoveEmptyEntries))
            if (piece.StartsWith(prefix, StringComparison.Ordinal)) return piece[prefix.Length..].Trim();
        return null;
    }

    /// <summary>
    /// What became of reading Microsoft Defender's detections, as <c>BruceHost.DefenderEvents</c> says it: "off" (not configured),
    /// "reading", or "not available: ..." with the reason (the bridge is not running, or this PC has no Defender log).
    /// </summary>
    public static string DefenderEvents(bool enabled, Func<CompanionStatusReading>? read = null)
    {
        if (!enabled) return "off";
        CompanionStatusReading bridge;
        try { bridge = (read ?? Read)(); }
        catch (Exception ex) { return "not available: the antivirus bridge's status could not be read (" + ex.GetType().Name + ")"; }
        if (!bridge.Running || bridge.Status is not { } s)
            return "not available: the antivirus bridge companion is not running, so the Microsoft Defender log is not read";
        string? part = Part(s.Detail, DefenderPart);
        return part is null ? "not available: the antivirus bridge has not said yet"
            : part.StartsWith("reading", StringComparison.OrdinalIgnoreCase) ? "reading"
            : part.StartsWith("off", StringComparison.OrdinalIgnoreCase) ? "off"
            : "not available: " + part;
    }
}
