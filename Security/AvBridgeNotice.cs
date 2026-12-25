using BruceEDR.Companions;
using BruceEDR.Configuration;

namespace BruceEDR.Security;

/// <summary>Today's VirusTotal requests: the number, or null with the reason in <paramref name="Why"/>.</summary>
public sealed record VirusTotalRequestsToday(int? Used, int Limit, string Why)
{
    public string Text => Used is { } used
        ? $"{used} of {Limit} requests used today (UTC)"
        : $"Today's number of requests is not known: {Why}";
}

/// <summary>
/// Since 3.9 the core asks no antivirus, reads no Microsoft Defender log and looks nothing up at VirusTotal: the antivirus bridge
/// companion (BruceEDR.AvBridge.exe) does, and tells the core what it found over the local pipe. The core, the doctor and the
/// desktop app read the bridge's status file to say what is happening; this class is the one place that turns it into words.
/// </summary>
public static class AvBridgeNotice
{
    /// <summary>Where the notice and the doctor tell a person to go when the bridge is not installed.</summary>
    public const string Fix = "Add it: Apps, BruceEDR, Modify, then select AvBridge (or run BruceEDR.AvBridge.exe --install from an administrator prompt).";

    /// <summary>Where they tell a person to go when the bridge is installed and not running.</summary>
    public const string StartFix = "Start it from an administrator prompt: sc start BruceEDRAvBridge (BruceEDR.AvBridge.exe --doctor says what it needs).";

    /// <summary>
    /// How long an installed bridge that is not running yet is given before the core says so. Its service starts with a delay after
    /// boot (delayed automatic start) and the core's does not, so at boot the bridge's status file still says it is stopped.
    /// </summary>
    public static readonly TimeSpan StartGrace = TimeSpan.FromMinutes(5);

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
    /// The one line to log, or null when nothing needs saying: nothing is switched on, or the bridge is running. It says what to do for
    /// the state the bridge is in: add it when it is not installed, start it when it is installed and stopped. Pure, so a test can give it
    /// any reading of the status file.
    /// </summary>
    public static string? Message(IntegrationsConfig i, CompanionStatusReading bridge)
    {
        var on = Wanted(i);
        if (on.Count == 0 || bridge.Running) return null;
        bool one = on.Count == 1;
        string list = one ? on[0] : string.Join(", ", on.Take(on.Count - 1)) + " and " + on[^1];
        string what = $"{list} {(one ? "is" : "are")} switched on, but the antivirus bridge companion that does {(one ? "it" : "them")}";
        string effect = one ? "it does not happen" : "they do not happen";
        return bridge.Freshness switch
        {
            CompanionFreshness.Missing => $"{what} is not installed, so {effect}. {Fix}",
            CompanionFreshness.Stale => $"{what} is installed and not running, so {effect}. {StartFix}",
            _ => $"{what} could not be checked ({bridge.Problem ?? "its status file could not be read"}), so whether " +
                 $"{(one ? "it happens" : "they happen")} is not known. Run BruceEDR.AvBridge.exe --doctor from an administrator prompt."
        };
    }

    /// <summary>
    /// Says <see cref="Message"/> when the engine starts: at once when the bridge is not installed or its state cannot be read, and after
    /// <paramref name="grace"/> (<see cref="StartGrace"/>) when it is installed and not running yet, if it is still not running then.
    /// Nothing when nothing needs it or it runs. Returns the later check, which the composition disposes when it stops so a stopped
    /// engine says nothing; null when there is none. <paramref name="config"/> is read again at the later check, so a reload counts.
    /// Never throws: a notice must never stop the engine from starting.
    /// </summary>
    public static IDisposable? Start(Func<IntegrationsConfig> config, Action<string> info, Func<CompanionStatusReading>? read = null, TimeSpan? grace = null)
    {
        try
        {
            var reader = read ?? Read;
            var i = config();
            if (Wanted(i).Count == 0) return null;
            var bridge = reader();
            if (bridge.Running) return null;
            if (bridge.Freshness != CompanionFreshness.Stale)
            {
                if (Message(i, bridge) is { } now) info(now);
                return null;
            }
            return new LaterCheck(config, info, reader, grace ?? StartGrace);
        }
        catch { return null; }
    }

    /// <summary>The look again after the grace time. Disposing it first means it never logs after that.</summary>
    private sealed class LaterCheck : IDisposable
    {
        private readonly object _gate = new();
        private readonly Func<IntegrationsConfig> _config;
        private readonly Action<string> _info;
        private readonly Func<CompanionStatusReading> _read;
        private readonly Timer _timer;
        private bool _done;

        public LaterCheck(Func<IntegrationsConfig> config, Action<string> info, Func<CompanionStatusReading> read, TimeSpan after)
        {
            _config = config;
            _info = info;
            _read = read;
            _timer = new Timer(_ => Fire(), null, after, Timeout.InfiniteTimeSpan);
        }

        private void Fire()
        {
            lock (_gate)
            {
                if (_done) return;
                _done = true;
                try { if (Message(_config(), _read()) is { } message) _info(message); }
                catch { /* a notice must never break the engine */ }
            }
        }

        public void Dispose()
        {
            lock (_gate) _done = true;
            _timer.Dispose();
        }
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

    /// <summary>
    /// The bridge's counters for VirusTotal requests: the number, the day it is for (yyyymmdd, UTC) and the daily limit. The number's
    /// name does not say "today": a list of a stopped bridge's counters shows it too.
    /// </summary>
    public const string RequestsCounter = "virusTotalRequests";
    public const string RequestsDayCounter = "virusTotalRequestsDay";
    public const string DailyLimitCounter = "virusTotalDailyLimit";

    /// <summary>A UTC day as a counter can hold it.</summary>
    public static long DayNumber(DateTime utc) => utc.Year * 10000L + utc.Month * 100 + utc.Day;

    /// <summary>
    /// Today's VirusTotal requests as the bridge's status file tells them. A number is given only by a running bridge and only for
    /// today: a status file left by a stopped bridge, or one written for another day, gives a reason instead.
    /// </summary>
    public static VirusTotalRequestsToday VirusTotalRequests(CompanionStatusReading bridge, int configuredLimit, DateTime nowUtc)
    {
        string? why = bridge.Freshness switch
        {
            CompanionFreshness.Fresh => null,
            CompanionFreshness.Missing => "the antivirus bridge is not installed, or has never run",
            CompanionFreshness.Stale => "the antivirus bridge is not running",
            CompanionFreshness.Unreadable => "this account cannot read the antivirus bridge's status file (run as administrator)",
            _ => "the antivirus bridge's status file is damaged",
        };
        if (why is null)
        {
            var counts = bridge.Status?.Counters;
            if (counts is not null && counts.TryGetValue(RequestsCounter, out long used) &&
                counts.TryGetValue(RequestsDayCounter, out long day) && day == DayNumber(nowUtc))
            {
                long limit = counts.GetValueOrDefault(DailyLimitCounter, configuredLimit);
                return new((int)Math.Clamp(used, 0, int.MaxValue), (int)Math.Clamp(limit, 0, int.MaxValue), "");
            }
            why = "the antivirus bridge has not reported today's number yet";
        }
        return new(null, configuredLimit, why);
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
