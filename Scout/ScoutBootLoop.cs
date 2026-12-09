using BruceEDR.Configuration;
using BruceEDR.Security;

namespace BruceEDR.Scout;

/// <summary>
/// The boot power-off loop breaker (owner decision 1b). Every PowerOff Scout causes is recorded here, in the private Scout
/// folder, BEFORE the actuator is called, with the boot it happened in and the minutes since that boot. Every agent start
/// records its boot. A rule that powered the machine off within 10 minutes of boot on <c>bootLoopLimit</c> boots in a
/// row has its PowerOff held back (run as a dry run, every other step still acts) until the operator re-arms it. A boot
/// on which the rule did not power off ends the run of boots.
/// </summary>
public sealed class ScoutBootLoop
{
    /// <summary>Two start-up readings of the boot time closer than this are the same boot (the clock and uptime drift a little).</summary>
    internal static readonly TimeSpan SameBoot = TimeSpan.FromMinutes(2);
    internal const int EarlyMinutes = ScoutLimits.PowerOffMinUptimeMinutes;

    public sealed record PowerOffRecord
    {
        public string RuleId { get; init; } = "";
        public DateTime TimeUtc { get; init; }
        public DateTime BootUtc { get; init; }
        public double MinutesSinceBoot { get; init; }
    }

    public sealed record Hold
    {
        public string RuleId { get; init; } = "";
        public DateTime SinceUtc { get; init; }
        public int Count { get; init; }
    }

    public sealed record Rearm
    {
        public string RuleId { get; init; } = "";
        public DateTime TimeUtc { get; init; }
    }

    public sealed record Log
    {
        public DateTime[] Boots { get; init; } = Array.Empty<DateTime>();
        public PowerOffRecord[] PowerOffs { get; init; } = Array.Empty<PowerOffRecord>();
        public Hold[] Held { get; init; } = Array.Empty<Hold>();
        public Rearm[] Rearms { get; init; } = Array.Empty<Rearm>();
    }

    private readonly ScoutPaths _paths;
    private readonly ScoutLockdownStore _lock;

    public ScoutBootLoop(ScoutPaths paths)
    {
        _paths = paths;
        _lock = new ScoutLockdownStore(paths);
    }

    private string FilePath => Path.Combine(_paths.Root, "poweroffs.json");

    public Log Read()
    {
        try
        {
            if (!File.Exists(FilePath) || SafePaths.FindLink(FilePath) is not null) return new Log();
            var log = ScoutJson.Read<Log>(File.ReadAllBytes(FilePath)) ?? new Log();
            return log with
            {
                Boots = log.Boots ?? Array.Empty<DateTime>(), PowerOffs = log.PowerOffs ?? Array.Empty<PowerOffRecord>(),
                Held = log.Held ?? Array.Empty<Hold>(), Rearms = log.Rearms ?? Array.Empty<Rearm>()
            };
        }
        catch { return new Log(); }
    }

    private void Write(Log log)
    {
        if (_paths.FolderProblem() is { } problem) throw new IOException("the Scout folder cannot be trusted: " + problem);
        log = log with
        {
            Boots = log.Boots.OrderBy(b => b).TakeLast(32).ToArray(),
            PowerOffs = log.PowerOffs.OrderBy(p => p.TimeUtc).TakeLast(64).ToArray(),
            Rearms = log.Rearms.OrderBy(r => r.TimeUtc).TakeLast(64).ToArray()
        };
        SafePaths.ReplacePrivateFile(FilePath, ScoutJson.Bytes(log));
    }

    /// <summary>Records a PowerOff about to be requested. Throws when it cannot be recorded: the caller then does not power off.</summary>
    public void RecordPowerOff(string ruleId, DateTime nowUtc, TimeSpan uptime) => _lock.WithLock(() =>
    {
        var log = Read();
        var rec = new PowerOffRecord { RuleId = ruleId, TimeUtc = nowUtc, BootUtc = nowUtc - uptime, MinutesSinceBoot = uptime.TotalMinutes };
        Write(log with { PowerOffs = log.PowerOffs.Append(rec).ToArray() });
    });

    /// <summary>Takes back the record of a PowerOff that Windows refused, so a failed attempt does not count as a boot that
    /// ended in a power-off. Best effort: a record that stays only makes the breaker hold back sooner.</summary>
    public void WithdrawPowerOff(string ruleId, DateTime timeUtc)
    {
        try
        {
            _lock.WithLock(() =>
            {
                var log = Read();
                var kept = log.PowerOffs.Where(p => !(string.Equals(p.RuleId, ruleId, StringComparison.OrdinalIgnoreCase) && p.TimeUtc == timeUtc)).ToArray();
                if (kept.Length != log.PowerOffs.Length) Write(log with { PowerOffs = kept });
            });
        }
        catch { }
    }

    /// <summary>
    /// Called once at every agent start: records this boot and decides, per rule, whether its PowerOff is held back.
    /// Returns the rules newly held at this start (an ERROR event each). Never throws.
    /// </summary>
    public IReadOnlyList<Hold> OnAgentStart(DateTime nowUtc, TimeSpan uptime, IReadOnlyDictionary<string, int> limits)
    {
        try
        {
            return _lock.WithLock(() =>
            {
                var log = Read();
                DateTime boot = nowUtc - uptime;
                if (!log.Boots.Any(b => (b - boot).Duration() < SameBoot))
                    log = log with { Boots = log.Boots.Append(boot).ToArray() };
                var (next, added) = Evaluate(log, boot, limits, nowUtc);
                Write(next);
                return added;
            });
        }
        catch { return Array.Empty<Hold>(); }
    }

    /// <summary>
    /// Pure: the log with any new holds, and those holds. A rule is held when, counting back from the boot before
    /// <paramref name="currentBoot"/>, it powered the machine off within 10 minutes of boot on at least its limit of
    /// consecutive boots (boots before its last re-arm do not count).
    /// </summary>
    internal static (Log Log, IReadOnlyList<Hold> Added) Evaluate(Log log, DateTime currentBoot, IReadOnlyDictionary<string, int> limits, DateTime nowUtc)
    {
        var added = new List<Hold>();
        var held = log.Held.ToList();
        var previous = log.Boots.Where(b => (b - currentBoot).Duration() >= SameBoot && b < currentBoot).OrderByDescending(b => b).ToArray();
        foreach (var (rule, limit) in limits)
        {
            if (held.Any(h => string.Equals(h.RuleId, rule, StringComparison.OrdinalIgnoreCase))) continue;
            int count = ConsecutiveBoots(log, rule, previous);
            if (count >= Math.Clamp(limit, ScoutLimits.BootLoopLimit.Min, ScoutLimits.BootLoopLimit.Max))
            {
                var hold = new Hold { RuleId = rule, SinceUtc = nowUtc, Count = count };
                held.Add(hold);
                added.Add(hold);
            }
        }
        return (log with { Held = held.ToArray() }, added);
    }

    /// <summary>How many boots in a row, newest first, the rule powered off within 10 minutes of boot.</summary>
    internal static int ConsecutiveBoots(Log log, string rule, IReadOnlyList<DateTime> previousBootsNewestFirst)
    {
        DateTime rearmed = log.Rearms.Where(r => string.Equals(r.RuleId, rule, StringComparison.OrdinalIgnoreCase))
            .Select(r => r.TimeUtc).DefaultIfEmpty(DateTime.MinValue).Max();
        int count = 0;
        foreach (var boot in previousBootsNewestFirst)
        {
            if (boot + SameBoot <= rearmed) break;
            bool poweredOff = log.PowerOffs.Any(p => string.Equals(p.RuleId, rule, StringComparison.OrdinalIgnoreCase) &&
                                                     (p.BootUtc - boot).Duration() < SameBoot && p.MinutesSinceBoot < EarlyMinutes &&
                                                     p.TimeUtc > rearmed);
            if (!poweredOff) break;
            count++;
        }
        return count;
    }

    /// <summary>The holds in force.</summary>
    public IReadOnlyList<Hold> Held() => Read().Held;

    public bool IsHeld(string ruleId) => Read().Held.Any(h => string.Equals(h.RuleId, ruleId, StringComparison.OrdinalIgnoreCase));

    /// <summary>Lifts the hold and starts the count again from now.</summary>
    public ScoutResult RearmRule(string ruleId, DateTime nowUtc)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return ScoutResult.Fail("Name the rule to re-arm.");
        try
        {
            return _lock.WithLock(() =>
            {
                var log = Read();
                bool wasHeld = log.Held.Any(h => string.Equals(h.RuleId, ruleId, StringComparison.OrdinalIgnoreCase));
                Write(log with
                {
                    Held = log.Held.Where(h => !string.Equals(h.RuleId, ruleId, StringComparison.OrdinalIgnoreCase)).ToArray(),
                    Rearms = log.Rearms.Append(new Rearm { RuleId = ruleId, TimeUtc = nowUtc }).ToArray()
                });
                return ScoutResult.Success(wasHeld
                    ? $"Power-off for {ruleId} is re-armed. Its count of boot power-offs starts again from now."
                    : $"Power-off for {ruleId} was not held back; its count of boot power-offs starts again from now.");
            });
        }
        catch (Exception ex) { return ScoutResult.Fail($"Not re-armed: the record could not be written ({ex.GetType().Name})."); }
    }

    public static string Banner(Hold h) => string.Format(System.Globalization.CultureInfo.InvariantCulture, ScoutWarnings.PowerOffHeldBack, h.RuleId, h.Count);
}
