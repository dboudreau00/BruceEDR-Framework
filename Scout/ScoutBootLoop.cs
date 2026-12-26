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

    /// <summary>
    /// The newest boot as it was last seen, to tell a restart of the agent from a restart of the PC when the clock cannot:
    /// <see cref="StampUtc"/> is its entry in <see cref="Log.Boots"/>, <see cref="ClockUtc"/> what the clock said then.
    /// </summary>
    public sealed record BootSeen
    {
        public DateTime StampUtc { get; init; }
        public DateTime ClockUtc { get; init; }
        public string BootId { get; init; } = "";
        public double UptimeMinutes { get; init; }
    }

    public sealed record Log
    {
        public BootSeen? LastBoot { get; init; }
        public DateTime[] Boots { get; init; } = Array.Empty<DateTime>();
        public PowerOffRecord[] PowerOffs { get; init; } = Array.Empty<PowerOffRecord>();
        public Hold[] Held { get; init; } = Array.Empty<Hold>();
        public Rearm[] Rearms { get; init; } = Array.Empty<Rearm>();
    }

    private readonly ScoutPaths _paths;
    private readonly ScoutLockdownStore _lock;
    private DateTime? _thisBoot;      // the entry of this boot, once this program has recorded it; used only under the lock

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

    /// <summary>
    /// The entry of the boot the PC is in, added when it is a new one. Entries only go up, whatever the clock does: a new one is stamped after
    /// everything in the file, so a clock that was put right between two boots, or starts every boot at the same time, neither hides a boot
    /// nor puts them out of order.
    /// </summary>
    private (Log Log, DateTime Stamp) ThisBoot(Log log, DateTime nowUtc, TimeSpan uptime, string bootId)
    {
        DateTime clock = nowUtc - uptime;
        DateTime? newest = log.Boots.Length > 0 ? log.Boots.Max() : null;
        var seen = log.LastBoot is { } l && l.StampUtc == newest ? l : null;
        bool same = newest is not null &&
            (_thisBoot == newest ? true
             : seen is null ? (clock - newest.Value).Duration() < SameBoot
             : uptime.TotalMinutes < seen.UptimeMinutes - 1.0 / 60 ? false                         // the PC has been up for less than it was then
             : bootId.Length > 0 && seen.BootId.Length > 0 ? bootId == seen.BootId
             : (clock - seen.ClockUtc).Duration() < SameBoot);
        DateTime stamp = same ? newest!.Value : clock;
        if (!same)
        {
            if (newest is { } before && stamp < before + SameBoot) stamp = before + SameBoot;
            stamp = After(log, stamp);
            log = log with { Boots = log.Boots.Append(stamp).ToArray() };
        }
        _thisBoot = stamp;
        return (log with { LastBoot = new BootSeen { StampUtc = stamp, ClockUtc = clock, BootId = bootId, UptimeMinutes = uptime.TotalMinutes } }, stamp);
    }

    /// <summary><paramref name="utc"/>, or just after the last power-off, re-arm and boot in the file when one of them is dated later.</summary>
    private static DateTime After(Log log, DateTime utc)
    {
        foreach (var t in log.PowerOffs.Select(p => p.TimeUtc).Concat(log.Rearms.Select(r => r.TimeUtc)).Concat(log.Boots))
            if (t >= utc) utc = t.AddTicks(1);
        return utc;
    }

    /// <summary>
    /// Records a PowerOff about to be requested, and its boot when no start of the agent recorded it (the rule came with a reload). Returns the
    /// time it is recorded under, for <see cref="WithdrawPowerOff"/>. Throws when it cannot be recorded: the caller then does not power off.
    /// </summary>
    public DateTime RecordPowerOff(string ruleId, DateTime nowUtc, TimeSpan uptime, string bootId = "") => _lock.WithLock(() =>
    {
        var (log, boot) = ThisBoot(Read(), nowUtc, uptime, bootId);
        var rec = new PowerOffRecord { RuleId = ruleId, TimeUtc = After(log, nowUtc), BootUtc = boot, MinutesSinceBoot = uptime.TotalMinutes };
        Write(log with { PowerOffs = log.PowerOffs.Append(rec).ToArray() });
        return rec.TimeUtc;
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
    public IReadOnlyList<Hold> OnAgentStart(DateTime nowUtc, TimeSpan uptime, IReadOnlyDictionary<string, int> limits, string bootId = "")
    {
        try
        {
            return _lock.WithLock(() =>
            {
                var (log, boot) = ThisBoot(Read(), nowUtc, uptime, bootId);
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
    /// consecutive boots (a power-off recorded before its last re-arm does not count; one later in the same boot does).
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
            // Only a power-off recorded after the re-arm counts (record times only go up, whatever the clock does), so a boot from
            // before it has none and ends the run, while the boot the operator re-armed in counts when the rule powered off again.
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
                    Rearms = log.Rearms.Append(new Rearm { RuleId = ruleId, TimeUtc = After(log, nowUtc) }).ToArray()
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
