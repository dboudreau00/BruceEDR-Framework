using BruceEDR.Core;
using BruceEDR.Detection;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A program an analyst froze from the Dashboard (Suspend) is not forgotten while it is frozen. The engine kept a profile past
/// the ten-minute prune only while it was Contained, so a flagged process that was NOT contained but that the analyst
/// suspended was listed for about nine minutes and then dropped at minute ten, still frozen, and Release was no longer offered.
/// Such a process is held like a contained one: it is neither pruned, nor evicted at the profile cap, nor decayed, and it stays
/// in the list whatever its score. Released, ended, or gone, it is an ordinary profile again. A manual clock stands in for the
/// ten minutes; nothing on this PC is opened.
/// </summary>
public sealed class AnalystSuspensionHoldTests
{
    private static readonly DateTime T0 = new(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);
    private const int Held = 100;

    private sealed class Rig
    {
        public required DetectionEngine Engine { get; init; }
        public required ManualClock Clock { get; init; }
        private int _spare = 5000;

        public void Start(int pid)
            => Engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = 4, ProcessName = $"p{pid}.exe",
                                          ImagePath = $@"C:\Users\alex\AppData\Local\Temp\p{pid}.exe", TimestampUtc = Clock.UtcNow });

        /// <summary>Flags the process: 60 points from a second opinion, a warning under the default thresholds, not a contain.</summary>
        public void Flag(int pid)
        {
            Start(pid);
            Engine.ApplyAntivirusDetection(pid, 0, "Scanner", "Trojan.Test", 60);
            Assert.Equal(60, Engine.SnapshotOne(pid)!.Score);
            Assert.False(Engine.SnapshotOne(pid)!.Contained);
        }

        /// <summary>Time passes, and a signal from some other process reaches the engine, which is when it prunes.</summary>
        public void Pass(TimeSpan by)
        {
            Clock.Advance(by);
            Start(_spare++);
        }

        public bool Exists(int pid) => Engine.SnapshotOne(pid) is not null;
        public bool Listed(int pid) => Engine.Snapshot(onlyContained: false).Any(s => s.Pid == pid);
    }

    private static Rig Make(EngineOptions? options = null, RuleSet? rules = null)
    {
        var clock = new ManualClock(T0);
        var engine = new DetectionEngine(options ?? new EngineOptions(), _ => false,
            new EngineDependencies { Clock = clock, Tree = new ProcessTree(clock), ResolveProcessName = _ => null,
                                     Rules = rules is null ? null : new RuleEngine(rules) });
        return new Rig { Engine = engine, Clock = clock };
    }

    /// <summary>An allowlist-style rule (a negative score): what lowers a flagged process's score without the process being let go.</summary>
    private static readonly RuleSet LowersTheScore = RuleSet.Of(new DetectionRule
    {
        Id = "t-lowers", Title = "lowers the score", Score = -50, Kinds = new[] { "DnsQuery" }, FalsePositives = new[] { "test" },
        Detection = new[] { new RuleClause { All = new[] { new RuleCondition { Field = "domain", Op = MatchOp.Equals, Value = "ok.example" } } } }
    });

    [Fact]
    public void A_flagged_process_nobody_suspended_is_forgotten_after_ten_quiet_minutes_as_before()
    {
        var rig = Make();
        rig.Flag(Held);
        rig.Pass(TimeSpan.FromMinutes(9));
        Assert.True(rig.Listed(Held));
        rig.Pass(TimeSpan.FromMinutes(6));
        Assert.False(rig.Exists(Held));
    }

    [Fact]
    public void A_flagged_process_the_analyst_suspended_is_still_there_and_listed_after_fifteen_minutes()
    {
        var rig = Make();
        rig.Flag(Held);
        Assert.True(rig.Engine.SetSuspendedByAnalyst(Held, true));

        rig.Pass(TimeSpan.FromMinutes(9));
        Assert.True(rig.Listed(Held));
        rig.Pass(TimeSpan.FromMinutes(6));                                // minute 15: it used to be gone at minute 10

        Assert.True(rig.Exists(Held));
        Assert.True(rig.Listed(Held));
        Assert.True(rig.Engine.SnapshotOne(Held)!.SuspendedByAnalyst);
    }

    [Fact]
    public void It_survives_hours_of_pruning_while_it_is_frozen()
    {
        var rig = Make();
        rig.Flag(Held);
        rig.Engine.SetSuspendedByAnalyst(Held, true);
        for (int i = 0; i < 12; i++) rig.Pass(TimeSpan.FromMinutes(10));   // two hours
        Assert.True(rig.Listed(Held));
    }

    [Fact]
    public void Released_it_is_an_ordinary_profile_again_and_is_pruned()
    {
        var rig = Make();
        rig.Flag(Held);
        rig.Engine.SetSuspendedByAnalyst(Held, true);
        rig.Pass(TimeSpan.FromMinutes(15));
        Assert.True(rig.Exists(Held));

        Assert.True(rig.Engine.SetSuspendedByAnalyst(Held, false));       // the analyst pressed Release
        rig.Pass(TimeSpan.FromMinutes(2));
        Assert.False(rig.Exists(Held));
    }

    [Fact]
    public void Ended_by_the_analyst_it_is_no_longer_held()
    {
        var rig = Make();
        rig.Flag(Held);
        rig.Engine.SetSuspendedByAnalyst(Held, true);
        Assert.True(rig.Engine.SetTerminated(Held));                      // clears the suspension and marks it ended
        rig.Pass(TimeSpan.FromMinutes(15));
        Assert.False(rig.Exists(Held));
    }

    [Fact]
    public void One_that_has_gone_cannot_be_frozen_so_it_is_not_held()
    {
        var rig = Make();
        rig.Flag(Held);
        rig.Engine.SetSuspendedByAnalyst(Held, true);
        rig.Engine.Ingest(new Signal { Kind = SignalKind.ProcessStop, Pid = Held, TimestampUtc = rig.Clock.UtcNow });
        rig.Pass(TimeSpan.FromMinutes(15));
        Assert.False(rig.Exists(Held));
    }

    [Fact]
    public void A_frozen_process_does_not_decay_while_an_ordinary_flagged_one_beside_it_does()
    {
        // Score decay sheds points from a process that has gone quiet; a frozen one has gone quiet by definition, and it is held
        // for a person to release, not left to cool off.
        var rig = Make(new EngineOptions { EnableScoreDecay = true, ScoreDecayPoints = 30, ScoreDecayInterval = TimeSpan.FromMinutes(5) });
        rig.Flag(Held);
        rig.Engine.SetSuspendedByAnalyst(Held, true);
        rig.Flag(200);                                                     // beside it, an ordinary flagged process
        rig.Pass(TimeSpan.FromMinutes(9));

        Assert.Equal(60, rig.Engine.SnapshotOne(Held)!.Score);             // never shed
        Assert.True(rig.Engine.SnapshotOne(200)!.Score < 60);              // the control decays
        Assert.True(rig.Listed(Held));
    }

    [Fact]
    public void It_stays_in_the_list_when_its_score_falls_below_the_warn_line_so_it_can_still_be_released()
    {
        var rig = Make(rules: LowersTheScore);
        rig.Flag(Held);
        rig.Engine.SetSuspendedByAnalyst(Held, true);
        rig.Flag(200);                                                     // the control: not frozen

        foreach (int pid in new[] { Held, 200 })
            rig.Engine.Ingest(new Signal { Kind = SignalKind.DnsQuery, Pid = pid, Domain = "ok.example", Detail = "dns-query", TimestampUtc = rig.Clock.UtcNow });

        Assert.Equal(10, rig.Engine.SnapshotOne(Held)!.Score);
        Assert.Equal(10, rig.Engine.SnapshotOne(200)!.Score);
        Assert.True(rig.Listed(Held));                                     // frozen: it stays, with the Release beside it
        Assert.False(rig.Listed(200));                                     // nothing holds the other: it leaves the list, as it always did
    }

    [Fact]
    public void It_is_not_evicted_when_the_profile_store_is_full()
    {
        var rig = Make(new EngineOptions { MaxTrackedProcesses = 3 });
        rig.Flag(Held);                                                    // the oldest profile
        rig.Engine.SetSuspendedByAnalyst(Held, true);
        rig.Clock.Advance(TimeSpan.FromSeconds(1));
        rig.Start(201);
        rig.Clock.Advance(TimeSpan.FromSeconds(1));
        rig.Start(202);
        rig.Clock.Advance(TimeSpan.FromSeconds(1));
        rig.Start(203);                                                    // the store is full: the oldest unheld profile goes

        Assert.True(rig.Exists(Held));
        Assert.False(rig.Exists(201));
    }
}
