using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Replay;

namespace BruceEDR.Education;

/// <summary>One reason the engine added points while an exercise played, with the rule or heuristic behind it.</summary>
public sealed record RuleHit(int Pid, string ProcessName, string RuleId, int Points, string Text);

/// <summary>A process's score before and after one signal.</summary>
public sealed record ScoreChange(int Pid, string ProcessName, int Before, int After)
{
    public int Delta => After - Before;
}

/// <summary>A verdict the engine raised while an exercise played.</summary>
public sealed record ExerciseVerdict(int Pid, string ProcessName, string Verdict, string Trigger, int Score, IReadOnlyList<string> Techniques);

/// <summary>What the engine made of one step: the reasons it added, the scores that moved and the verdicts it raised.</summary>
public sealed record StepOutcome(IReadOnlyList<RuleHit> Hits, IReadOnlyList<ScoreChange> Changes, IReadOnlyList<ExerciseVerdict> Verdicts);

/// <summary>
/// The real detection engine for one incident, built exactly as <c>--selftest</c> builds it for a replay (the same
/// thresholds, correlation window, trust discount and shipped rule packs, and nothing trusted), so the exercise shows
/// the verdicts the self-test proves. A fresh engine per incident: one incident's processes must never change the
/// next one's verdicts. Nothing on this PC is looked up, monitored or touched.
/// The desktop app's Lab page replays recordings through it too, so the Lab and the exercises show the same lines.
/// </summary>
public sealed class IncidentEngine
{
    private readonly ManualClock _clock;
    private readonly DetectionEngine _engine;
    private readonly Dictionary<int, (long Generation, int Count)> _reasonCounts = new();
    private TimeSpan _cursor = TimeSpan.Zero;

    public IncidentEngine(TraceScenario scenario, RuleSet? rules)
    {
        _clock = new ManualClock(scenario.StartUtc);
        _engine = new DetectionEngine(
            new EngineOptions
            {
                WarnThreshold = 40,
                QuarantineThreshold = 70,
                CorrelationWindow = TimeSpan.FromSeconds(30),
                TrustDiscount = 30
            },
            _ => false,
            new EngineDependencies
            {
                Clock = _clock,
                Tree = new ProcessTree(_clock),
                Beacons = new BeaconAnalyzer(_clock),
                Rules = rules is null ? null : new RuleEngine(rules),
                // The pids are fiction: never resolve one against this PC.
                ResolveProcessName = _ => null,
            });
    }

    public StepOutcome Feed(TraceStep step)
    {
        if (step.At > _cursor)
        {
            _clock.Advance(step.At - _cursor);
            _cursor = step.At;
        }

        var before = new Dictionary<int, int>(_engine.AllScores());
        var results = _engine.Ingest(step.Signal);
        var after = _engine.AllScores();
        var reasons = _engine.ReasonCounts();

        var hits = new List<RuleHit>();
        var changes = new List<ScoreChange>();
        foreach (var (pid, score) in after.OrderBy(kv => kv.Key))
        {
            before.TryGetValue(pid, out int was);
            bool hasPrev = _reasonCounts.TryGetValue(pid, out var prev);
            int known = hasPrev ? prev.Count : 0;
            // Only a process whose score or reasons moved has anything to report: snapshotting every process on every
            // signal made a recording with thousands of events and hundreds of processes take minutes.
            // Check count != known (not just >) so a recycled PID with fewer reasons is also detected.
            if (score == was && (!reasons.TryGetValue(pid, out int count) || count == known)) continue;
            var snap = _engine.SnapshotOne(pid);
            if (snap is null) continue;
            int seen = hasPrev && prev.Generation == snap.Generation ? prev.Count : 0;
            if (snap.ReasonLog.Count > seen)
            {
                foreach (var r in snap.ReasonLog.Skip(seen))
                    hits.Add(new RuleHit(pid, snap.ProcessName, r.RuleId, r.Points, r.Text));
            }
            if (!hasPrev || prev.Generation != snap.Generation || prev.Count != snap.ReasonLog.Count)
                _reasonCounts[pid] = (snap.Generation, snap.ReasonLog.Count);
            if (score != was) changes.Add(new ScoreChange(pid, snap.ProcessName, was, score));
        }

        var verdicts = results.Select(v => new ExerciseVerdict(v.Snapshot.Pid, v.Snapshot.ProcessName, v.Verdict.ToString(),
            v.Trigger, v.Snapshot.Score, v.Snapshot.Techniques)).ToList();
        return new StepOutcome(hits, changes, verdicts);
    }

    /// <summary>
    /// Every process the engine built state for, with its score now, quiet ones included: what a <c>score</c>
    /// expectation is checked against, as <c>--selftest</c> checks it.
    /// </summary>
    public IReadOnlyDictionary<int, int> Scores() => new Dictionary<int, int>(_engine.AllScores());
}
