using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Education;
using BruceEDR.Replay;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// One process of a recording. A long recording gives one pid to several programs, one after the other, so this is not keyed by pid.
/// <see cref="Scored"/> says whether a rule gave it points, <see cref="Started"/> whether its start event was seen.
/// </summary>
public sealed record LabProcess(int Pid, string Name, int Events, bool Scored, bool Started);

/// <summary>One step of a replay that scored: when, which process, what it did and which rules added points.</summary>
public sealed record LabScoredStep(TimeSpan At, int Pid, string Process, string Event, IReadOnlyList<RuleHit> Hits, int Delta, int Score, string Verdict);

/// <summary>What one Lab replay found. Built off the UI thread by <see cref="LabRun.Play"/>.</summary>
public sealed record LabResult
{
    public required string Scenario { get; init; }
    /// <summary>The scenario's offset 0; a verdict's time minus this is its place on the replay clock.</summary>
    public DateTime StartUtc { get; init; }
    public int SignalsFed { get; init; }
    public int TotalSignals { get; init; }
    /// <summary>True when Stop was pressed before the last event.</summary>
    public bool Stopped { get; init; }
    public TimeSpan Covered { get; init; }
    /// <summary>Every reason that scored a process, in the order the engine added them.</summary>
    public IReadOnlyList<ReplayFinding> Findings { get; init; } = Array.Empty<ReplayFinding>();
    public IReadOnlyList<ReplayVerdict> Verdicts { get; init; } = Array.Empty<ReplayVerdict>();
    public IReadOnlyDictionary<int, int> Scores { get; init; } = new Dictionary<int, int>();
    public IReadOnlyList<LabScoredStep> ScoredSteps { get; init; } = Array.Empty<LabScoredStep>();
    /// <summary>Per process: its name and how many events it was seen in, to say which ones did something and scored nothing.</summary>
    public IReadOnlyList<LabProcess> Seen { get; init; } = Array.Empty<LabProcess>();
    /// <summary>The scenario's own expectations, each with null when it held or the reason it did not.</summary>
    public IReadOnlyList<(string Expectation, string? Unmet)> Expectations { get; init; } = Array.Empty<(string, string?)>();
}

/// <summary>
/// The Lab's replay: a scenario through the same engine the exercises and <c>--selftest</c> use (warn at 40, contain at
/// 70, nothing trusted, no pid ever looked up on this PC), step by step, with a stream line per step for the console
/// window. It touches nothing on the machine.
/// </summary>
public static class LabRun
{
    /// <summary>How often, in steps, the run reports how far it got.</summary>
    public const int ProgressEvery = 250;

    /// <param name="onLine">Each stream line, in order, on the replay's thread.</param>
    /// <param name="pace">
    /// Waits before a step that plays at the given offset; null plays as fast as the engine goes. The real pace waits on
    /// a clock, a test's returns at once.
    /// </param>
    /// <param name="progress">Steps fed so far, every <see cref="ProgressEvery"/> steps and at the end.</param>
    public static async Task<LabResult> PlayAsync(TraceScenario scenario, RuleSet? rules, Action<ExerciseStreamLine>? onLine,
        Func<TimeSpan, CancellationToken, Task>? pace, Action<int>? progress, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(scenario);
        var engine = new IncidentEngine(scenario, rules);
        var findings = new List<ReplayFinding>();
        var verdicts = new List<ReplayVerdict>();
        var scored = new List<LabScoredStep>();
        var seen = new List<LabProcess>();
        var holder = new Dictionary<int, int>();   // pid -> its place in "seen" now
        int fed = 0;
        var covered = TimeSpan.Zero;
        bool stopped = false;

        foreach (var step in scenario.Events)
        {
            if (ct.IsCancellationRequested) { stopped = true; break; }
            if (pace is not null)
            {
                try { await pace(step.At, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { stopped = true; break; }
            }

            var outcome = engine.Feed(step);
            fed++;
            covered = step.At;
            var s = step.Signal;

            foreach (var h in outcome.Hits) findings.Add(new ReplayFinding(h.Pid, h.ProcessName, h.RuleId, h.Points, h.Text));
            foreach (var v in outcome.Verdicts)
                verdicts.Add(new ReplayVerdict
                {
                    AtUtc = scenario.StartUtc + step.At, Pid = v.Pid, Verdict = v.Verdict, Trigger = v.Trigger, Score = v.Score, Techniques = v.Techniques
                });

            string name = s.ProcessName.Length > 0 ? s.ProcessName : outcome.Hits.FirstOrDefault(h => h.Pid == s.Pid)?.ProcessName ?? "";
            if (s.Pid > 0 && !ProcessRundown.Is(s))   // being named as a parent is not something it did
            {
                bool start = s.Kind == SignalKind.ProcessStart;
                // A second start for a pid, or a start under another name, is the next program that was given the pid.
                if (holder.TryGetValue(s.Pid, out int at) && !(start && (seen[at].Started
                        || (name.Length > 0 && seen[at].Name.Length > 0 && !name.Equals(seen[at].Name, StringComparison.OrdinalIgnoreCase)))))
                {
                    var was = seen[at];
                    seen[at] = was with { Name = was.Name.Length > 0 ? was.Name : name, Events = was.Events + 1, Started = was.Started || start };
                }
                else
                {
                    holder[s.Pid] = seen.Count;
                    seen.Add(new LabProcess(s.Pid, name, 1, false, start));
                }
            }
            foreach (var h in outcome.Hits)
                if (h.Points > 0 && holder.TryGetValue(h.Pid, out int scorer)) seen[scorer] = seen[scorer] with { Scored = true };

            var lines = ExerciseSession.LinesFor(0, step.At, step, outcome).ToList();
            foreach (var line in lines)
            {
                if (line.Rules.Count > 0 || line.Verdict.Length > 0)
                    scored.Add(new LabScoredStep(step.At, line.Pid, line.Process, line.Event.Length > 0 ? line.Event : "scored by another process's event",
                        outcome.Hits.Where(h => h.Pid == line.Pid).ToList(), line.ScoreDelta, line.Score, line.Verdict));
                onLine?.Invoke(line);
            }
            if (fed % ProgressEvery == 0) progress?.Invoke(fed);
        }
        progress?.Invoke(fed);

        var scores = engine.Scores();
        var expectations = new List<(string, string?)>();
        if (!stopped)
            foreach (var e in scenario.Expect)
                expectations.Add((e, Expectation.Check(e, verdicts, scores, findings)));

        return new LabResult
        {
            Scenario = scenario.Name,
            StartUtc = scenario.StartUtc,
            SignalsFed = fed,
            TotalSignals = scenario.Events.Count,
            Stopped = stopped,
            Covered = covered,
            Findings = findings,
            Verdicts = verdicts,
            Scores = scores,
            ScoredSteps = scored,
            Seen = seen,
            Expectations = expectations,
        };
    }

    /// <summary>
    /// The expectations an exported scenario carries: the scenario's own, then one <c>rule:&lt;id&gt;:pid=&lt;n&gt;</c> for every
    /// rule that added points to a process in this run, so the same rules must fire on the same processes next time.
    /// </summary>
    public static IReadOnlyList<string> ExportExpectations(TraceScenario scenario, LabResult result)
    {
        var list = new List<string>(scenario.Expect);
        var have = new HashSet<string>(list, StringComparer.OrdinalIgnoreCase);
        foreach (var f in result.Findings
                     .Where(f => f.RuleId.Length > 0 && f.Points > 0 && !f.RuleId.Any(char.IsWhiteSpace))
                     .GroupBy(f => (f.Pid, Id: f.RuleId.ToLowerInvariant()))
                     .Select(g => g.First())
                     .OrderBy(f => f.Pid).ThenBy(f => f.RuleId, StringComparer.OrdinalIgnoreCase))
        {
            string e = $"rule:{f.RuleId}:pid={f.Pid}";
            if (have.Add(e)) list.Add(e);
        }
        return list;
    }
}
