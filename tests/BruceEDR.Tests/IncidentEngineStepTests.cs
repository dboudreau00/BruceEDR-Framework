using BruceEDR.Education;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The exercise engine, which the desktop app's Lab page now replays recordings through too, snapshots only the processes a
/// signal moved (their score or their reasons). These pin that it still reports every reason the engine recorded, and every
/// score, exactly as a replay that reads the engine at the end. In the replay-alone collection: rule ids need the regex
/// budget a busy parallel run cannot promise.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class IncidentEngineStepTests
{
    private static IEnumerable<string> Scenarios()
        => Directory.GetFiles(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), "*.jsonl")
            .Concat(Directory.GetFiles(TeachingFixtures.RepoFile("Replay", "scenarios"), "*.jsonl"));

    [Fact]
    public void Every_reason_the_engine_recorded_is_reported_once_on_the_step_that_added_it()
    {
        var rules = TeachingFixtures.ShippedRules();
        foreach (var file in Scenarios())
        {
            var scenario = TraceFormat.Load(file, out _);
            var engine = new IncidentEngine(scenario, rules);
            var hits = scenario.Events.SelectMany(step => engine.Feed(step).Hits).Select(h => (h.Pid, h.RuleId, h.Points)).OrderBy(x => x).ToList();

            var whole = TeachingFixtures.Replay(scenario, rules).Engine;
            var recorded = SelfTest.FindingsOf(whole).Select(f => (f.Pid, f.RuleId, f.Points)).OrderBy(x => x).ToList();
            Assert.True(recorded.SequenceEqual(hits), Path.GetFileName(file));
            Assert.Equal(whole.AllScores().OrderBy(kv => kv.Key), engine.Scores().OrderBy(kv => kv.Key));
        }
    }

    [Fact]
    public void The_reasons_reported_step_by_step_add_up_to_the_engines_own_count()
    {
        // The engine's reason counts are what the step compares, so a reason an allowance absorbed (no score change) is reported too.
        var scenario = TraceFormat.Load(TeachingFixtures.RepoFile("Replay", "scenarios", "benign-developer-day.jsonl"), out _);
        var engine = new IncidentEngine(scenario, TeachingFixtures.ShippedRules());
        int reported = scenario.Events.Sum(step => engine.Feed(step).Hits.Count);
        var whole = TeachingFixtures.Replay(scenario, TeachingFixtures.ShippedRules()).Engine;
        Assert.Equal(whole.ReasonCounts().Values.Sum(), reported);
    }
}
