using BruceEDR.Education;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The ten shipped education incidents played as exercises, through the real engine with the shipped rule packs. In the replay-alone
/// collection because <c>rule:</c> expectations need the regex budget a busy parallel run cannot promise.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class EducationShippedTests
{
    private static string Dir() => TeachingFixtures.RepoFile("Replay", "scenarios", "education");

    private static IReadOnlyList<ExerciseIncident> Shipped()
    {
        var list = ExerciseCatalog.LoadDirectory(Dir(), out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        return list;
    }

    [Fact]
    public void The_exercise_shows_the_verdicts_the_replay_engine_produces_and_every_accepted_target_was_flagged()
    {
        var rules = TeachingFixtures.ShippedRules();
        foreach (var i in Shipped())
        {
            var s = new ExerciseSession(new[] { i }, rules, "one", fullSet: false);
            ExercisePlayer.RunToEnd(s, null);
            var played = s.Progress(i.Number).Steps.SelectMany(p => p.Outcome!.Verdicts).Select(v => (v.Pid, v.Verdict, v.Score)).ToList();
            var replay = TeachingFixtures.Replay(i.Scenario, rules).Verdicts.Select(v => (v.Snapshot.Pid, v.Verdict.ToString(), v.Snapshot.Score)).ToList();
            Assert.Equal(replay, played);

            foreach (var a in i.Info.Accept.Where(a => a.Pid is not null))
                Assert.Contains(played, v => v.Pid == a.Pid);
            Assert.All(i.Info.Story, b => Assert.Contains(i.Scenario.Events, e => e.At == b.At));
        }
    }

    [Fact]
    public void The_model_answer_contains_every_attack_in_time_and_earns_full_marks()
    {
        var list = ExerciseCatalog.StarterSet(Shipped());
        var s = new ExerciseSession(list, TeachingFixtures.ShippedRules(), ExerciseCatalog.StarterSetName, fullSet: true);
        ExercisePlayer.RunToEnd(s, ScriptedLearner.ModelAnswer(list));
        var r = ExerciseReportBuilder.Build(s, new DateOnly(2026, 12, 13), "3.8.0");

        Assert.Equal(9, r.Metrics.AttacksContained);
        Assert.Equal(9, r.Metrics.AttacksDetected);
        Assert.Equal(0, r.Metrics.Misses);
        Assert.Equal(1, r.Metrics.FalsePositivesHandled);
        Assert.Equal(9, r.Metrics.RtoMet);
        Assert.Equal(1, r.Metrics.RpoTotal);
        Assert.Equal(1, r.Metrics.RpoMet);
        var ransomware = r.Incidents.Single(i => i.Number == 10);
        Assert.False(ransomware.DamageDone);
        Assert.Equal("A", r.Grade.Letter);
        Assert.Equal(100, r.Grade.Percent);
    }

    [Fact]
    public void A_learner_who_does_nothing_misses_every_attack_and_loses_the_ransomware_data()
    {
        var s = new ExerciseSession(ExerciseCatalog.StarterSet(Shipped()), TeachingFixtures.ShippedRules(), ExerciseCatalog.StarterSetName, fullSet: true);
        ExercisePlayer.RunToEnd(s, null);
        var r = ExerciseReportBuilder.Build(s, new DateOnly(2026, 12, 13), "3.8.0");
        Assert.Equal(9, r.Metrics.Misses);
        Assert.Equal(0, r.Metrics.RtoMet);
        var ransomware = r.Incidents.Single(i => i.Number == 10);
        Assert.True(ransomware.DamageDone);
        Assert.False(ransomware.RpoMet);
        Assert.Equal(TimeSpan.FromHours(26) + TimeSpan.FromSeconds(60), ransomware.DataLossWindow);
        Assert.Equal(IncidentOutcome.FalsePositiveIgnored, r.Incidents.Single(i => i.Number == 5).Outcome);
        Assert.Equal("F", r.Grade.Letter);
        Assert.Equal(8, r.Grade.Percent);                 // only half the false-positive part: 7.5 of 100
    }

}
