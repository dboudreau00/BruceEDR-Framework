using BruceEDR.Education;
using BruceEDR.Detection;
using BruceEDR.Core;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The graded containment answers agree with what each action does in the trace: a freeze holds one process, and cutting the network
/// does not reach a program that works on the local disk.
/// </summary>
public sealed class EducationContainmentAnswersTests
{
    private static IReadOnlyList<ExerciseIncident> All()
    {
        var all = ExerciseCatalog.LoadDirectory(TeachingFixtures.RepoFile("Replay", "scenarios", "education"), out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        return all;
    }

    [Fact]
    public void Where_ending_a_process_is_right_so_is_freezing_it_unless_something_it_started_runs_on()
    {
        // Incident 18 keeps the answers it had: Word and the PowerShell it started each have programs that run on.
        var incidents = All().Where(i => i.Number != 18).ToList();
        Assert.Equal(22, incidents.Count);
        foreach (var i in incidents)
        {
            var signals = i.Scenario.Events.Select(e => e.Signal).ToList();
            foreach (var kill in i.Info.Accept.Where(a => a.Action == ContainmentAction.KillProcess && a.Pid is not null))
            {
                var children = signals.Where(s => s.Kind == SignalKind.ProcessStart && s.ParentPid == kill.Pid).Select(s => s.Pid);
                bool runsOn = children.Any(c => !signals.Any(s => s.Kind == SignalKind.ProcessStop && s.Pid == c));
                bool freeze = i.Info.Accept.Any(a => a.Action == ContainmentAction.SuspendProcess && a.Pid == kill.Pid);
                Assert.True(freeze != runsOn, $"incident {i.Number}, pid {kill.Pid}: freeze accepted is {freeze}, a child runs on is {runsOn}");
                if (runsOn)
                    Assert.Contains("freez", i.Info.BestContainment, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Theory]
    [InlineData(10)]
    [InlineData(22)]
    public void Cutting_the_network_is_not_an_answer_to_an_encryptor(int number)
    {
        var i = All().Single(x => x.Number == number);
        Assert.DoesNotContain(i.Info.Accept, a => a.Action is ContainmentAction.IsolateHost or ContainmentAction.BlockNetwork);
    }
}
