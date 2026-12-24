using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Education;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Replay;
using Xunit;
using static BruceEDR.Tests.SysmonFixture;

namespace BruceEDR.Tests;

/// <summary>
/// A recording usually begins when Word, Explorer or services.exe already runs, so their own starts are not in it. The start event of a
/// child names its parent all the same, and a rule that reads the parent has to see it, as it does on a live PC, where the kernel lists
/// what was already running. In the replay-alone collection because the tests name the rule that scored.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class WindowsEventReplayParentTests
{
    private const string Word = @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE";
    private const string Shell = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Agent = @"C:\Program Files\Contoso\agent.exe";
    private const string Script = @"powershell.exe -File C:\Users\student\report.ps1";

    private static TeachingFixtures.Replayed Play(WindowsEventImport import) => TeachingFixtures.Replay(import.Scenario, TeachingFixtures.ShippedRules());

    private static IEnumerable<string> RulesOf(TeachingFixtures.Replayed run, int pid) => run.Engine.SnapshotOne(pid)!.ReasonLog.Select(r => r.RuleId);

    [Fact]
    public void A_Parent_That_Ran_Before_The_Recording_Began_Is_The_One_The_Start_Event_Names()
    {
        var import = Read(new[] { Start(1000, 4816, 3120, Shell, Script, 3, parentImage: Word, parentGuid: 2, parentCmd: "WINWORD.EXE /n invoice.doc") });

        Assert.Empty(import.Warnings);
        Assert.Equal(1, import.RunningParents);
        Assert.Contains(import.Notes(), n => n.StartsWith("1 parent process(es) that ran before", StringComparison.Ordinal));
        // Put before the child, at the same moment, the way the live agent is told of a process that was already running.
        var parent = import.Scenario.Events[0].Signal;
        Assert.True(ProcessRundown.Is(parent));
        Assert.Equal((3120, "WINWORD.EXE", Word, "WINWORD.EXE /n invoice.doc"), (parent.Pid, parent.ProcessName, parent.ImagePath, parent.CommandLine));
        Assert.Equal(import.Scenario.Events[1].At, import.Scenario.Events[0].At);

        var run = Play(import);
        Assert.Contains("lolbin-office-parent", RulesOf(run, 4816));
        Assert.Contains(run.Verdicts, v => v.Snapshot.Pid == 4816);
        Assert.False(run.Engine.AllScores().TryGetValue(3120, out int score) && score != 0, "the parent did nothing in this recording, and was scored");
    }

    [Fact]
    public void A_Security_4688_Names_Its_Parent_Too()
    {
        var import = Read(new[]
        {
            SysmonFixture.Security(4688, 0, D("NewProcessId", "0x12d0"), D("NewProcessName", Shell), D("ProcessId", "0xc30"), D("CommandLine", Script), D("ParentProcessName", Word))
        });
        Assert.Equal(1, import.RunningParents);
        Assert.Contains("lolbin-office-parent", RulesOf(Play(import), 0x12d0));
    }

    [Fact]
    public void A_Parent_The_Recording_Shows_Is_Not_Named_Again_And_One_It_Does_Not_Show_Is_Named_Once()
    {
        var shown = Read(new[]
        {
            Start(0, 3120, 1044, Word, "WINWORD.EXE", 2),
            Start(1000, 4816, 3120, Shell, Script, 3, parentImage: Word, parentGuid: 2)
        });
        Assert.Equal(0, shown.RunningParents);
        Assert.Equal(new[] { 3120, 4816 }, shown.Scenario.Events.Select(e => e.Signal.Pid));

        var twice = Read(new[]
        {
            Start(0, 4816, 3120, Shell, Script, 3, parentImage: Word, parentGuid: 2),
            Start(1000, 4900, 3120, Shell, Script, 4, parentImage: Word, parentGuid: 2)
        });
        Assert.Equal(1, twice.RunningParents);
        Assert.Equal(new[] { 3120, 4816, 4900 }, twice.Scenario.Events.Select(e => e.Signal.Pid));
    }

    [Fact]
    public void A_Parent_Known_Only_By_What_It_Did_Gets_Its_Place_In_The_Tree()
    {
        // Word was running before the recording and is seen connecting out: the engine knows its name, not that it started PowerShell.
        var run = Play(Read(new[]
        {
            Net(0, 3120, Word, 2, "203.0.113.20", 443),
            Start(5000, 4816, 3120, Shell, Script, 3, parentImage: Word, parentGuid: 2)
        }));
        Assert.Equal(new[] { "WINWORD.EXE (3120)" }, run.Engine.SnapshotOne(4816)!.Ancestry);
        Assert.Contains("lolbin-office-parent", RulesOf(run, 4816));
    }

    [Fact]
    public void A_Child_Is_Not_Charged_With_The_Program_That_Held_The_Parents_Pid_Before()
    {
        // The config left out event 5, so Word's stop is missing; a management agent then got pid 3120 and runs a script.
        var import = Read(new[]
        {
            Start(0, 3120, 1044, Word, "WINWORD.EXE /n minutes.docx", 2),
            Start(60_000, 4816, 3120, Shell, Script, 3, parentImage: Agent, parentGuid: 77)
        });
        Assert.Equal(1, import.InferredStops);
        Assert.DoesNotContain("lolbin-office-parent", RulesOf(Play(import), 4816));
    }

    [Fact]
    public void A_Process_Sysmon_Cannot_Tell_Names_No_Parent_And_Does_Not_End_The_Process_That_Holds_The_Pid()
    {
        // Sysmon writes a GUID of zeros and "-" or "<unknown process>" for a process it could not look up in time.
        var import = Read(new[]
        {
            Start(0, 700, 400, @"C:\Tools\a.exe", "a.exe", 1),
            Sysmon(22, 1000, D("ProcessGuid", NoGuid), D("ProcessId", "700"), D("QueryName", "example.test"), D("QueryStatus", "0"), D("Image", "<unknown process>")),
            Net(60_000, 700, @"C:\Tools\a.exe", 1, "203.0.113.9", 443)
        });
        Assert.Equal(0, import.RunningParents);
        Assert.Equal(0, import.InferredStops);
        Assert.Equal(new[] { SignalKind.ProcessStart, SignalKind.DnsQuery, SignalKind.NetworkConnect }, import.Scenario.Events.Select(e => e.Signal.Kind));
        Assert.Contains("203.0.113.9:443", TeachingFixtures.Replay(import.Scenario, null).Engine.SnapshotOne(700)!.RemoteEndpoints);
    }

    [Fact]
    public void The_Process_Map_Draws_The_Child_Under_The_Parent_The_Event_Names()
    {
        var model = new ActivityModel(new ActivityModelOptions { Name = "parents" });
        foreach (var step in Read(new[] { Start(1000, 4816, 3120, Shell, Script, 3, parentImage: Word, parentGuid: 2) }).Scenario.Events) model.Observe(step.Signal);
        var map = model.Snapshot();
        var word = Assert.Single(map.Processes, p => p.Pid == 3120);
        Assert.Equal("WINWORD.EXE", word.Name);
        Assert.Equal(word.Id, Assert.Single(map.Processes, p => p.Pid == 4816).ParentId);
    }

    [Fact]
    public async Task The_Lab_Says_The_Parent_Was_Already_Running_And_Does_Not_List_It_As_A_Process_That_Did_Something()
    {
        var scenario = Read(new[] { Start(1000, 4816, 3120, Shell, Script, 3, parentImage: Word, parentGuid: 2) }).Scenario;
        var lines = new List<ExerciseStreamLine>();
        var result = await LabRun.PlayAsync(scenario, null, lines.Add, null, null, CancellationToken.None);

        Assert.StartsWith("was already running: ", lines[0].Event);
        Assert.StartsWith("started by pid 3120: ", lines[1].Event);
        Assert.Equal(new[] { 4816 }, result.Seen.Select(p => p.Pid));
    }
}
