using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Incident triage made a case for every process the engine listed at a counted score of warn or more, so a program a trusted publisher
/// signed, counted 50 to 55 and discounted by 30, got a case for a verdict that was never raised (the 3.11.0 lab: 72 triage entries in
/// 25 minutes beside the Dashboard's 25 rows). A case now follows the engine's own record of a verdict: the process has an IncidentId,
/// which the engine gives it in the very step in which it raises its first warning or contain verdict, or something holds it. The
/// choice is plain C# (<see cref="DashboardRows.IsIncident"/>, compiled into this project); MainViewModel.CaptureIncidents asks it.
/// </summary>
public class GuiIncidentCaseTests
{
    private static readonly DateTime T0 = new(2026, 12, 18, 9, 0, 0, DateTimeKind.Utc);

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private static ProfileSnapshot Snap(int counted, int takenOff = 0, string incident = "", bool contained = false, bool suspended = false,
        bool terminated = false, bool required = false) => new()
    {
        Pid = 4100, ProcessName = "tool.exe", ImagePath = @"C:\Tools\tool.exe", Score = counted, PeakScore = counted,
        Trusted = takenOff > 0, TrustDiscount = takenOff, Contained = contained, SuspendedByAnalyst = suspended, Terminated = terminated,
        ContainmentRequired = required, IncidentId = incident,
        Reasons = new[] { $"[+{counted}] Something it did" }, StagedArchives = Array.Empty<string>(), FirstSeenUtc = T0, LastUpdatedUtc = T0,
    };

    // ------------------------------------------------------------------ the rule

    [Fact]
    public void A_Trusted_Program_Counted_Over_Warn_But_Discounted_Under_It_Makes_No_Case()
    {
        // The lab's rows: counted 50 and 55, minus the 30 a trusted publisher's signature takes off: the verdict never reached warn.
        Assert.False(DashboardRows.IsIncident(Snap(50, takenOff: 30)));
        Assert.False(DashboardRows.IsIncident(Snap(55, takenOff: 30)));
        Assert.False(DashboardRows.IsIncident(Snap(30)));                                   // under warn: nothing was raised
        Assert.False(DashboardRows.IsIncident(Snap(0)));
    }

    [Fact]
    public void A_Raised_Verdict_Keeps_Its_Case_Whatever_The_Score_Does_Afterwards()
    {
        // The warning was raised (it has an incident id, and it reached the log, the balloon and Live events), and a trusted publisher's
        // discount then landed. The case is the analyst's record of that warning: it is not taken back.
        Assert.True(DashboardRows.IsIncident(Snap(55, takenOff: 30, incident: "BR-20261218-00001-4100")));
        Assert.True(DashboardRows.IsIncident(Snap(40, incident: "BR-20261218-00002-4100")));   // decayed under warn since
        Assert.True(DashboardRows.IsIncident(Snap(85, incident: "BR-20261218-00003-4100")));
    }

    [Fact]
    public void A_Process_Something_Holds_Always_Has_A_Case()
    {
        // Frozen or would contain, suspended by the analyst, terminated, or convicted by a watchlist entry (score 0): it has an incident id
        // in every real run, and holds are the guard for a snapshot that lacks one.
        Assert.True(DashboardRows.IsIncident(Snap(85, contained: true)));
        Assert.True(DashboardRows.IsIncident(Snap(5, suspended: true)));
        Assert.True(DashboardRows.IsIncident(Snap(5, terminated: true)));
        Assert.True(DashboardRows.IsIncident(Snap(0, contained: true, required: true)));
        Assert.True(DashboardRows.IsIncident(Snap(85, contained: true, incident: "BR-20261218-00004-4100")));
    }

    // ------------------------------------------------------------------ the real engine

    private static DetectionEngine Engine(ManualClock clock, params int[] trusted)
        => new(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 70, TrustDiscount = 30 }, pid => trusted.Contains(pid),
            new EngineDependencies { Clock = clock, Tree = new ProcessTree(clock), ResolveProcessName = _ => null });

    /// <summary>An Office program starting PowerShell with the given command line: the built-in checks score the child (45 for the parent, plus 15 for each flag).</summary>
    private static IReadOnlyList<DetectionResult> Start(DetectionEngine engine, ManualClock clock, int parent, int child, string commandLine)
    {
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = parent, ProcessName = "winword.exe", ImagePath = @"C:\NoSuch\winword.exe", TimestampUtc = clock.UtcNow });
        return engine.Ingest(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = child, ParentPid = parent, ProcessName = "powershell.exe", ImagePath = @"C:\NoSuch\powershell.exe",
            CommandLine = commandLine, TimestampUtc = clock.UtcNow,
        });
    }

    [Fact]
    public void In_The_Real_Engine_A_Discounted_Program_Is_Listed_And_Has_No_Incident_While_A_Raised_Verdict_And_A_Contained_One_Have()
    {
        var clock = new ManualClock(T0);
        // Pids 31, 41 and 51 are signed by a trusted publisher; 61 is not. Warn is 50 and contain 70.
        var engine = Engine(clock, 31, 41, 51);

        var quiet = Start(engine, clock, parent: 30, child: 31, "-enc AAA");                    // counted 60, minus 30: 30, under warn
        Assert.DoesNotContain(quiet, v => v.Snapshot.Pid == 31);                                 // no verdict was raised
        var raised = Start(engine, clock, parent: 40, child: 41, "-enc AAA -nop -w hidden");   // counted 90, minus 30: 60, a warning
        Assert.Contains(raised, v => v.Snapshot.Pid == 41 && v.Verdict == Verdict.Warn);
        var held = Start(engine, clock, parent: 60, child: 61, "-enc AAA -nop -w hidden");     // untrusted, counted 90: contained
        Assert.Contains(held, v => v.Snapshot.Pid == 61 && v.Verdict == Verdict.Quarantine);

        var listed = engine.Snapshot(false);
        var discounted = listed.Single(s => s.Pid == 31);
        Assert.True(discounted.Score >= 50, "the engine lists it: its counted score reaches warn");
        Assert.Equal(30, discounted.VerdictScore);
        Assert.Equal("", discounted.IncidentId);
        Assert.False(DashboardRows.IsIncident(discounted));                                      // so Incident triage makes no case
        // What the old rule did with the very same snapshot.
        Assert.True((discounted.Contained || discounted.Score >= 50) && discounted.ReasonLog.Count > 0, "it made a case before");

        var warning = listed.Single(s => s.Pid == 41);
        Assert.NotEqual("", warning.IncidentId);
        Assert.True(DashboardRows.IsIncident(warning));

        var contained = listed.Single(s => s.Pid == 61);
        Assert.True(contained.Contained);
        Assert.True(DashboardRows.IsIncident(contained));

        // A verdict the engine raised is an incident even after the discount of a later check leaves the score under warn.
        Assert.True(DashboardRows.IsIncident(warning with { Score = 55, TrustDiscount = 30 }));
    }

    // ------------------------------------------------------------------ the window

    [Fact]
    public void The_Library_Makes_A_Case_When_The_Engine_Raised_A_Verdict_And_Not_When_The_Counted_Score_Reaches_Warn()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int at = vm.IndexOf("private void CaptureIncidents(", StringComparison.Ordinal);
        Assert.True(at > 0);
        string body = vm[at..vm.IndexOf("private readonly ICollectionView _threatsView;", at, StringComparison.Ordinal)];
        Assert.Contains("if (DashboardRows.IsIncident(s) && s.ReasonLog.Count > 0)", body);
        Assert.DoesNotContain("s.Score >= WarnAt", body);
        Assert.DoesNotContain("s.Contained ||", body);
        // The library and the maps still get every verdict the engine lists: nothing is filtered before the call.
        Assert.Contains("CaptureIncidents(every);", vm);
    }
}
