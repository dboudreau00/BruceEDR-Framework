using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// #131: the Dashboard kept a row for as long as the engine listed its process, and the engine lists a process while its COUNTED score
/// reaches warn. A program a trusted publisher signed has the discount taken off when a verdict is decided, so the 3.11.0 lab saw rows
/// sit at "Ended, score 20" and "25" (about 25 of them from one false positive) that no longer reached warn and held nothing. What the
/// Dashboard lists is decided in ViewModels/Status/DashboardRows.cs (plain C#, compiled into this project); MainViewModel.MergeThreats
/// asks it for every source of rows (this app's engine, a replay, the service's incident log).
/// </summary>
public class GuiDashboardRowsTests
{
    private static readonly DateTime T0 = new(2026, 12, 18, 9, 0, 0, DateTimeKind.Utc);
    private const int Warn = 50;

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    /// <summary>A snapshot as the engine hands it over: the counted score, the discount the verdict took off, and what holds the process.</summary>
    private static ProfileSnapshot Snap(int score, int discount = 0, bool contained = false, bool skipped = false, bool suspended = false,
        bool terminated = false, bool exited = false, bool released = false, bool required = false, long generation = 7, int pid = 4100)
        => new()
        {
            Pid = pid, ProcessName = "tool.exe", ImagePath = @"C:\Tools\tool.exe", Score = score, Trusted = discount > 0, TrustDiscount = discount,
            Contained = contained, ContainmentSkipped = skipped, SuspendedByAnalyst = suspended, Terminated = terminated, Exited = exited,
            ReleasedByAnalyst = released, ContainmentRequired = required, Generation = generation,
            Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(), FirstSeenUtc = T0, LastUpdatedUtc = T0,
        };

    // ------------------------------------------------------------------ the rule

    [Fact]
    public void A_Row_Stays_While_The_Score_Reaches_Warn_And_Leaves_When_It_Does_Not_And_Nothing_Holds_The_Process()
    {
        Assert.True(DashboardRows.Keeps(Snap(85), Warn));
        Assert.True(DashboardRows.Keeps(Snap(50), Warn));              // reaching warn is enough
        Assert.False(DashboardRows.Keeps(Snap(49), Warn));
        Assert.False(DashboardRows.Keeps(Snap(49, exited: true), Warn));   // "Ended" and quiet
        Assert.False(DashboardRows.Keeps(Snap(20, released: true), Warn)); // "Released" and quiet
        Assert.False(DashboardRows.Keeps(Snap(0), Warn));
    }

    [Fact]
    public void The_Score_Is_The_One_The_Verdict_Used_So_A_Trusted_Program_Counted_Over_Warn_But_Discounted_Under_It_Leaves()
    {
        // The lab's rows: a Microsoft-signed program counted 50 and 55, the engine took the discount of 30 off, so the verdict used
        // 20 and 25. The engine lists a process by its counted score, so these were listed anyway.
        var twenty = Snap(50, discount: 30, exited: true);
        var twentyFive = Snap(55, discount: 30, exited: true);
        Assert.Equal(20, twenty.VerdictScore);
        Assert.Equal(25, twentyFive.VerdictScore);
        Assert.False(DashboardRows.Keeps(twenty, Warn));
        Assert.False(DashboardRows.Keeps(twentyFive, Warn));

        Assert.True(DashboardRows.Keeps(Snap(85, discount: 30), Warn));    // 85 - 30 = 55 reaches warn
        Assert.True(DashboardRows.Keeps(Snap(80, discount: 30), Warn));    // exactly 50
        Assert.False(DashboardRows.Keeps(Snap(79, discount: 30), Warn));   // 49
    }

    [Fact]
    public void A_Row_Whose_Process_Is_Held_Stays_Whatever_Its_Score_Is()
    {
        var held = new (string What, ProfileSnapshot Row)[]
        {
            ("frozen by BruceEDR", Snap(0, contained: true)),
            ("a monitor-mode would-contain", Snap(20, contained: true, skipped: true)),
            ("an enforce-mode verdict that was not frozen but may have blocked the network", Snap(10, contained: true, skipped: true)),
            ("suspended by the analyst", Snap(10, suspended: true)),
            ("terminated", Snap(5, terminated: true, exited: true)),
            ("a watchlist conviction at score 0", Snap(0, contained: true, required: true)),
            ("a conviction the monitor mode only reported", Snap(0, required: true)),
        };
        foreach (var (what, row) in held)
            Assert.True(DashboardRows.Keeps(row, Warn), what + " must stay on the list");
    }

    [Fact]
    public void Whatever_BruceEDR_May_Hold_Is_Never_Taken_Off_The_List()
    {
        // ReviewedIncidents.MayHold is the rule Mark reviewed uses: never set aside what BruceEDR may hold, so Release stays one click away.
        // The list must agree with it, or a held process could leave the list while Release is the only way to give it back.
        foreach (bool contained in new[] { false, true })
        foreach (bool skipped in new[] { false, true })
        foreach (bool suspended in new[] { false, true })
        foreach (bool released in new[] { false, true })
        foreach (bool monitorOnly in new[] { false, true })
        {
            var row = Snap(0, contained: contained && !released, skipped: skipped && contained && !released, suspended: suspended, released: released);
            if (ReviewedIncidents.MayHold(row, monitorOnly))
                Assert.True(DashboardRows.Keeps(row, Warn),
                    $"contained {contained}, skipped {skipped}, suspended {suspended}, released {released}, monitor only {monitorOnly}");
        }
    }

    [Fact]
    public void Listed_Keeps_The_Engines_Order_And_Drops_Only_The_Rows_That_Leave()
    {
        var snaps = new[]
        {
            Snap(90, generation: 1, pid: 1),
            Snap(55, discount: 30, exited: true, generation: 2, pid: 2),     // verdict 25: leaves
            Snap(55, generation: 3, pid: 3),
            Snap(10, suspended: true, generation: 4, pid: 4),
            Snap(30, generation: 5, pid: 5),                                  // under warn, nothing holds it: leaves
        };
        Assert.Equal(new long[] { 1, 3, 4 }, DashboardRows.Listed(snaps, Warn).Select(s => s.Generation));
        Assert.Empty(DashboardRows.Listed(Array.Empty<ProfileSnapshot>(), Warn));
    }

    // ------------------------------------------------------------------ the service's rows

    private static BruceEvent ServiceVerdict(string level, int pid, string incident, int score, params string[] reasons) => new()
    {
        Level = level, Category = "detection", TimeUtc = T0, Pid = pid, Process = "vssadmin.exe", Image = @"C:\Windows\System32\vssadmin.exe",
        Score = score, Trigger = "ProcessStart", IncidentId = incident, Reasons = reasons, RuleIds = new[] { "builtin-trust-discount" },
    };

    [Fact]
    public void A_Service_Row_Is_The_Engines_Last_Verdict_Line_And_Is_Never_Judged_Against_Warn_Here()
    {
        // The service writes a line when it decides a verdict and nothing when a score later falls, so a row from its log carries the
        // number of the verdict, not today's. It was written at warn or contain, so it is not for this list to say it fell under warn.
        // (The counted score and the discount on the line can also differ from what the engine used: a signed program that switched
        // off recovery is not discounted below what those rules gave, and the line cannot say so.)
        var book = new ServiceIncidentBook();
        book.Observe(ServiceVerdict("WARN", 5120, "inc-1", 60, "[+60] Shadow copies deleted {T1490}", "[-30] Signed by a trusted publisher"));
        book.Observe(ServiceVerdict("WARN", 5121, "inc-2", 45, "[+45] x"));
        var rows = book.Snapshots();

        Assert.Equal(30, rows[0].VerdictScore);                                       // what the line's numbers add up to
        Assert.All(rows, r => Assert.True(r.Generation >= ServiceIncidentBook.GenerationBase));
        Assert.Equal(new[] { "inc-1", "inc-2" }, DashboardRows.Listed(rows, Warn).Select(r => r.IncidentId));
        Assert.Equal(new[] { "inc-1", "inc-2" }, DashboardRows.Listed(rows, 70).Select(r => r.IncidentId));   // a higher warn score changes nothing for them
        Assert.True(DashboardRows.Keeps(Snap(25, discount: 30, generation: ServiceIncidentBook.GenerationBase + 3), Warn));
        // While an engine of this app's own numbers its processes from 1, so its rows are judged.
        Assert.False(DashboardRows.Keeps(Snap(25, discount: 30, generation: ServiceIncidentBook.GenerationBase - 1), Warn));
    }

    // ------------------------------------------------------------------ the engine, on a fake clock

    private static DetectionEngine Engine(ManualClock clock, int warn, int contain, int[] trustedPids)
        => new(new EngineOptions
            {
                WarnThreshold = warn, QuarantineThreshold = contain, TrustDiscount = 30,
                EnableScoreDecay = true, ScoreDecayPoints = 10, ScoreDecayInterval = TimeSpan.FromMinutes(1),
            },
            pid => trustedPids.Contains(pid),
            new EngineDependencies { Clock = clock, Tree = new ProcessTree(clock), ResolveProcessName = _ => null });

    /// <summary>An Office program starting encoded, hidden PowerShell: the built-in checks score the child 90 (45 + 15 + 15 + 15).</summary>
    private static void EncodedPowerShell(DetectionEngine engine, ManualClock clock, int parent, int child)
    {
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = parent, ProcessName = "winword.exe", ImagePath = @"C:\NoSuch\winword.exe", TimestampUtc = clock.UtcNow });
        engine.Ingest(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = child, ParentPid = parent, ProcessName = "powershell.exe", ImagePath = @"C:\NoSuch\powershell.exe",
            CommandLine = "-enc AAA -nop -w hidden", TimestampUtc = clock.UtcNow,
        });
    }

    /// <summary>A minute goes by, and an unrelated process starts: the engine decays quiet scores when it next looks at the clock.</summary>
    private static void NextMinute(DetectionEngine engine, ManualClock clock, int n)
    {
        clock.Advance(TimeSpan.FromSeconds(61));
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 9000 + n, ProcessName = "notepad.exe", ImagePath = @"C:\NoSuch\notepad.exe", TimestampUtc = clock.UtcNow });
    }

    [Fact]
    public void On_A_Fake_Clock_A_Trusted_Row_Leaves_When_Decay_Takes_Its_Verdict_Under_Warn_Even_Though_The_Engine_Still_Lists_It()
    {
        var clock = new ManualClock(T0);
        var engine = Engine(clock, warn: 50, contain: 200, trustedPids: new[] { 31 });
        EncodedPowerShell(engine, clock, parent: 30, child: 31);

        var first = Assert.Single(engine.Snapshot(false));
        Assert.Equal(31, first.Pid);
        Assert.Equal((90, 30, 60), (first.Score, first.TrustDiscount, first.VerdictScore));      // counted 90, verdict 60: a warning
        Assert.Single(DashboardRows.Listed(engine.Snapshot(false), Warn));

        NextMinute(engine, clock, 1);                                                          // counted 80, verdict 50: still warns
        var atWarn = Assert.Single(engine.Snapshot(false));
        Assert.Equal((80, 50), (atWarn.Score, atWarn.VerdictScore));
        Assert.Single(DashboardRows.Listed(engine.Snapshot(false), Warn));

        NextMinute(engine, clock, 2);                                                          // counted 70, verdict 40: under warn
        var under = Assert.Single(engine.Snapshot(false));
        Assert.Equal((70, 40), (under.Score, under.VerdictScore));
        Assert.True(under.Score >= Warn, "the engine still lists the process: its counted score reaches warn (this is what #131 saw)");
        Assert.Empty(DashboardRows.Listed(engine.Snapshot(false), Warn));
    }

    [Fact]
    public void On_A_Fake_Clock_A_Quiet_Row_That_Decays_Under_Warn_Leaves_And_A_Contained_One_Stays()
    {
        var clock = new ManualClock(T0);
        var engine = Engine(clock, warn: 50, contain: 100, trustedPids: Array.Empty<int>());
        EncodedPowerShell(engine, clock, parent: 10, child: 11);                               // 90: a warning, not contained
        Assert.Single(DashboardRows.Listed(engine.Snapshot(false), Warn));

        var heldClock = new ManualClock(T0);
        var held = Engine(heldClock, warn: 50, contain: 70, trustedPids: Array.Empty<int>());
        EncodedPowerShell(held, heldClock, parent: 20, child: 21);                             // 90: contained (a verdict at or over 70)
        Assert.True(Assert.Single(held.Snapshot(false)).Contained);

        for (int minute = 1; minute <= 5; minute++) { NextMinute(engine, clock, minute); NextMinute(held, heldClock, minute); }

        Assert.True(engine.SnapshotOne(11)!.Score < Warn, "the quiet process is still tracked, with a score under warn");
        Assert.Empty(DashboardRows.Listed(engine.Snapshot(false), Warn));
        var stays = Assert.Single(DashboardRows.Listed(held.Snapshot(false), Warn));          // a contained process never decays, and never leaves
        Assert.Equal(21, stays.Pid);
        Assert.True(stays.Contained);
    }

    // ------------------------------------------------------------------ the window

    [Fact]
    public void Every_Source_Of_Rows_Goes_Through_The_Filter_And_The_Counts_And_The_Header_Follow_The_List()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int merge = vm.IndexOf("private IReadOnlyList<ProfileSnapshot> MergeThreats(IReadOnlyList<ProfileSnapshot> snaps)", StringComparison.Ordinal);
        Assert.True(merge > 0);
        string merged = vm[merge..vm.IndexOf("private void MergeSurface", merge, StringComparison.Ordinal)];
        int aside = merged.IndexOf("snaps = WithoutSetAside(snaps);", StringComparison.Ordinal);
        int keeps = merged.IndexOf("snaps = DashboardRows.Listed(snaps, WarnAt);", StringComparison.Ordinal);
        int rows = merged.IndexOf("foreach (var s in snaps)", StringComparison.Ordinal);
        Assert.True(aside > 0 && keeps > aside && rows > keeps, "what no longer reaches warn is left out before any row is made or kept");
        Assert.Contains("return snaps;", merged);                                                // the caller counts what was listed

        // This app's engine and a replay: the refresh counts the list it was handed back.
        int refresh = vm.IndexOf("private async Task RefreshAsync()", StringComparison.Ordinal);
        string body = vm[refresh..vm.IndexOf("private string _lastHealthAlert", refresh, StringComparison.Ordinal)];
        int listed = body.IndexOf("snaps = MergeThreats(every);", StringComparison.Ordinal);
        Assert.True(listed > 0);
        Assert.True(body.IndexOf("FlaggedCount = snaps.Count;", StringComparison.Ordinal) > listed);
        Assert.True(body.IndexOf("int contained = snaps.Count(", StringComparison.Ordinal) > listed);

        // The service's incident log: the same merge, and the counts come from the rows that are on the list.
        string service = Gui("ViewModels", "MainViewModel.Service.cs");
        int poll = service.IndexOf("MergeThreats(snaps);", StringComparison.Ordinal);
        Assert.True(poll > 0);
        Assert.True(service.IndexOf("var shown = snaps.Where(s => Threats.Any(t => t.Generation == s.Generation)).ToList();", poll, StringComparison.Ordinal) > poll);
        Assert.True(service.IndexOf("FlaggedCount = shown.Count;", poll, StringComparison.Ordinal) > poll);
    }
}
