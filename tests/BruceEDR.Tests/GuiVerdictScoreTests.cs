using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The score the app prints for a verdict is the one the engine decided on: the snapshot's own TrustDiscount, never today's configured
/// discount. A trusted publisher's discount comes off the counted score when a verdict is decided, but the engine takes less than the usual
/// amount, or none at all, when part of the score is one a signature does not excuse (the rules that switch off Windows recovery today, and
/// the rules marked undiscounted). The Dashboard worked the number out as counted minus the configured discount, so a warning at 50 for a
/// signed vssadmin read "score 20", under the warn score it had just raised. The numbers and words are plain C#
/// (ViewModels/Status/VerdictDisplay.cs, compiled into this project); the rows, the triage case and the process map are checked as source.
/// </summary>
public class GuiVerdictScoreTests
{
    private static readonly DateTime T0 = new(2026, 12, 18, 9, 0, 0, DateTimeKind.Utc);

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    /// <summary>
    /// A snapshot as the engine hands it over: the counted score, whether a trusted publisher signed the program, and what the verdict
    /// really took off. A trusted program lists the usual "[-30] Signed by a trusted publisher" reason, whatever came off in the end.
    /// </summary>
    private static ProfileSnapshot Snap(int counted, bool trusted = false, int takenOff = 0, bool usualLine = true, bool contained = false)
        => new()
        {
            Pid = 4100, ProcessName = "tool.exe", ImagePath = @"C:\Tools\tool.exe", Score = counted, PeakScore = counted,
            Trusted = trusted, TrustDiscount = takenOff, Contained = contained, SuspendedByAnalyst = false, Terminated = false,
            Reasons = trusted && usualLine ? new[] { $"[+{counted}] Something it did", "[-30] Signed by a trusted publisher" } : new[] { $"[+{counted}] Something it did" },
            StagedArchives = Array.Empty<string>(), FirstSeenUtc = T0, LastUpdatedUtc = T0, StartedUtc = T0, StartSeen = true,
        };

    // ------------------------------------------------------------------ the number

    [Theory]
    [InlineData(85, true, 30, 55)]     // the usual case: the whole discount came off
    [InlineData(50, true, 0, 50)]      // a signed program whose points a signature does not excuse: nothing came off
    [InlineData(70, true, 10, 60)]     // part of the score is excused: less than the usual 30 came off
    [InlineData(20, true, 20, 0)]      // never below zero
    [InlineData(85, false, 0, 85)]     // nobody trusted it
    public void The_Score_Shown_Is_The_Verdict_Score_The_Snapshot_Carries(int counted, bool trusted, int takenOff, int expected)
    {
        var s = Snap(counted, trusted, takenOff);
        Assert.Equal(expected, VerdictDisplay.Score(s));
        Assert.Equal(s.VerdictScore, VerdictDisplay.Score(s));
        // What the Dashboard used to show: the counted score less the configured discount, whatever the verdict took.
        if (trusted && takenOff < 30 && counted > takenOff) Assert.NotEqual(Math.Max(0, counted - 30), VerdictDisplay.Score(s));
    }

    [Fact]
    public void The_Note_Says_How_The_Score_Adds_Up_When_The_Whole_Discount_Came_Off_Part_Of_It_Or_None()
    {
        Assert.Equal("85 points of activity, minus 30 because a trusted publisher signed it. The verdict uses 55.", VerdictDisplay.ScoreNote(Snap(85, true, 30)));
        Assert.Equal("20 points of activity, minus 20 because a trusted publisher signed it. The verdict uses 0.", VerdictDisplay.ScoreNote(Snap(20, true, 20)));
        Assert.Equal("70 points of activity, minus 10 because a trusted publisher signed it. " +
                     "A signature does not excuse every rule, so less than the usual 30 came off. The verdict uses 60.", VerdictDisplay.ScoreNote(Snap(70, true, 10)));
        Assert.Equal("50 points of activity. A trusted publisher signed it, but a signature does not excuse what these rules found, " +
                     "so nothing came off. The verdict uses 50.", VerdictDisplay.ScoreNote(Snap(50, true, 0)));
        Assert.Equal("", VerdictDisplay.ScoreNote(Snap(85)));                                  // nobody trusted it
        Assert.Equal("", VerdictDisplay.ScoreNote(Snap(0, true, 0)));                          // nothing was counted
        Assert.Equal("", VerdictDisplay.ScoreNote(Snap(85, true, 0, usualLine: false)));       // trusted, with no discount on record: nothing to explain
    }

    [Fact]
    public void A_Row_Is_Grey_Only_While_The_Signature_Took_Off_The_Whole_Of_Its_Usual_Discount()
    {
        Assert.Equal("neutral", VerdictDisplay.Severity(Snap(85, true, 30), 70));
        Assert.Equal("neutral", VerdictDisplay.Severity(Snap(20, true, 20), 70));              // counted under the usual discount: all of it came off
        Assert.Equal("watch", VerdictDisplay.Severity(Snap(50, true, 0), 70));                 // nothing came off: the colour of the verdict itself
        Assert.Equal("threat", VerdictDisplay.Severity(Snap(75, true, 0), 70));
        Assert.Equal("watch", VerdictDisplay.Severity(Snap(70, true, 10), 70));                // part of it is not excused: not calmed
        Assert.Equal("threat", VerdictDisplay.Severity(Snap(110, true, 10), 70));              // 100 after the 10 that came off
        Assert.Equal("threat", VerdictDisplay.Severity(Snap(85), 70));
        Assert.Equal("watch", VerdictDisplay.Severity(Snap(55), 70));
        Assert.Equal("threat", VerdictDisplay.Severity(Snap(10, true, 10, contained: true), 70));   // a contain verdict is red
        Assert.Equal("ended", VerdictDisplay.Severity(Snap(85) with { Exited = true }, 70));
    }

    // ------------------------------------------------------------------ the real engine

    [Fact]
    public void A_Trusted_Signers_Shadow_Copy_Deletion_Warns_At_The_Score_The_Row_Shows_Not_Under_It()
    {
        // vssadmin is signed by Microsoft. Deleting shadow copies is T1490: the engine counts it but never takes the trusted-signer discount
        // off those points, so the verdict is a warning at the counted score. The row used to say counted minus 30.
        var clock = new ManualClock(T0);
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 200, TrustDiscount = 30 },
            _ => true,                                                                          // every process is signed by a trusted publisher
            new EngineDependencies { Clock = clock, Tree = new ProcessTree(clock), ResolveProcessName = _ => null, Rules = new RuleEngine(TeachingFixtures.ShippedRules()) });
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 700, ProcessName = "cmd.exe", ImagePath = @"C:\Windows\System32\cmd.exe", CommandLine = "cmd.exe", TimestampUtc = clock.UtcNow });
        var verdicts = engine.Ingest(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = 701, ParentPid = 700, ProcessName = "vssadmin.exe", ImagePath = @"C:\Windows\System32\vssadmin.exe",
            CommandLine = "vssadmin.exe delete shadows /all /quiet", TimestampUtc = clock.UtcNow,
        });

        var warning = Assert.Single(verdicts, v => v.Snapshot.Pid == 701);
        Assert.Equal(Verdict.Warn, warning.Verdict);
        var snap = engine.SnapshotOne(701)!;
        Assert.True(snap.Trusted);
        Assert.True(snap.TrustDiscount < 30, $"the engine took {snap.TrustDiscount} off, less than the usual 30");
        int shown = VerdictDisplay.Score(snap);
        Assert.True(shown >= 40, $"a warning was raised, so the row shows at least the warn score, not {shown}");
        Assert.Equal(snap.Score - snap.TrustDiscount, shown);
        Assert.NotEqual(Math.Max(0, snap.Score - 30), shown);                                   // what the configured discount would have said
        string note = VerdictDisplay.ScoreNote(snap);
        Assert.True(note.Contains("nothing came off", StringComparison.Ordinal) || note.Contains("less than the usual 30", StringComparison.Ordinal), note);
        Assert.StartsWith($"{snap.Score} points of activity", note);
        Assert.EndsWith($"The verdict uses {shown}.", note);
        Assert.NotEqual("neutral", VerdictDisplay.Severity(snap, 200));                         // not the calm grey of a program the signature explains
    }

    // ------------------------------------------------------------------ the process map

    [Fact]
    public void The_Process_Map_Carries_The_Discount_The_Verdict_Took_And_Uses_Todays_Only_When_A_Saved_Session_Has_None()
    {
        var model = new ActivityModel(new ActivityModelOptions { Name = "t" });
        model.Observe(new Signal { Kind = SignalKind.ProcessStart, Pid = 701, ParentPid = 700, ProcessName = "vssadmin.exe", ImagePath = @"C:\Windows\System32\vssadmin.exe", TimestampUtc = T0 });
        model.Observe(new Signal { Kind = SignalKind.ProcessStart, Pid = 702, ParentPid = 700, ProcessName = "signed.exe", ImagePath = @"C:\Program Files\A\signed.exe", TimestampUtc = T0 });
        model.Observe(new Signal { Kind = SignalKind.ProcessStart, Pid = 703, ParentPid = 700, ProcessName = "plain.exe", ImagePath = @"C:\Temp\plain.exe", TimestampUtc = T0 });
        model.ApplyProfiles(new[]
        {
            Snap(50, true, 0) with { Pid = 701, StartedUtc = default },        // nothing came off
            Snap(85, true, 30) with { Pid = 702, StartedUtc = default },       // the whole discount came off
            Snap(85) with { Pid = 703, StartedUtc = default },                 // nobody trusted it
        }, 70);

        var nodes = model.Snapshot().Processes;
        var unexcused = nodes.Single(p => p.Pid == 701);
        var excused = nodes.Single(p => p.Pid == 702);
        var plain = nodes.Single(p => p.Pid == 703);
        Assert.Equal(0, unexcused.TrustDiscount);
        Assert.Equal(30, excused.TrustDiscount);
        Assert.Null(plain.TrustDiscount);                                       // an untrusted program has no discount to record

        // Today's configured discount (25 here) is not used for a verdict that recorded its own.
        Assert.Equal(50, VerdictDisplay.Score(unexcused, discountIfNotRecorded: 25));
        Assert.Equal(55, VerdictDisplay.Score(excused, discountIfNotRecorded: 25));
        Assert.Equal(85, VerdictDisplay.Score(plain, discountIfNotRecorded: 25));
        Assert.Contains("nothing came off", VerdictDisplay.ScoreNote(unexcused, 25));
        Assert.Equal("85 points of activity, minus 30 because a trusted publisher signed it. The verdict uses 55.", VerdictDisplay.ScoreNote(excused, 25));
        Assert.Equal("", VerdictDisplay.ScoreNote(plain, 25));

        // A session saved before the discount was recorded has none: it is shown with the discount the config has now.
        var older = excused with { TrustDiscount = null };
        Assert.Equal(60, VerdictDisplay.Score(older, discountIfNotRecorded: 25));
        Assert.Equal(85, VerdictDisplay.Score(older with { Trusted = false }, 25));

        // The badges on the map's nodes say the same numbers.
        var root = ProcessMapBuilder.NodeFor(plain);
        var nodeA = ProcessMapBuilder.NodeFor(unexcused);
        var nodeB = ProcessMapBuilder.NodeFor(excused);
        var nodeC = ProcessMapBuilder.NodeFor(older);
        root.Children.Add(nodeA); root.Children.Add(nodeB); root.Children.Add(nodeC);
        VerdictDisplay.DiscountBadges(root, 25);
        Assert.Equal("85", root.Badge);
        Assert.Equal("50", nodeA.Badge);
        Assert.Equal("55", nodeB.Badge);
        Assert.Equal("60", nodeC.Badge);
    }

    [Fact]
    public void A_Saved_Session_Keeps_The_Discount_Each_Process_Verdict_Took()
    {
        var model = new ActivityModel(new ActivityModelOptions { Name = "t" });
        model.Observe(new Signal { Kind = SignalKind.ProcessStart, Pid = 701, ProcessName = "vssadmin.exe", ImagePath = @"C:\Windows\System32\vssadmin.exe", TimestampUtc = T0 });
        model.Observe(new Signal { Kind = SignalKind.ProcessStart, Pid = 703, ProcessName = "plain.exe", ImagePath = @"C:\Temp\plain.exe", TimestampUtc = T0 });
        model.ApplyProfiles(new[] { Snap(50, true, 0) with { Pid = 701, StartedUtc = default }, Snap(85) with { Pid = 703, StartedUtc = default } }, 70);

        string dir = Path.Combine(Path.GetTempPath(), "bruce-verdict-" + Guid.NewGuid().ToString("N"));
        try
        {
            var loaded = SessionStore.Load(SessionStore.Save(dir, model.Snapshot(), label: "t"));
            Assert.Equal(0, loaded.Processes.Single(p => p.Pid == 701).TrustDiscount);
            Assert.Null(loaded.Processes.Single(p => p.Pid == 703).TrustDiscount);
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch { /* a temp folder */ } }
    }

    // ------------------------------------------------------------------ what each screen reads

    [Fact]
    public void The_Dashboard_Row_The_Triage_Case_And_The_Process_Map_Read_The_Snapshot_Not_The_Configured_Discount()
    {
        string rows = Gui("ViewModels", "Rows.cs");
        string threat = rows[..rows.IndexOf("/// <summary>A line in the live event feed", StringComparison.Ordinal)];
        Assert.Contains("Score = VerdictDisplay.Score(s);", threat);
        Assert.Contains("ScoreNote = VerdictDisplay.ScoreNote(s);", threat);
        Assert.Contains("Severity = VerdictDisplay.Severity(s, containAt);", threat);
        Assert.DoesNotContain("trustDiscount", threat);                                          // the row no longer takes the configured discount

        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("new ThreatRow(s, ContainAt, IsMonitorOnly, _explainer)", vm);
        Assert.Contains("row.Update(s, ContainAt, IsMonitorOnly, _explainer)", vm);
        Assert.Contains("with { Score = VerdictDisplay.Score(s) }", vm);                         // the triage case carries the number the row shows

        string map = Gui("ViewModels", "ProcessMapViewModel.cs");
        Assert.Contains("Score = VerdictDisplay.Score(p, _hub.TrustDiscount), RawScore = p.Score,", map);
        Assert.Contains("ScoreNote = VerdictDisplay.ScoreNote(p, _hub.TrustDiscount),", map);
        Assert.Contains("VerdictDisplay.DiscountBadges(result.Root, _hub.TrustDiscount);", map);

        string model = File.ReadAllText(TeachingFixtures.RepoFile("Activity", "ActivityModel.cs"));
        Assert.Contains("p.TrustDiscount = s.Trusted ? s.TrustDiscount : null;", model);
        Assert.Contains("Trusted = p.Trusted, TrustDiscount = p.TrustDiscount,", model);

        // The tooltip of the SCORE column says the discount is not always the usual one.
        Assert.Contains("ToolTip=\"The score the verdict used. A program a trusted publisher signed has its discount taken off, except for what a signature does not excuse. Select the row to see how it adds up.\"",
            Gui("Views", "DashboardView.xaml"));
    }
}
