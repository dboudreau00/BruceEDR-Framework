using BruceEDR.Activity;
using BruceEDR.Assistant;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A trusted publisher's signature takes 30 off a verdict, except for the points a signature does not excuse (switching off Windows recovery
/// is one). Two places still treated every signed program as one the signature had calmed. Incident triage listed its steps with the usual
/// "[-30]" reason summed in, so a signed vssadmin that warned at 50 had steps ending at 20 beside "score 50". The process map drew every
/// trusted program green, whatever the engine had decided about it. Both follow the snapshot's own verdict now. The cases are the real
/// engine's: a trusted vssadmin deleting the shadow copies (a warning at 50), and an Office program starting PowerShell that a signature
/// does calm.
/// </summary>
public class GuiTrustedVerdictTests
{
    private static readonly DateTime T0 = new(2026, 12, 18, 9, 0, 0, DateTimeKind.Utc);
    private const string TrustLine = "Signed by a trusted publisher";

    // ------------------------------------------------------------------ the real engine

    private sealed record Run(DetectionEngine Engine, ActivityModel Map, IReadOnlyList<DetectionResult> Verdicts, ProfileSnapshot Child);

    /// <summary>
    /// Plays a parent and its child (pid 701) into the engine and into the process map, with warn at 50, contain at 80 and a 30 point
    /// discount for a trusted signer. Every process is signed by a trusted publisher.
    /// </summary>
    private static Run Play(string parent, string parentImage, string child, string childImage, string commandLine, bool shippedRules)
    {
        var clock = new ManualClock(T0);
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80, TrustDiscount = 30 }, _ => true,
            new EngineDependencies
            {
                Clock = clock, Tree = new ProcessTree(clock), ResolveProcessName = _ => null,
                Rules = shippedRules ? new RuleEngine(TeachingFixtures.ShippedRules()) : null,
            });
        var map = new ActivityModel(new ActivityModelOptions { Name = "t" });
        var first = new Signal { Kind = SignalKind.ProcessStart, Pid = 700, ProcessName = parent, ImagePath = parentImage, CommandLine = parent, TimestampUtc = clock.UtcNow };
        var second = new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = 701, ParentPid = 700, ProcessName = child, ImagePath = childImage, CommandLine = commandLine, TimestampUtc = clock.UtcNow,
        };
        engine.Ingest(first); map.Observe(first);
        var verdicts = engine.Ingest(second); map.Observe(second);
        return new Run(engine, map, verdicts, engine.SnapshotOne(701)!);
    }

    /// <summary>vssadmin is signed by Microsoft, and deleting the shadow copies is T1490: counted, and never discounted. A warning at 50.</summary>
    private static Run SignedShadowDeletion()
        => Play("cmd.exe", @"C:\Windows\System32\cmd.exe", "vssadmin.exe", @"C:\Windows\System32\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", shippedRules: true);

    /// <summary>An Office program starting PowerShell with an encoded command: counted 60, and the signature takes 30 off: no warning.</summary>
    private static Run CalmedByTheSignature()
        => Play("winword.exe", @"C:\NoSuch\winword.exe", "powershell.exe", @"C:\NoSuch\powershell.exe", "-enc AAA", shippedRules: false);

    /// <summary>The same with more flags: counted 90, minus 30 is 60, which still warns.</summary>
    private static Run WarnedAfterTheDiscount()
        => Play("winword.exe", @"C:\NoSuch\winword.exe", "powershell.exe", @"C:\NoSuch\powershell.exe", "-enc AAA -nop -w hidden", shippedRules: false);

    private static IncidentCase CaseOf(ProfileSnapshot snap) => IncidentCase.From(snap, "Live", false, T0, containAt: 80, monitorOnly: true);

    // ------------------------------------------------------------------ Incident triage: the steps

    [Fact]
    public void The_Steps_Of_A_Signed_Shadow_Copy_Deletion_End_At_The_Score_It_Warned_At()
    {
        var run = SignedShadowDeletion();
        var snap = run.Child;
        Assert.Contains(run.Verdicts, v => v.Snapshot.Pid == 701 && v.Verdict == Verdict.Warn);
        Assert.True(snap.Trusted);
        Assert.True(snap.TrustDiscount < 30, $"the verdict took {snap.TrustDiscount} off, less than the usual 30");
        Assert.True(snap.VerdictScore >= 50, $"a warning at the warn score, not {snap.VerdictScore}");

        var c = CaseOf(snap);

        // The case carries the verdict score, and its steps add up to it.
        Assert.Equal(VerdictDisplay.Score(snap), c.Score);
        Assert.Equal(c.Score, c.Steps[^1].ScoreAfter);
        Assert.Equal(c.Steps.Sum(s => s.Points), c.Steps[^1].ScoreAfter);
        // The old steps summed the log as it stood, the usual -30 that the verdict never took included.
        int logged = snap.ReasonLog.Sum(r => r.Points);
        Assert.Equal(snap.Score - 30, logged);
        Assert.NotEqual(c.Score, logged);
    }

    [Fact]
    public void The_Trust_Line_Of_That_Case_Is_Still_Shown_With_What_It_Really_Did()
    {
        var snap = SignedShadowDeletion().Child;
        var c = CaseOf(snap);

        var trust = c.Steps.SelectMany(StepReason.Of).Single(r => r.Text.StartsWith(TrustLine, StringComparison.Ordinal));
        Assert.Equal(snap.TrustDiscount == 0 ? "+0" : "-" + snap.TrustDiscount, trust.Points);
        Assert.Contains(snap.TrustDiscount == 0 ? "nothing came off" : "not the usual 30", trust.Text);
        Assert.Contains("a signature does not excuse", trust.Text);
        // No line says -30: that is not what the verdict took.
        Assert.DoesNotContain(c.Steps.SelectMany(s => s.Evidence), e => e.StartsWith("-30 ", StringComparison.Ordinal));
        // The assistant is given the same steps.
        string digest = IncidentDigest.Render(c, redact: false);
        Assert.Contains($"score {c.Score} (peak", digest);
        Assert.Contains($" points, score {c.Score}: ", digest);
    }

    [Fact]
    public void A_Program_The_Signature_Calmed_Keeps_The_Usual_Line_And_Its_Steps_Still_End_At_The_Verdict()
    {
        var snap = CalmedByTheSignature().Child;
        Assert.True(snap.Trusted);
        Assert.Equal(60, snap.Score);
        Assert.Equal(30, snap.TrustDiscount);

        var c = CaseOf(snap);

        Assert.Equal(30, c.Score);
        Assert.Equal(30, c.Steps[^1].ScoreAfter);
        Assert.Contains("-30 Signed by a trusted publisher", c.Steps.SelectMany(s => s.Evidence));   // exactly the line the engine logged
    }

    // ------------------------------------------------------------------ the shapes of the trust line

    private static ProfileSnapshot Hand(int counted, int takenOff, bool trusted = true, int steps = 1) => new()
    {
        Pid = 4100, ProcessName = "tool.exe", ImagePath = @"C:\Tools\tool.exe", Score = counted, PeakScore = counted,
        Trusted = trusted, TrustDiscount = takenOff, Contained = false, SuspendedByAnalyst = false, Terminated = false,
        Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(), FirstSeenUtc = T0, LastUpdatedUtc = T0, StartedUtc = T0, StartSeen = true,
        ReasonLog = Enumerable.Range(0, steps)
            .Select(i => new ReasonEntry { Points = counted / steps, Text = "Something it did " + i, Techniques = new[] { "T1490" }, TimeUtc = T0.AddSeconds(i) })
            .Append(new ReasonEntry { Points = -30, Text = TrustLine, RuleId = "builtin-trust-discount", TimeUtc = T0.AddSeconds(steps) })
            .ToArray(),
    };

    private static string TrustLineOf(IncidentCase c)
        => c.Steps.SelectMany(s => s.Evidence).Single(e => e.Contains(TrustLine, StringComparison.Ordinal));

    [Fact]
    public void The_Trust_Line_Says_Whether_The_Whole_Discount_Came_Off_Part_Of_It_Or_None()
    {
        // The whole usual discount: the line is the engine's own.
        var whole = IncidentCase.From(Hand(70, 30), "Live", false, T0, 80, monitorOnly: true);
        Assert.Equal("-30 Signed by a trusted publisher", TrustLineOf(whole));
        Assert.Equal(40, whole.Steps[^1].ScoreAfter);
        Assert.Equal(whole.Score, whole.Steps[^1].ScoreAfter);

        // Part of the score is one a signature does not excuse: less came off, and the line says so.
        var part = IncidentCase.From(Hand(70, 10), "Live", false, T0, 80, monitorOnly: true);
        Assert.Equal("-10 Signed by a trusted publisher; only 10 came off, not the usual 30, because a signature does not excuse every rule", TrustLineOf(part));
        Assert.Equal(60, part.Steps[^1].ScoreAfter);
        Assert.Equal(part.Score, part.Steps[^1].ScoreAfter);

        // None of it: the line shows no points, and why.
        var none = IncidentCase.From(Hand(50, 0), "Live", false, T0, 80, monitorOnly: true);
        Assert.Equal("+0 Signed by a trusted publisher; nothing came off, because a signature does not excuse what these rules found", TrustLineOf(none));
        Assert.Equal(50, none.Steps[^1].ScoreAfter);
        Assert.Equal(none.Score, none.Steps[^1].ScoreAfter);

        // A score counted under the discount comes off whole: all there was to take, so nothing to explain.
        var small = IncidentCase.From(Hand(20, 20), "Live", false, T0, 80, monitorOnly: true);
        Assert.Equal("-20 Signed by a trusted publisher", TrustLineOf(small));
        Assert.Equal(0, small.Steps[^1].ScoreAfter);
        Assert.Equal(small.Score, small.Steps[^1].ScoreAfter);
    }

    [Fact]
    public void Every_Step_Still_Adds_Up_From_Its_Own_Reasons_And_A_Line_Nobody_Trusted_Is_Left_As_It_Was()
    {
        foreach (var snap in new[] { Hand(70, 30), Hand(70, 10), Hand(50, 0), Hand(20, 20) })
        {
            foreach (var step in CaseOf(snap).Steps)
                Assert.Equal(step.Points, StepReason.Of(step).Sum(r => int.Parse(r.Points, System.Globalization.CultureInfo.InvariantCulture)));
        }

        // Not trusted (the line came from an older log): the engine's points and words stand, and the verdict is the counted score.
        var untrusted = IncidentCase.From(Hand(70, 0, trusted: false), "Live", false, T0, 80, monitorOnly: true);
        Assert.Equal("-30 Signed by a trusted publisher", TrustLineOf(untrusted));
        Assert.Equal(70, untrusted.Score);
    }

    [Fact]
    public void A_Long_Case_Folds_Its_Tail_Into_One_Step_That_Still_Ends_At_The_Verdict()
    {
        // Twenty observations and then the trust line: the last steps are merged ("N further observations"), the trust line among them.
        var snap = Hand(100, 0, steps: 20);
        var c = IncidentCase.From(snap, "Live", false, T0, 200, monitorOnly: true);

        Assert.Equal(IncidentCase.MaxSteps, c.Steps.Count);
        Assert.EndsWith("further observations", c.Steps[^1].Title);
        Assert.Equal(100, c.Score);
        Assert.Equal(c.Score, c.Steps[^1].ScoreAfter);
        Assert.Equal(c.Steps[^1].Points, StepReason.Of(c.Steps[^1]).Sum(r => int.Parse(r.Points, System.Globalization.CultureInfo.InvariantCulture)));
    }

    [Fact]
    public void The_Offline_Explainer_Still_Knows_A_Trust_Step_That_Took_Nothing_Off()
    {
        // The signature was found on a later signal than the points, so the trust line is a step of its own, worth no points: not "negative".
        var c = CaseOf(Hand(50, 0));
        var trustStep = c.Steps[^1];
        Assert.Equal(0, trustStep.Points);
        Assert.StartsWith(TrustLine, trustStep.Title);

        foreach (var persona in Personas.All)
        {
            var line = PretrainedTriageHarness.Render(c, persona).Split('\n').Single(l => l.StartsWith($"STEP {trustStep.Number}:", StringComparison.Ordinal));
            Assert.DoesNotContain("trust offset (+0", line);
            Assert.DoesNotContain("BruceEDR recorded", line);                   // the words of a step it could not place
        }
        var teacher = PretrainedTriageHarness.Render(c, Personas.Get("teacher")).Split('\n').Single(l => l.StartsWith($"STEP {trustStep.Number}:", StringComparison.Ordinal));
        Assert.Contains("nothing came off the score (still 50)", teacher);

        // A line that took part of the discount off is a trust offset, as before.
        var part = CaseOf(Hand(70, 10));
        var partLine = PretrainedTriageHarness.Render(part, Personas.Get("teacher")).Split('\n').Single(l => l.StartsWith($"STEP {part.Steps[^1].Number}:", StringComparison.Ordinal));
        Assert.Contains("applied a trust offset (-10 points, score now 60)", partLine);
    }

    // ------------------------------------------------------------------ the process map

    private static string LevelOf(ActivityModel map, int pid) => map.Snapshot().Processes.Single(p => p.Pid == pid).Level;

    [Fact]
    public void A_Signed_Program_Whose_Verdict_Still_Warns_Is_Not_Drawn_Safe_On_The_Process_Map()
    {
        var run = SignedShadowDeletion();
        run.Map.ApplyProfiles(run.Engine.Snapshot(onlyContained: false), containAt: 80);

        var node = run.Map.Snapshot().Processes.Single(p => p.Pid == 701);
        Assert.True(node.Trusted);
        Assert.NotEqual("safe", node.Level);
        Assert.Equal("watch", node.Level);                                      // the colour of a warning
        Assert.True(node.Flagged);
        // The Dashboard row of the same snapshot is not the calm grey either.
        Assert.Equal("watch", VerdictDisplay.Severity(run.Child, 80));
    }

    [Fact]
    public void A_Signed_Program_Is_Drawn_Safe_Only_While_The_Engine_Has_Raised_Nothing_About_It()
    {
        // Counted 60, minus the signature's 30: under warn, no verdict was raised. Green, as before.
        var calmed = CalmedByTheSignature();
        calmed.Map.ApplyProfiles(calmed.Engine.Snapshot(onlyContained: false), containAt: 80);
        Assert.Equal("", calmed.Child.IncidentId);
        Assert.Equal("safe", LevelOf(calmed.Map, 701));

        // Counted 90, minus 30 is 60: the verdict still warns, so the signature did not calm it.
        var warned = WarnedAfterTheDiscount();
        warned.Map.ApplyProfiles(warned.Engine.Snapshot(onlyContained: false), containAt: 80);
        Assert.Equal(90, warned.Child.Score);
        Assert.Equal(60, warned.Child.VerdictScore);
        Assert.NotEqual("", warned.Child.IncidentId);
        Assert.Equal("watch", LevelOf(warned.Map, 701));
    }

    [Fact]
    public void A_Contain_Verdict_Is_A_Threat_Whoever_Signed_It_And_An_Ended_Program_Is_Still_Safe()
    {
        var run = CalmedByTheSignature();
        var snap = run.Child with { Contained = true, IncidentId = "BR-20261218-00001-701" };
        run.Map.ApplyProfiles(new[] { snap }, containAt: 80);
        Assert.Equal("threat", LevelOf(run.Map, 701));

        run.Map.ApplyProfiles(new[] { snap with { Contained = false, Terminated = true } }, containAt: 80);
        Assert.Equal("safe", LevelOf(run.Map, 701));

        // A trusted snapshot that reaches contain with no verdict recorded is not a calm one either: it is drawn as the threat it scores as.
        run.Map.ApplyProfiles(new[] { run.Child with { Score = 120, TrustDiscount = 30, IncidentId = "" } }, containAt: 80);
        Assert.Equal("threat", LevelOf(run.Map, 701));
    }
}
