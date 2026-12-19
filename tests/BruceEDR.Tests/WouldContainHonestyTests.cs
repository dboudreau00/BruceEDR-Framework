using BruceEDR.Activity;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Two things the 3.5.0 notes listed as known limits of the Dashboard. It showed the raw score while the verdict uses the score
/// minus the trusted-signer discount, so a signed program could sit above the contain score with no verdict. And in monitor mode
/// every contain verdict read "Would contain", also the ones enforce mode would refuse (a protected Windows process) or answer
/// with a log line or a firewall rule and no suspend. The host knows what enforce mode would do when it skips the verdict, so the
/// host-level tests drive the real host (invented pids, monitor mode, nothing is touched); the rest runs the Dashboard's own
/// row logic (ViewModels/Status/VerdictDisplay.cs, compiled into this project).
/// </summary>
public sealed class WouldContainHonestyTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    public void Dispose() { foreach (var h in _hosts) { try { h.Dispose(); } catch { } } }

    private sealed class RecordingSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public bool Any(string fragment)
        {
            lock (_events) return _events.Any(e => e.Level == "ACTION" && e.Message.Contains(fragment, StringComparison.OrdinalIgnoreCase));
        }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private BruceHost NewHost(RecordingSink sink, Playbook? playbook, Func<int, string?> refuse, bool monitorOnly = true)
    {
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 },
            _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = monitorOnly,
            Playbook = playbook, RefuseContainment = refuse,
        });
        _hosts.Add(host);
        host.Start();
        return host;
    }

    /// <summary>Scores 90: a browser credential store read, then an archive staged.</summary>
    private static void Flag(BruceHost host, int pid, string name)
    {
        var t = DateTime.UtcNow;
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = @"C:\Temp\" + name, TimestampUtc = t });
        host.Submit(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = pid, ProcessName = name, TimestampUtc = t.AddSeconds(1),
            FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data"
        });
        host.Submit(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = pid, ProcessName = name, TimestampUtc = t.AddSeconds(2),
            FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip"
        });
    }

    private static bool WaitFor(Func<bool> condition, int millis = 5000)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < millis)
        {
            if (condition()) return true;
            Thread.Sleep(10);
        }
        return condition();
    }

    private static Playbook Rule(params PlaybookAction[] actions)
        => new(new[] { new PlaybookRule { Name = "test-rule", MinScore = 70, Actions = actions } });

    private static ProfileSnapshot Skipped(BruceHost host, int pid)
    {
        ProfileSnapshot? snap = null;
        Assert.True(WaitFor(() => (snap = host.ListProfiles(onlyContained: false).FirstOrDefault(p => p.Pid == pid && p.ContainmentSkipped)) is not null),
            "the monitor-mode verdict was never recorded as skipped");
        return snap!;
    }

    // ================================================================ the host says what enforce mode would do

    [Fact]
    public void A_Verdict_Enforce_Would_Contain_Still_Reads_Would_Contain()
    {
        var sink = new RecordingSink();
        var host = NewHost(sink, Rule(PlaybookAction.Suspend, PlaybookAction.FirewallBlock), _ => null);
        Flag(host, 81001, "loot.exe");

        var snap = Skipped(host, 81001);
        Assert.Equal("", snap.WouldNotContain);
        Assert.Equal("Would contain", ContainmentWord.Of(snap, monitorOnly: true));
        Assert.Equal("Would contain", VerdictDisplay.State(snap, monitorOnly: true));
        Assert.Equal("", VerdictDisplay.StateNote(snap, monitorOnly: true));
        Assert.Equal(1, VerdictDisplay.WouldContainCount(new[] { snap }));
        Assert.False(sink.Any("suspend failed"));                       // monitor mode touched nothing
    }

    [Fact]
    public void A_Verdict_The_Guard_Would_Refuse_Does_Not_Read_Would_Contain()
    {
        var sink = new RecordingSink();
        var host = NewHost(sink, Rule(PlaybookAction.Suspend), _ => "it is a test stand-in");
        Flag(host, 81002, "svchost.exe");

        var snap = Skipped(host, 81002);
        Assert.True(sink.Any("enforce would refuse"));
        Assert.Equal("the containment guard would refuse: it is a test stand-in", snap.WouldNotContain);
        Assert.Equal("Would not contain", ContainmentWord.Of(snap, monitorOnly: true));
        Assert.Equal("Would not contain", VerdictDisplay.State(snap, monitorOnly: true));
        Assert.Equal("Enforce mode would not contain this process: the containment guard would refuse: it is a test stand-in. The verdict is recorded either way.",
            VerdictDisplay.StateNote(snap, monitorOnly: true));
        Assert.Equal(0, VerdictDisplay.WouldContainCount(new[] { snap }));
        Assert.Equal("threat", VerdictDisplay.Severity(snap, 70));      // still a contain verdict, still red
        Assert.False(ActionNotice.CanRelease("Would not contain"));     // nothing is held, so there is nothing to release
        Assert.True(ActionNotice.CanSuspend("Would not contain"));
    }

    [Theory]
    [InlineData(new[] { PlaybookAction.Log }, "the playbook would only run Log, which does not suspend it")]
    [InlineData(new[] { PlaybookAction.Log, PlaybookAction.FirewallBlock }, "the playbook would only run Log, FirewallBlock, which does not suspend it")]
    public void A_Verdict_Enforce_Would_Only_Log_Or_Block_Does_Not_Read_Would_Contain(PlaybookAction[] actions, string why)
    {
        var sink = new RecordingSink();
        var host = NewHost(sink, Rule(actions), _ => null);
        Flag(host, 81003, "loot.exe");

        var snap = Skipped(host, 81003);
        Assert.Equal(why, snap.WouldNotContain);
        Assert.Equal("Would not contain", VerdictDisplay.State(snap, monitorOnly: true));
    }

    [Fact]
    public void A_Verdict_No_Playbook_Rule_Answers_Does_Not_Read_Would_Contain()
    {
        var sink = new RecordingSink();
        var host = NewHost(sink, new Playbook(Array.Empty<PlaybookRule>()), _ => null);
        Flag(host, 81004, "loot.exe");

        var snap = Skipped(host, 81004);
        Assert.Equal("the playbook selects no action for it", snap.WouldNotContain);
        Assert.Equal("Would not contain", VerdictDisplay.State(snap, monitorOnly: true));
    }

    [Fact]
    public void Enforce_Mode_Keeps_Its_Own_Word_And_Carries_No_Would()
    {
        var sink = new RecordingSink();
        var host = NewHost(sink, Rule(PlaybookAction.Log), _ => null, monitorOnly: false);
        Flag(host, 81005, "loot.exe");

        var snap = Skipped(host, 81005);
        Assert.Equal("", snap.WouldNotContain);
        Assert.Equal("Not contained", VerdictDisplay.State(snap, monitorOnly: false));
    }

    // ================================================================ the words, from a snapshot

    private static readonly DateTime T0 = new(2026, 12, 12, 10, 0, 0, DateTimeKind.Utc);

    // A trusted program carries the discount the engine took off: the usual 30, or all there was to take when less was counted.
    private static ProfileSnapshot Snap(int score, bool trusted = false, bool contained = false, bool skipped = false, string wouldNot = "") => new()
    {
        Pid = 100, ProcessName = "app.exe", ImagePath = @"C:\Program Files\App\app.exe", Score = score, PeakScore = score,
        Contained = contained, ContainmentSkipped = skipped, WouldNotContain = wouldNot, Trusted = trusted,
        TrustDiscount = trusted ? Math.Min(30, score) : 0,
        SuspendedByAnalyst = false, Terminated = false,
        Reasons = trusted ? new[] { "[-30] Signed by a trusted publisher" } : Array.Empty<string>(), StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = T0, LastUpdatedUtc = T0, StartedUtc = T0, StartSeen = true,
    };

    [Theory]
    [InlineData(true, true, false, "", true, "Would contain")]
    [InlineData(true, true, false, "the playbook selects no action for it", true, "Would not contain")]
    [InlineData(true, true, false, "the playbook selects no action for it", false, "Not contained")]
    [InlineData(true, false, false, "", true, "Contained")]
    [InlineData(false, false, false, "", true, "Flagged")]
    [InlineData(true, true, true, "the playbook selects no action for it", true, "Ended")]
    public void The_State_Word_Follows_What_Enforce_Would_Do(bool contained, bool skipped, bool exited, string wouldNot, bool monitorOnly, string word)
        => Assert.Equal(word, VerdictDisplay.State(Snap(90, contained: contained, skipped: skipped, wouldNot: wouldNot) with { Exited = exited }, monitorOnly));

    [Fact]
    public void The_Process_Map_And_The_Triage_Case_Use_The_Same_Word()
    {
        var snap = Snap(90, contained: true, skipped: true, wouldNot: "the playbook selects no action for it");
        Assert.Equal("Would not contain", BruceEDR.Assistant.IncidentCase.From(snap, "Live", false, T0, 70, monitorOnly: true).State);
        Assert.Equal(ContainmentWord.WouldNotContain, ContainmentWord.Of(snap, monitorOnly: true));
        Assert.Contains("\"Would not contain\"", File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "TriageViewModel.cs")));
        Assert.Contains("Would not contain", File.ReadAllText(TeachingFixtures.RepoFile("docs", "GLOSSARY.md")));
    }

    // A release changes the displayed state without discarding the recorded verdict.

    [Fact]
    public void Released_Row_No_Longer_Offers_Release()
    {
        var released = Snap(90) with { ReleasedByAnalyst = true };
        Assert.Equal("Released", VerdictDisplay.State(released, monitorOnly: false));
        Assert.False(ActionNotice.CanRelease(VerdictDisplay.State(released, monitorOnly: false)));
        Assert.Equal("Suspended", VerdictDisplay.State(released with { SuspendedByAnalyst = true }, false));
    }

    [Fact]
    public void A_Trusted_Program_Shows_The_Score_After_The_Discount_And_Says_How_It_Adds_Up()
    {
        var signed = Snap(85, trusted: true);
        Assert.Equal(55, VerdictDisplay.Score(signed));
        Assert.Equal("85 points of activity, minus 30 because a trusted publisher signed it. The verdict uses 55.", VerdictDisplay.ScoreNote(signed));

        var low = Snap(20, trusted: true);                               // never below zero, as in the engine
        Assert.Equal(0, VerdictDisplay.Score(low));
        Assert.Equal("20 points of activity, minus 20 because a trusted publisher signed it. The verdict uses 0.", VerdictDisplay.ScoreNote(low));

        var unsigned = Snap(85);
        Assert.Equal(85, VerdictDisplay.Score(unsigned));
        Assert.Equal("", VerdictDisplay.ScoreNote(unsigned));
        // A discount of zero takes nothing off and the snapshot lists no signature discount: nothing to explain.
        var none = signed with { TrustDiscount = 0, Reasons = Array.Empty<string>() };
        Assert.Equal("", VerdictDisplay.ScoreNote(none));
        Assert.Equal(85, VerdictDisplay.Score(none));
    }

    [Fact]
    public void The_Shown_Score_Is_The_One_The_Engine_Decides_On()
    {
        // The real engine, a trusted program: 90 raw is 60 after the discount, under the contain score of 70, so it only warns.
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 },
            _ => true,
            new EngineDependencies { ResolveProcessName = null });
        var t = DateTime.UtcNow;
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 82001, ProcessName = "signed.exe", ImagePath = @"C:\Temp\signed.exe", TimestampUtc = t });
        engine.Ingest(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = 82001, ProcessName = "signed.exe", TimestampUtc = t.AddSeconds(1),
            FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data"
        });
        engine.Ingest(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = 82001, ProcessName = "signed.exe", TimestampUtc = t.AddSeconds(2),
            FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip"
        });

        var snap = engine.SnapshotOne(82001)!;
        Assert.True(snap.Trusted);
        Assert.False(snap.Contained);                                    // the verdict used the discounted score
        Assert.True(snap.Score >= 70, $"raw score {snap.Score} should be at or over the contain score");
        Assert.Equal(30, snap.TrustDiscount);                            // the engine says what it took off: the row reads it
        Assert.Equal(snap.Score - 30, VerdictDisplay.Score(snap));
        Assert.True(VerdictDisplay.Score(snap) < 70);
        // A flagged row is never "safe": a trusted program is grey, so green stays the colour of what is healthy.
        Assert.Equal("neutral", VerdictDisplay.Severity(snap, 70));
        // The reasons the row lists add up to the number it shows.
        Assert.Equal(VerdictDisplay.Score(snap), snap.ReasonLog.Sum(r => r.Points));
    }

    // ================================================================ the Dashboard is wired to it

    [Fact]
    public void The_Dashboard_Row_Takes_Its_Score_State_And_Colour_From_This_Logic()
    {
        string rows = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "Rows.cs"));
        Assert.Contains("Score = VerdictDisplay.Score(s);", rows);
        Assert.Contains("State = VerdictDisplay.State(s, monitorOnly);", rows);
        Assert.Contains("Severity = VerdictDisplay.Severity(s, containAt);", rows);
        Assert.DoesNotContain("        Score = s.Score;", rows);

        string vm = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "MainViewModel.cs"));
        Assert.Contains("_trustDiscount = Math.Max(0, detection.TrustDiscount);", vm);
        Assert.Contains("new ThreatRow(s, ContainAt, IsMonitorOnly, _explainer)", vm);
        Assert.Contains("row.Update(s, ContainAt, IsMonitorOnly, _explainer)", vm);
        Assert.Contains("ContainedCount = IsMonitorOnly ? VerdictDisplay.WouldContainCount(snaps) : contained;", vm);

        string dash = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "DashboardView.xaml"));
        Assert.Contains("Text=\"{Binding ScoreNote}\"", dash);
        Assert.Contains("Text=\"{Binding StateNote}\"", dash);
    }
}
