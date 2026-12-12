using BruceEDR.Activity;
using BruceEDR.Assistant;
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
/// 3.7.0 wave 1 put the score the verdict used (after the trusted-signer discount) and the word "Would not contain" on the
/// Dashboard. The process map, incident triage and Live events still showed the counted score, and a Live events line in monitor
/// mode still had to be read closely to see that enforce mode would not contain. The logic is in
/// ViewModels/Status/VerdictDisplay.cs (compiled into this project); the monitor-mode lines are taken from a real host
/// (invented pids, monitor mode, nothing is touched).
/// </summary>
public sealed class GuiDiscountedScoreTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 12, 9, 0, 0, DateTimeKind.Utc);
    private readonly List<BruceHost> _hosts = new();
    public void Dispose() { foreach (var h in _hosts) { try { h.Dispose(); } catch { } } }

    private static string Repo(params string[] parts) => File.ReadAllText(TeachingFixtures.RepoFile(parts));
    private static string Gui(params string[] parts) => Repo(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray());

    // ================================================================ the process map
    private static ProcessInfo Process(int id, int score, bool trusted)
        => new() { Id = id, Pid = 1000 + id, Name = $"app{id}.exe", Score = score, PeakScore = score, Trusted = trusted, StartUtc = T0, Level = "watch" };

    [Fact]
    public void A_Map_Node_Of_A_Trusted_Program_Is_Badged_With_The_Score_The_Verdict_Used()
    {
        var root = ProcessMapBuilder.NodeFor(Process(1, 0, trusted: false));
        var signed = ProcessMapBuilder.NodeFor(Process(2, 85, trusted: true));
        var unsigned = ProcessMapBuilder.NodeFor(Process(3, 85, trusted: false));
        var small = ProcessMapBuilder.NodeFor(Process(4, 20, trusted: true));
        root.Children.Add(signed);
        root.Children.Add(unsigned);
        signed.Children.Add(small);
        Assert.Equal("85", signed.Badge);                               // what the builder writes: the counted score

        VerdictDisplay.DiscountBadges(root, 30);

        Assert.Equal("55", signed.Badge);
        Assert.Equal("85", unsigned.Badge);                             // nothing is taken off a program nobody vouches for
        Assert.Equal("0", small.Badge);                                 // never below zero, and still badged: it was flagged
        Assert.Equal("", root.Badge);                                   // a process that never scored has no badge
        VerdictDisplay.DiscountBadges(null, 30);                        // an empty map
    }

    [Fact]
    public void The_Map_Detail_Shows_The_Used_Score_And_How_It_Adds_Up()
    {
        Assert.Equal(55, VerdictDisplay.Score(85, trusted: true, trustDiscount: 30));
        Assert.Equal(85, VerdictDisplay.Score(85, trusted: false, trustDiscount: 30));
        Assert.Equal(0, VerdictDisplay.Score(20, trusted: true, trustDiscount: 30));
        Assert.Equal(85, VerdictDisplay.Score(85, trusted: true, trustDiscount: -5));
        Assert.Equal("85 points of activity, minus 30 because a trusted publisher signed it. The verdict uses 55.",
            VerdictDisplay.ScoreNote(85, trusted: true, trustDiscount: 30));
        Assert.Equal("20 points of activity, minus 20 because a trusted publisher signed it. The verdict uses 0.",
            VerdictDisplay.ScoreNote(20, trusted: true, trustDiscount: 30));
        Assert.Equal("", VerdictDisplay.ScoreNote(85, trusted: false, trustDiscount: 30));

        string vm = Gui("ViewModels", "ProcessMapViewModel.cs");
        Assert.Contains("VerdictDisplay.DiscountBadges(result.Root, _hub.TrustDiscount);", vm);
        Assert.Contains("Score = VerdictDisplay.Score(p.Score, p.Trusted, _hub.TrustDiscount), RawScore = p.Score,", vm);
        Assert.Contains("ScoreNote = VerdictDisplay.ScoreNote(p.Score, p.Trusted, _hub.TrustDiscount),", vm);
        Assert.Contains("public bool HasScore => RawScore > 0;", vm);   // a program discounted to 0 keeps its state and score on the panel
        Assert.Contains("Text=\"{Binding ScoreNote}\"", Gui("Views", "ProcessMapView.xaml"));

        // The window hands the map the discount: from the config before anything runs, then from the running engine.
        string main = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("Activity.TrustDiscount = Math.Max(0, initial.Detection.TrustDiscount);", main);
        Assert.Contains("Activity.TrustDiscount = _trustDiscount;", main);
    }

    // ================================================================ incident triage
    [Fact]
    public void A_Triage_Case_Carries_The_Score_The_Verdict_Used()
    {
        var snap = new ProfileSnapshot
        {
            Pid = 100, ProcessName = "signed.exe", ImagePath = @"C:\Program Files\App\signed.exe", Score = 85, PeakScore = 85, Trusted = true,
            Contained = false, SuspendedByAnalyst = false, Terminated = false,
            Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(),
            FirstSeenUtc = T0, LastUpdatedUtc = T0, StartedUtc = T0, StartSeen = true,
        };
        // What the window does with every flagged profile (MainViewModel.CaptureIncidents).
        var c = IncidentCase.From(snap, "Live", false, T0, 80, monitorOnly: true) with { Score = VerdictDisplay.Score(snap, 30) };

        Assert.Equal(55, c.Score);
        Assert.Equal(85, c.PeakScore);                                  // the peak stays what was counted
        Assert.Contains("score 55 (peak 85, contain threshold 80)", IncidentDigest.Render(c, redact: false));   // the assistant reads the same number

        Assert.Contains("with { Score = VerdictDisplay.Score(s, _trustDiscount) });", Gui("ViewModels", "MainViewModel.cs"));
    }

    [Fact]
    public void The_Assistant_Is_Told_All_Four_State_Words()
    {
        string soc = Personas.Instructions(Personas.Get("soc"));
        foreach (var word in new[] { "'Contained'", "'Would contain'", "'Would not contain'", "'Not contained'" })
            Assert.Contains(word, soc);
        Assert.Contains("enforce mode would not have suspended it either", soc);

        string system = TriagePrompt.System(Personas.Get("teacher"));
        Assert.Contains("'Would contain' / 'Would not contain'", system);
        Assert.Contains("never say or imply that enforce mode would have stopped the process", system);

        string doc = Repo("docs", "TRIAGE_PERSONA_INSTRUCTIONS.md");
        Assert.Contains("`Contained`, `Would contain`, `Would not contain` or `Not contained`", doc);
        Assert.Contains("`State == \"Would not contain\"`", doc);
        Assert.Contains("never says that turning on enforce mode would have stopped the process", doc);
        Assert.DoesNotContain(((char)0x2014).ToString(), doc.Substring(doc.IndexOf("2. **Monitor-Only Posture", StringComparison.Ordinal), 900));
    }

    // ================================================================ Live events: the score
    [Fact]
    public void A_Live_Events_Row_Shows_The_Score_After_The_Discount_The_Event_Itself_Records()
    {
        var trusted = new[] { "[+45] Read a browser credential store {T1555.003}", "[+40] Staged an archive {T1560}", "[-30] Signed by a trusted publisher" };
        Assert.Equal(30, VerdictDisplay.EventDiscount(trusted));
        Assert.Equal(55, VerdictDisplay.EventScore(85, trusted));
        Assert.Equal("85 points of activity, minus 30 because a trusted publisher signed it. The verdict uses 55.", VerdictDisplay.EventScoreNote(85, trusted));
        Assert.Equal(0, VerdictDisplay.EventScore(20, trusted));

        var untrusted = new[] { "[+45] Read a browser credential store {T1555.003}", "[-10] Decayed" };
        Assert.Equal(0, VerdictDisplay.EventDiscount(untrusted));       // another negative reason is not a trust discount
        Assert.Equal(85, VerdictDisplay.EventScore(85, untrusted));
        Assert.Equal("", VerdictDisplay.EventScoreNote(85, untrusted));

        Assert.Equal(0, VerdictDisplay.EventDiscount(null));
        Assert.Equal(0, VerdictDisplay.EventDiscount(new[] { "", "[-] Signed by a trusted publisher", "[-x] Signed by a trusted publisher", "Signed by a trusted publisher" }));

        // The reason is the engine's own line: if its wording changes, this fails instead of the discount quietly vanishing.
        Assert.Contains("p.Reasons.Add($\"[-{_trustDiscount}] " + VerdictDisplay.TrustReason + "\");", Repo("Detection", "DetectionEngine.cs"));
        // And an event carries the profile's reasons and its counted score.
        string logger = Repo("Core", "Logger.cs");
        Assert.Contains("Score = s.Score,", logger);
        Assert.Contains("Reasons = s.Reasons,", logger);

        string rows = Gui("ViewModels", "Rows.cs");
        Assert.Contains("Score = VerdictDisplay.EventScore(e.Score, e.Reasons);", rows);
        Assert.Contains("(e.Score > 0 ? $\"  (score {Score})\" : \"\")", rows);       // the copied line says the same number as the row
        Assert.Contains("if (scoreNote.Length > 0) sb.Append(\"\\nScore: \").Append(scoreNote);", rows);
    }

    // ================================================================ Live events: the monitor-mode line
    private sealed class RecordingSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public string? MonitorLine(int pid)
        {
            lock (_events)
                return _events.FirstOrDefault(e => e.Level == "ACTION" && e.Message.StartsWith($"pid {pid}: monitor mode", StringComparison.Ordinal))?.Message;
        }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    /// <summary>A real host in monitor mode, no monitors started, flagged with an invented pid: the line it writes is the line the row reads.</summary>
    private string MonitorLineFor(int pid, Playbook playbook, Func<int, string?> refuse)
    {
        var sink = new RecordingSink();
        var log = new Logger(sink);
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true, Playbook = playbook, RefuseContainment = refuse });
        _hosts.Add(host);
        host.Start();

        var t = DateTime.UtcNow;
        string name = "loot.exe";
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = @"C:\Temp\" + name, TimestampUtc = t });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, ProcessName = name, TimestampUtc = t.AddSeconds(1),
            FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, ProcessName = name, TimestampUtc = t.AddSeconds(2),
            FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });

        var sw = System.Diagnostics.Stopwatch.StartNew();
        string? line = null;
        while (sw.ElapsedMilliseconds < 10000 && (line = sink.MonitorLine(pid)) is null) Thread.Sleep(10);
        Assert.True(line is not null, "the host never wrote its monitor-mode line for the verdict");
        return line!;
    }

    private static Playbook Rule(params PlaybookAction[] actions)
        => new(new[] { new PlaybookRule { Name = "test-rule", MinScore = 70, Actions = actions } });

    [Fact]
    public void The_Hosts_Monitor_Mode_Line_Gets_The_Word_For_What_Enforce_Would_Really_Do()
    {
        string suspend = MonitorLineFor(82001, Rule(PlaybookAction.Suspend, PlaybookAction.FirewallBlock), _ => null);
        Assert.Contains("enforce would run 'test-rule' -> Suspend, FirewallBlock", suspend);
        Assert.Equal("Would contain", VerdictDisplay.MonitorActionWord(suspend));

        string logOnly = MonitorLineFor(82002, Rule(PlaybookAction.Log), _ => null);
        Assert.Contains("enforce would run 'test-rule' -> Log", logOnly);
        Assert.Equal("Would not contain", VerdictDisplay.MonitorActionWord(logOnly));

        string blockOnly = MonitorLineFor(82003, Rule(PlaybookAction.FirewallBlock, PlaybookAction.QuarantineFiles), _ => null);
        Assert.Equal("Would not contain", VerdictDisplay.MonitorActionWord(blockOnly));   // a blocked network is not a frozen process

        string refused = MonitorLineFor(82004, Rule(PlaybookAction.Suspend), _ => "it is a test stand-in");
        Assert.Contains("enforce would refuse", refused);
        Assert.Equal("Would not contain", VerdictDisplay.MonitorActionWord(refused));

        string none = MonitorLineFor(82005, Rule(), _ => null);
        Assert.Contains("no action", none);
        Assert.Equal("Would not contain", VerdictDisplay.MonitorActionWord(none));
    }

    [Fact]
    public void Only_The_Monitor_Mode_Line_Gets_A_State_Word()
    {
        foreach (var other in new[]
        {
            null, "", "pid 100: suspended", "pid 100: playbook 'x' selected no containment action; the process is NOT frozen",
            "monitor mode is on", "pid 100: monitor mode, nothing done; enforce would run 'x'",
        })
            Assert.Equal("", VerdictDisplay.MonitorActionWord(other));

        // The three shapes the helper knows are the three the host writes.
        string host = Repo("Core", "BruceHost.cs");
        Assert.Contains("$\"pid {snap.Pid}" + VerdictDisplay.MonitorNoAction + "{matched}' selected none)\"", host);
        Assert.Contains("$\"pid {snap.Pid}" + VerdictDisplay.MonitorWouldRefuse + "{matched}' because {refusal}\"", host);
        Assert.Contains("$\"pid {snap.Pid}" + VerdictDisplay.MonitorWouldRun + "{matched}' -> \"", host);

        // The row leads with the word and can be searched for by it.
        string rows = Gui("ViewModels", "Rows.cs");
        Assert.Contains("StateWord = VerdictDisplay.MonitorActionWord(e.Message);", rows);
        Assert.Contains("Detail = why.Length > 0 ? why : StateWord.Length > 0 ? StateWord + \": \" + signal : signal;", rows);
        Assert.Contains("Text, why, StateWord, e.Category, e.Image,", rows);
    }
}
