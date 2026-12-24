using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Response;
using BruceEDR.Scout;
using BruceEDR.Security;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The antivirus second opinion, from the scan queue to the engine and through the real host. The scanners are fakes
/// that answer what the test says; the files scanned are harmless text in a temp folder; the pids are invented and
/// cannot exist, so nothing the host does about a verdict can touch a real process.
/// </summary>
public sealed class AvSecondOpinionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-av2nd-" + Guid.NewGuid().ToString("N"));
    private readonly List<IDisposable> _cleanup = new();

    public AvSecondOpinionTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var d in _cleanup) { try { d.Dispose(); } catch { } }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private sealed class CaptureSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private string Image(string name, string text = "harmless program stand-in")
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, text);
        return path;
    }

    private static ProfileSnapshot Snap(int pid, string image, long generation = 1, int score = 55, string name = "sample.exe") => new()
    {
        Pid = pid, ProcessName = name, ImagePath = image, Score = score, Trusted = false, Contained = false,
        SuspendedByAnalyst = false, Terminated = false, Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow, Generation = generation, IncidentId = "INC-" + pid
    };

    private static FileScanReport Report(string path, params ScanResult[] results)
        => new() { FilePath = path, Results = results, Sha256 = ScanFiles.Sha256(path, long.MaxValue) ?? "" };

    /// <summary>A second opinion on fakes that runs only when the test says so.</summary>
    private sealed class Rig
    {
        public ScanConfig Config = new();
        public Func<string, FileScanReport> Answer = p => Report(p, ScanResult.Clean("AMSI"));
        public int Scans;
        public readonly List<BruceEvent> Events = new();
        public readonly List<(int Pid, long Generation, string Scanner, string Threat, int Points)> Reported = new();
        public DateTime Now = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        public readonly SecondOpinion Opinion;

        public Rig()
        {
            Opinion = new SecondOpinion(new SecondOpinionOptions
            {
                Config = () => Config,
                Scan = (path, _) => { Scans++; return Answer(path); },
                Emit = e => Events.Add(e),
                ReportDetection = (subject, scanner, threat, points) => Reported.Add((subject.Pid, subject.ProcessStartUtc!.Value.Ticks, scanner, threat, points)),
                Now = () => Now,
                Background = false
            });
        }
    }

    [Fact]
    public void Growing_input_is_bounded_even_after_the_initial_size_check()
    {
        using var stream = new MemoryStream(new byte[100_000]);
        Assert.Null(ScanFiles.BoundedHash(stream, 65536));
        Assert.Equal(65537, stream.Position);
        stream.Position = 0;
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream.ToArray())),
                     ScanFiles.BoundedHash(stream, stream.Length));
    }

    [Fact]
    public void Changed_content_cannot_score_or_seed_the_cache_and_can_be_retried()
    {
        var rig = new Rig();
        var path = Image("changed.exe", "original");
        var snap = Snap(700099, path) with { Sha256 = ScanFiles.Sha256(path, long.MaxValue)! };
        rig.Answer = p =>
        {
            var report = Report(p, ScanResult.Detected("AMSI", "test"));
            File.WriteAllText(p, "replacement");
            return report;
        };
        rig.Opinion.OnVerdict(snap);
        rig.Opinion.RunPending();
        Assert.Equal(SecondOpinion.NotScannedTrigger, Assert.Single(rig.Events).Trigger);
        Assert.Contains("Antivirus result unverified", BruceEDR.Activity.EventReason.Top(rig.Events[0].Reasons, false));
        Assert.True(rig.Opinion.OnVerdict(snap));
        rig.Opinion.RunPending();
        Assert.Equal(1, rig.Scans);
        File.WriteAllText(path, "original");
        rig.Answer = p => Report(p, ScanResult.Clean("AMSI"));
        Assert.True(rig.Opinion.OnVerdict(snap));
        rig.Opinion.RunPending();
        Assert.Equal(2, rig.Scans);
        Assert.Empty(rig.Reported);
        Assert.Equal(SecondOpinion.ScannedTrigger, rig.Events.Last().Trigger);
    }

    [Fact]
    public void A_program_that_locks_its_own_file_does_not_keep_the_next_one_from_being_scanned()
    {
        var rig = new Rig();
        string locked = Image("locked.exe"), next = Image("next.exe", "another program");
        using var held = HeldFile.Hold(locked);
        Assert.True(rig.Opinion.OnVerdict(Snap(700097, locked)));
        Assert.True(rig.Opinion.OnVerdict(Snap(700096, next)));

        var scans = new Thread(() => rig.Opinion.RunPending()) { IsBackground = true };
        scans.Start();

        Assert.True(scans.Join(TimeSpan.FromSeconds(90)), "the scan thread waits for the lock");
        Assert.Contains(rig.Events, e => e.Pid == 700096 && e.Trigger == SecondOpinion.ScannedTrigger);
        Assert.False(ScanFiles.Read(locked, long.MaxValue, out _, out string problem));
        Assert.Contains("could not be read in time", problem);
    }

    [Fact]
    public void A_detection_stands_when_the_antivirus_removed_the_file_after_judging_it()
    {
        var rig = new Rig();
        var path = Image("removed.exe", "original");
        var snap = Snap(700098, path) with { Sha256 = ScanFiles.Sha256(path, long.MaxValue)! };
        rig.Answer = p =>
        {
            var report = Report(p, ScanResult.Detected("AMSI", "test"));
            File.Delete(p);   // real-time protection or the product's own remediation
            return report;
        };
        rig.Opinion.OnVerdict(snap);
        rig.Opinion.RunPending();
        Assert.NotEmpty(rig.Reported);
        Assert.DoesNotContain(rig.Events, e => e.Trigger == SecondOpinion.NotScannedTrigger);
    }

    // --------------------------------------------------------- the scan queue

    [Fact]
    public void A_Verdict_Scans_The_Image_Once_And_Records_One_Event_On_The_Incident()
    {
        var rig = new Rig();
        string image = Image("a.exe");
        var snap = Snap(700001, image);

        Assert.True(rig.Opinion.OnVerdict(snap));
        Assert.False(rig.Opinion.OnVerdict(snap));                       // the same process, a later verdict
        Assert.False(rig.Opinion.OnVerdict(snap with { Score = 90 }));
        Assert.Equal(0, rig.Scans);                                      // nothing ran on the caller's thread
        rig.Opinion.RunPending();

        Assert.Equal(1, rig.Scans);
        var e = Assert.Single(rig.Events);
        Assert.Equal(SecondOpinion.ScannedTrigger, e.Trigger);
        Assert.Equal("ACTION", e.Level);
        Assert.Equal(700001, e.Pid);
        Assert.Equal("INC-700001", e.IncidentId);
        Assert.Equal(image, e.Image);
        Assert.Equal(ScanFiles.Sha256(image, long.MaxValue), e.Sha256);
        Assert.Contains("AMSI: clean", e.Message);
        Assert.Contains("A clean scan is not proof, so the score is unchanged", e.Message);
        Assert.Empty(rig.Reported);                                      // a clean answer subtracts nothing and adds nothing
    }

    [Fact]
    public void A_Detection_Is_Reported_To_The_Engine_With_The_Configured_Points()
    {
        var rig = new Rig { Answer = p => Report(p, ScanResult.Clean("AMSI"), ScanResult.Detected("Microsoft Defender", "Trojan:Win32/Example.A")) };
        rig.Config.DetectedScore = 35;
        rig.Opinion.OnVerdict(Snap(700002, Image("b.exe"), generation: 9));
        rig.Opinion.RunPending();

        var e = Assert.Single(rig.Events);
        Assert.Equal(SecondOpinion.DetectedTrigger, e.Trigger);
        Assert.Contains("Microsoft Defender: DETECTED as Trojan:Win32/Example.A", e.Message);
        Assert.Contains("35 points are added to this process once", e.Message);
        Assert.Equal((700002, 9L, "Microsoft Defender", "Trojan:Win32/Example.A", 35), Assert.Single(rig.Reported));
    }

    [Fact]
    public void A_Detected_Score_Of_Zero_Records_The_Answer_And_Adds_Nothing()
    {
        var rig = new Rig { Answer = p => Report(p, ScanResult.Detected("AMSI", "malware")) };
        rig.Config.DetectedScore = 0;
        rig.Opinion.OnVerdict(Snap(700003, Image("c.exe")));
        rig.Opinion.RunPending();

        Assert.Equal(SecondOpinion.DetectedTrigger, Assert.Single(rig.Events).Trigger);
        Assert.Empty(rig.Reported);
    }

    [Fact]
    public void The_Same_File_Content_Is_Scanned_Once_And_The_Answer_Reaches_Every_Process_That_Runs_It()
    {
        var rig = new Rig { Answer = p => Report(p, ScanResult.Detected("AMSI", "malware")) };
        string first = Image("d1.exe", "same bytes"), copy = Image("d2.exe", "same bytes"), other = Image("d3.exe", "other bytes");

        rig.Opinion.OnVerdict(Snap(700010, first));
        rig.Opinion.OnVerdict(Snap(700011, copy));       // another process running a copy of the same file
        rig.Opinion.OnVerdict(Snap(700012, other));
        rig.Opinion.RunPending();

        Assert.Equal(2, rig.Scans);                      // d1 and d3; d2 is answered from the cache
        Assert.Equal(3, rig.Events.Count);
        Assert.Equal(new[] { 700010, 700011, 700012 }, rig.Reported.Select(r => r.Pid));
        Assert.Contains("earlier scan of the same file content", rig.Events[1].Message);
        Assert.DoesNotContain("earlier scan", rig.Events[0].Message);
    }

    [Fact]
    public void A_Clean_Answer_Is_Asked_Again_After_An_Hour_And_A_Missing_Answer_Is_Never_Kept()
    {
        var rig = new Rig();
        string image = Image("e.exe");
        rig.Opinion.OnVerdict(Snap(700020, image));
        rig.Opinion.RunPending();
        rig.Opinion.OnVerdict(Snap(700021, image));
        rig.Opinion.RunPending();
        Assert.Equal(1, rig.Scans);

        rig.Now += SecondOpinion.CleanAnswerLife + TimeSpan.FromMinutes(1);
        rig.Opinion.OnVerdict(Snap(700022, image));
        rig.Opinion.RunPending();
        Assert.Equal(2, rig.Scans);

        var none = new Rig { Answer = p => Report(p, ScanResult.NotScanned("AMSI", "no AMSI provider is registered on this machine")) };
        none.Opinion.OnVerdict(Snap(700023, image));
        none.Opinion.OnVerdict(Snap(700024, image));
        none.Opinion.RunPending();
        Assert.Equal(2, none.Scans);
        Assert.All(none.Events, e => Assert.Equal(SecondOpinion.NotScannedTrigger, e.Trigger));
        Assert.Contains("no AMSI provider is registered", none.Events[0].Message);
        Assert.Empty(none.Reported);
    }

    [Fact]
    public void Off_Scans_Nothing_On_A_Verdict_But_The_Playbook_Action_Still_Works()
    {
        var rig = new Rig();
        rig.Config.SecondOpinion = SecondOpinionModes.Off;
        var snap = Snap(700030, Image("f.exe"));

        Assert.False(rig.Opinion.OnVerdict(snap));
        rig.Opinion.RunPending();
        Assert.Equal(0, rig.Scans);

        Assert.True(rig.Opinion.OnPlaybookAction(snap));
        Assert.False(rig.Opinion.OnPlaybookAction(snap));
        rig.Opinion.RunPending();
        Assert.Equal(1, rig.Scans);
        Assert.Contains("playbook action ScanWithAntivirus", Assert.Single(rig.Events).Message);
    }

    [Fact]
    public void A_Process_Known_Only_By_File_Name_Is_Asked_About_Once_Its_Full_Path_Is_Known()
    {
        var rig = new Rig();
        Assert.False(rig.Opinion.OnVerdict(Snap(700040, "g.exe")));
        Assert.False(rig.Opinion.OnVerdict(Snap(700040, "")));
        Assert.True(rig.Opinion.OnVerdict(Snap(700040, Image("g.exe"))));
    }

    [Fact]
    public void A_File_That_Is_Gone_Is_Reported_Not_Scanned_And_A_Scan_That_Throws_Is_One_Error_Event()
    {
        var rig = new Rig { Answer = p => Report(p, ScanResult.NotScanned("AMSI", "the file does not exist")) };
        rig.Opinion.OnVerdict(Snap(700050, Path.Combine(_dir, "gone.exe")));
        rig.Opinion.RunPending();
        var e = Assert.Single(rig.Events);
        Assert.Equal(SecondOpinion.NotScannedTrigger, e.Trigger);
        Assert.Equal("", e.Sha256);

        var broken = new Rig { Answer = _ => throw new InvalidOperationException("scanner blew up") };
        broken.Opinion.OnVerdict(Snap(700051, Image("h.exe")));
        broken.Opinion.RunPending();
        Assert.Equal("ERROR", Assert.Single(broken.Events).Level);
        Assert.Empty(broken.Reported);
    }

    // ------------------------------------------------------------- the engine

    private static Signal Start(int pid, string image, string name = "powershell.exe") => new()
    {
        Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = image, CommandLine = "-enc AAA -nop -w hidden"
    };

    [Fact]
    public void The_Engine_Adds_The_Points_Once_And_Only_To_The_Profile_That_Was_Scanned()
    {
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 1000, QuarantineThreshold = 2000 }, _ => false);
        engine.Ingest(Start(700100, @"C:\Temp\powershell.exe"));
        var before = engine.SnapshotOne(700100)!;

        Assert.Empty(engine.ApplyAntivirusDetection(700100, before.Generation + 1, "AMSI", "malware", 50));   // another process holds the pid now
        Assert.Empty(engine.ApplyAntivirusDetection(700999, 0, "AMSI", "malware", 50));                       // not followed
        Assert.Empty(engine.ApplyAntivirusDetection(700100, before.Generation, "AMSI", "malware", 0));
        Assert.Equal(before.Score, engine.SnapshotOne(700100)!.Score);

        engine.ApplyAntivirusDetection(700100, before.Generation, "Microsoft Defender", "Trojan:Win32/Example.A", 50);
        engine.ApplyAntivirusDetection(700100, before.Generation, "AMSI", "malware", 50);
        var after = engine.SnapshotOne(700100)!;
        Assert.Equal(before.Score + 50, after.Score);
        var reason = Assert.Single(after.ReasonLog, r => r.RuleId == "builtin-av-second-opinion");
        Assert.Equal(50, reason.Points);
        Assert.Contains("Microsoft Defender reports the program file as Trojan:Win32/Example.A", reason.Text);
        Assert.NotNull(BuiltinRuleText.For("builtin-av-second-opinion"));
    }

    [Fact]
    public void A_Detection_Can_Lift_A_Process_Over_A_Threshold_And_An_Exited_Process_Gets_Nothing()
    {
        var probe = new DetectionEngine(new EngineOptions { WarnThreshold = 1000, QuarantineThreshold = 2000 }, _ => false);
        probe.Ingest(Start(700101, @"C:\Temp\powershell.exe"));
        int earned = probe.SnapshotOne(700101)!.Score;
        Assert.True(earned > 0, "the start signal used here no longer scores; pick another");

        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = earned + 10, QuarantineThreshold = earned + 500 }, _ => false);
        Assert.Empty(engine.Ingest(Start(700101, @"C:\Temp\powershell.exe")));
        var verdict = Assert.Single(engine.ApplyAntivirusDetection(700101, 0, "AMSI", "malware", 50));
        Assert.Equal(Verdict.Warn, verdict.Verdict);
        Assert.Equal("AntivirusScan", verdict.Trigger);

        var gone = new DetectionEngine(new EngineOptions { WarnThreshold = 1000, QuarantineThreshold = 2000 }, _ => false);
        gone.Ingest(Start(700102, @"C:\Temp\powershell.exe"));
        gone.Ingest(new Signal { Kind = SignalKind.ProcessStop, Pid = 700102 });
        int left = gone.SnapshotOne(700102)?.Score ?? 0;
        Assert.Empty(gone.ApplyAntivirusDetection(700102, 0, "AMSI", "malware", 50));
        Assert.Equal(left, gone.SnapshotOne(700102)?.Score ?? 0);
    }

    // ---------------------------------------------------------------- the host

    private static bool WaitFor(Func<bool> condition, int millis = 8000)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < millis)
        {
            if (condition()) return true;
            Thread.Sleep(10);
        }
        return condition();
    }

    /// <summary>The score the start signal of <see cref="Start"/> earns, measured rather than assumed.</summary>
    private static int ScoreOfStart(string image)
    {
        var probe = new DetectionEngine(new EngineOptions { WarnThreshold = 1000, QuarantineThreshold = 2000 }, _ => false);
        probe.Ingest(Start(1, image));
        int score = probe.SnapshotOne(1)!.Score;
        Assert.True(score > 0, "the start signal used here no longer scores; pick another");
        return score;
    }

    private BruceHost Host(CaptureSink sink, int warn, int quarantine, bool monitorOnly, Playbook? playbook, out DetectionEngine engine,
        Action<PlaybookAction, ProfileSnapshot>? extended = null, Func<int, string?>? refuse = null)
    {
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        engine = new DetectionEngine(new EngineOptions { WarnThreshold = warn, QuarantineThreshold = quarantine, TrustDiscount = 0 }, _ => false);
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = monitorOnly, Playbook = playbook,
            ExtendedAction = extended, RefuseContainment = refuse
        });
        _cleanup.Add(host);
        return host;
    }

    private SecondOpinion Wire(BruceHost host, CaptureSink sink, Func<string, FileScanReport> answer, ScanConfig? config = null)
    {
        var log = new Logger(sink);
        var cfg = config ?? new ScanConfig();
        var opinion = new SecondOpinion(new SecondOpinionOptions
        {
            Config = () => cfg,
            Scan = (path, _) => answer(path),
            Emit = log.Action,
            ReportDetection = (subject, scanner, threat, points) => host.ReportAntivirusDetection(subject.Pid, subject.ProcessStartUtc!.Value.Ticks, scanner, threat, points)
        });
        _cleanup.Add(opinion);
        host.VerdictObserver = s => opinion.OnVerdict(s);
        return opinion;
    }

    [Fact]
    public void A_Warn_Verdict_Gets_A_Second_Opinion_And_A_Detection_Lifts_It_To_Containment_Score()
    {
        string image = Image("powershell.exe");
        int earned = ScoreOfStart(image);
        var sink = new CaptureSink();
        // Warn at what the process earns by itself; the contain score is exactly one detection away.
        var host = Host(sink, warn: earned, quarantine: earned + 50, monitorOnly: true, playbook: null, out _);
        int scans = 0;
        Wire(host, sink, p => { Interlocked.Increment(ref scans); return Report(p, ScanResult.Detected("Microsoft Defender", "Trojan:Win32/Example.A")); });
        host.Start();

        host.Submit(Start(700200, image));

        Assert.True(WaitFor(() => sink.All().Any(e => e.Level == "WARN" && e.Pid == 700200)), "no warn verdict");
        Assert.True(WaitFor(() => sink.All().Any(e => e.Trigger == SecondOpinion.DetectedTrigger && e.Pid == 700200)), "no second opinion event");
        Assert.True(WaitFor(() => sink.All().Any(e => e.Level == "QUARANTINE" && e.Pid == 700200)), "the detection did not lift the verdict");

        var profile = host.ListProfiles(onlyContained: false).Single(p => p.Pid == 700200);
        Assert.Equal(earned + 50, profile.Score);
        Assert.Single(profile.ReasonLog, r => r.RuleId == "builtin-av-second-opinion");
        var contain = sink.All().First(e => e.Level == "QUARANTINE" && e.Pid == 700200);
        Assert.Equal("AntivirusScan", contain.Trigger);
        Assert.Contains("builtin-av-second-opinion", contain.RuleIds);

        // The contain verdict asks again; the process was already scanned, so nothing is scanned or scored twice.
        Thread.Sleep(200);
        Assert.Equal(1, Volatile.Read(ref scans));
        Assert.Single(sink.All(), e => e.Trigger == SecondOpinion.DetectedTrigger);
    }

    [Fact]
    public void A_Clean_Second_Opinion_Changes_No_Score()
    {
        string image = Image("powershell.exe");
        int earned = ScoreOfStart(image);
        var sink = new CaptureSink();
        var host = Host(sink, warn: earned, quarantine: earned + 50, monitorOnly: true, playbook: null, out _);
        Wire(host, sink, p => Report(p, ScanResult.Clean("AMSI")));
        host.Start();

        host.Submit(Start(700210, image));

        Assert.True(WaitFor(() => sink.All().Any(e => e.Trigger == SecondOpinion.ScannedTrigger && e.Pid == 700210)), "no second opinion event");
        Thread.Sleep(200);
        var profile = host.ListProfiles(onlyContained: false).Single(p => p.Pid == 700210);
        Assert.Equal(earned, profile.Score);
        Assert.DoesNotContain(profile.ReasonLog, r => r.Points < 0);
        Assert.DoesNotContain(sink.All(), e => e.Level == "QUARANTINE");
    }

    [Fact]
    public void A_Scan_That_Hangs_Does_Not_Hold_Up_The_Verdict_Or_The_Response()
    {
        string image = Image("powershell.exe");
        int earned = ScoreOfStart(image);
        var sink = new CaptureSink();
        var extended = new List<PlaybookAction>();
        var playbook = new Playbook(new[]
        {
            new PlaybookRule { Name = "test-contain", MinScore = 1, Actions = new[] { PlaybookAction.Log, PlaybookAction.Suspend, PlaybookAction.CollectTriage } }
        });
        // Enforce mode against a pid that cannot exist: the suspend fails harmlessly, as in BruceHostTests.
        var host = Host(sink, warn: 1, quarantine: earned, monitorOnly: false, playbook, out _,
            extended: (a, _) => { lock (extended) extended.Add(a); }, refuse: _ => null);
        using var release = new ManualResetEventSlim(false);
        using var entered = new ManualResetEventSlim(false);
        Wire(host, sink, p => { entered.Set(); release.Wait(TimeSpan.FromSeconds(30)); return Report(p, ScanResult.Clean("AMSI")); });
        host.Start();

        host.Submit(Start(700220, image));

        Assert.True(entered.Wait(TimeSpan.FromSeconds(8)), "the scan never started");
        // The scan is still out. The verdict, the suspend attempt and the delegated triage step all happen regardless.
        Assert.True(WaitFor(() => sink.All().Any(e => e.Level == "QUARANTINE" && e.Pid == 700220)), "the verdict waited for the scan");
        Assert.True(WaitFor(() => sink.All().Any(e => e.Message.Contains("playbook 'test-contain'"))), "the playbook waited for the scan");
        Assert.True(WaitFor(() => { lock (extended) return extended.Contains(PlaybookAction.CollectTriage); }), "the response worker waited for the scan");
        Assert.DoesNotContain(sink.All(), e => e.Trigger == SecondOpinion.ScannedTrigger);

        // A second process is handled while the first scan is still stuck.
        host.Submit(Start(700221, image));
        Assert.True(WaitFor(() => sink.All().Any(e => e.Level == "QUARANTINE" && e.Pid == 700221)), "a later verdict waited for the scan");

        release.Set();
        Assert.True(WaitFor(() => sink.All().Count(e => e.Trigger == SecondOpinion.ScannedTrigger) == 2), "the scans never finished");
    }

    [Fact]
    public void The_Playbook_Action_Reaches_The_Handler_In_Order_And_Also_When_Containment_Is_Refused()
    {
        var loaded = Playbook.FromJson("""{ "rules": [ { "name": "scan", "minScore": 1, "actions": [ "Suspend", "ScanWithAntivirus", "Kill" ] } ] }""", out var errors);
        Assert.Empty(errors);
        Assert.Equal(new[] { PlaybookAction.Suspend, PlaybookAction.ScanWithAntivirus, PlaybookAction.Kill }, loaded.Rules[0].Actions);

        string image = Image("powershell.exe");
        int earned = ScoreOfStart(image);
        var sink = new CaptureSink();
        var seen = new List<PlaybookAction>();
        var host = Host(sink, warn: 1, quarantine: earned, monitorOnly: false, loaded, out _,
            extended: (a, _) => { lock (seen) seen.Add(a); }, refuse: _ => "it is a test process nothing may touch");
        host.Start();

        host.Submit(Start(700230, image));

        Assert.True(WaitFor(() => { lock (seen) return seen.Contains(PlaybookAction.ScanWithAntivirus); }),
            "a scan only reads, so a refused containment must not withhold it");
        Assert.Contains(sink.All(), e => e.Message.Contains("refused because it is a test process") && e.Message.Contains("still running ScanWithAntivirus"));
    }

    // --------------------------------------------------------- the composition

    private Composition Compose(CaptureSink sink)
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
            integrations = new { scan = new { secondOpinion = "off" } },
        }));
        var comp = Composition.Build(path, sink);
        _cleanup.Add(comp);
        return comp;
    }

    [Fact]
    public void A_Composition_Built_Without_Monitors_Never_Asks_An_Antivirus()
    {
        var sink = new CaptureSink();
        var comp = Compose(sink);

        Assert.Null(typeof(Composition).GetProperty("Scans"));
        Assert.Null(comp.Host.VerdictObserver);
        comp.RunExtendedAction(PlaybookAction.ScanWithAntivirus, Snap(700300, Image("i.exe")));
        Assert.Contains(sink.All(), e => e.Message.Contains("ScanWithAntivirus skipped"));
    }

    [Fact]
    public void The_Bridge_Runs_The_Playbook_Scan_Through_The_Configured_Scanners()
    {
        var sink = new CaptureSink();
        var comp = Compose(sink);
        var amsi = new FakeAmsi { Result = 32768 };
        var launcher = new FakeLauncher();
        var service = new FileScanService(() => comp.Config.Integrations.Scan,
            new ScanPrograms(launcher, _ => null, new FakeCommandFiles()), amsi, locateDefender: () => null);

        var log = new Logger(sink);
        using var opinion = new SecondOpinion(new SecondOpinionOptions
        {
            Config = () => comp.Config.Integrations.Scan, Scan = service.Scan,
            Emit = log.Action, ReportDetection = (_, _, _, _) => { }, Background = false
        });
        Assert.Equal(new[] { "AMSI", "Microsoft Defender" }, service.Describe().Select(d => d.Name));

        string image = Image("j.exe");
        // secondOpinion is off in this config, so a verdict alone queues nothing...
        opinion.OnVerdict(Snap(700310, image));
        opinion.RunPending();
        Assert.Equal(0, amsi.Calls);

        // ...and the playbook action scans all the same.
        Assert.True(opinion.OnPlaybookAction(Snap(700310, image)));
        opinion.RunPending();
        Assert.Equal(1, amsi.Calls);
        var e = Assert.Single(sink.All(), x => x.Trigger == SecondOpinion.DetectedTrigger);
        Assert.Equal(700310, e.Pid);
        Assert.Contains("AMSI: DETECTED", e.Message);
        Assert.Contains("Microsoft Defender: not scanned", e.Message);
        Assert.Empty(launcher.Plans);

        Assert.False(opinion.OnPlaybookAction(Snap(700310, image)));
    }
}
