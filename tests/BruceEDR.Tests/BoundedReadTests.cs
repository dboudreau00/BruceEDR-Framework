using System.Collections.Concurrent;
using System.Diagnostics;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// One program can hold a lock on its own file and never let go. The detection thread and the response thread read programs' files, so
/// either stood still for as long as the program liked: no verdict and no containment for anything else on the PC, and nothing said so.
/// Temporary files, a copy of ping.exe this test started, and invented pids.
/// </summary>
public sealed class BoundedReadTests : IDisposable
{
    private static readonly string Ping = Path.Combine(Environment.SystemDirectory, "ping.exe");
    private static readonly TimeSpan Plenty = TimeSpan.FromSeconds(60);
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "bruce-bounded-read-" + Guid.NewGuid().ToString("N"))).FullName;
    private readonly List<IDisposable> _open = new();
    private readonly List<Process> _children = new();

    public void Dispose()
    {
        foreach (var o in Enumerable.Reverse(_open)) { try { o.Dispose(); } catch { } }
        foreach (var c in _children)
        {
            try { if (!c.HasExited) { c.Kill(); c.WaitForExit(5000); } } catch { }
            c.Dispose();
        }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private T Track<T>(T item) where T : IDisposable { _open.Add(item); return item; }

    private string Program(string name)
    {
        string path = Path.Combine(_dir, name);
        File.Copy(Ping, path);
        return path;
    }

    /// <summary>On a thread of its own, as the detection thread asks: what a thread has waited lately counts against its next wait.</summary>
    private static T OnItsOwnThread<T>(Func<T> ask)
    {
        T answer = default!;
        Exception? failed = null;
        var thread = new Thread(() => { try { answer = ask(); } catch (Exception ex) { failed = ex; } }) { IsBackground = true };
        thread.Start();
        Assert.True(thread.Join(Plenty), "it waits for the lock");
        if (failed is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failed).Throw();
        return answer;
    }

    /// <summary>
    /// A signature read that came too late waits for the next ask. It must not be the answer for another process at the same path: the
    /// vendor's file it was read from may have made way for something else since.
    /// </summary>
    [Fact]
    public void A_late_answer_goes_only_to_the_process_it_was_asked_for()
    {
        using var gate = new ManualResetEventSlim();
        using var read = new ManualResetEventSlim();
        string path = Path.Combine(_dir, "app.exe");
        var start = new DateTime(2026, 12, 24, 8, 0, 0, DateTimeKind.Utc);
        (bool, string?) Ask(int pid, Func<string> reader) => OnItsOwnThread(() => BoundedRead.For(pid, start, () =>
            (BoundedRead.Try($"signer|{path}|{BoundedRead.Subject}", reader, out string? answer), answer)));

        Assert.False(Ask(100, () => { gate.Wait(Plenty); try { return "the vendor"; } finally { read.Set(); } }).Item1);
        gate.Set();
        Assert.True(read.Wait(Plenty));

        Assert.Equal((true, "nobody"), Ask(200, () => "nobody"));
        Assert.Equal((true, "the vendor"), Ask(100, () => "read again"));
        Assert.Equal("", BoundedRead.Subject);
    }

    [Fact]
    public void A_locked_file_is_not_verified_and_is_asked_again_once_it_is_free()
    {
        string path = Program("locked.exe");
        var held = Track(HeldFile.Hold(path));

        var standing = OnItsOwnThread(() => ImageStanding.Of(0, path));
        Assert.True(held.SomebodyWaits, "the file was never opened, so this shows nothing");
        Assert.False(standing.Signed || standing.AdminOnly || standing.Installed);
        Assert.True(standing.Pending);
        Assert.Equal("signature could not be verified", standing.Describe());

        // Asked again, it does not wait again.
        var again = Stopwatch.StartNew();
        Assert.True(OnItsOwnThread(() => ImageStanding.Of(0, path)).Pending);
        Assert.True(again.Elapsed < TimeSpan.FromSeconds(2.5), $"the second ask waited {again.Elapsed.TotalSeconds:0.0} s");

        held.Dispose();
        Assert.True(SpinWait.SpinUntil(() => !OnItsOwnThread(() => ImageStanding.Of(0, path)).Pending, 90_000), "the answer never came");
        Assert.True(OnItsOwnThread(() => ImageStanding.Of(0, path)).Signed);   // a copy of a Windows program: its catalog signature holds
    }

    [Fact]
    public void A_read_that_fails_or_is_cut_off_is_no_answer()
    {
        Assert.False(BoundedRead.Try<string>("fails|" + _dir, () => throw new IOException("no"), out _));
        Assert.Equal("yes", OnItsOwnThread(() => BoundedRead.Try("works|" + _dir, () => "yes", out string? yes) ? yes : null));

        string path = Program("cut.exe");
        using var held = HeldFile.Hold(path);
        var ended = new ManualResetEventSlim();
        Assert.False(OnItsOwnThread(() => BoundedRead.Try("cut|" + path, () =>
        {
            try { using var f = File.OpenRead(path); return "read"; }
            catch { return "whatever the reader makes of it"; }
            finally { ended.Set(); }
        }, out _, giveUp: TimeSpan.FromSeconds(3))));
        Assert.True(ended.Wait(Plenty), "the read that hangs was never cancelled");
        Assert.False(BoundedRead.Try("cut|" + path, () => "asked again at once", out _));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\ping.exe", true)]
    [InlineData(@"\\?\C:\Windows\System32\ping.exe", true)]
    [InlineData(@"\\server\share\setup.exe", false)]
    [InlineData(@"\\?\UNC\server\share\setup.exe", false)]
    [InlineData(@"\\.\pipe\x", false)]
    [InlineData(@"\Device\Mup\server\share\setup.exe", false)]
    [InlineData("setup.exe", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void A_path_on_another_computer_is_told_from_the_path_alone(string? path, bool local)
        => Assert.Equal(local, BoundedRead.IsLocal(path));

    [Fact]
    public void A_program_on_a_network_share_is_not_opened_and_not_trusted()
    {
        // A name that cannot exist. Looking for it would take seconds; nothing here looks.
        const string share = @"\\bruce-no-such-server.invalid\share\setup.exe";
        var clock = Stopwatch.StartNew();
        var standing = ImageStanding.Of(0, share);
        Assert.False(standing.Signed || standing.AdminOnly);
        Assert.Equal("signature not checked, the file is on a network share", standing.Describe());
        Assert.Null(new ImageHashCache().Sha256(share));
        Assert.Null(new ImageAnalysisCache().Analyze(share));
        Assert.NotNull(ContainmentGuard.RiskInTime(share));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2), $"something looked for the server ({clock.Elapsed.TotalSeconds:0.0} s)");
    }

    [Fact]
    public void A_locked_program_with_a_protected_name_is_still_told_from_the_real_one()
    {
        string look = Program("svchost.exe");
        using var held = HeldFile.Hold(look);
        Assert.NotNull(OnItsOwnThread(() => ContainmentGuard.RiskInTime(look)));   // anybody can put a file into this folder
        Assert.Null(ContainmentGuard.RiskInTime(Path.Combine(Environment.SystemDirectory, "svchost.exe")));
    }

    // ------------------------------------------------------------------------------------------ the host

    private sealed class Sink : IEventSink
    {
        private readonly ConcurrentQueue<BruceEvent> _events = new();
        public void Emit(BruceEvent e) => _events.Enqueue(e);
        public BruceEvent[] All() => _events.ToArray();
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private BruceHost NewHost(Sink sink, EngineDependencies deps, BruceHostOptions options)
    {
        var log = new Logger(sink, TextWriter.Null, null);
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false, deps);
        var host = Track(new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log, options));
        host.Start();
        return host;
    }

    private static void Steal(BruceHost host, int pid, string name, string image, DateTime start)
    {
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = image, TimestampUtc = start });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = start.AddMilliseconds(1), FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = start.AddMilliseconds(2), FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });
    }

    [Fact]
    public void Other_programs_still_get_their_verdicts_while_one_holds_its_own_file()
    {
        string path = Program("holder.exe");
        var child = Process.Start(new ProcessStartInfo(path, "-n 300 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        _children.Add(child);
        var held = Track(HeldFile.Hold(path));
        var verifier = new AuthenticodeVerifier(new AllowlistConfig { Publishers = new[] { "Microsoft Windows" } });
        var sink = new Sink();
        var host = NewHost(sink, new EngineDependencies
        {
            ResolveProcessName = null, Standing = ImageStanding.Of, ProcessCreated = ContainmentGuard.CreatedUtc, RunningImage = ContainmentGuard.RunningImage,
            ProcessTrust = verifier.TrustOfProcess, TrustedPublisher = verifier.IsAllowlistedPublisher, ImageHash = new ImageHashCache().Sha256
        }, new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true });

        Steal(host, child.Id, "holder.exe", path, ContainmentGuard.CreatedUtc(child.Id)!.Value);
        for (int i = 0; i < 20; i++) Steal(host, 3_800_000 + i, $"other{i}.exe", $@"C:\Users\u\other{i}.exe", DateTime.UtcNow);

        Assert.True(SpinWait.SpinUntil(() => sink.All().Count(e => e.Level == "QUARANTINE" && e.Pid >= 3_800_000) == 20, Plenty),
            "the other programs' verdicts wait for the lock: " + string.Join(" | ", sink.All().Select(e => $"{e.Level} {e.Pid}")));
        Assert.True(held.SomebodyWaits);
        // The holder is judged as what it is known to be: a program whose signature could not be verified.
        Assert.Contains(sink.All(), e => e.Level == "QUARANTINE" && e.Pid == child.Id);
        Assert.False(host.ListProfiles(false).First(p => p.Pid == child.Id).Trusted);
    }

    [Fact]
    public void Containment_goes_on_while_a_look_at_another_program_s_file_hangs()
    {
        using var letGo = new ManualResetEventSlim();
        using var looking = new ManualResetEventSlim();
        using var stepped = new ManualResetEventSlim();
        var sink = new Sink();
        BruceEDR.Analysis.FileAnalysis? Look(string path) { looking.Set(); letGo.Wait(TimeSpan.FromMinutes(5)); return null; }
        var host = NewHost(sink, new EngineDependencies { ResolveProcessName = null, AnalyzeImage = Look }, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = false, RefuseContainment = _ => null,
            SuspendProcess = (p, _) => ActionResult.Success($"pid {p} suspended"),
            Playbook = new Playbook(new[] { new PlaybookRule { Name = "t", MinScore = 70, Actions = new[] { PlaybookAction.Suspend, PlaybookAction.CollectTriage } } }),
            ExtendedAction = (_, _) => stepped.Set()
        });
        host.ImageAnalyzer = Look;
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = 3_810_000, ProcessName = "quiet.exe", ImagePath = @"C:\Users\u\quiet.exe", TimestampUtc = DateTime.UtcNow });
        Assert.True(looking.Wait(Plenty));

        Steal(host, 3_810_001, "thief.exe", "thief.exe", DateTime.UtcNow);

        bool ran = stepped.Wait(Plenty);
        bool hung = !letGo.IsSet;
        letGo.Set();
        Assert.True(ran && hung, "the playbook step waited for a file nobody needs");
    }

    [Fact]
    public void An_archive_another_program_holds_does_not_keep_the_rest_of_the_containment_waiting()
    {
        string loot = Path.Combine(_dir, "loot.zip"), second = Path.Combine(_dir, "second.zip");
        File.WriteAllText(loot, "loot");
        File.WriteAllText(second, "loot");
        using var held = HeldFile.Hold(loot);
        var sink = new Sink();
        using var vault = new QuarantineVault(Path.Combine(_dir, "vault"), SystemClock.Instance);
        var response = new ResponseManager(new Logger(sink, TextWriter.Null, null), new AuthenticodeVerifier(new AllowlistConfig()), vault)
        {
            ArchivesMayTake = TimeSpan.FromSeconds(4)
        };
        ProfileSnapshot With(params string[] archives) => new()
        {
            Pid = 3_820_000, ProcessName = "thief.exe", ImagePath = "", Score = 90, Trusted = false, Contained = true, SuspendedByAnalyst = true, Terminated = false,
            Reasons = Array.Empty<string>(), StagedArchives = archives, FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow
        };

        var outcome = OnItsOwnThread(() => response.Contain(With(loot), alreadySuspended: true, autoKill: false, firewall: false));

        Assert.Equal(1, outcome.FailedSteps);
        Assert.Contains("0 of 1 staged archive(s) quarantined", outcome.Summary);
        Assert.True(File.Exists(loot));
        Assert.Contains(sink.All(), e => e.Message.Contains(loot) && e.Message.Contains("another program may hold a lock on it"));
        Assert.Contains("1 of 1 staged archive(s) quarantined", OnItsOwnThread(() => response.Contain(With(second), true, false, firewall: false)).Summary);
        Assert.False(File.Exists(second));
    }

    [Fact]
    public void A_contain_entry_for_a_look_alike_is_carried_out_while_its_file_is_locked()
    {
        string look = Program("svchost.exe");
        using var held = HeldFile.Hold(look);
        var list = Watchlist.Compile(new[] { new WatchlistEntryConfig { Match = "path", Value = look, Action = "quarantine" } });
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80 }, _ => false,
            new EngineDependencies { ResolveProcessName = null, WatchlistProvider = () => list });

        var verdicts = OnItsOwnThread(() => engine.Ingest(new Signal
            { Kind = SignalKind.ProcessStart, Pid = 3_840_000, ProcessName = "svchost.exe", ImagePath = look, TimestampUtc = DateTime.UtcNow }).ToList());

        Assert.Equal(Verdict.Quarantine, Assert.Single(verdicts).Verdict);
    }

    [Fact]
    public void An_engine_stuck_on_one_event_says_so_until_it_goes_on()
    {
        using var letGo = new ManualResetEventSlim();
        using var stuck = new ManualResetEventSlim();
        var host = NewHost(new Sink(), new EngineDependencies { ResolveProcessName = null, Standing = (_, _) => { stuck.Set(); letGo.Wait(TimeSpan.FromMinutes(5)); return ImageStanding.Unknown; } },
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true, StuckAfter = TimeSpan.FromMilliseconds(300) });
        Assert.Null(host.NotMonitoringReason());
        Steal(host, 3_830_000, "thief.exe", @"C:\Users\u\thief.exe", DateTime.UtcNow);
        Assert.True(stuck.Wait(Plenty));
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = 3_830_001, TimestampUtc = DateTime.UtcNow, FilePath = @"C:\x.txt" });

        Assert.True(SpinWait.SpinUntil(() => host.NotMonitoringReason() is not null, Plenty), "it looks healthy");
        Assert.Contains("stuck on one event", host.NotMonitoringReason());

        letGo.Set();
        Assert.True(SpinWait.SpinUntil(() => host.NotMonitoringReason() is null, Plenty), "it goes on and is still called stuck");
    }

    [Fact]
    public void An_engine_without_any_process_source_is_not_called_monitoring()
    {
        var host = NewHost(new Sink(), new EngineDependencies { ResolveProcessName = null }, new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false });
        Assert.Null(host.NotMonitoringReason());
        host.NoProcessSource = "no process source could start";
        Assert.Equal("no process source could start", host.NotMonitoringReason());
    }

    [Fact]
    public void A_memory_scan_that_could_not_be_queued_can_be_claimed_again()
    {
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 200 }, _ => false, new EngineDependencies { ResolveProcessName = null });
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 3_850_000, ProcessName = "thief.exe", TimestampUtc = DateTime.UtcNow });
        engine.Ingest(new Signal { Kind = SignalKind.FileCreate, Pid = 3_850_000, TimestampUtc = DateTime.UtcNow, FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        Assert.True(engine.TryClaimMemoryScan(3_850_000, out long generation));
        Assert.False(engine.TryClaimMemoryScan(3_850_000, out _));
        engine.ReturnMemoryScan(3_850_000, generation + 1);   // another process's
        Assert.False(engine.TryClaimMemoryScan(3_850_000, out _));
        engine.ReturnMemoryScan(3_850_000, generation);
        Assert.True(engine.TryClaimMemoryScan(3_850_000, out _));
    }

    [Fact]
    public void Events_thrown_away_because_detection_fell_behind_are_said_once_with_their_number()
    {
        using var letGo = new ManualResetEventSlim();
        using var stuck = new ManualResetEventSlim();
        var sink = new Sink();
        var host = NewHost(sink, new EngineDependencies { ResolveProcessName = null, Standing = (_, _) => { stuck.Set(); letGo.Wait(TimeSpan.FromMinutes(5)); return ImageStanding.Unknown; } },
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true, DroppedReportAfter = TimeSpan.FromSeconds(1) });
        Steal(host, 3_840_000, "thief.exe", @"C:\Users\u\thief.exe", DateTime.UtcNow);
        Assert.True(stuck.Wait(Plenty));
        BruceEvent[] Said() => sink.All().Where(e => e.Level == "WARN" && e.Message.Contains("thrown away")).ToArray();

        var file = new Signal { Kind = SignalKind.FileCreate, Pid = 3_840_001, TimestampUtc = DateTime.UtcNow, FilePath = @"C:\x.txt" };
        for (int i = 0; i < 32_000; i++) host.Submit(file);
        Assert.Equal(0, host.StatsSnapshot().SignalsDropped);
        for (int i = 0; i < 1_500; i++) host.Submit(file);

        Assert.True(SpinWait.SpinUntil(() => Said().Length > 0, Plenty), "nothing said that events were thrown away");
        for (int i = 0; i < 100; i++) host.Submit(file);
        letGo.Set();
        Assert.True(SpinWait.SpinUntil(() => host.StatsSnapshot().SignalsQueued == 0, Plenty));
        Assert.Matches(@"[1-9]\d* event\(s\) since \d\d:\d\d:\d\d were thrown away and not scored", Assert.Single(Said()).Message);
    }
}
