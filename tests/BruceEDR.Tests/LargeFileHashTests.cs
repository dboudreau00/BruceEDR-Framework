using System.IO.MemoryMappedFiles;
using System.Security.Cryptography;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Intel;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Entries that name a program over 64 MB by its hash: they count, the file is read in the background and once per version, and the
/// detection thread never waits for it.
/// </summary>
public sealed class LargeFileHashTests : IDisposable
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(120);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-large-" + Guid.NewGuid().ToString("N"));
    private Watchlist _list = Watchlist.Empty;
    private DetectionExceptionList _exceptions = DetectionExceptionList.Empty;
    private IocFeed? _feed;

    public LargeFileHashTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private string Large(string name = "app.exe", byte first = 1)
    {
        string path = Path.Combine(_dir, name);
        using var file = File.Create(path);
        file.WriteByte(first);
        file.SetLength(65L * 1024 * 1024);
        return path;
    }

    private static string Sha(string path)
    {
        using var file = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(file));
    }

    private static string? Wait(ImageHashCache cache, string path)
    {
        string? answer = null;
        SpinWait.SpinUntil(() => (answer = cache.Sha256(path)) != EngineDependencies.HashIsComing, Limit);
        return answer;
    }

    // ------------------------------------------------------------------ the hasher

    [Fact]
    public void A_large_file_is_hashed_in_the_background_and_once_per_version()
    {
        string path = Large();
        var cache = new ImageHashCache { LargeWanted = () => true };
        Assert.Equal(EngineDependencies.HashIsComing, cache.Sha256(path));
        string genuine = Wait(cache, path)!;
        Assert.Equal(Sha(path), genuine);
        using (var file = File.OpenRead(path)) Assert.Equal(Convert.ToHexString(MD5.HashData(file)), cache.Md5(path));
        for (int i = 0; i < 100; i++) Assert.Equal(genuine, cache.Sha256(path));
        Assert.Equal(1, cache.Large.Reads);

        // The answer that lets a program off needs no second read either, where Windows names the version of a file.
        if (FileVersion.Of(path) is null) return;
        Assert.Equal(genuine, cache.Sha256Now(path));
        Assert.Equal(1, cache.Large.Reads);

        // Another file with the same size and write time is another version.
        var written = File.GetLastWriteTimeUtc(path);
        using (var file = new FileStream(path, FileMode.Open)) file.WriteByte(9);
        File.SetLastWriteTimeUtc(path, written);
        Assert.NotEqual(genuine, Wait(cache, path));
        Assert.Equal(Sha(path), cache.Sha256Now(path));
        Assert.Equal(2, cache.Large.Reads);
    }

    [Fact]
    public void A_write_through_a_mapping_is_another_version_too()
    {
        string path = Large();
        if (FileVersion.Of(path) is not { } before) return;
        Assert.Equal(before, FileVersion.Of(path));
        var written = File.GetLastWriteTimeUtc(path);
        using (var map = MemoryMappedFile.CreateFromFile(path, FileMode.Open))
        using (var view = map.CreateViewAccessor(0, 4096))
            view.Write(100, (byte)7);
        File.SetLastWriteTimeUtc(path, written);
        Assert.NotEqual(before, FileVersion.Of(path));
    }

    [Fact]
    public void Only_a_disk_inside_the_PC_has_its_file_versions_remembered()
    {
        string path = Large();
        var asked = new List<string>();
        const int Usb = 7, Nvme = 17;
        Assert.Null(FileVersion.Of(path, volume => { asked.Add(volume); return Usb; }));
        Assert.Null(FileVersion.Of(path, _ => null));
        Assert.Matches(@"^\\\\\?\\Volume\{[0-9A-Fa-f-]+\}$", Assert.Single(asked));
        // Where the volume keeps a change journal, the same file on an inside bus has a version.
        using (var file = File.OpenRead(path)) Assert.Equal(FileVersion.Of(file.SafeFileHandle), FileVersion.Of(path, _ => Nvme));

        foreach (int bus in new[] { 0, 1, 2, 4, 5, 6, 7, 9, 12, 13, 14, 15, 16, 20, 99 }) Assert.False(FileVersion.IsInside(bus), "bus " + bus);
        foreach (int bus in new[] { 3, 8, 10, 11, 17, 18, 19 }) Assert.True(FileVersion.IsInside(bus), "bus " + bus);
        Assert.False(FileVersion.IsInside(null));

        Assert.Equal(FileVersion.BusOf(asked[0]), FileVersion.BusOf(asked[0]));
        Assert.Null(FileVersion.BusOf(@"\\?\Volume{" + Guid.NewGuid() + "}"));      // no such volume: not known
    }

    [Fact]
    public void Without_a_file_version_the_hash_that_lets_a_program_off_is_read_once_per_process()
    {
        string path = Large();
        var cache = new ImageHashCache { LargeWanted = () => true, Large = new LargeFileHashes { VersionOf = _ => null } };
        string? For(int pid)
        {
            string? answer = null;
            SpinWait.SpinUntil(() => (answer = BoundedRead.For(pid, new DateTime(2026, 12, 24), () => cache.Sha256Now(path))) != EngineDependencies.HashIsComing, Limit);
            return answer;
        }
        Assert.Equal(Sha(path), For(7001));
        Assert.Equal(Sha(path), For(7001));
        Assert.Equal(1, cache.Large.Reads);
        Assert.Equal(Sha(path), For(7002));
        Assert.Equal(2, cache.Large.Reads);
    }

    [Fact]
    public void A_large_file_is_not_read_when_nothing_names_a_hash_nor_when_it_is_over_the_limit()
    {
        string path = Large();
        var unwanted = new ImageHashCache { LargeWanted = () => false };
        Assert.Null(unwanted.Sha256(path));
        Assert.Null(new ImageHashCache().Sha256(path));
        Assert.Equal(0, unwanted.Large.Reads);

        using (var file = new FileStream(path, FileMode.Open)) file.SetLength(DetectionExceptionList.MaxHashedBytes + 1);
        var wanted = new ImageHashCache { LargeWanted = () => true };
        Assert.Null(wanted.Sha256(path));
        Assert.Equal(0, wanted.Large.Reads);
    }

    [Fact]
    public void A_large_file_that_is_locked_gives_no_answer_and_does_not_hold_up_another_one()
    {
        string locked = Large("locked.exe"), other = Large("other.exe", 2);
        var cache = new ImageHashCache { LargeWanted = () => true };
        using (new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            cache.Sha256(locked);
            Assert.Equal(Sha(other), Wait(cache, other));
            Assert.Null(Wait(cache, locked));
        }
    }

    // ------------------------------------------------------------------ the engine

    private sealed class NoScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private sealed class Capture : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public void Dispose() { }
    }

    private (BruceHost Host, Capture Sink, ImageHashCache Hashes) Agent()
    {
        var sink = new Capture();
        var log = new Logger(sink);
        var hashes = new ImageHashCache { LargeWanted = () => _list.NeedsHash || _exceptions.NamesHash || _feed is { HasHashes: true } };
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, IntelHitScore = 60 }, _ => false, new EngineDependencies
        {
            ResolveProcessName = null, WatchlistProvider = () => _list, ExceptionsProvider = () => _exceptions, IntelProvider = () => _feed,
            ImageHash = hashes.Sha256, FreshImageHash = hashes.Sha256Now, ImageMd5 = hashes.Md5
        });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NoScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true });
        hashes.Large.Arrived = host.LookAtLateHashes;
        host.Start();
        return (host, sink, hashes);
    }

    private const int Pid = 7_800_001;

    private static Signal Start(string path) => new()
    { Kind = SignalKind.ProcessStart, Pid = Pid, ProcessName = Path.GetFileName(path), ImagePath = path, TimestampUtc = DateTime.UtcNow };

    private static Watchlist Of(string sha, string action)
        => Watchlist.Compile(new[] { new WatchlistEntryConfig { Value = sha, Match = "hash", Action = action } }, e => Assert.Fail(e));

    private static ProfileSnapshot? Now(BruceHost host) => host.TryProfileOf(Pid, out var p, out _) ? p : null;

    [Fact]
    public void A_contain_on_sight_entry_fires_for_a_large_file_although_the_program_does_nothing_more()
    {
        string path = Large();
        _list = Of(Sha(path), "quarantine");
        var (host, sink, hashes) = Agent();
        using (host)
        {
            host.Submit(Start(path));
            Assert.True(SpinWait.SpinUntil(() => sink.All().Any(e => e.Level == "QUARANTINE" && e.Pid == Pid), Limit), "the entry never fired");
            Assert.Equal(1, hashes.Large.Reads);
        }
    }

    [Fact]
    public void An_indicator_feed_hash_counts_for_a_large_file()
    {
        string path = Large();
        _feed = new IocFeed();
        string file = Path.Combine(_dir, "feed", "x.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, Sha(path).ToLowerInvariant());
        _feed = IocFeed.LoadDirectory(Path.GetDirectoryName(file)!);
        Assert.True(_feed.HasHashes);
        var (host, sink, _) = Agent();
        using (host)
        {
            host.Submit(Start(path));
            Assert.True(SpinWait.SpinUntil(() => sink.All().Any(e => e.Level == "WARN" && e.Pid == Pid), Limit), "the indicator never matched");
        }
    }

    private static Signal[] Stealing(string path) => new[]
    {
        new Signal { Kind = SignalKind.FileCreate, Pid = Pid, ProcessName = Path.GetFileName(path), TimestampUtc = DateTime.UtcNow,
                     FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" },
        new Signal { Kind = SignalKind.FileCreate, Pid = Pid, ProcessName = Path.GetFileName(path), TimestampUtc = DateTime.UtcNow,
                     FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" },
    };

    [Fact]
    public void A_large_program_allowed_by_its_hash_leaves_the_list()
    {
        string path = Large();
        _list = Of(Sha(path), "allow");
        var (host, _, _) = Agent();
        using (host)
        {
            host.Submit(Start(path));
            foreach (var s in Stealing(path)) host.Submit(s);
            Assert.True(SpinWait.SpinUntil(() => Now(host)?.ReasonLog.Any(r => r.Text.StartsWith("Allowed by the operator")) == true, Limit), "never allowed");
            Assert.DoesNotContain(host.ListProfiles(onlyContained: false), p => p.Pid == Pid);
            // From here on nothing it does counts.
            int score = Now(host)!.Score;
            foreach (var s in Stealing(path)) host.Submit(s);
            Assert.True(SpinWait.SpinUntil(() => host.StatsSnapshot().SignalsQueued == 0, Limit));
            Assert.Equal(score, Now(host)!.Score);
        }
    }

    [Fact]
    public void Stopping_one_rule_for_a_large_program_by_its_hash_takes_the_points_back()
    {
        string path = Large();
        var (host, _, _) = Agent();
        using (host)
        {
            host.Submit(Start(path));
            foreach (var s in Stealing(path)) host.Submit(s);
            Assert.True(SpinWait.SpinUntil(() => host.StatsSnapshot().SignalsQueued == 0 && Now(host) is { Score: > 0 }, Limit));
            string rule = Now(host)!.ReasonLog.Where(r => r.Points > 0).MaxBy(r => r.Points)!.RuleId;
            Assert.NotEqual("", rule);

            _exceptions = DetectionExceptionList.Compile(new[] { new DetectionExceptionConfig { Rule = rule, Path = path, Sha256 = Sha(path) } }, _ => false, e => Assert.Fail(e));
            host.ListProfiles(onlyContained: false);                  // what the app asks all the time
            Assert.True(SpinWait.SpinUntil(() => Now(host)!.ReasonLog.Where(r => r.RuleId == rule).Sum(r => r.Points) == 0, Limit), "the points stayed");
        }
    }
}
