using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What the engine may make of evidence it can only guess about: an archive nobody was seen making, and the file at the path of a process
/// that has ended. Invented pids and paths; nothing on this PC is read.
/// </summary>
public sealed class GuessedEvidenceTests
{
    private const int Pid = 777_980;
    private const string UserChrome = @"C:\Users\u\Downloads\chrome.exe";
    private static readonly DateTime T0 = new(2026, 12, 24, 9, 0, 0, DateTimeKind.Utc);
    private readonly List<DetectionResult> _verdicts = new();

    private void Feed(DetectionEngine e, Signal s, double at) => _verdicts.AddRange(e.Ingest(s with { TimestampUtc = T0.AddSeconds(at) }));

    private static DetectionEngine Engine(Func<int, string, ImageStanding>? standing = null)
        => new(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80, TrustDiscount = 30 }, _ => false, new EngineDependencies
        {
            Rules = FirstInstallScoreTests.ShippedRules(), ResolveProcessName = null, OwnStoreExemption = () => true, TrustedPublisher = p => p == "Google LLC",
            Standing = standing ?? ((_, path) => new ImageStanding(true, "Vendor Ltd", false, false, path))
        });

    private static Signal Archive(int i) => new() { Kind = SignalKind.FileCreate, Pid = 0, FilePath = $@"C:\Users\u\AppData\Local\Temp\payload-{i}.cab", Detail = "archive-in-staging" };

    [Fact]
    public void Archives_nobody_was_seen_making_never_take_a_bystander_to_contain_or_into_the_vault()
    {
        var e = Engine();
        Feed(e, new Signal { Kind = SignalKind.ProcessStart, Pid = Pid, ProcessName = "chat.exe", ImagePath = @"C:\Users\u\AppData\Local\Chat\chat.exe" }, 0);
        Feed(e, new Signal { Kind = SignalKind.RegistryWrite, Pid = Pid, RegistryKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", RegistryValue = "Chat", Detail = "set-value" }, 1);
        int own = e.SnapshotOne(Pid)!.Score;
        Assert.InRange(own, 1, 54);

        for (int i = 0; i < 5; i++) Feed(e, Archive(i), 2 + i);

        var p = e.SnapshotOne(Pid)!;
        Assert.Equal(own + 25, p.Score);
        Assert.Empty(p.StagedArchives);
        Assert.DoesNotContain(_verdicts, v => v.Verdict == Verdict.Quarantine);
    }

    [Fact]
    public void Contain_is_reached_by_what_the_process_did_and_not_with_the_guess()
    {
        // Scored by a list of the operator's, so the points are known exactly: 60 at the start, then 15, then 10 more.
        var list = Entries(("name", "tool", 60));
        var e = new DetectionEngine(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80 }, _ => false,
            new EngineDependencies { ResolveProcessName = null, WatchlistProvider = () => list });
        Feed(e, new Signal { Kind = SignalKind.ProcessStart, Pid = Pid, ProcessName = "tool.exe", ImagePath = @"C:\Users\u\tool.exe" }, 0);
        Feed(e, Archive(1), 1);
        Assert.Equal(79, e.SnapshotOne(Pid)!.Score);

        var touch = new Signal { Kind = SignalKind.FileCreate, Pid = Pid, FilePath = @"C:\Users\u\Documents\a.txt", Detail = "open" };
        list = Entries(("name", "tool", 15));   // 75 of its own
        Feed(e, touch, 2);
        Assert.Equal(79, e.SnapshotOne(Pid)!.Score);
        Assert.DoesNotContain(_verdicts, v => v.Verdict == Verdict.Quarantine);

        list = Entries(("name", "tool", 10));   // 85 of its own
        Feed(e, touch, 3);
        Assert.Equal(85, e.SnapshotOne(Pid)!.Score);
        Assert.Equal(Verdict.Quarantine, _verdicts[^1].Verdict);

        static Watchlist Entries((string Match, string Value, int Score) x) => Watchlist.Compile(new[]
            { new BruceEDR.Configuration.WatchlistEntryConfig { Match = x.Match, Value = x.Value, Action = "score", Score = x.Score } });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_stealer_that_has_ended_is_not_let_off_by_the_genuine_file_left_at_its_path(bool genuineLeftBehind)
    {
        var e = Engine((pid, path) => pid == 0 && genuineLeftBehind ? new ImageStanding(true, "Google LLC", false, false, path) : new ImageStanding(false, "", false, false, path));
        Steal(e, UserChrome);
        var p = e.SnapshotOne(Pid)!;
        Assert.Contains(_verdicts, v => v.Verdict == Verdict.Quarantine);
        Assert.Equal(genuineLeftBehind ? "signature could not be verified" : "unsigned", p.Signature);
    }

    [Fact]
    public void A_program_only_administrators_can_replace_keeps_its_relief_after_it_has_ended()
    {
        var e = Engine((_, path) => new ImageStanding(true, "Google LLC", true, false, path));
        Steal(e, @"C:\Program Files\Google\Chrome\Application\chrome.exe");
        Assert.Empty(_verdicts);
    }

    /// <summary>The process has ended before its events are looked at, as with every program that lives for a second.</summary>
    private void Steal(DetectionEngine e, string image)
    {
        const string store = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\";
        Feed(e, new Signal { Kind = SignalKind.ProcessStart, Pid = Pid, ProcessName = "chrome.exe", ImagePath = image }, 0);
        Feed(e, new Signal { Kind = SignalKind.ProcessStop, Pid = Pid }, 1);
        foreach (string file in new[] { store + @"Default\Login Data", store + "Local State", @"C:\Users\u\AppData\Local\Temp\loot.zip" })
            Feed(e, new Signal { Kind = SignalKind.FileCreate, Pid = Pid, ProcessName = "chrome.exe", FilePath = file }, 0.5);
    }
}
