using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The kernel's process start names only the file. An entry by path has to match at that event, and an entry counts once although the
/// process is matched again when more is known of it. Invented pids and paths; nothing on this PC is read.
/// </summary>
public sealed class WatchlistOnceTests
{
    private const int Pid = 777_970;
    private const string Image = @"C:\Program Files\ZzNoSuchFolder\7z.exe";
    private static readonly DateTime T0 = new(2026, 12, 24, 9, 0, 0, DateTimeKind.Utc);

    private int _asked;
    private readonly List<DetectionResult> _verdicts = new();

    private DetectionEngine Engine(Watchlist list, Func<string, (bool, string)>? signature = null, bool rules = false, string? running = Image)
        => new(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80 }, _ => false, new EngineDependencies
        {
            Rules = rules ? FirstInstallScoreTests.ShippedRules() : null, ResolveProcessName = null, WatchlistProvider = () => list,
            RunningImage = _ => { _asked++; return running is null ? null : (running, T0); },
            Standing = (_, _) => new ImageStanding(false, "", true, false, running ?? ""), FileSignature = signature
        });

    private static Watchlist One(string match, string value, string action, int score = 0, string signer = "")
        => Watchlist.Compile(new[] { new WatchlistEntryConfig { Match = match, Value = value, Action = action, Score = score, Signer = signer } });

    private void Start(DetectionEngine e, string commandLine)
    {
        Feed(e, new Signal { Kind = SignalKind.ProcessStart, Pid = Pid, ProcessName = "7z.exe", ImagePath = "7z.exe", CommandLine = commandLine, TimestampUtc = T0 });
        Feed(e, new Signal { Kind = SignalKind.ImageLoad, Pid = Pid, FilePath = Image, Detail = Image, TimestampUtc = T0.AddMilliseconds(5) });
    }

    private void Open(DetectionEngine e, int times)
    {
        for (int i = 1; i <= times; i++)
            Feed(e, new Signal { Kind = SignalKind.FileCreate, Pid = Pid, ProcessName = "7z.exe", FilePath = @"C:\Users\u\Documents\a.txt", Detail = "open", TimestampUtc = T0.AddSeconds(i) });
    }

    private void Feed(DetectionEngine e, Signal s) => _verdicts.AddRange(e.Ingest(s));

    [Theory]
    [InlineData("name", "7z", 40)]
    [InlineData("cmdline", "-enc", 25)]
    public void A_score_entry_counts_once_at_a_live_start(string match, string value, int score)
    {
        var e = Engine(One(match, value, "score", score));
        Start(e, "7z.exe -enc AAAA");
        Open(e, 3);

        var p = e.SnapshotOne(Pid)!;
        Assert.Equal(1, p.ReasonLog.Count(r => r.RuleId.StartsWith("watchlist:", StringComparison.Ordinal)));
        Assert.Equal(score, p.ReasonLog.Where(r => r.RuleId.StartsWith("watchlist:", StringComparison.Ordinal)).Sum(r => r.Points));
        Assert.DoesNotContain(_verdicts, v => v.Verdict == Verdict.Quarantine);
    }

    [Fact]
    public void A_new_list_counts_its_entry_again_and_only_once()
    {
        var list = One("name", "7z", "score", 10);
        var e = new DetectionEngine(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80 }, _ => false,
            new EngineDependencies { ResolveProcessName = null, WatchlistProvider = () => list });
        Start(e, "7z.exe");
        list = One("name", "7z", "score", 15);
        Open(e, 3);
        Assert.Equal(25, e.SnapshotOne(Pid)!.Score);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_signature_that_is_not_read_in_time_does_not_make_another_entry_count_again(bool late)
    {
        bool stillLate = late;
        var list = Watchlist.Compile(new[]
        {
            new WatchlistEntryConfig { Match = "path", Value = Image, Action = "allow", Signer = "Vendor Ltd" },
            new WatchlistEntryConfig { Match = "name", Value = "7z", Action = "score", Score = 20 }
        });
        var e = Engine(list, _ => stillLate ? throw new TimeoutException() : (true, late ? "Vendor Ltd" : "Other Ltd"));
        Start(e, "7z.exe");
        Open(e, 5);
        Assert.Equal(20, e.SnapshotOne(Pid)!.Score);
        Assert.DoesNotContain(_verdicts, v => v.Verdict == Verdict.Quarantine);

        // The entry that lets the program off still gets its turn when the signature is there.
        stillLate = false;
        Open(e, 1);
        Assert.Equal(late, e.SnapshotOne(Pid)!.Reasons.Any(r => r.Contains("Allowed by the operator", StringComparison.Ordinal)));
    }

    [Fact]
    public void A_program_allowed_by_its_path_is_let_off_from_its_first_event()
    {
        const string backup = "7z.exe a -pSecret D:\\Backup\\docs.7z C:\\Users\\alex\\Documents";
        Start(Engine(One("path", @"C:\Somewhere\Else\7z.exe", "allow"), rules: true), backup);
        Assert.NotEmpty(_verdicts);   // without the entry this command line is reported
        _verdicts.Clear();
        _asked = 0;

        var e = Engine(One("path", Image, "allow", signer: "Vendor Ltd"), _ => (true, "Vendor Ltd"), rules: true);
        Start(e, backup);
        Open(e, 5);

        Assert.Empty(_verdicts);
        Assert.Equal(0, e.SnapshotOne(Pid)!.Score);
    }

    [Fact]
    public void A_contain_entry_by_path_reaches_a_program_that_was_running_before()
    {
        var e = Engine(One("path", Image, "quarantine"));
        Open(e, 1);
        Assert.Equal(Verdict.Quarantine, Assert.Single(_verdicts).Verdict);
    }

    [Fact]
    public void Windows_is_asked_for_the_path_once_per_process()
    {
        var e = Engine(One("path", @"C:\Somewhere\Else\other.exe", "quarantine"), running: null);
        Start(e, "7z.exe");
        int afterStart = _asked;
        Open(e, 1);
        int first = _asked;
        Open(e, 5);
        Assert.True(afterStart >= 1);
        Assert.Equal(first, _asked);
    }
}
