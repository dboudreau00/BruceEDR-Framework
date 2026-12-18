using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// Allow entries, narrower: a per-user program can be allowed by its path and its signer, which survives its updates
/// (a SHA-256 does not) while a different or unsigned file put at that path does not match; and no allow entry ever
/// covers a shell, script engine, interpreter or proxy program, which runs every script on the PC. Paths and pids are
/// invented; nothing on this PC is opened.
/// </summary>
public sealed class WatchlistSignerTests
{
    private const string App = @"C:\Users\alex\AppData\Local\Vendor\App\app.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static Watchlist Compile(List<string> errors, params WatchlistEntryConfig[] entries) => Watchlist.Compile(entries, errors.Add);

    [Fact]
    public void A_path_entry_with_a_signer_matches_only_a_file_that_publisher_signed()
    {
        var errors = new List<string>();
        var list = Compile(errors, new WatchlistEntryConfig { Match = "path", Value = App, Action = "allow", Signer = "Vendor Ltd" });
        Assert.Empty(errors);
        Assert.NotNull(list.Match("app.exe", App, "", null, () => (true, "Vendor Ltd")));
        Assert.NotNull(list.Match("app.exe", App, "", null, () => (true, "vendor ltd")));
        Assert.Null(list.Match("app.exe", App, "", null, () => (true, "Someone Else")));
        Assert.Null(list.Match("app.exe", App, "", null, () => (false, "")));
        Assert.Null(list.Match("app.exe", App, "", null));                   // nothing says who signed it: no match
        Assert.Contains("signed by Vendor Ltd", list.Match("app.exe", App, "", null, () => (true, "Vendor Ltd"))!.Reason);
    }

    [Fact]
    public void An_entry_without_a_signer_never_asks_for_the_signature()
    {
        var list = Compile(new List<string>(), new WatchlistEntryConfig { Match = "path", Value = App, Action = "allow" });
        Assert.NotNull(list.Match("app.exe", App, "", null, () => throw new InvalidOperationException("not asked")));
    }

    [Theory]
    [InlineData(Ps)]
    [InlineData(@"C:\Windows\System32\rundll32.exe")]
    [InlineData(@"C:\Users\alex\AppData\Local\Programs\Python\Python312\python.exe")]
    public void An_allow_entry_naming_a_host_is_refused(string path)
    {
        var errors = new List<string>();
        var list = Compile(errors, new WatchlistEntryConfig { Match = "path", Value = path, Action = "allow", Signer = "Microsoft Windows" });
        Assert.Equal(0, list.Count);
        Assert.Contains("runs whatever it is given", Assert.Single(errors));
    }

    [Fact]
    public void An_allow_by_hash_never_covers_a_process_running_as_a_host()
    {
        var list = Compile(new List<string>(), new WatchlistEntryConfig { Match = "hash", Value = Hash, Action = "allow" });
        Assert.NotNull(list.Match("tool.exe", @"C:\Tools\tool.exe", "", Hash));
        Assert.Null(list.Match("powershell.exe", @"C:\Tools\powershell.exe", "", Hash));
        Assert.Null(list.Match("tool.exe", Ps, "", Hash));
    }

    [Fact]
    public void Other_actions_still_watch_a_host()
    {
        var list = Compile(new List<string>(), new WatchlistEntryConfig { Match = "path", Value = Ps, Action = "warn" });
        Assert.Equal(WatchAction.Warn, list.Match("powershell.exe", Ps, "", null)!.Action);
    }

    [Fact]
    public void The_engine_allows_a_per_user_program_by_path_and_signer_and_not_a_copy_signed_by_someone_else()
    {
        var entry = new WatchlistEntryConfig { Match = "path", Value = App, Action = "allow", Signer = "Vendor Ltd" };
        foreach (var (standing, allowed) in new[] { (SignedUser("Vendor Ltd", App), true), (SignedUser("Someone Else", App), false), (Unsigned(false, App), false) })
        {
            var clock = new ManualClock(new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc));
            var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80 }, _ => false, new EngineDependencies
            {
                Clock = clock, Tree = new ProcessTree(clock), ResolveProcessName = null,
                Watchlist = Watchlist.Compile(new[] { entry }),
                Standing = (pid, known) => pid == 1000 ? standing : ImageStanding.Unknown,
            });
            engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 1000, ParentPid = 900, ProcessName = "app.exe", ImagePath = App, TimestampUtc = clock.UtcNow });
            engine.Ingest(new Signal { Kind = SignalKind.RegistryWrite, Pid = 1000, RegistryKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", RegistryValue = "App", Detail = "set-value", TimestampUtc = clock.UtcNow });
            Assert.True(allowed == (engine.SnapshotOne(1000)!.Score == 0), $"{standing.Describe()}: {engine.SnapshotOne(1000)!.Score}");
        }
    }
}
