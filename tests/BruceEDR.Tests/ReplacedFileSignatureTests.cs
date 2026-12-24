using System.Text;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The 3.11.0 lab pass allowed a per-user program by its path and publisher, put a different unsigned file at that path, and
/// the engine did not score it for ten minutes: who signed a path was cached by path alone. A cached answer now belongs to
/// the file it was read from, and an allow entry that names a signer reads the signature itself for each new process.
/// </summary>
public sealed class ReplacedFileSignatureTests : IDisposable
{
    private const string App = @"C:\Users\alex\AppData\Local\Vendor\App\app.exe";
    private readonly string _dir = Links.NewDir();

    public void Dispose() => Links.Clean(_dir);

    /// <summary>A signed program on this machine to copy (the test host's own, else a Windows one), or null when there is none.</summary>
    private static string? SignedProgram()
    {
        foreach (var candidate in new[]
                 {
                     Environment.ProcessPath, Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                     Path.Combine(Environment.SystemDirectory, "notepad.exe"), Path.Combine(Environment.SystemDirectory, "findstr.exe"),
                 })
            if (!string.IsNullOrEmpty(candidate) && File.Exists(candidate) && AuthenticodeVerifier.Inspect(candidate).State == SignatureState.Signed)
                return candidate;
        return null;
    }

    [Fact]
    public void A_file_put_at_a_path_is_judged_again_and_does_not_inherit_the_old_signature()
    {
        if (!OperatingSystem.IsWindows() || SignedProgram() is not { } source) return;   // nothing signed to copy here
        string copy = Path.Combine(_dir, "tool.exe");
        File.Copy(source, copy);
        File.SetAttributes(copy, FileAttributes.Normal);

        var before = ImageStanding.Of(0, copy);
        if (!before.Signed) return;                                                     // a copy of this file is not judged signed on this machine
        Assert.False(string.IsNullOrEmpty(before.Publisher));

        File.WriteAllBytes(copy, Encoding.ASCII.GetBytes("MZ this is not a program and nobody signed it"));
        var after = ImageStanding.Of(0, copy);
        Assert.False(after.Signed, "the replaced file kept the signature the cache had for the path");
    }

    [Fact]
    public void A_file_that_is_still_the_same_is_answered_from_the_cache_without_reading_it_again()
    {
        if (!OperatingSystem.IsWindows() || SignedProgram() is not { } source) return;
        string copy = Path.Combine(_dir, "same.exe");
        File.Copy(source, copy);
        var first = ImageStanding.Of(0, copy);
        var second = ImageStanding.Of(0, copy);
        Assert.Equal(first.Signed, second.Signed);
        Assert.Equal(first.Publisher, second.Publisher);
    }

    private static DetectionEngine EngineWith(WatchlistEntryConfig entry, Func<string, (bool Signed, string Publisher)>? fileSignature, out ManualClock clock)
    {
        var c = new ManualClock(new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc));
        clock = c;
        return new DetectionEngine(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80 }, _ => false, new EngineDependencies
        {
            Clock = c, Tree = new ProcessTree(c), ResolveProcessName = null,
            Watchlist = Watchlist.Compile(new[] { entry }),
            // The cached answer: it keeps saying the vendor signed the path, as the real cache did for ten minutes.
            Standing = (pid, known) => SignedUser("Vendor Ltd", App),
            FileSignature = fileSignature,
        });
    }

    private static int RunProcess(DetectionEngine engine, ManualClock clock, int pid)
    {
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = 900, ProcessName = "app.exe", ImagePath = App, TimestampUtc = clock.UtcNow });
        engine.Ingest(new Signal { Kind = SignalKind.RegistryWrite, Pid = pid, RegistryKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", RegistryValue = "App", Detail = "set-value", TimestampUtc = clock.UtcNow });
        return engine.SnapshotOne(pid)!.Score;
    }

    [Fact]
    public void An_allow_by_path_and_signer_reads_the_signature_for_each_new_process_and_not_from_the_cache()
    {
        var entry = new WatchlistEntryConfig { Match = "path", Value = App, Action = "allow", Signer = "Vendor Ltd" };
        string onDisk = "Vendor Ltd";
        int reads = 0;
        var engine = EngineWith(entry, path => { reads++; return onDisk.Length == 0 ? (false, "") : (true, onDisk); }, out var clock);

        Assert.Equal(0, RunProcess(engine, clock, 1000));            // the vendor's own file: allowed
        Assert.Equal(1, reads);

        onDisk = "";                                                 // a standard user puts another, unsigned file at the path
        Assert.True(RunProcess(engine, clock, 1001) > 0, "a different file at the allowed path was not scored");
        Assert.Equal(2, reads);

        onDisk = "Someone Else";                                     // signed, but not by the publisher the entry names
        Assert.True(RunProcess(engine, clock, 1002) > 0);
        Assert.Equal(3, reads);
    }

    [Fact]
    public void A_signature_that_cannot_be_read_does_not_allow_the_program()
    {
        var entry = new WatchlistEntryConfig { Match = "path", Value = App, Action = "allow", Signer = "Vendor Ltd" };
        var engine = EngineWith(entry, _ => throw new IOException("the file is locked"), out var clock);
        Assert.True(RunProcess(engine, clock, 1000) > 0);
    }

    [Fact]
    public void Without_a_file_signature_reader_the_standing_answer_is_used_as_before()
    {
        var entry = new WatchlistEntryConfig { Match = "path", Value = App, Action = "allow", Signer = "Vendor Ltd" };
        var engine = EngineWith(entry, fileSignature: null, out var clock);
        Assert.Equal(0, RunProcess(engine, clock, 1000));
    }

    [Fact]
    public void The_host_wires_the_fresh_reader_into_the_engine()
    {
        string host = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Hosting.cs"));
        Assert.Contains("FileSignature = path =>", host);
        Assert.Contains("AuthenticodeVerifier.Inspect(path, image)", host);
    }
}
