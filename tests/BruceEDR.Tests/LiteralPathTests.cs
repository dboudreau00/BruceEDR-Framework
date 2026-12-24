using System.Diagnostics;
using System.Security.Cryptography;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Driver;
using BruceEDR.Hosting;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Windows drops a dot or a space at the end of a folder or file name when it opens a path the usual way. A program in "App." was judged by
/// the signature, the permissions and the hash of the genuine file in "App". The folders here are made in the \\?\ form in a temporary
/// folder; the programs are copies of ping.exe that this test starts and ends.
/// </summary>
public sealed class LiteralPathTests : IDisposable
{
    private static readonly string Ping = Path.Combine(Environment.SystemDirectory, "ping.exe");
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "bruce-literal-" + Guid.NewGuid().ToString("N"))).FullName;
    private readonly List<Process> _children = new();

    public void Dispose()
    {
        foreach (var c in _children)
        {
            try { if (!c.HasExited) { c.Kill(); c.WaitForExit(5000); } } catch { }
            c.Dispose();
        }
        try { Directory.Delete(@"\\?\" + _dir, recursive: true); } catch { }
    }

    private static string Sha(string file) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file)));

    [Theory]
    [InlineData(@"C:\Program Files.\Vendor\app.exe", true)]
    [InlineData(@"C:\Windows \System32\app.exe", true)]
    [InlineData(@"C:\Vendor\app.exe.", true)]
    [InlineData(@"C:\Vendor\app.exe ", true)]
    [InlineData(@"C:\Vendor\...\app.exe", true)]
    [InlineData(@"\\?\C:\Vendor.\app.exe", true)]
    [InlineData(@"C:\Program Files\Vendor 1.0\app.exe", false)]
    [InlineData(@"C:\Vendor\..\Other\.\app.exe", false)]
    [InlineData(@"C:\Vendor\.config\app.exe", false)]
    [InlineData(@"\\?\C:\Vendor\app.exe", false)]
    [InlineData("C:\\", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void A_name_that_ends_in_a_dot_or_a_space_opens_another_file(string? path, bool another)
    {
        Assert.Equal(another, SafePaths.OpensAnotherFile(path));
        if (path is null) return;
        string literal = SafePaths.Literal(path);
        Assert.Equal(another && !path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\" + path : path, literal);
    }

    /// <summary>The program that runs, with bytes added so that no signature covers it, and the genuine signed file Windows would open instead.</summary>
    private (Process Child, string Runs, string Genuine) StartBeside(string runs, string genuine)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(genuine)!);
        File.Copy(Ping, genuine);
        Directory.CreateDirectory(@"\\?\" + Path.GetDirectoryName(runs)!);
        // Moved there while it runs: .NET itself would start the other file, and the kernel names the place the file has now.
        string start = Path.Combine(_dir, "start.exe");
        File.WriteAllBytes(start, File.ReadAllBytes(Ping).Concat(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }).ToArray());
        var child = Process.Start(new ProcessStartInfo(start, "-n 120 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        _children.Add(child);
        Assert.True(SpinWait.SpinUntil(() => ContainmentGuard.RunningImage(child.Id) is not null, 10_000));
        File.Move(start, @"\\?\" + runs);
        return (child, runs, genuine);
    }

    private void NothingVouchesFor((Process Child, string Runs, string Genuine) p)
    {
        var verifier = new AuthenticodeVerifier(new AllowlistConfig { Publishers = new[] { "Microsoft Windows" } });
        Assert.True(verifier.IsTrustedFile(p.Genuine), "the file beside it has to be a trusted one for this test to mean anything");
        string kernels = ContainmentGuard.RunningImage(p.Child.Id)!.Value.ImagePath!;
        Assert.Equal(p.Runs, kernels, ignoreCase: true);

        Assert.Equal(false, verifier.TrustOfProcess(p.Child.Id));
        foreach (var standing in new[] { ImageStanding.Of(p.Child.Id, ""), ImageStanding.Of(p.Child.Id, p.Runs), ImageStanding.Of(0, p.Runs) })
        {
            Assert.False(standing.Signed);
            Assert.False(standing.AdminOnly);
            Assert.Equal(ImageStanding.UnderAnotherName, standing.Describe());
        }
        Assert.NotNull(ContainmentGuard.RiskInTime(kernels));
        Assert.False(SafeProcesses.Of(p.Genuine).Contains(kernels));
        // The hash is that of the program that runs.
        string sha = Sha(@"\\?\" + p.Runs);
        Assert.NotEqual(Sha(p.Genuine), sha);
        Assert.Equal(sha, new ImageHashCache().Sha256(kernels));
        Assert.Equal(sha, new ImageHashCache().Sha256Now(kernels));
        Assert.Equal(sha, new ImageAnalysisCache().Analyze(kernels)!.Sha256, ignoreCase: true);
        Assert.Contains(sha, TriageCollector.RenderImageHash(p.Child.Id, null));
        // The antivirus is not asked about the other file.
        Assert.NotNull(ScanFiles.Problem(kernels, long.MaxValue, out _));
        Assert.Null(ScanFiles.Sha256(kernels, long.MaxValue));
    }

    [Theory]
    [InlineData(@"App.\app.exe")]
    [InlineData(@"App\app.exe.")]
    [InlineData(@"App\app.exe ")]
    public void The_genuine_file_next_door_does_not_vouch_for_the_program_that_runs(string runs)
        => NothingVouchesFor(StartBeside(Path.Combine(_dir, runs), Path.Combine(_dir, "App", "app.exe")));


    [Fact]
    public void A_copy_of_a_protected_or_a_vendors_program_there_may_be_contained()
    {
        const string shell = @"C:\Windows.\explorer.exe", av = @"C:\Program Files.\Windows Defender\MpCmdRun.exe";
        Assert.Null(ContainmentGuard.Refusal(777_952, 1, new LiveProcess("explorer", shell), ContainmentGuard.RiskInTime));
        Assert.Null(ContainmentGuard.Refusal(777_952, 1, new LiveProcess("MpCmdRun", av), ContainmentGuard.RiskInTime,
            SafeProcesses.Of(@"C:\Program Files\Windows Defender\MpCmdRun.exe"),
            SecurityVendors.Of(new SecurityVendor("Microsoft Windows Publisher", "Defender", Array.Empty<string>()))));
        Assert.NotNull(KernelPolicy.WriteRisk(@"C:\Windows.\explorer.exe"));
        Assert.NotNull(KernelPolicy.WriteRiskOfNearest(@"C:\Program Files.\Vendor\not-there.exe"));
        // The real one is still refused.
        Assert.NotNull(ContainmentGuard.Refusal(777_952, 1, new LiveProcess("explorer", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe")), ContainmentGuard.RiskInTime));
    }

    [Fact]
    public void An_exception_and_a_firewall_block_are_about_the_named_file_only()
    {
        const string rule = "some-rule";
        var list = DetectionExceptionList.Compile(new[] { new DetectionExceptionConfig { Rule = rule, Path = @"C:\Program Files\Vendor\app.exe" } }, _ => true);
        Assert.Equal(1, list.Count);
        Assert.NotNull(list.Find(rule, new ExceptionSubject { ProcessName = "app.exe", ImagePath = @"C:\Program Files\Vendor\app.exe" }));
        Assert.Null(list.Find(rule, new ExceptionSubject { ProcessName = "app.exe", ImagePath = @"C:\Program Files.\Vendor\app.exe" }));

        Assert.False(ResponseManager.BlockProgramOutbound(@"C:\Program Files.\Vendor\app.exe", 777_953).Ok);
    }

    [Fact]
    public void The_vault_takes_the_archive_the_program_made_and_not_the_users_own()
    {
        string own = Path.Combine(_dir, "Documents", "backup.zip"), made = Path.Combine(_dir, "Documents.", "backup.zip");
        Directory.CreateDirectory(Path.GetDirectoryName(own)!);
        Directory.CreateDirectory(@"\\?\" + Path.GetDirectoryName(made)!);
        File.WriteAllText(own, "the user's own");
        File.WriteAllText(@"\\?\" + made, "stolen");
        using var vault = new QuarantineVault(Path.Combine(_dir, "vault"));
        var response = new ResponseManager(new Logger(new NoSink(), TextWriter.Null, null), new AuthenticodeVerifier(new AllowlistConfig()), vault);

        var outcome = response.Contain(new ProfileSnapshot
        {
            Pid = 3_820_100, ProcessName = "thief.exe", ImagePath = "", Score = 90, Trusted = false, Contained = true, SuspendedByAnalyst = true, Terminated = false,
            Reasons = Array.Empty<string>(), StagedArchives = new[] { made }, FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow
        }, alreadySuspended: true, autoKill: false, firewall: false);

        Assert.Contains("1 of 1 staged archive(s) quarantined", outcome.Summary);
        Assert.Equal("the user's own", File.ReadAllText(own));
        Assert.False(File.Exists(@"\\?\" + made));
    }

    private sealed class NoSink : IEventSink { public void Emit(BruceEvent e) { } public void Dispose() { } }
}
