using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Scout;
using BruceEDR.Security.Scan;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// <c>BruceEDR.exe --scan &lt;file&gt;</c>: how the command line reads it, what it prints and its exit codes. The scanners
/// are the fakes of <see cref="AvScanTests"/>; the file is harmless text.
/// </summary>
public sealed class AvScanCommandLineTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-avcli-" + Guid.NewGuid().ToString("N"));

    public AvScanCommandLineTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private string HarmlessFile()
    {
        string path = Path.Combine(_dir, "sample.bin");
        File.WriteAllText(path, "BruceEDR harmless test content");
        return path;
    }

    private static ExternalScannerConfig Clam() => new()
    {
        Name = "ClamAV", Path = @"C:\Program Files\ClamAV\clamscan.exe", Arguments = new[] { "{file}" },
        DetectedExitCodes = new[] { 1 }, CleanExitCodes = new[] { 0 }, Enabled = true
    };

    private static FileScanService Service(ScanConfig cfg, FakeAmsi amsi, FakeLauncher launcher)
        => new(() => cfg, new ScanPrograms(launcher, _ => null, new FakeCommandFiles()), amsi, () => null, () => null);

    [Fact]
    public void Scan_Is_A_Command_That_Needs_A_File()
    {
        Assert.Equal(LaunchMode.Scan, LaunchModes.Resolve(new[] { "--scan", @"C:\x\file.exe" }, runningAsService: false));
        Assert.Equal(LaunchMode.Scan, LaunchModes.Resolve(new[] { "--config", "c.json", "--scan", "file.exe" }, runningAsService: false));
        Assert.Contains("--scan <file>", LaunchModes.Problem(new[] { "--scan" }));
        Assert.Equal(LaunchMode.Invalid, LaunchModes.Resolve(new[] { "--scan", "x.exe", "--selftest" }, runningAsService: false));
        Assert.Contains("--scan <file>", File.ReadAllText(TeachingFixtures.RepoFile("Program.cs")));
    }

    [Fact]
    public void The_Scan_Command_Prints_Each_Scanner_And_Exits_0_Clean_3_Detected_2_Otherwise()
    {
        var cfg = new ScanConfig { Scanners = new[] { Clam() } };
        var launcher = new FakeLauncher();
        var amsi = new FakeAmsi();
        var service = Service(cfg, amsi, launcher);
        string file = HarmlessFile();

        var clean = new StringWriter();
        Assert.Equal(0, ScanCommandLine.Run(file, service, clean));
        Assert.Contains("AMSI", clean.ToString());
        Assert.Contains("Microsoft Defender", clean.ToString());
        Assert.Contains("ClamAV", clean.ToString());
        Assert.Contains("SHA-256", clean.ToString());
        Assert.Contains("not proof", clean.ToString());

        amsi.Result = 32768;
        var detected = new StringWriter();
        Assert.Equal(3, ScanCommandLine.Run(file, service, detected));
        Assert.Contains("DETECTED", detected.ToString());
        Assert.Contains("changed nothing", detected.ToString());
        Assert.True(File.Exists(file));

        amsi.Result = 1;
        launcher.Result = new ScoutLaunchResult { Started = true, ExitCode = 77 };
        var failed = new StringWriter();
        Assert.Equal(2, ScanCommandLine.Run(file, service, failed));
        Assert.Contains("not a clean answer", failed.ToString());

        amsi.ProviderNames.Clear();
        cfg.Scanners = Array.Empty<ExternalScannerConfig>();
        var none = new StringWriter();
        Assert.Equal(2, ScanCommandLine.Run(file, service, none));
        Assert.Contains("not scanned", none.ToString());

        var missing = new StringWriter();
        Assert.Equal(2, ScanCommandLine.Run(Path.Combine(_dir, "gone.exe"), service, missing));
        Assert.Contains("does not exist", missing.ToString());

        cfg.UseAmsi = false;
        cfg.UseDefender = false;
        var off = new StringWriter();
        Assert.Equal(2, ScanCommandLine.Run(file, service, off));
        Assert.Contains("Every scanner is switched off", off.ToString());
    }
}
