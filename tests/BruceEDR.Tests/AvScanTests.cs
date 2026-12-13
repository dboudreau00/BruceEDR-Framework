using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Scout;
using BruceEDR.Security.Scan;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>An AMSI that answers what the test says. No test hands anything malicious to the real one.</summary>
internal sealed class FakeAmsi : IAmsiApi
{
    public List<string> ProviderNames = new() { "Test antivirus" };
    public int Hr;
    public uint Result = 1;
    public string FailedCall = "";
    public Exception? Throw;
    public ManualResetEventSlim? Block;
    public int Calls;
    public byte[]? LastBuffer;
    public string? LastContentName;

    public IReadOnlyList<string> Providers() => ProviderNames;

    public int Scan(byte[] buffer, int length, string contentName, out uint result, out string failedCall)
    {
        Interlocked.Increment(ref Calls);
        LastBuffer = buffer[..length];
        LastContentName = contentName;
        Block?.Wait(TimeSpan.FromSeconds(30));
        if (Throw is not null) throw Throw;
        result = Result;
        failedCall = Hr == 0 ? "" : FailedCall;
        return Hr;
    }
}

/// <summary>
/// integrations.scan: the scanners behind <see cref="IFileScanner"/>. Everything here runs on fakes: a fake AMSI, a
/// fake process launcher and a stand-in for the file permission check. No antivirus is needed, MpCmdRun is never
/// started, and nothing that an antivirus would alarm on is ever written to disk.
/// </summary>
public sealed class AvScanTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-avscan-" + Guid.NewGuid().ToString("N"));

    public AvScanTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private string HarmlessFile(string name = "sample file.bin", string text = "BruceEDR harmless test content")
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, text);
        return path;
    }

    private static AmsiFileScanner Amsi(FakeAmsi api, bool enabled = true, long maxBytes = 1 << 20, double timeoutSeconds = 10)
        => new(api, () => enabled, () => maxBytes, () => TimeSpan.FromSeconds(timeoutSeconds));

    private static ScanPrograms Programs(FakeLauncher launcher, string? fileProblem = null, string? openProblem = null)
        => new(launcher, _ => fileProblem, new FakeCommandFiles { Problem = openProblem });

    private static BruceConfig Load(string dir, object config)
    {
        string path = Path.Combine(dir, "bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(config));
        return ConfigLoader.Load(path, strict: false);
    }

    // ------------------------------------------------------------------ config

    [Fact]
    public void Defaults_Scan_On_Verdict_With_Amsi_And_Defender_And_No_External_Scanner()
    {
        var cfg = new BruceConfig();
        var issues = new List<ConfigIssue>();
        cfg.ClampAndValidate(issues);

        var scan = cfg.Integrations.Scan;
        Assert.True(scan.ScansOnVerdict);
        Assert.True(scan.UseAmsi);
        Assert.True(scan.UseDefender);
        Assert.Equal(32L * 1024 * 1024, scan.MaxFileBytes);
        Assert.Equal(20, scan.TimeoutSeconds);
        Assert.Equal(50, scan.DetectedScore);
        Assert.Empty(scan.Scanners);
        Assert.DoesNotContain(issues, i => i.Message.Contains("integrations", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void The_Shipped_Config_Has_The_Scan_Section_And_Loads_It_Without_A_Finding()
    {
        var cfg = ConfigLoader.Load(TeachingFixtures.RepoFile("bruce.config.json"));
        Assert.DoesNotContain(cfg.Issues, i => i.Message.Contains("integrations", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("\"scan\"", File.ReadAllText(TeachingFixtures.RepoFile("bruce.config.json")));
        Assert.True(cfg.Integrations.Scan.ScansOnVerdict);
        Assert.Empty(cfg.Integrations.Scan.Scanners);
    }

    [Fact]
    public void A_Mistyped_Second_Opinion_Is_Off_And_Said_So()
    {
        var cfg = Load(_dir, new { integrations = new { scan = new { secondOpinion = "onVerdit" } } });
        Assert.False(cfg.Integrations.Scan.ScansOnVerdict);
        Assert.Contains(cfg.Issues, i => i.IsError && i.Message.Contains("integrations.scan.secondOpinion") && i.Message.Contains("did you mean 'onVerdict'"));
    }

    [Fact]
    public void A_Null_Section_And_Out_Of_Range_Numbers_Are_Replaced_And_Reported()
    {
        var nulled = Load(_dir, new { integrations = new { scan = (object?)null } });
        Assert.NotNull(nulled.Integrations.Scan);
        Assert.Contains(nulled.Issues, i => i.Message.Contains("'integrations.scan' is null"));

        var cfg = Load(_dir, new { integrations = new { scan = new { maxFileBytes = 1, timeoutSeconds = 100000, detectedScore = 500 } } });
        Assert.Equal(ScanLimits.MaxFileBytes.Min, cfg.Integrations.Scan.MaxFileBytes);
        Assert.Equal(ScanLimits.TimeoutSeconds.Max, cfg.Integrations.Scan.TimeoutSeconds);
        Assert.Equal(100, cfg.Integrations.Scan.DetectedScore);
        Assert.Equal(3, cfg.Issues.Count(i => i.IsError && i.Message.Contains("integrations.scan.")));
    }

    [Fact]
    public void An_Unknown_Key_In_The_Scan_Section_Is_Reported()
    {
        var cfg = Load(_dir, new { integrations = new { scan = new { useAmsy = true } } });
        Assert.Contains(cfg.Issues, i => i.Message.Contains("integrations.scan.useAmsy"));
    }

    private static object Entry(string name = "Clam", string path = @"C:\Program Files\ClamAV\clamscan.exe", string[]? arguments = null,
        int[]? detected = null, int[]? clean = null)
        => new
        {
            name, path, arguments = arguments ?? new[] { "{file}" },
            detectedExitCodes = detected ?? new[] { 1 }, cleanExitCodes = clean ?? new[] { 0 }, enabled = true
        };

    public static IEnumerable<object[]> BadScanners() => new[]
    {
        new object[] { Entry(name: ""), "'name' is empty" },
        new object[] { Entry(name: "AMSI"), "built-in provider" },
        new object[] { Entry(name: "bad;name"), "'name' may hold only" },
        new object[] { Entry(path: "clamscan.exe"), "never looked up in PATH" },
        new object[] { Entry(path: @"\\server\share\clamscan.exe"), "network or device path" },
        new object[] { Entry(path: @"C:\Tools\scan.cmd"), "not an .exe" },
        new object[] { Entry(path: @"C:\Tools\..\Windows\System32\cmd.exe"), "write it in full" },
        new object[] { Entry(path: @"C:\Tools\scan.exe:stream.exe"), "alternate data stream" },
        new object[] { Entry(arguments: new[] { "--no-summary" }), "never names {file}" },
        new object[] { Entry(detected: Array.Empty<int>()), "'detectedExitCodes' is empty" },
        new object[] { Entry(clean: Array.Empty<int>()), "'cleanExitCodes' is empty" },
        new object[] { Entry(detected: new[] { 0, 1 }), "in both" },
    };

    [Theory]
    [MemberData(nameof(BadScanners))]
    public void A_Scanner_Entry_With_A_Mistake_Is_Switched_Off_Never_Guessed_At(object scanner, string expected)
    {
        var cfg = Load(_dir, new { integrations = new { scan = new { scanners = new[] { scanner } } } });
        var entry = Assert.Single(cfg.Integrations.Scan.Scanners);
        Assert.False(entry.Enabled);
        Assert.Contains(cfg.Issues, i => i.IsError && i.Message.Contains("integrations.scan.scanners[0]") && i.Message.Contains(expected) &&
                                         i.Message.Contains("switched off"));
    }

    [Fact]
    public void A_Valid_Scanner_Entry_Loads_Clean_And_A_Second_One_With_The_Same_Name_Is_Switched_Off()
    {
        var cfg = Load(_dir, new { integrations = new { scan = new { scanners = new[] { Entry("ClamAV"), Entry("clamav") } } } });
        Assert.True(cfg.Integrations.Scan.Scanners[0].Enabled);
        Assert.False(cfg.Integrations.Scan.Scanners[1].Enabled);
        Assert.Single(cfg.Issues, i => i.Message.Contains("integrations.scan"));
        Assert.Contains(cfg.Issues, i => i.Message.Contains("another scanner already has this name"));
    }

    // -------------------------------------------------------------------- AMSI

    [Fact]
    public void Amsi_With_No_Provider_Registered_Is_Not_Scanned_And_The_Api_Is_Not_Called()
    {
        var api = new FakeAmsi { ProviderNames = new() };
        var scanner = Amsi(api);
        var r = scanner.Scan(HarmlessFile(), default);

        Assert.Equal(ScanOutcome.NotScanned, r.Outcome);
        Assert.Contains("no AMSI provider is registered", r.Reason);
        Assert.Equal(0, api.Calls);
        Assert.False(scanner.Describe().Available);
        Assert.True(scanner.Describe().Enabled);
    }

    [Theory]
    [InlineData("AmsiInitialize")]
    [InlineData("AmsiOpenSession")]
    [InlineData("AmsiScanBuffer")]
    public void Amsi_Whose_Provider_Fails_Is_Not_Scanned_With_The_Call_And_The_Error_Number(string call)
    {
        var api = new FakeAmsi { Hr = unchecked((int)0x80070015), FailedCall = call, Result = 32768 };
        var r = Amsi(api).Scan(HarmlessFile(), default);

        Assert.Equal(ScanOutcome.NotScanned, r.Outcome);
        Assert.Contains(call + " failed with 0x80070015", r.Reason);
        Assert.Contains("Test antivirus", r.Reason);
    }

    [Fact]
    public void Amsi_Missing_From_Windows_Or_Throwing_Is_Not_Scanned()
    {
        var missing = Amsi(new FakeAmsi { Throw = new DllNotFoundException("amsi.dll") }).Scan(HarmlessFile(), default);
        Assert.Equal(ScanOutcome.NotScanned, missing.Outcome);
        Assert.Contains("amsi.dll is not available", missing.Reason);

        var broken = Amsi(new FakeAmsi { Throw = new InvalidOperationException("boom") }).Scan(HarmlessFile(), default);
        Assert.Equal(ScanOutcome.NotScanned, broken.Outcome);
        Assert.Contains("InvalidOperationException", broken.Reason);
    }

    [Theory]
    [InlineData(0u, ScanOutcome.Clean)]
    [InlineData(1u, ScanOutcome.Clean)]
    [InlineData(200u, ScanOutcome.Clean)]
    [InlineData(0x4000u, ScanOutcome.NotScanned)]
    [InlineData(0x4fffu, ScanOutcome.NotScanned)]
    [InlineData(32767u, ScanOutcome.Clean)]
    [InlineData(32768u, ScanOutcome.Detected)]
    [InlineData(40000u, ScanOutcome.Detected)]
    public void Amsi_Results_Map_As_The_Documentation_Says(uint amsiResult, ScanOutcome expected)
    {
        var r = Amsi(new FakeAmsi { Result = amsiResult }).Scan(HarmlessFile(), default);
        Assert.Equal(expected, r.Outcome);
        Assert.Equal(AmsiFileScanner.ProviderName, r.Provider);
        if (expected == ScanOutcome.Detected) Assert.Contains(amsiResult.ToString(), r.ThreatName);
    }

    [Fact]
    public void Amsi_Is_Handed_The_Whole_File_And_Its_Path_And_Leaves_The_File_Alone()
    {
        string path = HarmlessFile(text: "exactly these bytes");
        var before = File.GetLastWriteTimeUtc(path);
        var api = new FakeAmsi();
        var r = Amsi(api).Scan(path, default);

        Assert.Equal(ScanOutcome.Clean, r.Outcome);
        Assert.Equal("exactly these bytes", System.Text.Encoding.UTF8.GetString(api.LastBuffer!));
        Assert.Equal(path, api.LastContentName);
        Assert.Equal("exactly these bytes", File.ReadAllText(path));
        Assert.Equal(before, File.GetLastWriteTimeUtc(path));
    }

    [Fact]
    public void Amsi_Does_Not_Read_A_File_Over_The_Size_Cap_A_Missing_File_Or_An_Empty_One()
    {
        var api = new FakeAmsi();
        var big = Amsi(api, maxBytes: 8).Scan(HarmlessFile(), default);
        Assert.Equal(ScanOutcome.NotScanned, big.Outcome);
        Assert.Contains("larger than integrations.scan.maxFileBytes", big.Reason);

        var missing = Amsi(api).Scan(Path.Combine(_dir, "not-there.exe"), default);
        Assert.Equal(ScanOutcome.NotScanned, missing.Outcome);
        Assert.Contains("does not exist", missing.Reason);

        var empty = Amsi(api).Scan(HarmlessFile("empty.bin", ""), default);
        Assert.Equal(ScanOutcome.NotScanned, empty.Outcome);
        Assert.Contains("empty", empty.Reason);

        var relative = Amsi(api).Scan("sample.bin", default);
        Assert.Equal(ScanOutcome.NotScanned, relative.Outcome);

        var off = Amsi(api, enabled: false).Scan(HarmlessFile(), default);
        Assert.Equal(ScanOutcome.NotScanned, off.Outcome);
        Assert.Contains("switched off", off.Reason);
        Assert.Equal(0, api.Calls);
    }

    [Fact]
    public void Amsi_That_Does_Not_Answer_In_Time_Is_Given_Up_On_And_Not_Stacked_Behind()
    {
        using var block = new ManualResetEventSlim(false);
        var api = new FakeAmsi { Block = block };
        var scanner = Amsi(api, timeoutSeconds: 0.2);
        string path = HarmlessFile();

        var first = scanner.Scan(path, default);
        Assert.Equal(ScanOutcome.NotScanned, first.Outcome);
        Assert.Contains("did not answer within", first.Reason);

        var second = scanner.Scan(path, default);
        Assert.Equal(ScanOutcome.NotScanned, second.Outcome);
        Assert.Contains("earlier AMSI scan has still not come back", second.Reason);
        // Timing out includes time waiting to be scheduled. Wait for the fake to actually enter.
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref api.Calls) > 0, TimeSpan.FromSeconds(10)));
        Assert.Equal(1, Volatile.Read(ref api.Calls));

        block.Set();
        Assert.True(SpinWait.SpinUntil(() => scanner.Scan(path, default).Outcome == ScanOutcome.Clean, TimeSpan.FromSeconds(10)),
            "the scanner never recovered after the stuck call came back");
    }

    [Fact]
    public void The_Real_Amsi_On_A_Harmless_Buffer_Gives_An_Answer_Whatever_This_Machine_Has()
    {
        // The only call into the real amsi.dll in the suite, with content no product has a reason to flag. Every
        // outcome is accepted (no antivirus, a provider that is off, a clean answer): the point is that the call
        // comes back as an answer and never as an exception.
        var scanner = new AmsiFileScanner(new WindowsAmsiApi(), () => true, () => 1 << 20, () => TimeSpan.FromSeconds(15));
        var info = scanner.Describe();
        var r = scanner.Scan(HarmlessFile("harmless.txt", "BruceEDR unit test: a harmless line of text."), default);

        Assert.Equal(AmsiFileScanner.ProviderName, r.Provider);
        Assert.True(Enum.IsDefined(r.Outcome));
        Assert.False(string.IsNullOrWhiteSpace(info.Detail));
        if (r.Outcome is ScanOutcome.NotScanned or ScanOutcome.Error) Assert.False(string.IsNullOrWhiteSpace(r.Reason));
        if (!info.Available) Assert.Equal(ScanOutcome.NotScanned, r.Outcome);
    }

    // ---------------------------------------------------------------- Defender

    [Fact]
    public void MpCmdRun_Is_Taken_From_The_Newest_Platform_Folder_Then_From_Program_Files_Never_From_Path()
    {
        string programData = Path.Combine(_dir, "pd"), programFiles = Path.Combine(_dir, "pf");
        string platform = Path.Combine(programData, "Microsoft", "Windows Defender", "Platform");
        foreach (string v in new[] { "4.18.2205.7-0", "4.18.24090.11-0", "4.18.24090.11-1", "4.18.99999.1-0", "junk" })
            Directory.CreateDirectory(Path.Combine(platform, v));
        Directory.CreateDirectory(Path.Combine(programFiles, "Windows Defender"));
        string inbox = Path.Combine(programFiles, "Windows Defender", "MpCmdRun.exe");

        Assert.Null(DefenderCommandLineScanner.Locate(programData, programFiles));

        // Empty stand-in files named like the tool: nothing here is a program and nothing is started.
        File.WriteAllText(inbox, "");
        Assert.Equal(inbox, DefenderCommandLineScanner.Locate(programData, programFiles));

        // The newest folder has no tool in it (an update in progress): the newest one that has it wins.
        File.WriteAllText(Path.Combine(platform, "4.18.2205.7-0", "MpCmdRun.exe"), "");
        File.WriteAllText(Path.Combine(platform, "4.18.24090.11-0", "MpCmdRun.exe"), "");
        File.WriteAllText(Path.Combine(platform, "4.18.24090.11-1", "MpCmdRun.exe"), "");
        Assert.Equal(Path.Combine(platform, "4.18.24090.11-1", "MpCmdRun.exe"), DefenderCommandLineScanner.Locate(programData, programFiles));

        Assert.Null(DefenderCommandLineScanner.Locate("", ""));
    }

    private const string FakeMpCmdRun = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MpCmdRun.exe";

    private static DefenderCommandLineScanner Defender(FakeLauncher launcher, string? exe = FakeMpCmdRun,
        string? fileProblem = null, string? openProblem = null, bool enabled = true, bool? serviceRunning = true)
        => new(Programs(launcher, fileProblem, openProblem), () => enabled, () => 1 << 20, () => 20, () => exe, () => serviceRunning);

    [Fact]
    public void Defender_Is_Not_Offered_Or_Started_While_Its_Service_Is_Stopped()
    {
        // Beside another antivirus (ESET, for one) the Defender service is stopped and MpCmdRun can only say 0x800106BA.
        var launcher = new FakeLauncher();
        var stopped = Defender(launcher, serviceRunning: false);
        var info = stopped.Describe();
        Assert.False(info.Available);
        Assert.Contains("not running", info.Detail);
        var r = stopped.Scan(HarmlessFile(), default);
        Assert.Equal(ScanOutcome.NotScanned, r.Outcome);
        Assert.Empty(launcher.Plans);   // no MpCmdRun started for nothing

        // When the service state cannot be read, the scanner is still tried, as before.
        Assert.True(Defender(launcher, serviceRunning: null).Describe().Available);
    }

    [Fact]
    public void Defender_Runs_A_Custom_Scan_Of_The_One_File_With_Remediation_Disabled()
    {
        var launcher = new FakeLauncher { Result = new ScoutLaunchResult { Started = true, ExitCode = 0, Output = "Scan starting...\nScan finished.\nScanning x found no threats." } };
        string file = HarmlessFile("my sample.bin");
        var r = Defender(launcher).Scan(file, default);

        Assert.Equal(ScanOutcome.Clean, r.Outcome);
        var plan = Assert.Single(launcher.Plans);
        Assert.Equal(FakeMpCmdRun, plan.ApplicationName);
        Assert.Equal($"\"{FakeMpCmdRun}\" -Scan -ScanType 3 -File \"{file}\" -DisableRemediation", plan.CommandLine);
        Assert.Equal(20, plan.TimeoutSeconds);
        Assert.DoesNotContain(plan.Environment, p => p.Key.StartsWith("BRUCE", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(plan.Environment, p => p.Key == "SystemRoot");
    }

    [Fact]
    public void Defender_Exit_Codes_And_Output_Are_Read_As_Documented()
    {
        const string detected =
            "Scan starting...\nScan finished.\nScanning C:\\x\\sample.bin found 1 threats.\n\n" +
            "<===========================LIST OF DETECTED THREATS==========================>\n" +
            "----------------------------- Threat information ------------------------------\n" +
            "Threat                  : Trojan:Win32/Example.A\nResources               : 1 total\n    file                : C:\\x\\sample.bin\n";
        static ScanResult Read(int? exit, string output, bool started = true, bool timedOut = false)
            => DefenderCommandLineScanner.Interpret(new ScoutLaunchResult { Started = started, ExitCode = exit, Output = output, TimedOut = timedOut, Error = "nope" }, 20);

        Assert.Equal(ScanOutcome.Clean, Read(0, "Scanning x found no threats.").Outcome);

        var hit = Read(2, detected);
        Assert.Equal(ScanOutcome.Detected, hit.Outcome);
        Assert.Equal("Trojan:Win32/Example.A", hit.ThreatName);

        var unnamed = Read(2, "Scanning x found 2 threats.");
        Assert.Equal(ScanOutcome.Detected, unnamed.Outcome);

        // Exit code 2 is also what a scan error returns: without a threat in the output it is never a detection and never clean.
        var error = Read(2, "CmdTool: Failed with hr = 0x80508023. Check the log for more information");
        Assert.Equal(ScanOutcome.Error, error.Outcome);
        Assert.Contains("exit code 2", error.Reason);

        var off = Read(2, "CmdTool: Failed with hr = 0x800106ba. Check the log");
        Assert.Equal(ScanOutcome.NotScanned, off.Outcome);
        Assert.Contains("service is not running", off.Reason);

        Assert.Equal(ScanOutcome.Error, Read(5, "").Outcome);
        Assert.Equal(ScanOutcome.NotScanned, Read(null, "", timedOut: true).Outcome);
        Assert.Equal(ScanOutcome.Error, Read(null, "", started: false).Outcome);
    }

    [Fact]
    public void Defender_Is_Not_Started_When_It_Is_Missing_Refused_Or_Switched_Off()
    {
        var launcher = new FakeLauncher();
        string file = HarmlessFile();

        var missing = Defender(launcher, exe: null).Scan(file, default);
        Assert.Equal(ScanOutcome.NotScanned, missing.Outcome);
        Assert.Contains("not installed", missing.Reason);

        var writable = Defender(launcher, fileProblem: "a standard account can change it: BUILTIN\\Users").Scan(file, default);
        Assert.Equal(ScanOutcome.NotScanned, writable.Outcome);
        Assert.Contains("was not started", writable.Reason);
        Assert.Contains("a standard account can change it", writable.Reason);

        var swapped = Defender(launcher, openProblem: "it resolves to C:\\elsewhere").Scan(file, default);
        Assert.Equal(ScanOutcome.NotScanned, swapped.Outcome);

        var off = Defender(launcher, enabled: false).Scan(file, default);
        Assert.Equal(ScanOutcome.NotScanned, off.Outcome);

        var noFile = Defender(launcher).Scan(Path.Combine(_dir, "gone.exe"), default);
        Assert.Equal(ScanOutcome.NotScanned, noFile.Outcome);

        Assert.Empty(launcher.Plans);
        Assert.False(Defender(launcher, exe: null).Describe().Available);
        Assert.False(Defender(launcher, fileProblem: "x").Describe().Available);
        Assert.True(Defender(launcher).Describe().Available);
    }

    [Fact]
    public void Looking_For_The_Real_MpCmdRun_On_This_Machine_Never_Throws_And_Starts_Nothing()
    {
        // No antivirus is required: with Defender absent this is simply "not available".
        var launcher = new FakeLauncher();
        var scanner = new DefenderCommandLineScanner(new ScanPrograms(launcher, ScoutCommandPath.MachineProblem, new FakeCommandFiles()),
            () => true, () => 1 << 20, () => 20);
        var info = scanner.Describe();
        Assert.Equal(DefenderCommandLineScanner.ProviderName, info.Name);
        Assert.False(string.IsNullOrWhiteSpace(info.Detail));
        Assert.Empty(launcher.Plans);
    }

    // ---------------------------------------------------------------- external

    private static ExternalScannerConfig Clam(bool enabled = true) => new()
    {
        Name = "ClamAV", Path = @"C:\Program Files\ClamAV\clamscan.exe", Arguments = new[] { "--no-summary", "--log={file}.log", "{file}" },
        DetectedExitCodes = new[] { 1 }, CleanExitCodes = new[] { 0 }, TimeoutSeconds = 90, Enabled = enabled
    };

    [Fact]
    public void An_External_Scanner_Gets_The_File_As_Whole_Arguments_Never_Through_A_Shell()
    {
        var launcher = new FakeLauncher();
        string file = HarmlessFile("odd name & more.bin");
        var scanner = new ExternalCommandScanner(Clam(), Programs(launcher), 1 << 20, 20);
        var r = scanner.Scan(file, default);

        Assert.Equal(ScanOutcome.Clean, r.Outcome);
        var plan = Assert.Single(launcher.Plans);
        Assert.Equal(@"C:\Program Files\ClamAV\clamscan.exe", plan.ApplicationName);
        Assert.Equal($"\"C:\\Program Files\\ClamAV\\clamscan.exe\" --no-summary \"--log={file}.log\" \"{file}\"", plan.CommandLine);
        Assert.DoesNotContain("cmd.exe", plan.CommandLine, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(90, plan.TimeoutSeconds);
        Assert.Equal(@"C:\Program Files\ClamAV", plan.WorkingDirectory);
    }

    [Fact]
    public void An_External_Scanner_Answer_Comes_From_Its_Exit_Code_Lists()
    {
        var cfg = Clam();
        ScanResult Read(int? exit, string output = "", bool timedOut = false, bool started = true)
            => ExternalCommandScanner.Interpret("ClamAV", cfg, new ScoutLaunchResult { Started = started, ExitCode = exit, Output = output, TimedOut = timedOut }, 90);

        Assert.Equal(ScanOutcome.Clean, Read(0).Outcome);

        var named = Read(1, "C:\\x\\sample.bin: Win.Test.Example-1 FOUND\n");
        Assert.Equal(ScanOutcome.Detected, named.Outcome);
        Assert.Equal("Win.Test.Example-1", named.ThreatName);

        var unnamed = Read(1, "something else");
        Assert.Equal(ScanOutcome.Detected, unnamed.Outcome);
        Assert.Contains("exit code 1", unnamed.ThreatName);

        var unknown = Read(2, "ERROR: could not open database");
        Assert.Equal(ScanOutcome.Error, unknown.Outcome);
        Assert.Contains("exit code 2 is in neither", unknown.Reason);

        Assert.Equal(ScanOutcome.NotScanned, Read(null, timedOut: true).Outcome);
        Assert.Equal(ScanOutcome.Error, Read(null, started: false).Outcome);
        Assert.Equal(ScanOutcome.Error, Read(null).Outcome);
    }

    [Fact]
    public void An_External_Scanner_A_Standard_User_Could_Replace_Is_Refused_And_Nothing_Starts()
    {
        var launcher = new FakeLauncher();
        string file = HarmlessFile();

        var writable = new ExternalCommandScanner(Clam(), Programs(launcher, fileProblem: "a standard account can change it: C:\\Tools can be changed by BUILTIN\\Users"), 1 << 20, 20);
        var r = writable.Scan(file, default);
        Assert.Equal(ScanOutcome.NotScanned, r.Outcome);
        Assert.Contains("was not started", r.Reason);
        Assert.False(writable.Describe().Available);
        Assert.Contains("refused", writable.Describe().Detail);

        var off = new ExternalCommandScanner(Clam(enabled: false), Programs(launcher), 1 << 20, 20);
        Assert.Equal(ScanOutcome.NotScanned, off.Scan(file, default).Outcome);

        // A config made in code that never went through the loader gets the same refusal as a file would.
        var script = Clam();
        script.Path = @"C:\Tools\scan.cmd";
        var shaped = new ExternalCommandScanner(script, Programs(launcher), 1 << 20, 20).Scan(file, default);
        Assert.Equal(ScanOutcome.NotScanned, shaped.Outcome);
        Assert.Contains("not an .exe", shaped.Reason);

        Assert.Empty(launcher.Plans);
    }

    [Fact]
    public void The_Real_File_Check_Refuses_A_Scanner_In_A_Folder_This_User_Can_Write()
    {
        // The temp folder belongs to the account running the tests, so a program in it is one that account could replace.
        string exe = Path.Combine(_dir, "scanner.exe");
        File.WriteAllText(exe, "not a program");
        var launcher = new FakeLauncher();
        var cfg = Clam();
        cfg.Path = exe;
        var scanner = new ExternalCommandScanner(cfg, new ScanPrograms(launcher, ScoutCommandPath.MachineProblem, new FakeCommandFiles()), 1 << 20, 20);

        var r = scanner.Scan(HarmlessFile(), default);
        Assert.Equal(ScanOutcome.NotScanned, r.Outcome);
        Assert.Empty(launcher.Plans);
        Assert.False(scanner.Describe().Available);
    }

    // ----------------------------------------------------------------- service

    private static FileScanService Service(ScanConfig cfg, FakeAmsi amsi, FakeLauncher launcher, string? defenderExe = null, string? externalRefusal = null)
        => new(() => cfg, Programs(launcher), amsi, () => externalRefusal, () => defenderExe, () => true);

    [Fact]
    public void The_Service_Asks_Amsi_Then_Defender_Then_The_Configured_Scanners_And_Leaves_Out_What_Is_Off()
    {
        var cfg = new ScanConfig { Scanners = new[] { Clam(), new ExternalScannerConfig { Name = "Draft", Enabled = false } } };
        var launcher = new FakeLauncher();
        var service = Service(cfg, new FakeAmsi(), launcher, defenderExe: @"C:\Program Files\Windows Defender\MpCmdRun.exe");

        Assert.Equal(new[] { "AMSI", "Microsoft Defender", "ClamAV", "Draft" }, service.Describe().Select(d => d.Name));
        Assert.Equal(new[] { ScannerKinds.Amsi, ScannerKinds.Defender, ScannerKinds.External, ScannerKinds.External }, service.Describe().Select(d => d.Kind));

        string file = HarmlessFile();
        var report = service.Scan(file);
        Assert.Equal(new[] { "AMSI", "Microsoft Defender", "ClamAV" }, report.Results.Select(r => r.Provider));
        Assert.Equal(ScanOutcome.Clean, report.Overall);
        Assert.Equal(64, report.Sha256.Length);
        Assert.Equal(new FileInfo(file).Length, report.FileBytes);
        Assert.Equal(2, launcher.Plans.Count);

        cfg.UseAmsi = false;
        cfg.UseDefender = false;
        cfg.Scanners = Array.Empty<ExternalScannerConfig>();
        var nothing = service.Scan(file);
        Assert.Empty(nothing.Results);
        Assert.Equal(ScanOutcome.NotScanned, nothing.Overall);
    }

    [Fact]
    public void One_Detection_Is_Enough_And_An_Error_Is_Never_Read_As_Clean()
    {
        var cfg = new ScanConfig { Scanners = new[] { Clam() } };
        var launcher = new FakeLauncher { Result = new ScoutLaunchResult { Started = true, ExitCode = 1, Output = "x: Win.Test.Example-1 FOUND" } };
        var report = Service(cfg, new FakeAmsi(), launcher).Scan(HarmlessFile());
        Assert.Equal(ScanOutcome.Detected, report.Overall);
        Assert.Equal("ClamAV", Assert.Single(report.Detections).Provider);
        Assert.Contains("AMSI: clean", report.Summary());
        Assert.Contains("Microsoft Defender: not scanned", report.Summary());
        Assert.Contains("ClamAV: DETECTED as Win.Test.Example-1", report.Summary());

        launcher.Result = new ScoutLaunchResult { Started = true, ExitCode = 2, Output = "ERROR" };
        Assert.Equal(ScanOutcome.Error, Service(cfg, new FakeAmsi(), launcher).Scan(HarmlessFile()).Overall);
    }

    [Fact]
    public void A_File_That_Cannot_Be_Scanned_Is_Not_Scanned_By_Anyone_And_No_Program_Starts()
    {
        var cfg = new ScanConfig { Scanners = new[] { Clam() }, MaxFileBytes = 4096 };
        var launcher = new FakeLauncher();
        var amsi = new FakeAmsi();
        var service = Service(cfg, amsi, launcher, defenderExe: @"C:\Program Files\Windows Defender\MpCmdRun.exe");

        foreach (string path in new[] { Path.Combine(_dir, "gone.exe"), _dir, "relative.exe", @"\\server\share\x.exe", HarmlessFile("big.bin", new string('a', 5000)) })
        {
            var report = service.Scan(path);
            Assert.Equal(3, report.Results.Count);
            Assert.All(report.Results, r => Assert.Equal(ScanOutcome.NotScanned, r.Outcome));
            Assert.Equal("", report.Sha256);
        }
        Assert.Empty(launcher.Plans);
        Assert.Equal(0, amsi.Calls);
    }

    [Fact]
    public void Configured_Scanners_From_A_Config_That_Is_Not_Protected_Are_Not_Started()
    {
        var cfg = new ScanConfig { Scanners = new[] { Clam() } };
        var launcher = new FakeLauncher();
        var service = Service(cfg, new FakeAmsi(), launcher, externalRefusal: "the config that names this scanner is not protected");

        var report = service.Scan(HarmlessFile());
        var clam = report.Results.Single(r => r.Provider == "ClamAV");
        Assert.Equal(ScanOutcome.NotScanned, clam.Outcome);
        Assert.Contains("not protected", clam.Reason);
        Assert.Empty(launcher.Plans);
        Assert.False(service.Describe().Single(d => d.Name == "ClamAV").Available);
        // The built-in scanner does not depend on the config's program paths and still answers.
        Assert.Equal(ScanOutcome.Clean, report.Results.Single(r => r.Provider == "AMSI").Outcome);
    }
}
