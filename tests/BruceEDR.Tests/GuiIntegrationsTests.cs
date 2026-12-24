using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Security;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Integrations page. Its behaviour is ViewModels/Status/IntegrationsViewModel.cs (plain C#, compiled into this project,
/// see the csproj), run here against a fake source: no test asks WMI, starts a scanner, scans a file or sends an event.
/// The last tests pin the page's XAML and its wiring into the window against the view model.
/// </summary>
public class GuiIntegrationsTests
{
    private sealed class FakeSource : IIntegrationsSource
    {
        public IntegrationsFacts Facts = new();
        public FileScanReport Report = new();
        public OutputTestRun Run = new("bruce-output-test-00000000", Array.Empty<OutputTestResult>());
        public string? SaveProblem;
        public Exception? Throw;

        public int Reads, Scans, Sends;
        public string? ScannedPath;
        public List<ScanSwitches> Saved { get; } = new();

        /// <summary>When set, the next call waits here: the test then proves the caller was not made to wait with it.</summary>
        public ManualResetEventSlim? Gate;
        public readonly ManualResetEventSlim Entered = new(false);

        private void Enter()
        {
            Entered.Set();
            Gate?.Wait(TimeSpan.FromSeconds(20));
            if (Throw is not null) throw Throw;
        }

        public IntegrationsFacts Read() { Interlocked.Increment(ref Reads); Enter(); return Facts; }
        public FileScanReport Scan(string filePath, CancellationToken cancel) { Scans++; ScannedPath = filePath; Enter(); return Report; }
        public OutputTestRun SendTestEvent() { Sends++; Enter(); return Run; }
        public string? SaveScanSwitches(ScanSwitches switches) { Saved.Add(switches); return SaveProblem; }
    }

    private static readonly DateTime Noon = new(2026, 12, 12, 12, 0, 0, DateTimeKind.Utc);

    private static SecurityProductInfo Defender(string state = SecurityProductStates.On, bool? enabled = true) => new()
    {
        Name = "Microsoft Defender Antivirus", State = state, Enabled = enabled, UpToDate = true, RealTimeProtection = enabled,
        IsMicrosoftDefender = true, Source = "Windows Security Center", Detail = "normal mode",
    };

    private static ScannerInfo Scanner(string name, string kind, bool enabled, bool available, string detail = "")
        => new() { Name = name, Kind = kind, Enabled = enabled, Available = available, Detail = detail };

    private static IntegrationsFacts Typical(bool engine = false) => new()
    {
        EngineRunning = engine,
        Products = new SecurityProductReport(new[] { Defender() }, "", Noon),
        DefenderEventsLive = engine ? "reading" : "",
        VendorCount = 24,
        Scanners = new[]
        {
            Scanner("AMSI", ScannerKinds.Amsi, true, true, "Asks the registered provider."),
            Scanner("Microsoft Defender", ScannerKinds.Defender, true, true, "Uses MpCmdRun.exe."),
        },
        EventLogPath = @"C:\BruceEDR\incidents.jsonl",
        AuditLogPath = @"C:\BruceEDR\audit.log",
    };

    private static async Task<(IntegrationsViewModel Vm, FakeSource Source)> Loaded(IntegrationsFacts? facts = null)
    {
        var source = new FakeSource { Facts = facts ?? Typical() };
        var vm = new IntegrationsViewModel(source, () => Noon);
        await vm.RefreshAsync();
        return (vm, source);
    }

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    // -------------------------------------------------------------- nothing runs on the caller's thread, nothing acts unasked
    [Fact]
    public async Task Reading_Runs_Off_The_Calling_Thread_And_The_Page_Says_It_Is_Looking()
    {
        var source = new FakeSource { Facts = Typical(), Gate = new ManualResetEventSlim(false) };
        var vm = new IntegrationsViewModel(source, () => Noon);
        Assert.False(vm.HasRead);

        Task look = vm.RefreshAsync();               // would never come back if the probe ran on this thread: the gate is shut
        Assert.True(source.Entered.Wait(TimeSpan.FromSeconds(10)));
        Assert.False(look.IsCompleted);
        Assert.True(vm.IsReading);
        Assert.Equal("Looking at this PC...", vm.ReadLine);
        Assert.False(vm.RefreshCommand.CanExecute(null));
        await vm.RefreshAsync();                     // a second look while one is running does nothing
        Assert.Equal(1, source.Reads);

        source.Gate.Set();
        await look;
        Assert.True(vm.HasRead);
        Assert.False(vm.IsReading);
        Assert.StartsWith("Read at ", vm.ReadLine);
        Assert.Contains("No engine runs in this app", vm.ReadLine);
        Assert.True(vm.RefreshCommand.CanExecute(null));
    }

    [Fact]
    public async Task Opening_The_Page_Scans_Nothing_And_Sends_Nothing()
    {
        var (vm, source) = await Loaded();
        await vm.RefreshAsync();
        await vm.RefreshIfStaleAsync(TimeSpan.Zero);

        Assert.Equal(3, source.Reads);
        Assert.Equal(0, source.Scans);
        Assert.Equal(0, source.Sends);
        Assert.Empty(source.Saved);
        Assert.Empty(vm.ScanAnswers);
        Assert.Empty(vm.TestResults);
        Assert.Equal("", vm.ScanSummary);
        Assert.Equal("", vm.TestSummary);
    }

    [Fact]
    public async Task The_Timer_Only_Looks_Again_When_The_Last_Look_Is_Stale()
    {
        DateTime now = Noon;
        var source = new FakeSource { Facts = Typical() };
        var vm = new IntegrationsViewModel(source, () => now);

        await vm.RefreshIfStaleAsync(TimeSpan.FromSeconds(30));      // never read: stale
        Assert.Equal(1, source.Reads);
        now = Noon.AddSeconds(10);
        await vm.RefreshIfStaleAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(1, source.Reads);
        now = Noon.AddSeconds(31);
        await vm.RefreshIfStaleAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(2, source.Reads);
    }

    [Fact]
    public async Task A_Probe_That_Throws_Is_Said_On_The_Page_And_The_Page_Can_Look_Again()
    {
        var source = new FakeSource { Throw = new InvalidOperationException("WMI did not answer") };
        var vm = new IntegrationsViewModel(source, () => Noon);
        await vm.RefreshAsync();

        Assert.Equal("This PC could not be read: WMI did not answer", vm.ReadLine);
        Assert.False(vm.IsReading);
        Assert.False(vm.HasRead);
        Assert.False(vm.CanSendTestEvent);           // nothing is known about the config yet

        source.Throw = null;
        source.Facts = Typical();
        await vm.RefreshAsync();
        Assert.True(vm.HasRead);
    }

    // -------------------------------------------------------------- security products
    [Fact]
    public async Task A_Protecting_Product_Is_Listed_With_Its_State_Real_Time_Protection_And_Definitions()
    {
        var (vm, _) = await Loaded();

        var row = Assert.Single(vm.Products);
        Assert.Equal("Microsoft Defender Antivirus", row.Name);
        Assert.Equal(("On", "safe"), (row.State, row.Level));
        Assert.Equal("On", row.RealTime);
        Assert.Equal("Yes", row.UpToDate);
        Assert.Equal("Windows Security Center", row.Source);
        Assert.Equal("normal mode", row.Detail);
        Assert.Equal("Microsoft Defender Antivirus is protecting this PC. BruceEDR runs beside it.", vm.ProductsHeadline);
        Assert.Equal("safe", vm.ProductsLevel);
        Assert.Equal("", vm.ProductsNote);
    }

    [Fact]
    public async Task What_Windows_Did_Not_Say_Reads_Not_Reported_And_Never_Off()
    {
        var unknown = new SecurityProductInfo { Name = "Third Party AV", State = SecurityProductStates.Unknown };
        var stale = new SecurityProductInfo { Name = "Old AV", State = SecurityProductStates.Expired, Enabled = false, UpToDate = false, RealTimeProtection = false };
        var passive = Defender(SecurityProductStates.Passive, enabled: false);
        var (vm, _) = await Loaded(Typical() with { Products = new SecurityProductReport(new[] { unknown, stale, passive }, "", Noon) });

        Assert.Equal(("Not reported", "Not reported", "Not reported", "info"), (vm.Products[0].State, vm.Products[0].RealTime, vm.Products[0].UpToDate, vm.Products[0].Level));
        Assert.Equal(("Expired: its licence ran out", "OFF", "NO, out of date", "watch"), (vm.Products[1].State, vm.Products[1].RealTime, vm.Products[1].UpToDate, vm.Products[1].Level));
        Assert.StartsWith("Passive", vm.Products[2].State);
        Assert.StartsWith("None of these says it is protecting this PC.", vm.ProductsHeadline);
        Assert.Contains("it is not an antivirus", vm.ProductsHeadline);
        Assert.Equal("watch", vm.ProductsLevel);
    }

    [Fact]
    public async Task No_Product_Found_Is_A_Warning_With_The_Probes_Reason_And_Detection_Switched_Off_Is_Said_As_That()
    {
        var none = Typical() with { Products = new SecurityProductReport(Array.Empty<SecurityProductInfo>(), "windows Security Center is not on this edition of Windows", Noon) };
        var (vm, _) = await Loaded(none);
        Assert.Empty(vm.Products);
        Assert.StartsWith("No antivirus or anti-malware product was found on this PC.", vm.ProductsHeadline);
        Assert.Equal("watch", vm.ProductsLevel);
        Assert.Equal("Windows Security Center is not on this edition of Windows.", vm.ProductsNote);

        var off = Typical() with { Products = null };
        (vm, _) = await Loaded(off);
        Assert.Empty(vm.Products);
        Assert.Equal("Not looked for: integrations.securityProducts.detect is false in the config.", vm.ProductsHeadline);
        Assert.Equal("info", vm.ProductsLevel);
    }

    [Fact]
    public async Task Two_Protecting_Products_Are_Both_Named()
    {
        var other = new SecurityProductInfo { Name = "Other AV", State = SecurityProductStates.On, Enabled = true };
        var (vm, _) = await Loaded(Typical() with { Products = new SecurityProductReport(new[] { Defender(), other }, "", Noon) });
        Assert.Equal("Microsoft Defender Antivirus and Other AV are protecting this PC. BruceEDR runs beside them.", vm.ProductsHeadline);
    }

    [Fact]
    public async Task The_Defender_Event_Log_Line_Follows_The_Config_And_The_Running_Engine()
    {
        var (vm, _) = await Loaded(Typical(engine: true));
        Assert.StartsWith("Reading. A Defender detection that names a running process adds 40 points", vm.DefenderEvents);
        Assert.Equal("safe", vm.DefenderEventsLevel);

        (vm, _) = await Loaded(Typical(engine: true) with { DefenderEventsLive = "not available: the log does not exist" });
        Assert.StartsWith("Not available: the log does not exist. That is expected when Microsoft Defender is removed", vm.DefenderEvents);
        Assert.Equal("info", vm.DefenderEventsLevel);                // a quiet "not available", not an error

        (vm, _) = await Loaded(Typical(engine: true) with { DefenderEventsLive = "off" });
        Assert.StartsWith("Not being read by this engine.", vm.DefenderEvents);

        (vm, _) = await Loaded(Typical(engine: false));
        Assert.StartsWith("Switched on. The log is read while BruceEDR monitors, and no engine runs in this app right now.", vm.DefenderEvents);

        var disabled = new IntegrationsConfig();
        disabled.DefenderEvents.Enabled = false;
        (vm, _) = await Loaded(Typical(engine: true) with { Integrations = disabled });
        Assert.Equal("Not read: integrations.defenderEvents.enabled is false in the config.", vm.DefenderEvents);
    }

    [Fact]
    public async Task The_Vendor_List_Line_Gives_The_Count_And_Every_Load_Problem()
    {
        var (vm, _) = await Loaded();
        Assert.Equal("24 publishers on the vendor list (integrations/security-vendors.json). Containment leaves their signed, installed programs alone.", vm.Vendors);
        Assert.Equal("safe", vm.VendorsLevel);
        Assert.False(vm.HasVendorProblems);

        (vm, _) = await Loaded(Typical() with { VendorCount = 0, VendorProblems = new[] { "security-vendors.json not loaded: BUILTIN\\Users can modify it" } });
        Assert.StartsWith("0 publishers on the vendor list", vm.Vendors);
        Assert.Contains("could be contained in enforce mode", vm.Vendors);
        Assert.Equal("watch", vm.VendorsLevel);
        Assert.True(vm.HasVendorProblems);
        Assert.Equal("Security-vendors.json not loaded: BUILTIN\\Users can modify it.", Assert.Single(vm.VendorProblems));

        var unused = new IntegrationsConfig();
        unused.SecurityProducts.ProtectFromContainment = false;
        (vm, _) = await Loaded(Typical() with { Integrations = unused });
        Assert.StartsWith("Not used: integrations.securityProducts.protectFromContainment is false", vm.Vendors);
        Assert.Contains("are still never contained", vm.Vendors);

        var noPath = new IntegrationsConfig();
        noPath.SecurityProducts.VendorsPath = "";
        (vm, _) = await Loaded(Typical() with { Integrations = noPath });
        Assert.StartsWith("No vendor list is configured", vm.Vendors);
        Assert.Equal("watch", vm.VendorsLevel);
    }

    [Fact]
    public void The_Page_Says_In_Plain_Words_What_BruceEDR_Never_Does_To_Another_Product()
    {
        var vm = new IntegrationsViewModel(new FakeSource());
        Assert.Equal(IntegrationsViewModel.NeverText, vm.Never);             // there before anything is read
        foreach (var promise in new[] { "never adds an antivirus exclusion", "never turns another product's protection off", "only reads", "still scored and recorded" })
            Assert.Contains(promise, vm.Never);
        Assert.Equal("docs/AV_COEXISTENCE.md", IntegrationsViewModel.CoexistenceDoc);
        Assert.True(File.Exists(TeachingFixtures.RepoFile("docs", "AV_COEXISTENCE.md")));
        Assert.True(File.Exists(TeachingFixtures.RepoFile("docs", "AV_SCANNING.md")));
        Assert.True(File.Exists(TeachingFixtures.RepoFile("docs", "SIEM.md")));
    }

    // -------------------------------------------------------------- scanners and the second opinion switches
    [Fact]
    public async Task Each_Scanner_Is_Off_Ready_Or_Not_Available_With_The_Reason()
    {
        var facts = Typical() with
        {
            Scanners = new[]
            {
                Scanner("AMSI", ScannerKinds.Amsi, true, true, "Asks Microsoft Defender."),
                Scanner("Microsoft Defender", ScannerKinds.Defender, true, false, "MpCmdRun.exe was not found."),
                Scanner("ClamAV", ScannerKinds.External, false, false, "Switched off in the config."),
            },
        };
        var (vm, _) = await Loaded(facts);

        Assert.Equal(new[] { "Ready", "Not available", "Off" }, vm.Scanners.Select(s => s.State));
        Assert.Equal(new[] { "safe", "watch", "info" }, vm.Scanners.Select(s => s.Level));
        Assert.Equal("MpCmdRun.exe was not found.", vm.Scanners[1].Detail);
        Assert.Contains("AMSI", vm.Scanners[0].Kind);
        Assert.Contains("integrations.scan.scanners", vm.Scanners[2].Kind);
        Assert.True(vm.CanScanFile);
        Assert.StartsWith("Asks each scanner that is switched on about one file you pick.", vm.ScanFileHint);
    }

    [Fact]
    public async Task With_Every_Scanner_Off_A_Scan_Cannot_Be_Started_And_The_Page_Says_Why()
    {
        var facts = Typical() with { Scanners = new[] { Scanner("AMSI", ScannerKinds.Amsi, false, false), Scanner("Microsoft Defender", ScannerKinds.Defender, false, false) } };
        var (vm, source) = await Loaded(facts);

        Assert.False(vm.CanScanFile);
        Assert.StartsWith("Every scanner is switched off", vm.ScanFileHint);
        await vm.ScanFileAsync(@"C:\Windows\notepad.exe");
        Assert.Equal(0, source.Scans);
    }

    [Fact]
    public async Task The_Switches_Show_The_Config_And_Saving_Hands_Over_Exactly_What_Is_On_Screen()
    {
        var (vm, source) = await Loaded();
        Assert.Equal((true, true, true, 50), (vm.OnVerdict, vm.UseAmsi, vm.UseDefender, vm.DetectedScore));   // the shipped defaults
        Assert.False(vm.CanSaveScan);                                   // nothing changed yet
        Assert.False(vm.SaveScanCommand.CanExecute(null));

        vm.OnVerdict = false;
        vm.UseDefender = false;
        vm.DetectedScore = 35;
        Assert.True(vm.CanSaveScan);
        Assert.Equal("Not saved yet.", vm.ScanSaveMessage);

        await vm.SaveScanAsync();
        Assert.Equal(new ScanSwitches(false, true, false, 35), Assert.Single(source.Saved));
        Assert.StartsWith("Saved.", vm.ScanSaveMessage);
        Assert.False(vm.ScanSaveFailed);
        Assert.False(vm.CanSaveScan);
        Assert.Equal(2, source.Reads);                                  // it looked again after the save
    }

    [Fact]
    public async Task The_Switches_Follow_The_File_While_An_Engine_Still_Has_The_Old_Copy()
    {
        var facts = Typical(engine: true) with { ScanInFile = new BruceEDR.Configuration.ScanConfig { UseDefender = false } };
        var (vm, _) = await Loaded(facts);
        Assert.True(facts.Integrations.Scan.UseDefender);
        Assert.False(vm.UseDefender);
    }

    [Fact]
    public async Task A_Look_That_Comes_Back_While_A_Switch_Is_Being_Changed_Does_Not_Undo_The_Change()
    {
        var (vm, source) = await Loaded();
        vm.UseAmsi = false;                                             // not saved yet
        await vm.RefreshAsync();                                        // the timer's look: the file still says true
        Assert.False(vm.UseAmsi);
        Assert.True(vm.CanSaveScan);
        Assert.Empty(source.Saved);
    }

    [Fact]
    public async Task A_Save_That_Fails_Or_A_Score_Out_Of_Range_Is_Said_And_Nothing_Is_Lost()
    {
        var (vm, source) = await Loaded();
        vm.DetectedScore = 101;
        await vm.SaveScanAsync();
        Assert.Empty(source.Saved);
        Assert.True(vm.ScanSaveFailed);
        Assert.Equal("Not saved. Points for a detection must be between 0 and 100.", vm.ScanSaveMessage);

        vm.DetectedScore = 60;
        source.SaveProblem = "access to the path is denied";
        await vm.SaveScanAsync();
        Assert.Single(source.Saved);
        Assert.True(vm.ScanSaveFailed);
        Assert.Equal("Not saved: access to the path is denied", vm.ScanSaveMessage);
        Assert.Equal(60, vm.DetectedScore);
        Assert.True(vm.CanSaveScan);                                    // still there to try again
    }

    [Fact]
    public async Task A_Config_That_Cannot_Be_Read_Is_Said_And_Neither_Saved_Over_Nor_Tested()
    {
        var (vm, source) = await Loaded(Typical() with { ConfigProblem = "bruce.config.json could not be read, so this page shows the defaults: line 4 is not JSON" });
        Assert.Contains("line 4 is not JSON", vm.ConfigProblem);
        vm.UseAmsi = false;
        Assert.False(vm.CanSaveScan);
        await vm.SaveScanAsync();
        Assert.Empty(source.Saved);
        Assert.False(vm.CanSendTestEvent);
        await vm.SendTestEventAsync();
        Assert.Equal(0, source.Sends);
    }

    // -------------------------------------------------------------- scan a file
    [Fact]
    public async Task Scan_A_File_Runs_Off_The_Calling_Thread_And_Shows_Each_Scanners_Answer()
    {
        var (vm, source) = await Loaded();
        source.Report = new FileScanReport
        {
            FilePath = @"C:\Samples\tool.exe", Sha256 = new string('a', 64), FileBytes = 12345,
            Results = new[]
            {
                ScanResult.Detected("AMSI", "Test.Threat/Fake", "reported by the registered provider"),
                ScanResult.Clean("Microsoft Defender"),
                ScanResult.NotScanned("ClamAV", "the program was not found"),
            },
        };
        source.Entered.Reset();
        source.Gate = new ManualResetEventSlim(false);

        Task scan = vm.ScanFileAsync(@"C:\Samples\tool.exe");
        Assert.True(source.Entered.Wait(TimeSpan.FromSeconds(10)));
        Assert.False(scan.IsCompleted);                                 // the window is not waiting with the scanner
        Assert.True(vm.IsScanning);
        Assert.False(vm.CanScanFile);                                   // no second scan on top of this one
        Assert.StartsWith("Scanning.", vm.ScanSummary);
        source.Gate.Set();
        await scan;

        Assert.Equal(1, source.Scans);
        Assert.Equal(@"C:\Samples\tool.exe", source.ScannedPath);
        Assert.False(vm.IsScanning);
        Assert.Equal(new[] { "AMSI", "Microsoft Defender", "ClamAV" }, vm.ScanAnswers.Select(a => a.Provider));
        Assert.Equal(new[] { "DETECTED", "Clean", "Not scanned" }, vm.ScanAnswers.Select(a => a.Answer));
        Assert.Equal(new[] { "threat", "safe", "info" }, vm.ScanAnswers.Select(a => a.Level));
        Assert.Equal("Detected as Test.Threat/Fake. reported by the registered provider", vm.ScanAnswers[0].Detail);
        Assert.Equal("the program was not found", vm.ScanAnswers[2].Detail);
        Assert.Equal("DETECTED by AMSI. BruceEDR changed nothing: the file is where it was.", vm.ScanSummary);
        Assert.Equal("threat", vm.ScanSummaryLevel);
        Assert.Contains(@"C:\Samples\tool.exe", vm.ScanFile);
        Assert.Contains("SHA-256 " + new string('a', 64), vm.ScanFile);
        Assert.Contains("12,345 bytes", vm.ScanFile);
    }

    [Fact]
    public async Task A_Clean_Scan_Is_Not_Called_Proof_And_An_Error_Is_Not_Called_Clean()
    {
        var (vm, source) = await Loaded();
        source.Report = new FileScanReport { Results = new[] { ScanResult.Clean("AMSI") } };
        await vm.ScanFileAsync(@"C:\a.exe");
        Assert.StartsWith("Nothing detected. A clean scan is not proof that a file is harmless", vm.ScanSummary);
        Assert.Equal("safe", vm.ScanSummaryLevel);

        source.Report = new FileScanReport { Results = new[] { ScanResult.Clean("AMSI"), ScanResult.Error("Microsoft Defender", "timed out") } };
        await vm.ScanFileAsync(@"C:\a.exe");
        Assert.StartsWith("A scanner failed, so this is not a clean answer.", vm.ScanSummary);
        Assert.Equal(("Error", "watch", "timed out"), (vm.ScanAnswers[1].Answer, vm.ScanAnswers[1].Level, vm.ScanAnswers[1].Detail));

        source.Report = new FileScanReport { Results = new[] { ScanResult.NotScanned("AMSI", "the file is larger than the limit") } };
        await vm.ScanFileAsync(@"C:\a.exe");
        Assert.StartsWith("Not scanned. No scanner could answer", vm.ScanSummary);
        Assert.Contains("docs/AV_SCANNING.md", vm.ScanSummary);
        Assert.Single(vm.ScanAnswers);                                  // the answers of the scan before are gone

        source.Throw = new IOException("the disk went away");
        await vm.ScanFileAsync(@"C:\a.exe");
        Assert.Equal("The scan could not be run: the disk went away", vm.ScanSummary);
        Assert.False(vm.IsScanning);
    }

    // -------------------------------------------------------------- outputs and the test event
    [Fact]
    public async Task Each_Output_Is_Listed_With_Its_State_And_A_Webhook_Shows_Its_Origin_Only()
    {
        var t = new TelemetryConfig { Format = "ecs" };
        t.Syslog = new SyslogConfig { Enabled = true, Host = "siem.example.test", Port = 6514, Protocol = "tls" };
        t.Webhook = new WebhookConfig
        {
            Enabled = true, Url = "https://collector.example.test:8088/services/collector/event?token=not-a-real-token",
            SecretHeader = "Authorization", SecretPrefix = "Splunk ", SecretFile = @"C:\ProgramData\BruceEDR\webhook.secret",
            Envelope = WebhookEnvelopes.SplunkHec,
        };
        var (vm, _) = await Loaded(Typical() with { Telemetry = t });

        Assert.Equal(new[] { "Event log", "Audit log", "Syslog", "Webhook" }, vm.Outputs.Select(o => o.Name));
        Assert.Equal(new[] { "On", "On", "On", "On" }, vm.Outputs.Select(o => o.State));
        Assert.Equal(@"C:\BruceEDR\incidents.jsonl", vm.Outputs[0].Destination);
        Assert.Equal("tls siem.example.test:6514", vm.Outputs[2].Destination);
        Assert.Equal("Encrypted (TLS). The server's certificate is checked.", vm.Outputs[2].Detail);
        Assert.Equal("https://collector.example.test:8088", vm.Outputs[3].Destination);
        Assert.Equal("Wrapped for Splunk HEC. Sends the secret header Authorization from a protected file.", vm.Outputs[3].Detail);
        Assert.Equal("Events leave this PC in the ecs format (telemetry.format).", vm.Format);
        string everything = string.Join("\n", vm.Outputs.Select(o => o.Destination + o.Detail));
        Assert.DoesNotContain("not-a-real-token", everything);          // a token in the path or query is not put on screen
        Assert.DoesNotContain("webhook.secret", everything);
    }

    [Fact]
    public async Task Outputs_That_Are_Off_Say_Where_To_Turn_Them_On_And_Plain_Syslog_Is_Called_Not_Encrypted()
    {
        var (vm, _) = await Loaded();
        Assert.Equal(("Off", "info"), (vm.Outputs[2].State, vm.Outputs[2].Level));
        Assert.Equal("Switched off. Settings, Alert forwarding turns it on.", vm.Outputs[2].Detail);
        Assert.Equal(("Off", "(no URL)"), (vm.Outputs[3].State, vm.Outputs[3].Destination));

        var t = new TelemetryConfig();
        t.Syslog = new SyslogConfig { Enabled = true, Protocol = "udp" };
        (vm, _) = await Loaded(Typical() with { Telemetry = t });
        Assert.StartsWith("Not encrypted (UDP)", vm.Outputs[2].Detail);

        t.Syslog = new SyslogConfig { Enabled = true, Protocol = "tls", TlsValidateCertificate = false };
        (vm, _) = await Loaded(Typical() with { Telemetry = t });
        Assert.Contains("NOT checked", vm.Outputs[2].Detail);
    }

    [Theory]
    [InlineData("", "(no URL)")]
    [InlineData("https://h.example.test/a/b?c=d", "https://h.example.test")]
    [InlineData("http://user:pw@10.0.0.9:8080/x", "http://10.0.0.9:8080")]
    [InlineData("ftp://h.example.test/x", "(not a valid http or https address)")]
    [InlineData("not a url", "(not a valid http or https address)")]
    public void A_Webhook_Url_Is_Shown_As_Scheme_Host_And_Port(string url, string shown)
        => Assert.Equal(shown, IntegrationsViewModel.WebhookOrigin(url));

    [Fact]
    public async Task Send_Test_Event_Runs_Off_The_Calling_Thread_And_Shows_Each_Result_With_Its_Advice()
    {
        var (vm, source) = await Loaded();
        source.Run = new OutputTestRun("bruce-output-test-1a2b3c4d", new[]
        {
            new OutputTestResult("event log", @"C:\BruceEDR\incidents.jsonl", OutputTestStatus.Ok, "The file can be written."),
            new OutputTestResult("audit log", @"C:\BruceEDR\audit.log", OutputTestStatus.NotTested, "Not written to by this test."),
            new OutputTestResult("syslog", "tls siem.example.test:6514", OutputTestStatus.Ok, "Sent 1 test event."),
            new OutputTestResult("webhook", "https://collector.example.test:8088", OutputTestStatus.Failed, "HTTP 403", "The server refused the credentials."),
        });
        source.Entered.Reset();
        source.Gate = new ManualResetEventSlim(false);

        Task send = vm.SendTestEventAsync();
        Assert.True(source.Entered.Wait(TimeSpan.FromSeconds(10)));
        Assert.False(send.IsCompleted);
        Assert.True(vm.IsTesting);
        Assert.False(vm.SendTestEventCommand.CanExecute(null));        // one press, one event
        source.Gate.Set();
        await send;

        Assert.Equal(1, source.Sends);
        Assert.Equal(new[] { "OK", "Not tested", "OK", "FAILED" }, vm.TestResults.Select(r => r.Answer));
        Assert.Equal(new[] { "safe", "info", "safe", "threat" }, vm.TestResults.Select(r => r.Level));
        Assert.Equal("", vm.TestResults[2].Advice);
        Assert.Equal("What to check: The server refused the credentials.", vm.TestResults[3].Advice);
        Assert.Equal("HTTP 403", vm.TestResults[3].Detail);
        Assert.Equal("1 output FAILED. The agent's own events are not arriving there either.", vm.TestSummary);
        Assert.Equal("threat", vm.TestSummaryLevel);
        Assert.Contains("bruce-output-test-1a2b3c4d", vm.TestMarker);  // syslog took it, so there is something to search for
        Assert.True(vm.SendTestEventCommand.CanExecute(null));
    }

    [Fact]
    public async Task A_Test_With_Nothing_Switched_On_Says_That_Nothing_Left_The_PC_And_A_Pass_Says_So()
    {
        var (vm, source) = await Loaded();
        source.Run = new OutputTestRun("bruce-output-test-00000001", new[]
        {
            new OutputTestResult("event log", "x", OutputTestStatus.Ok, "The file can be written."),
            new OutputTestResult("syslog", "udp 127.0.0.1:514", OutputTestStatus.Off, "telemetry.syslog.enabled is false; nothing was sent."),
            new OutputTestResult("webhook", "(off)", OutputTestStatus.Off, "telemetry.webhook.enabled is false; nothing was sent."),
        });
        await vm.SendTestEventAsync();
        Assert.StartsWith("No syslog or webhook output is switched on, so nothing left this PC.", vm.TestSummary);
        Assert.Contains("Settings under Alert forwarding", vm.TestSummary);
        Assert.Equal("", vm.TestMarker);                                // nothing to search a SIEM for
        Assert.Equal("Off", vm.TestResults[1].Answer);

        source.Run = new OutputTestRun("bruce-output-test-00000002", new[] { new OutputTestResult("webhook", "https://h.example.test", OutputTestStatus.Ok, "HTTP 200") });
        await vm.SendTestEventAsync();
        Assert.Equal("Every output that is switched on passed.", vm.TestSummary);
        Assert.Equal("safe", vm.TestSummaryLevel);
        Assert.Contains("bruce-output-test-00000002", vm.TestMarker);
        Assert.Single(vm.TestResults);
    }

    [Fact]
    public async Task A_Refused_Test_Says_Why_And_Shows_No_Results()
    {
        var (vm, source) = await Loaded();
        source.Run = new OutputTestRun("", Array.Empty<OutputTestResult>(), "config 'C:\\x\\bruce.config.json' is not admin-only: BUILTIN\\Users can modify it");
        await vm.SendTestEventAsync();
        Assert.Equal("Nothing was sent: Config 'C:\\x\\bruce.config.json' is not admin-only: BUILTIN\\Users can modify it.", vm.TestSummary);
        Assert.Equal("threat", vm.TestSummaryLevel);
        Assert.Empty(vm.TestResults);
        Assert.Equal("", vm.TestMarker);
        Assert.False(vm.IsTesting);
    }

    // -------------------------------------------------------------- the page and its place in the window
    private static readonly XNamespace Wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";

    /// <summary>Every {Binding Name ...} path in a XAML text (the first segment), without ElementName or RelativeSource bindings.</summary>
    private static IEnumerable<string> BindingPaths(string xaml)
        => Regex.Matches(xaml, @"\{Binding\s+([A-Za-z_][A-Za-z0-9_.]*)").Select(m => m.Groups[1].Value.Split('.')[0]).Distinct();

    [Fact]
    public void Every_Binding_On_The_Integrations_Page_Names_A_Property_Of_The_View_Model_Or_Of_A_Row()
    {
        string xaml = Gui("Views", "IntegrationsView.xaml");
        var known = new[]
        {
            typeof(IntegrationsViewModel), typeof(SecurityProductRow), typeof(ScannerRow), typeof(ScanAnswerRow),
            typeof(OutputStateRow), typeof(OutputTestRow), typeof(SampleServiceRow),
        }.SelectMany(t => t.GetProperties()).Select(p => p.Name).ToHashSet();

        var paths = BindingPaths(xaml).ToList();
        Assert.True(paths.Count >= 30, "the page binds its three sections");
        foreach (var path in paths)
            Assert.True(known.Contains(path), $"IntegrationsView.xaml binds '{path}', which neither IntegrationsViewModel nor a row has");

        // What the spec asks to be on the page is bound, section by section.
        foreach (var needed in new[]
        {
            "ReadLine", "ConfigProblem", "RefreshCommand",
            "ProductsHeadline", "Products", "RealTime", "UpToDate", "ProductsNote", "DefenderEvents", "Vendors", "VendorProblems", "Never",
            "Scanners", "OnVerdict", "UseAmsi", "UseDefender", "DetectedScoreText", "SaveScanCommand", "ScanSaveMessage",
            "CanScanFile", "ScanFileHint", "ScanFile", "ScanAnswers", "ScanSummary",
            "Outputs", "Format", "SendTestEventCommand", "TestResults", "Advice", "TestSummary", "TestMarker",
        })
            Assert.Contains(needed, paths);

        // The row templates are inside the list they belong to: a row property bound outside its list would render blank.
        var doc = XDocument.Parse(xaml);
        foreach (var (list, row) in new[]
        {
            ("Products", typeof(SecurityProductRow)), ("Scanners", typeof(ScannerRow)), ("ScanAnswers", typeof(ScanAnswerRow)),
            ("Outputs", typeof(OutputStateRow)), ("TestResults", typeof(OutputTestRow)),
            ("SampleServiceRows", typeof(SampleServiceRow)),
        })
        {
            var items = doc.Descendants(Wpf + "ItemsControl").Single(e => (string?)e.Attribute("ItemsSource") == "{Binding " + list + "}");
            var inside = BindingPaths(items.ToString()).Where(p => p != list).ToList();
            Assert.NotEmpty(inside);
            foreach (var p in inside)
                Assert.True(row.GetProperty(p) is not null, $"the {list} list binds '{p}', which {row.Name} does not have");
        }
    }

    [Fact]
    public void The_Two_Buttons_That_Act_Are_Wired_To_The_View_Model_And_The_Guides_Are_Linked()
    {
        string xaml = Gui("Views", "IntegrationsView.xaml");
        Assert.Contains("Command=\"{Binding SendTestEventCommand}\"", xaml);
        Assert.Contains("Click=\"ScanFile_Click\" IsEnabled=\"{Binding CanScanFile}\"", xaml);
        Assert.Contains("Text=\"Send test event\"", xaml);
        Assert.Contains("Text=\"Scan a file...\"", xaml);
        foreach (var guide in new[] { IntegrationsViewModel.CoexistenceDoc, IntegrationsViewModel.ScanningDoc, IntegrationsViewModel.SiemDoc })
            Assert.Contains("Click=\"OpenGuide_Click\" Tag=\"" + guide + "\"", xaml);

        string code = Gui("Views", "IntegrationsView.xaml.cs");
        Assert.Contains("new Microsoft.Win32.OpenFileDialog", code);                    // the user picks the file
        Assert.Contains("if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;", code);
        Assert.Contains("_ = vm.ScanFileAsync(dialog.FileName);", code);
        Assert.Contains("\"explorer.exe\", $\"/select,\\\"{path}\\\"\"", code);          // a guide is shown, never run
        Assert.Single(Regex.Matches(code, @"Process\.Start"));
    }

    [Fact]
    public void The_View_Model_Never_Touches_The_Machine_Itself_And_Runs_The_Source_Off_The_Calling_Thread()
    {
        string vm = Gui("ViewModels", "Status", "IntegrationsViewModel.cs");
        foreach (var forbidden in new[] { "ForMachine", "OutputTest.Run", "OutputTester", "SecurityVendors.Load", "ConfigLoader", "File.Exists", "File.Read", "File.Write", "Process.Start", "HttpClient" })
            Assert.DoesNotContain(forbidden, vm);
        Assert.Contains("await Task.Run(_source.Read)", vm);
        Assert.Contains("await Task.Run(() => _source.Scan(filePath, CancellationToken.None))", vm);
        Assert.Contains("await Task.Run(_source.SendTestEvent)", vm);
        Assert.Contains("await Task.Run(() => _source.SaveScanSwitches(switches))", vm);
        // Each source call appears once: there is no second, unguarded path to a scan or a send.
        Assert.Single(Regex.Matches(vm, @"_source\.Scan\b"));
        Assert.Single(Regex.Matches(vm, @"_source\.SendTestEvent\b"));
    }

    [Fact]
    public void The_Real_Source_Uses_The_Engines_State_When_One_Runs_And_Refuses_A_Test_On_A_Config_Users_Can_Change()
    {
        string source = Gui("Services", "IntegrationsSource.cs");
        Assert.Contains("engine?.SecurityProducts?.Latest", source);
        Assert.Contains("SecurityProductProbe.ForMachine().Detect()", source);
        Assert.Contains("AvBridgeNotice.DefenderEvents", source);
        Assert.Contains("BridgeCommand.Run<ScannerInfo[]>", source);
        Assert.Contains("SecurityVendors.Load(Resolve(sp.VendorsPath), KernelPolicy.WriteRisk, vendorProblems.Add)", source);

        // The test event, and the webhook's secret with it, goes where the config says: the trust check comes first.
        int trust = source.IndexOf("if (ConfigLoader.TrustProblem(_configPath) is { } trust)", StringComparison.Ordinal);
        int run = source.IndexOf("OutputTest.RunViaForwarder(", StringComparison.Ordinal);
        Assert.True(trust > 0 && run > trust, "SendTestEvent must check the config's permissions before anything is sent");
        Assert.Single(Regex.Matches(source, @"OutputTest\.RunViaForwarder\("));
        // The sending is the Forwarder companion's: the app builds no syslog or webhook sink itself.
        Assert.DoesNotContain("OutputSinks", source);
        Assert.DoesNotContain("OutputTester", source);
        // External scanners named by a config a standard user can change are not started.
        Assert.Contains("BridgeCommand.Run<FileScanReport>", source);
        var bridge = File.ReadAllText(TeachingFixtures.RepoFile("Companions", "BruceEDR.AvBridge", "Scan", "ScanCommandLine.cs"));
        Assert.Contains("ConfigLoader.TrustProblem(configPath)", bridge);
        Assert.Contains("FileScanService.ForMachine(() => cfg.Integrations.Scan, () => refusal)", bridge);
        // It never weakens another product and adds no second HTTP client.
        foreach (var forbidden in new[] { "HttpClient", "Add-MpPreference", "Set-MpPreference", "Process.Start", "Registry" })
            Assert.DoesNotContain(forbidden, source);
    }

    [Fact]
    public void Integrations_Is_In_The_Configure_Section_Before_Settings_And_The_Shortcuts_Still_Reach_Their_Tabs()
    {
        string main = Gui("MainWindow.xaml");
        var doc = XDocument.Parse(main);
        var tabs = doc.Descendants(Wpf + "TabItem").ToList();
        var headers = tabs.Select(t => (string?)t.Attribute("Header")).ToList();
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int Const(string name) => int.Parse(Regex.Match(vm, $@"public const int {name} = (\d+);").Groups[1].Value);

        int at = headers.IndexOf("Integrations");
        Assert.Equal(at, Const("IntegrationsTabIndex"));
        Assert.Equal(at + 1, headers.IndexOf("Settings"));
        Assert.Equal(headers.IndexOf("Settings"), Const("SettingsTabIndex"));
        Assert.Equal(headers.Count, Const("TabCount"));
        Assert.True(Const("TabLayoutVersion") >= 4, "a tab position saved before Integrations was added must be ignored: 11 was Settings");

        // CONFIGURE is the last group of the rail (RailLayout), opened by Watchlist; Integrations comes after it and right before Settings.
        Assert.Equal("Configure", RailLayout.Groups[^1]);
        var configure = RailLayout.Members("Configure");
        Assert.Equal(headers.IndexOf("Watchlist"), configure[0].TabIndex);
        Assert.Contains(configure, e => e.TabIndex == at);
        Assert.Equal(RailLayout.Position(at) + 1, RailLayout.Position(headers.IndexOf("Settings")));
        var tab = tabs[at];
        Assert.Equal("{StaticResource Nav.Item}", (string?)tab.Attribute("Style"));
        var view = Assert.Single(tab.Elements());
        Assert.Equal("IntegrationsView", view.Name.LocalName);
        Assert.Equal("{Binding Integrations}", (string?)view.Attribute("DataContext"));

        string Shortcut(string key, string modifiers) => Regex.Match(main,
            $@"Key=""{key}"" Modifiers=""{Regex.Escape(modifiers)}"" Command=""\{{Binding SelectTabCommand\}}"" CommandParameter=""(\d+)""").Groups[1].Value;
        Assert.Equal(Const("SettingsTabIndex").ToString(), Shortcut("OemComma", "Control"));
        Assert.Equal(headers.IndexOf("Coverage").ToString(), Shortcut("D0", "Control"));
        Assert.Equal(headers.IndexOf("Watchlist").ToString(), Shortcut("D9", "Control"));
        Assert.Equal(Const("ScoutTabIndex").ToString(), Shortcut("S", "Control+Shift"));
        Assert.Equal(at.ToString(), Shortcut("I", "Control+Shift"));
        Assert.Equal("Ctrl+Shift+I", (string?)tab.Attribute("ToolTip"));
    }

    [Fact]
    public void The_Window_Fills_The_Page_When_Its_Tab_Opens_And_Polls_It_On_The_Existing_Timer_Only_While_It_Is_Open()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("Integrations = new IntegrationsViewModel(new IntegrationsSource(configPath, () => _composition));", vm);
        Assert.Contains("if (value == IntegrationsTabIndex) { _integrationsSawEngine = _composition is not null; _ = Integrations.RefreshAsync(); }", vm);
        Assert.Contains("_scoutTimer.Tick += (_, _) => PollIntegrations();", vm);
        Assert.Contains("if (SelectedTabIndex != IntegrationsTabIndex) return;", vm);
        Assert.Single(Regex.Matches(vm, @"new DispatcherTimer \{ Interval = TimeSpan\.FromSeconds\(2\.5\) \}"));   // no timer of its own
    }
}
