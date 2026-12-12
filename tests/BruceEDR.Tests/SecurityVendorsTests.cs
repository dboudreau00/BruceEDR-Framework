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
/// Living beside another security product: finding it, and never containing it. Nothing here asks the PC the test
/// runs on what it has installed; Windows Security Center, the Defender WMI class and the signature check are fakes.
/// </summary>
public sealed class SecurityVendorsTests : IDisposable
{
    private readonly List<string> _dirs = new();
    private readonly List<BruceHost> _hosts = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
        foreach (var d in _dirs) { try { Directory.Delete(d, true); } catch { } }
    }

    private string NewDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "bruce-vendors-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        _dirs.Add(dir);
        return dir;
    }

    private static readonly Func<string, string?> AdminOnly = _ => null;
    private static readonly Func<string, string?> UserWritable = p => p + " can be changed by Users";

    private const string EsetPublisher = "ESET, spol. s r.o.";
    private const string EsetGui = @"C:\Program Files\ESET\ESET Security\egui.exe";

    private static Func<string, (SignatureState, string?)> SignedBy(string publisher) => _ => (SignatureState.Signed, publisher);

    private static SecurityVendors Shipped(List<string>? notes = null)
        => SecurityVendors.Load(TeachingFixtures.RepoFile("integrations", "security-vendors.json"), AdminOnly, (notes ?? new List<string>()).Add);

    // ------------------------------------------------------------------ the list

    [Fact]
    public void The_shipped_vendor_list_loads_without_a_single_problem()
    {
        var notes = new List<string>();
        var vendors = Shipped(notes);

        Assert.Empty(notes);
        Assert.True(vendors.Count >= 30, "the shipped list names the well-known vendors");
        Assert.NotNull(vendors.Match(EsetPublisher, EsetGui));
        Assert.NotNull(vendors.Match("CrowdStrike, Inc.", @"C:\Program Files\CrowdStrike\CSFalconService.exe"));
    }

    [Fact]
    public void Microsoft_is_on_the_shipped_list_only_inside_Defenders_own_folders()
    {
        var vendors = Shipped();
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string programFiles = Environment.GetEnvironmentVariable("ProgramFiles")!;
        string system = Environment.SystemDirectory;

        Assert.NotNull(vendors.Match("Microsoft Windows Publisher", Path.Combine(programData, @"Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe")));
        Assert.NotNull(vendors.Match("Microsoft Windows", Path.Combine(programFiles, @"Windows Defender\MpCmdRun.exe")));
        // The same publisher signs PowerShell, cmd and every other Windows program.
        Assert.Null(vendors.Match("Microsoft Windows", Path.Combine(system, @"WindowsPowerShell\v1.0\powershell.exe")));
        Assert.Null(vendors.Match("Microsoft Windows", Path.Combine(system, "notepad.exe")));
        Assert.Null(vendors.Match("Microsoft Windows Publisher", Path.Combine(programFiles, @"Windows Defender Evil\x.exe")));
    }

    [Fact]
    public void A_list_file_a_standard_user_can_edit_is_not_loaded()
    {
        string file = Path.Combine(NewDir(), "security-vendors.json");
        File.WriteAllText(file, """{ "vendors": [ { "publisher": "Evil Corp" } ] }""");
        var notes = new List<string>();

        var vendors = SecurityVendors.Load(file, UserWritable, notes.Add);

        Assert.Equal(0, vendors.Count);
        Assert.Contains(notes, n => n.Contains("security-vendors.json not loaded") && n.Contains("can be changed by Users"));
    }

    [Fact]
    public void An_administrators_own_file_beside_the_shipped_one_is_read_too()
    {
        string dir = NewDir();
        File.WriteAllText(Path.Combine(dir, "security-vendors.json"), """{ "vendors": [ { "publisher": "Vendor One", "product": "One" } ] }""");
        File.WriteAllText(Path.Combine(dir, "security-vendors.local.json"), """{ "vendors": [ { "publisher": "Vendor Two" } ] }""");
        File.WriteAllText(Path.Combine(dir, "other.json"), """{ "vendors": [ { "publisher": "Not Read" } ] }""");
        var notes = new List<string>();

        var vendors = SecurityVendors.Load(Path.Combine(dir, "security-vendors.json"), AdminOnly, notes.Add);

        Assert.Empty(notes);
        Assert.Equal(new[] { "Vendor One", "Vendor Two" }, vendors.Publishers.OrderBy(p => p, StringComparer.Ordinal));
    }

    [Fact]
    public void A_missing_list_is_said_and_protects_nothing()
    {
        var notes = new List<string>();
        var vendors = SecurityVendors.Load(Path.Combine(NewDir(), "security-vendors.json"), AdminOnly, notes.Add);

        Assert.Equal(0, vendors.Count);
        Assert.Contains(notes, n => n.Contains("not found"));
    }

    [Theory]
    [InlineData("""{ "vendors": [ { "publisher": "Microsoft Corporation" } ] }""", "signs Windows itself")]
    [InlineData("""{ "vendors": [ { "publisher": "Micro*" } ] }""", "wildcard")]
    [InlineData("""{ "vendors": [ { "publisher": "Vendor", "folders": [ "relative\\folder" ] } ] }""", "not a full folder path")]
    [InlineData("""{ "vendors": [ { "publisher": "Vendor", "folders": [ "C:\\" ] } ] }""", "not a full folder path")]
    [InlineData("""{ "vendors": [ { "publisher": "Vendor", "folders": "C:\\Program Files\\Vendor" } ] }""", "not a full folder path")]
    [InlineData("""{ "vendors": [ { "product": "nameless" } ] }""", "no \"publisher\"")]
    [InlineData("""{ "vendors": [ "just a string" ] }""", "no \"publisher\"")]
    [InlineData("""{ "publishers": [ ] }""", "no \"vendors\" array")]
    [InlineData("""{ "vendors": [ """, "not valid JSON")]
    public void An_entry_that_would_cover_too_much_or_cannot_be_read_is_ignored_and_said(string json, string expected)
    {
        var notes = new List<string>();
        var entries = SecurityVendors.Parse("list.json", json, notes.Add);

        Assert.Empty(entries);
        Assert.Contains(notes, n => n.Contains(expected));
    }

    [Fact]
    public void A_script_host_never_matches_whoever_signed_it()
    {
        var vendors = SecurityVendors.Of(new SecurityVendor("Vendor", "Product", Array.Empty<string>()));

        Assert.NotNull(vendors.Match("vendor", @"C:\Program Files\Vendor\agent.exe"));   // the name is not case sensitive
        Assert.Null(vendors.Match("Vendor", @"C:\Program Files\Vendor\powershell.exe"));
        Assert.Null(vendors.Match("Vendor", @"C:\Program Files\Vendor\python.exe"));
        Assert.Null(vendors.Match("Vendor Inc", @"C:\Program Files\Vendor\agent.exe"));  // exact name, not a prefix
        Assert.Null(vendors.Match("Vendor", "agent.exe"));                                 // a bare name is nobody's
        Assert.Null(vendors.Match(null, @"C:\Program Files\Vendor\agent.exe"));
    }

    // ------------------------------------------------------------------ the guard

    [Fact]
    public void A_vendors_signed_installed_program_is_refused_even_when_it_runs_as_the_user()
    {
        // egui.exe is ESET's window: it runs as the signed-in user, unprotected, and is still ESET.
        var live = new LiveProcess("egui", EsetGui, Protected: false, ServiceAccount: false);

        string? refusal = ContainmentGuard.Refusal(1000, 9999, live, AdminOnly, SafeProcesses.Empty, Shipped(), SignedBy(EsetPublisher));

        Assert.NotNull(refusal);
        Assert.Contains("signed by " + EsetPublisher, refusal);
        Assert.Contains("security vendor list", refusal);
        Assert.Contains(EsetGui, refusal);
    }

    [Fact]
    public void A_vendors_program_copied_where_a_user_can_write_is_contained()
    {
        // The side-loading set-up: a real, signed vendor binary in a user's folder with a planted DLL beside it.
        var live = new LiveProcess("egui", @"C:\Users\u\AppData\Local\Temp\egui.exe");

        Assert.Null(ContainmentGuard.Refusal(1000, 9999, live, UserWritable, SafeProcesses.Empty, Shipped(), SignedBy(EsetPublisher)));
    }

    [Theory]
    [InlineData(SignatureState.NotSigned, null)]
    [InlineData(SignatureState.Unverified, null)]
    [InlineData(SignatureState.Unverified, EsetPublisher)]   // a name on a signature that did not verify is only a name
    [InlineData(SignatureState.Signed, "Some Other Company")]
    public void Only_a_valid_signature_from_a_listed_publisher_counts(SignatureState state, string? publisher)
    {
        var live = new LiveProcess("egui", EsetGui);

        Assert.Null(ContainmentGuard.Refusal(1000, 9999, live, AdminOnly, SafeProcesses.Empty, Shipped(), _ => (state, publisher)));
    }

    [Fact]
    public void A_Microsoft_signed_script_host_is_still_contained_with_the_vendor_list_loaded()
    {
        string powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var live = new LiveProcess("powershell", powershell);

        Assert.Null(ContainmentGuard.Refusal(1000, 9999, live, AdminOnly, SafeProcesses.Empty, Shipped(), SignedBy("Microsoft Windows")));
    }

    [Fact]
    public void Without_a_vendor_list_the_guard_decides_as_before_and_checks_no_signature()
    {
        var live = new LiveProcess("egui", EsetGui);
        bool asked = false;
        (SignatureState, string?) Inspect(string _) { asked = true; return (SignatureState.Signed, EsetPublisher); }

        Assert.Null(ContainmentGuard.Refusal(1000, 9999, live, AdminOnly, SafeProcesses.Empty, SecurityVendors.Empty, Inspect));
        Assert.Null(ContainmentGuard.Refusal(1000, 9999, live, AdminOnly, SafeProcesses.Empty, null, Inspect));
        Assert.False(asked);
    }

    [Fact]
    public void In_enforce_mode_a_verdict_on_another_security_product_is_recorded_and_nothing_is_done_to_it()
    {
        var sink = new RecordingSink();
        int suspends = 0;
        var vendors = Shipped();
        const int pid = 777_301;
        var host = NewHost(sink, monitorOnly: false,
            refuse: p => ContainmentGuard.Refusal(p, 9999, new LiveProcess("egui.exe", EsetGui), AdminOnly, SafeProcesses.Empty, vendors, SignedBy(EsetPublisher)),
            suspend: (_, _) => { suspends++; return ActionResult.Success(); });
        host.Start();

        Flag(host, pid, "egui.exe");

        Assert.True(WaitFor(() => sink.Any(e => e.Level == "ACTION" && e.Message.Contains("refused because") && e.Message.Contains("security vendor list"))),
            "the log says why nothing was done");
        Assert.True(sink.Any(e => e.Level == "QUARANTINE" && e.Pid == pid), "the verdict is still recorded");
        Assert.True(sink.Any(e => e.Level == "ACTION" && e.Message.Contains("nothing was suspended, blocked or killed")));
        Assert.Equal(0, suspends);
        // Detection still scores it.
        Assert.True(host.ListProfiles(onlyContained: false).Single(p => p.Pid == pid).Score >= 70);
    }

    [Fact]
    public void In_monitor_mode_the_log_says_enforce_would_refuse_another_security_product()
    {
        var sink = new RecordingSink();
        var vendors = Shipped();
        var host = NewHost(sink, monitorOnly: true,
            refuse: p => ContainmentGuard.Refusal(p, 9999, new LiveProcess("egui.exe", EsetGui), AdminOnly, SafeProcesses.Empty, vendors, SignedBy(EsetPublisher)),
            suspend: (_, _) => ActionResult.Success());
        host.Start();

        Flag(host, 777_302, "egui.exe");

        Assert.True(WaitFor(() => sink.Any(e => e.Level == "ACTION" && e.Message.Contains("enforce would refuse") && e.Message.Contains("security vendor list"))));
    }

    [Fact]
    public void A_vendor_list_that_cannot_be_trusted_is_a_warning_in_the_start_up_log()
    {
        string dir = NewDir();
        string file = Path.Combine(dir, "security-vendors.json");
        File.WriteAllText(file, """{ "vendors": [ { "publisher": "Vendor" } ] }""");
        var sink = new RecordingSink();

        // A temp folder is writable by its user, which is exactly what the run-time check refuses.
        var vendors = Composition.LoadSecurityVendors(new SecurityProductsConfig { VendorsPath = file }, new ResponseConfig(), new Logger(sink));

        Assert.Equal(0, vendors.Count);
        Assert.True(sink.Any(e => e.Level == "WARN" && e.Message.Contains("security vendors: security-vendors.json not loaded")));
        Assert.True(sink.Any(e => e.Level == "WARN" && e.Message.Contains("only 0 publisher(s) are on the list")));

        var off = Composition.LoadSecurityVendors(new SecurityProductsConfig { ProtectFromContainment = false, VendorsPath = file }, new ResponseConfig(), new Logger(sink));
        Assert.Equal(0, off.Count);
        Assert.True(sink.Any(e => e.Level == "INFO" && e.Message.Contains("protectFromContainment is false")));
    }

    // ------------------------------------------------------------------ helpers

    private BruceHost NewHost(RecordingSink sink, bool monitorOnly, Func<int, string?> refuse, Func<int, ProcessIdentity, ActionResult> suspend)
    {
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 },
            _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false,
            EnableExtendedMonitors = false,
            MonitorOnly = monitorOnly,
            RefuseContainment = refuse,
            SuspendProcess = suspend,
        });
        _hosts.Add(host);
        return host;
    }

    /// <summary>Scores 90: a browser credential store read, then an archive staged. The pid is invented and cannot exist.</summary>
    private static void Flag(BruceHost host, int pid, string name)
    {
        var t = DateTime.UtcNow;
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = @"C:\Temp\" + name, TimestampUtc = t });
        host.Submit(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = pid, ProcessName = name, TimestampUtc = t.AddSeconds(1),
            FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data"
        });
        host.Submit(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = pid, ProcessName = name, TimestampUtc = t.AddSeconds(2),
            FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip"
        });
    }

    private static bool WaitFor(Func<bool> condition, int millis = 5000)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < millis)
        {
            if (condition()) return true;
            Thread.Sleep(10);
        }
        return condition();
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private sealed class RecordingSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public bool Any(Func<BruceEvent, bool> match) { lock (_events) return _events.Any(match); }
    }
}
