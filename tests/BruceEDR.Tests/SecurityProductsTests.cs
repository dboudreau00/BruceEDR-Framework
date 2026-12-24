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
/// Finding the antivirus on a PC. Nothing here asks the PC the test runs on what it has installed: Windows Security
/// Center, the Defender WMI class and the Defender service are fakes behind <see cref="ISecurityProductSource"/>.
/// </summary>
public sealed class SecurityProductsTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
    }

    // ------------------------------------------------------------------ finding the products

    private sealed class FakeSource : ISecurityProductSource
    {
        public IReadOnlyList<SecurityCenterProduct>? Center { get; init; }
        public DefenderStatus? Defender { get; init; }
        public bool? Service { get; init; }
        public Exception? CenterFails { get; init; }
        public IReadOnlyList<SecurityCenterProduct>? SecurityCenterProducts() => CenterFails is null ? Center : throw CenterFails;
        public DefenderStatus? DefenderStatus() => Defender;
        public bool? DefenderServiceRunning() => Service;
    }

    private static SecurityProductReport Detect(FakeSource source)
        => new SecurityProductProbe(source, () => new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc)).Detect();

    [Theory]
    [InlineData(397568u, SecurityProductStates.On, true, true)]       // 0x061100: on, definitions current
    [InlineData(397584u, SecurityProductStates.On, true, false)]      // 0x061110: on, definitions out of date
    [InlineData(393472u, SecurityProductStates.Off, false, true)]     // 0x060100: off
    [InlineData(266240u, SecurityProductStates.On, true, true)]       // 0x041000: a third-party product, on
    [InlineData(262144u, SecurityProductStates.Off, false, true)]     // 0x040000: a third-party product, off
    [InlineData(270336u, SecurityProductStates.Snoozed, false, true)] // 0x042000: snoozed
    [InlineData(274432u, SecurityProductStates.Expired, false, true)] // 0x043000: licence expired
    public void A_Security_Center_product_state_is_read_into_plain_words(uint productState, string state, bool enabled, bool upToDate)
    {
        var info = SecurityProductProbe.FromSecurityCenter(new SecurityCenterProduct("Some AV", productState, null, @"C:\Program Files\Some\av.exe"));

        Assert.Equal("Some AV", info.Name);
        Assert.Equal(state, info.State);
        Assert.Equal(enabled, info.Enabled);
        Assert.Equal(upToDate, info.UpToDate);
        Assert.Null(info.RealTimeProtection);   // Security Center does not say
        Assert.Equal(@"C:\Program Files\Some\av.exe", info.ProductPath);
    }

    [Fact]
    public void Defender_beside_a_third_party_antivirus_is_listed_with_both_states()
    {
        var report = Detect(new FakeSource
        {
            Center = new[]
            {
                new SecurityCenterProduct("Windows Defender", 393472, "windowsdefender://", @"%ProgramFiles%\Windows Defender\MsMpeng.exe"),
                new SecurityCenterProduct("ESET Security", 266240, null, null),
            }
        });

        Assert.Equal(2, report.Products.Count);
        var defender = report.Products[0];
        Assert.True(defender.IsMicrosoftDefender);
        Assert.Equal("Microsoft Defender Antivirus", defender.Name);
        Assert.Equal(SecurityProductStates.Off, defender.State);
        Assert.Equal(SecurityProductStates.On, report.Products[1].State);
        Assert.True(report.AnyEnabled);
        Assert.Equal("", report.Note);
    }

    [Fact]
    public void Defenders_own_status_adds_real_time_protection_and_passive_mode()
    {
        var on = Detect(new FakeSource
        {
            Center = new[] { new SecurityCenterProduct("Windows Defender", 397568, null, null) },
            Defender = new DefenderStatus(true, true, true, 0, "Normal", "4.18.1.0")
        }).Products.Single();
        Assert.Equal(SecurityProductStates.On, on.State);
        Assert.True(on.RealTimeProtection);
        Assert.Contains("real-time protection on", on.Summary);
        Assert.Contains("definitions 0 day(s) old", on.Detail);

        var realTimeOff = Detect(new FakeSource
        {
            Center = new[] { new SecurityCenterProduct("Windows Defender", 397568, null, null) },
            Defender = new DefenderStatus(true, false, true, 3, "Normal", null)
        }).Products.Single();
        Assert.False(realTimeOff.RealTimeProtection);
        Assert.Contains("real-time protection OFF", realTimeOff.Summary);

        var passive = Detect(new FakeSource
        {
            Center = new[] { new SecurityCenterProduct("Windows Defender", 393472, null, null) },
            Defender = new DefenderStatus(true, false, true, 1, "Passive Mode", null)
        }).Products.Single();
        Assert.Equal(SecurityProductStates.Passive, passive.State);
        Assert.False(passive.Enabled);
    }

    [Fact]
    public void Without_Security_Center_the_probe_falls_back_to_Defenders_WMI_class_and_says_what_it_cannot_see()
    {
        // Windows Server: no root\SecurityCenter2.
        var report = Detect(new FakeSource { Center = null, Defender = new DefenderStatus(true, true, true, 2, "Normal", "4.18.1.0") });

        var defender = Assert.Single(report.Products);
        Assert.True(defender.IsMicrosoftDefender);
        Assert.Equal(SecurityProductStates.On, defender.State);
        Assert.True(defender.UpToDate);
        Assert.Contains("MSFT_MpComputerStatus", defender.Source);
        Assert.Contains("Windows Server", report.Note);
        Assert.Contains("another antivirus would not be listed", report.Note);
    }

    [Fact]
    public void With_neither_answer_the_Defender_service_state_is_the_last_resort()
    {
        var running = Detect(new FakeSource { Center = null, Defender = null, Service = true });
        Assert.Equal(SecurityProductStates.On, Assert.Single(running.Products).State);
        Assert.Contains("WinDefend", running.Products[0].Source);

        var stopped = Detect(new FakeSource { Center = Array.Empty<SecurityCenterProduct>(), Defender = null, Service = false });
        Assert.Equal(SecurityProductStates.Off, Assert.Single(stopped.Products).State);
        Assert.False(stopped.AnyEnabled);
    }

    [Fact]
    public void A_PC_with_no_antivirus_says_so_and_a_failing_query_is_a_note_not_a_crash()
    {
        var none = Detect(new FakeSource { Center = Array.Empty<SecurityCenterProduct>(), Defender = null, Service = null });
        Assert.Empty(none.Products);
        Assert.StartsWith("no antivirus product was found", none.Note);

        var failed = Detect(new FakeSource { CenterFails = new InvalidOperationException("WMI is broken"), Service = null });
        Assert.Empty(failed.Products);
        Assert.Contains("Windows Security Center could not be read", failed.Note);
        Assert.Contains("WMI is broken", failed.Note);
    }

    [Fact]
    public void A_product_listed_twice_by_Security_Center_is_shown_once()
    {
        var report = Detect(new FakeSource
        {
            Center = new[] { new SecurityCenterProduct("Some AV", 266240, null, null), new SecurityCenterProduct("Some AV", 266240, null, null) }
        });

        Assert.Single(report.Products);
    }

    // ------------------------------------------------------------------ the running agent's picture

    private sealed class ScriptedProbe : ISecurityProductProbe
    {
        public SecurityProductReport Next { get; set; } = SecurityProductReport.NotChecked;
        public SecurityProductReport Detect() => Next;
    }

    private static SecurityProductReport Report(params SecurityProductInfo[] products)
        => new(products, products.Length == 0 ? "no antivirus product was found" : "", DateTime.UtcNow);

    private static SecurityProductInfo Product(string name, bool on)
        => new() { Name = name, State = on ? SecurityProductStates.On : SecurityProductStates.Off, Enabled = on, UpToDate = true, Source = "Windows Security Center" };

    [Fact]
    public void The_start_up_log_names_each_product_once_and_speaks_again_only_when_something_changes()
    {
        var info = new List<string>();
        var warn = new List<string>();
        var probe = new ScriptedProbe { Next = Report(Product("Microsoft Defender Antivirus", on: true)) };
        using var watch = new SecurityProductWatch(probe, info.Add, warn.Add);

        Assert.Same(SecurityProductReport.NotChecked, watch.Latest);
        watch.Refresh();
        watch.Refresh();

        Assert.Equal("security products: Microsoft Defender Antivirus: on, definitions up to date (from Windows Security Center)", Assert.Single(info));
        Assert.Empty(warn);
        Assert.True(watch.Latest.AnyEnabled);

        probe.Next = Report(Product("Microsoft Defender Antivirus", on: false));
        watch.Refresh();

        Assert.Contains(info, l => l.StartsWith("security products: changed: Microsoft Defender Antivirus: off"));
        Assert.Contains(warn, l => l.Contains("changed") && l.Contains("none of the products found says it is protecting this PC"));
    }

    [Fact]
    public void No_antivirus_at_all_is_a_warning_and_a_probe_that_throws_does_not_stop_the_agent()
    {
        var warn = new List<string>();
        using (var watch = new SecurityProductWatch(new ScriptedProbe { Next = Report() }, _ => { }, warn.Add))
            watch.Refresh();
        Assert.Contains(warn, l => l.Contains("no antivirus product was found"));

        warn.Clear();
        using var broken = new SecurityProductWatch(new ThrowingProbe(), _ => { }, warn.Add);
        broken.Refresh();
        Assert.Contains(warn, l => l.Contains("could not be read") && l.Contains("boom"));
        Assert.Empty(broken.Latest.Products);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void At_the_start_nothing_protecting_is_not_said_before_the_antivirus_had_a_minute_to_report(bool reportsIn)
    {
        var info = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var warn = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var probe = new ScriptedProbe { Next = Report(Product("Microsoft Defender Antivirus", on: false)) };
        var now = new DateTime(2026, 12, 24, 8, 0, 0, DateTimeKind.Utc);
        using var watch = new SecurityProductWatch(probe, info.Enqueue, warn.Enqueue, TimeSpan.FromHours(1), () => now);

        watch.Start();
        watch.Refresh();
        Assert.Empty(warn);
        Assert.Empty(info);

        if (reportsIn) probe.Next = Report(Product("Microsoft Defender Antivirus", on: true));
        else now += TimeSpan.FromSeconds(61);
        watch.Refresh();

        if (reportsIn) { Assert.Empty(warn); Assert.Single(info); }
        else Assert.Contains("none of the products found says it is protecting this PC", Assert.Single(warn));
    }

    private sealed class ThrowingProbe : ISecurityProductProbe
    {
        public SecurityProductReport Detect() => throw new InvalidOperationException("boom");
    }

    [Fact]
    public void The_host_status_carries_the_last_look_without_asking_again()
    {
        var host = NewHost(new RecordingSink(), monitorOnly: true, refuse: _ => null, suspend: (_, _) => ActionResult.Success());
        Assert.Null(host.StatsSnapshot().SecurityProducts);

        var report = Report(Product("Microsoft Defender Antivirus", on: true));
        host.SecurityProducts = () => report;

        Assert.Same(report, host.StatsSnapshot().SecurityProducts);
    }

    // ------------------------------------------------------------------ the command

    [Fact]
    public void The_security_products_command_lists_what_was_found_and_how_containment_treats_vendors()
    {
        var output = new StringWriter();
        var probe = new ScriptedProbe
        {
            Next = Report(new SecurityProductInfo
            {
                Name = "Microsoft Defender Antivirus", State = SecurityProductStates.On, Enabled = true, UpToDate = true,
                RealTimeProtection = false, IsMicrosoftDefender = true, Source = "Windows Security Center", Detail = "running mode Normal"
            })
        };

        int rc = SecurityProductsCommandLine.Run(new IntegrationsConfig(), output, probe,
            _ => SecurityVendors.Of(new SecurityVendor("Vendor", "Product", Array.Empty<string>())),
            _ => new[] { "security-vendors.local.json not loaded: it can be changed by Users" });

        string text = output.ToString();
        Assert.Equal(0, rc);
        Assert.Contains("Microsoft Defender Antivirus", text);
        Assert.Contains("real-time protection : NO", text);
        Assert.Contains("definitions current  : yes", text);
        Assert.Contains("Vendor list: 1 publisher(s) from integrations/security-vendors.json", text);
        Assert.Contains("Problem: security-vendors.local.json not loaded", text);
        Assert.Contains("docs/AV_COEXISTENCE.md", text);
        Assert.Contains("changes nothing about any product", text);
    }

    [Fact]
    public void The_command_exits_1_when_nothing_is_protecting_the_PC()
    {
        var output = new StringWriter();
        var cfg = new IntegrationsConfig();
        cfg.SecurityProducts.ProtectFromContainment = false;
        cfg.DefenderEvents.Enabled = false;

        int rc = SecurityProductsCommandLine.Run(cfg, output, new ScriptedProbe { Next = Report() },
            _ => throw new InvalidOperationException("the list is not read when the switch is off"), _ => Array.Empty<string>());

        string text = output.ToString();
        Assert.Equal(1, rc);
        Assert.Contains("None found.", text);
        Assert.Contains("protectFromContainment is false", text);
        Assert.Contains("not read (integrations.defenderEvents.enabled is false)", text);
    }

    [Fact]
    public void The_command_line_knows_the_new_command_and_runs_it_alone()
    {
        Assert.Equal(LaunchMode.SecurityProducts, LaunchModes.Resolve(new[] { "--security-products" }, runningAsService: false));
        Assert.Equal(LaunchMode.SecurityProducts, LaunchModes.Resolve(new[] { "--config", "x.json", "--SECURITY-PRODUCTS" }, runningAsService: false));
        Assert.Equal(LaunchMode.Invalid, LaunchModes.Resolve(new[] { "--security-products", "--selftest" }, runningAsService: false));
        Assert.Contains("--security-products", LaunchModes.Problem(new[] { "--security-product" }));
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
