using System.Runtime.InteropServices;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Monitoring;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// What the monitors see less of than they said: keys pushed out of the registry table, events Windows threw away, the registry
/// monitor on its fallback, a COM handler key, and repeats held back after the clock was put back. No session is opened here.
/// </summary>
public sealed class MonitorHonestyTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 24, 1, 0, 0, DateTimeKind.Utc);
    private const string Run = @"\REGISTRY\USER\S-1-5-21-1111111111-2222222222-3333333333-1001\Software\Microsoft\Windows\CurrentVersion\Run";

    private readonly List<BruceHost> _hosts = new();
    public void Dispose() { foreach (var h in _hosts) try { h.Dispose(); } catch { } }

    private sealed class Sink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public List<string> Warnings { get { lock (_events) return _events.Where(e => e.Level == "WARN").Select(e => e.Message).ToList(); } }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private BruceHost NewHost()
    {
        var log = new Logger(new Sink(), TextWriter.Null, null);
        var host = new BruceHost(
            new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false),
            new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())),
            new NullScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true });
        _hosts.Add(host);
        return host;
    }

    // ------------------------------------------------------------------ registry keys pushed out of the table

    [Theory]
    [InlineData(0)]
    [InlineData(200)]
    [InlineData(2000)]
    public void Other_open_keys_never_push_the_Run_key_out(int others)
    {
        var signals = new List<Signal>();
        using var monitor = new RegistryMonitor(signals.Add, new Logger(new Sink(), TextWriter.Null, null), new ManualClock(T0));
        monitor.StartWithRetry(_ => { });
        var keys = new RegistryMonitor.RegistryPaths(100);

        monitor.OnProviderEvent(new ProviderRegistryEvent(2, 10, "tool", T0, 1, 0, null, Run, null, null, 0, 0), keys);
        for (int i = 0; i < others; i++)
            monitor.OnProviderEvent(new ProviderRegistryEvent(2, 10, "tool", T0, (ulong)(100 + i), 0, null, @"\REGISTRY\MACHINE\SOFTWARE\Vendor", null, null, 0, 0), keys);
        monitor.OnProviderEvent(new ProviderRegistryEvent(5, 10, "tool", T0, 1, 0, null, null, null, "Updater", 0, 0), keys);

        Assert.EndsWith(@"\CurrentVersion\Run\Updater", Assert.Single(signals).RegistryKey);
    }

    [Fact]
    public void A_kept_key_is_forgotten_when_it_is_closed_or_its_object_is_opened_as_another_key()
    {
        foreach (bool close in new[] { true, false })
        {
            var keys = new RegistryMonitor.RegistryPaths(10);
            keys.Open(1, 0, null, Run);
            for (ulong i = 100; i < 200; i++) keys.Open(i, 0, null, @"\REGISTRY\MACHINE\SOFTWARE\Vendor");
            Assert.Equal(Run, keys.Get(1));
            if (close) keys.Close(1); else keys.Open(1, 0, null, @"\REGISTRY\MACHINE\SOFTWARE\Other");
            for (ulong i = 300; i < 400; i++) keys.Open(i, 0, null, @"\REGISTRY\MACHINE\SOFTWARE\Vendor");
            Assert.Null(keys.Get(1));
        }
    }

    [Fact]
    public void Watched_keys_are_bounded_too()
    {
        var keys = new RegistryMonitor.RegistryPaths(10);
        for (ulong i = 1; i <= 1000; i++) keys.Open(i, 0, null, Run);
        Assert.True(Enumerable.Range(1, 1000).Count(i => keys.Get((ulong)i) is not null) <= 30);
        Assert.Equal(Run, keys.Get(1));   // the one that was open first is the one that stays
    }

    [Theory]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", true)]            // AppInit_DLLs
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", true)]       // EnableLUA
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Terminal Server", true)]                    // fDenyTSConnections
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa", true)]
    [InlineData(@"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Environment", true)]                                    // UserInitMprLogonScript
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Vendor", true)]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Vendor", false)]
    [InlineData("", false)]
    public void A_key_is_kept_when_a_write_into_it_could_be_a_signal(string key, bool kept)
        => Assert.Equal(kept, RegistryMonitor.HoldsWatchedValues(key));

    // ------------------------------------------------------------------ events Windows threw away

    [Fact]
    public void Lost_events_are_counted_and_said_once_for_each_episode()
    {
        var sink = new Sink();
        var pump = new EtwPump("Registry event session 'X'", new Logger(sink, TextWriter.Null, null));
        pump.CheckLost(() => 0);
        Assert.Equal(0, pump.Health.EventsLost);
        Assert.Empty(sink.Warnings);

        pump.CheckLost(() => 250);
        pump.CheckLost(() => 900);
        Assert.Equal(900, pump.Health.EventsLost);
        Assert.True(pump.Health.Alive);
        string warning = Assert.Single(sink.Warnings);
        Assert.Contains("Registry event session 'X'", warning);
        Assert.Contains("250 event(s)", warning);

        for (int i = 0; i < EtwPump.QuietChecks; i++) pump.CheckLost(() => 900);
        pump.CheckLost(() => 901);
        Assert.Equal(2, sink.Warnings.Count);
    }

    [Fact]
    public void A_new_session_counts_from_zero_and_the_total_goes_on()
    {
        var pump = new EtwPump("X", new Logger(new Sink(), TextWriter.Null, null));
        pump.CheckLost(() => 500);
        pump.CheckLost(() => 20);      // restarted: 20 of the new session
        pump.CheckLost(() => null);    // no session at the moment
        pump.CheckLost(() => throw new COMException("the session is gone"));
        pump.CheckLost(() => 25);
        Assert.Equal(525, pump.Health.EventsLost);
    }

    [Fact]
    public void Whole_buffers_are_counted_apart_and_said_in_the_same_warning()
    {
        var sink = new Sink();
        var pump = new EtwPump("X", new Logger(sink, TextWriter.Null, null));
        pump.CheckLost(() => 0, () => 0);
        Assert.Empty(sink.Warnings);
        pump.CheckLost(() => 0, () => 3);
        pump.CheckLost(() => 40, () => 5);
        pump.CheckLost(() => 40, () => 1);                                      // a new session
        pump.CheckLost(() => 40, () => throw new COMException("no answer"));    // the events are still read
        Assert.Equal((40, 6), (pump.Health.EventsLost, pump.Health.BuffersLost));
        string warning = Assert.Single(sink.Warnings);
        Assert.Contains("3 whole buffer(s)", warning);
        Assert.Contains("does not say how many", warning);
        Assert.DoesNotContain("event(s)", warning);

        for (int i = 0; i < EtwPump.QuietChecks; i++) pump.CheckLost(() => 40, () => 1);
        pump.CheckLost(() => 41, () => 2);
        Assert.Contains("1 event(s) that came faster than they could be read (41 since monitoring began) and 1 whole buffer(s)", sink.Warnings[1]);
    }

    [Fact]
    public void The_query_reads_the_member_Windows_fills_and_a_missing_session_is_no_answer()
    {
        // evntrace.h on x64: the 48 bytes of WNODE_HEADER, then the counters.
        int At(string member) => (int)Marshal.OffsetOf<BruceEDR.Native.NativeMethods.EVENT_TRACE_PROPERTIES>(member);
        Assert.Equal((48, 88, 100, 104, 116), (At("BufferSize"), At("EventsLost"), At("RealTimeBuffersLost"), At("LoggerThreadId"), At("LoggerNameOffset")));
        Assert.Equal(120, Marshal.SizeOf<BruceEDR.Native.NativeMethods.EVENT_TRACE_PROPERTIES>());
        Assert.Null(EtwSessionSupport.BuffersLost("BruceEDR-Test-" + Guid.NewGuid().ToString("N")));
    }

    [Theory]
    [InlineData(1204, 0, "1,204")]
    [InlineData(0, 1, "1 buffer")]
    [InlineData(12, 3, "12 + 3 buffers")]
    public void The_status_bar_never_adds_buffers_to_events(long events, long buffers, string text)
    {
        var before = System.Globalization.CultureInfo.CurrentCulture;
        System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.InvariantCulture;
        try { Assert.Equal(text, BruceEDR.Gui.ViewModels.DroppedEvents.Text(events, buffers)); }
        finally { System.Globalization.CultureInfo.CurrentCulture = before; }
        Assert.Equal(buffers > 0, BruceEDR.Gui.ViewModels.DroppedEvents.Hint(buffers).Contains("whole buffers"));
    }

    private sealed class LossyMonitor : IMonitorHealth
    {
        private int _checks;
        public MonitorHealth Health => new("lossy", MonitorState.Running, "", null, false) { EventsLost = _checks * 7, BuffersLost = _checks };
        public void CheckLostEvents() => _checks++;
    }

    [Fact]
    public void The_host_shows_what_Windows_threw_away_beside_its_own_dropped_count()
    {
        var host = NewHost();
        host.AddMonitorForHealth(new LossyMonitor());
        host.AddMonitorForHealth(new LossyMonitor());
        Assert.Equal(0, host.StatsSnapshot().EventsLost);
        host.CheckLostEvents();
        Assert.Equal(14, host.StatsSnapshot().EventsLost);
        Assert.Equal(0, host.StatsSnapshot().SignalsDropped);
        Assert.Equal(2, host.StatsSnapshot().BuffersLost);
        Assert.Contains("eventsLost=14 buffersLost=2", host.Stats());
    }

    // ------------------------------------------------------------------ the registry monitor on its fallback

    [Fact]
    public void The_registry_monitor_on_its_fallback_is_a_coverage_gap_until_the_provider_is_back()
    {
        var sink = new Sink();
        using var monitor = new RegistryMonitor(_ => { }, new Logger(sink, TextWriter.Null, null));
        var host = NewHost();
        host.AddMonitorForHealth(monitor);

        monitor.StartWithRetry(_ => { });
        Assert.Empty(host.CoverageGaps);

        monitor.StartWithRetry(provider => { if (provider) throw new COMException("test", unchecked((int)0x800705AA)); });
        Assert.True(monitor.Health.Alive);
        Assert.Contains("Run key, are NOT seen", Assert.Single(host.CoverageGaps));
        Assert.Contains(sink.Warnings, w => w.Contains("kernel registry events instead"));

        monitor.StartWithRetry(_ => { });
        Assert.Empty(host.CoverageGaps);
    }

    // ------------------------------------------------------------------ the monitor's filter and the shipped rules

    [Theory]
    [InlineData(@"HKU\S-1-5-21-1-2-3-1001\Software\Classes\CLSID\{00000000-0000-0000-0000-000000000001}\InprocHandler32")]
    [InlineData(@"HKU\S-1-5-21-1-2-3-1001\Software\Classes\CLSID\{00000000-0000-0000-0000-000000000001}\InprocServer32")]
    [InlineData(@"HKU\S-1-5-21-1-2-3-1001\Software\Classes\CLSID\{00000000-0000-0000-0000-000000000001}\LocalServer32")]
    [InlineData(@"HKU\S-1-5-21-1-2-3-1001\Software\Classes\CLSID\{00000000-0000-0000-0000-000000000001}\TreatAs")]
    [InlineData(@"HKU\S-1-5-21-1-2-3-1001\Software\Classes\ms-settings\shell\open\command")]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\x")]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services\x\ImagePath")]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\x.exe\Debugger")]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\x.exe\MonitorProcess")]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell")]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs")]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Control\Session Manager\AppCertDlls\x")]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x")]
    public void A_key_that_a_shipped_rule_names_passes_the_monitors_filter(string path)
    {
        var signals = new List<Signal>();
        using var monitor = new RegistryMonitor(signals.Add, new Logger(new Sink(), TextWriter.Null, null), new ManualClock(T0));
        int cut = path.Contains(@"\Exclusions\") ? path.IndexOf(@"\C:", StringComparison.Ordinal) : path.LastIndexOf('\\');
        monitor.Record(10, "tool", T0, path[..cut], path[(cut + 1)..], "set-value");
        Assert.Single(signals);
    }

    // ------------------------------------------------------------------ the clock put back

    [Fact]
    public void A_repeat_after_the_clock_was_put_back_is_admitted_and_then_held_back_as_usual()
    {
        var clock = new ManualClock(T0);
        var dedupe = new SignalDeduplicator(clock, TimeSpan.FromSeconds(5), capacity: 2);
        Assert.True(dedupe.ShouldEmit("a"));
        Assert.True(dedupe.ShouldEmit("b"));
        clock.Set(T0.AddHours(-12));
        Assert.True(dedupe.ShouldEmit("a"));
        Assert.False(dedupe.ShouldEmit("a"));
        Assert.True(dedupe.ShouldEmit("c"));    // full: what the old clock stamped goes, the fresh key stays
        Assert.False(dedupe.ShouldEmit("a"));
    }
}
