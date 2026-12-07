using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// On a first install the System process (pid 4) was the top row of every run, "would contain" at 110 to 190: ETW
/// charges the cache manager's write-back of other programs' files to it, so Edge's Local State, the Widgets' WebView
/// store and Discord's leveldb arrived as System reading credential stores. Checked through the host, which is what
/// the dashboard and the incident log read.
/// </summary>
public sealed class SystemProcessTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
    }

    private sealed class RecordingSink : IEventSink
    {
        public readonly List<BruceEvent> Events = new();
        public void Emit(BruceEvent e) { lock (Events) Events.Add(e); }
        public void Dispose() { }
        public bool AnyFor(int pid) { lock (Events) return Events.Any(e => e.Pid == pid && e.Level is "WARN" or "QUARANTINE"); }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private BruceHost NewHost(RecordingSink sink)
    {
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 },
            _ => false,
            new EngineDependencies { Rules = FirstInstallScoreTests.ShippedRules(), ResolveProcessName = null });
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false,
            EnableExtendedMonitors = false,
            MonitorOnly = true,
        });
        _hosts.Add(host);
        host.Start();
        return host;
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

    private static Signal Write(int pid, string path, int second) => new()
    {
        Kind = SignalKind.FileCreate, Pid = pid, ProcessName = pid == 4 ? "System" : "stealer.exe", FilePath = path, Detail = "write",
        TimestampUtc = new DateTime(2026, 12, 7, 13, 25, 0, DateTimeKind.Utc).AddSeconds(second),
    };

    private static readonly string[] Stores =
    {
        @"C:\USERS\LAB\APPDATA\LOCAL\MICROSOFT\EDGE\USER DATA\LOCAL STATE",
        @"C:\USERS\LAB\APPDATA\LOCAL\MICROSOFT\EDGE\USER DATA\DEFAULT\LOGIN DATA",
        @"C:\USERS\LAB\APPDATA\LOCAL\MICROSOFT\EDGE\USER DATA\DEFAULT\NETWORK\COOKIES",
        @"C:\USERS\LAB\APPDATA\LOCAL\PACKAGES\MICROSOFTWINDOWS.CLIENT.WEBEXPERIENCE_CW5N1H2TXYEWY\LOCALSTATE\EBWEBVIEW\DEFAULT\NETWORK\COOKIES",
        @"C:\USERS\LAB\APPDATA\ROAMING\DISCORD\LOCAL STORAGE\LEVELDB\LOG",
    };

    [Fact]
    public void The_kernel_writing_other_programs_stores_never_lists_the_System_process()
    {
        var sink = new RecordingSink();
        var host = NewHost(sink);

        int second = 0;
        foreach (var path in Stores) host.Submit(Write(4, path, second++));
        // The same writes by an ordinary process are still the theft they look like, through the same host.
        foreach (var path in Stores) host.Submit(Write(777_771, path, second++));

        Assert.True(WaitFor(() => host.ListProfiles(onlyContained: false).Any(p => p.Pid == 777_771 && p.Contained)),
            "the ordinary process reading the same stores was not flagged");
        Assert.DoesNotContain(host.ListProfiles(onlyContained: false), p => p.Pid == 4);
        Assert.False(sink.AnyFor(4), "the System process was reported");
    }
}
