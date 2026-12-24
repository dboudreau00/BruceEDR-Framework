using System.Text;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Intel;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A program chooses its own command line, and every verdict event carries it with secrets removed. A text shaped like a token
/// whose first part decodes to {"\ud800":1} made that check throw on the detection thread: the verdict was never written, and in
/// enforce mode the program was never suspended. Whatever the text, the verdict is written and acted on.
/// </summary>
public sealed class VerdictAlwaysReportedTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    public void Dispose() { foreach (var h in _hosts) try { h.Dispose(); } catch { } }

    private sealed class Sink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private static string Token()
        => Convert.ToBase64String(Encoding.ASCII.GetBytes("{\"\\ud800\":1}")).TrimEnd('=').Replace('+', '-').Replace('/', '_') + ".AAAA.";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_crafted_command_line_neither_hides_a_verdict_nor_stops_the_containment(bool monitorOnly)
    {
        var sink = new Sink();
        var log = new Logger(sink);
        int suspends = 0;
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 },
            _ => false, new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = monitorOnly, RefuseContainment = _ => null,
            Playbook = new Playbook(new[] { new PlaybookRule { Name = "test-rule", MinScore = 40, Actions = new[] { PlaybookAction.Suspend } } }),
            SuspendProcess = (p, _) => { Interlocked.Increment(ref suspends); return ActionResult.Success($"pid {p} suspended"); }
        });
        _hosts.Add(host);
        host.Start();
        var t = DateTime.UtcNow;
        const int pid = 91005;
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "loot.exe", ImagePath = @"C:\NoSuch\loot.exe", CommandLine = "loot.exe " + Token(), TimestampUtc = t });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, ProcessName = "loot.exe", TimestampUtc = t.AddSeconds(1), FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, ProcessName = "loot.exe", TimestampUtc = t.AddSeconds(2), FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });

        bool Reported() => sink.All().Any(e => e.Level == "QUARANTINE" && e.Pid == pid);
        Assert.True(SpinWait.SpinUntil(() => Reported() && (monitorOnly || Volatile.Read(ref suspends) == 1), 10_000),
            $"reported: {Reported()}, suspends: {suspends}, errors: {string.Join(" | ", sink.All().Where(e => e.Level == "ERROR").Select(e => e.Message))}");
        Assert.Equal(monitorOnly ? 0 : 1, suspends);
        Assert.DoesNotContain(sink.All(), e => e.Level == "ERROR");
    }

    [Fact]
    public void A_token_whose_header_cannot_be_compared_is_not_a_token_and_nothing_throws()
    {
        Assert.False(SecretScanner.LooksLikeJwt(Token()));
        Assert.Empty(SecretScanner.Scan("x " + Token()));
        // The rules after the one that failed still run: the AWS key is still removed.
        string line = Logger.EventCommandLine("tool.exe " + Token() + " --key AKIA" + "IOSFODNN7EXAMPLQ");
        Assert.DoesNotContain("AKIA" + "IOSFODNN7EXAMPLQ", line);
    }

    [Fact]
    public void The_source_of_the_scanner_is_text()
    {
        // It held a raw zero byte, so git, editors and search tools took the file for a binary and showed none of its changes.
        Assert.DoesNotContain((byte)0, File.ReadAllBytes(TeachingFixtures.RepoFile("intel", "SecretScanner.cs")));
    }
}
