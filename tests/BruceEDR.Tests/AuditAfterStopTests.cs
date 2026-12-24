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
/// A stop goes on without a containment step that takes too long, and that step writes its line when it is done. The log it wrote to had
/// been closed and the next run was writing the same file: two writers, two sequences, and an audit chain that read as tampered with
/// from then on. Temp files and an invented pid only.
/// </summary>
public sealed class AuditAfterStopTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "bruce-audit-after-stop-" + Guid.NewGuid().ToString("N"))).FullName;
    private string AuditFile => Path.Combine(_dir, "audit.log");

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private static BruceEvent Line(string text) => new() { Level = "INFO", Category = "system", Message = text };

    [Fact]
    public void A_line_that_comes_after_the_log_was_closed_is_not_written_into_the_next_run()
    {
        var first = new AuditLogSink(AuditFile);
        first.Emit(Line("first run"));
        first.Dispose();
        using var second = new AuditLogSink(AuditFile);
        second.Emit(Line("second run started"));

        first.Emit(Line("the first run's worker is done"));
        second.Emit(Line("second run goes on"));

        Assert.True(AuditLogSink.Verify(AuditFile, out string error), error);
        Assert.DoesNotContain("the first run's worker is done", File.ReadAllText(AuditFile));
    }

    [Fact]
    public void Stopping_during_a_containment_step_and_starting_again_leaves_the_chain_whole()
    {
        const int pid = 3_700_001;   // no such process
        using var hold = new ManualResetEventSlim(false);
        using var busy = new ManualResetEventSlim(false);
        using var done = new ManualResetEventSlim(false);
        var sink = new CompositeSink(new IEventSink[] { new AuditLogSink(AuditFile) });
        var log = new Logger(sink, TextWriter.Null, null);
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = false, RefuseContainment = _ => null,
            SuspendProcess = (p, _) => ActionResult.Success($"pid {p} suspended"), ResponseStopWait = TimeSpan.FromMilliseconds(200),
            Playbook = new Playbook(new[] { new PlaybookRule { Name = "t", MinScore = 70, Actions = new[] { PlaybookAction.Suspend, PlaybookAction.CollectTriage } } }),
            ExtendedAction = (_, _) =>
            {
                busy.Set();
                hold.Wait(TimeSpan.FromSeconds(30));
                log.Action("triage package written");
                done.Set();
            }
        });
        host.Start();
        var t = DateTime.UtcNow;
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "app.exe", TimestampUtc = t });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = t.AddMilliseconds(1), FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = t.AddMilliseconds(2), FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });
        Assert.True(busy.Wait(TimeSpan.FromSeconds(15)), "the containment step never started");
        host.Dispose();
        sink.Dispose();

        using var next = new AuditLogSink(AuditFile);
        next.Emit(Line("second run started"));
        hold.Set();
        Assert.True(done.Wait(TimeSpan.FromSeconds(15)), "the first run's step never ended");
        next.Emit(Line("second run goes on"));

        Assert.True(AuditLogSink.Verify(AuditFile, out string error), error);
        // What the step did is not lost without a word: the stop had recorded that it was still running.
        Assert.Contains("was still running when BruceEDR stopped", File.ReadAllText(AuditFile));
    }
}
