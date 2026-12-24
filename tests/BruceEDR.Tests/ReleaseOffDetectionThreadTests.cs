using System.Collections.Concurrent;
using System.Diagnostics;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A release resumes the process at once and takes its firewall block away on the response worker, so that a slow firewall does not
/// hold up detection for every program. The answer still waits for the block. The processes are ping.exe children of this test, and
/// the firewall is a stand-in.
/// </summary>
[Collection("Exclusive suspension ledger")]
public sealed class ReleaseOffDetectionThreadTests : IDisposable
{
    private const int Other = 3_920_000;
    private readonly List<BruceHost> _hosts = new();
    private readonly List<Process> _children = new();
    private readonly ManualResetEventSlim _entered = new(false), _goOn = new(false);

    public void Dispose()
    {
        _goOn.Set();
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
        foreach (var c in _children)
        {
            try { ResponseManager.ResumeProcess(c.Id); } catch { }
            try { if (!c.HasExited) c.Kill(); } catch { }
            c.Dispose();
        }
    }

    private sealed class Sink : IEventSink
    {
        private readonly ConcurrentQueue<BruceEvent> _events = new();
        public void Emit(BruceEvent e) => _events.Enqueue(e);
        public BruceEvent[] All() => _events.ToArray();
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private static bool Until(Func<bool> condition) => SpinWait.SpinUntil(condition, 60_000);

    private (BruceHost Host, Process Child, Sink Sink) Suspended(Func<ActionResult> unblock)
    {
        var child = Process.Start(new ProcessStartInfo("ping.exe", "-n 300 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        _children.Add(child);
        while (child.StandardOutput.ReadLine() is { Length: 0 }) { }
        var sink = new Sink();
        var log = new Logger(sink, TextWriter.Null, null);
        var host = new BruceHost(
            new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false, new EngineDependencies { ResolveProcessName = null }),
            new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log, new BruceHostOptions
            {
                StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true, RefuseContainment = _ => null,
                ReleaseBlock = (_, _) =>
                {
                    _entered.Set();
                    _goOn.Wait(TimeSpan.FromSeconds(120));
                    return unblock();
                }
            });
        _hosts.Add(host);
        host.Start();
        host.Submit(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = child.Id, ProcessName = "PING.EXE", ImagePath = ContainmentGuard.RunningImage(child.Id)?.ImagePath ?? "",
            TimestampUtc = child.StartTime.ToUniversalTime()
        });
        Assert.True(Until(() => host.Info(child.Id).Ok));
        var frozen = host.Suspend(child.Id);
        Assert.True(frozen.Ok, frozen.Message);
        return (host, child, sink);
    }

    [Fact]
    public async Task Detection_goes_on_while_a_release_waits_for_a_slow_firewall_and_the_answer_waits_for_the_block()
    {
        var (host, child, sink) = Suspended(() => ActionResult.Success("firewall block removed"));
        var release = Task.Factory.StartNew(() => host.Resume(child.Id), TaskCreationOptions.LongRunning);
        Assert.True(_entered.Wait(60_000));

        // The firewall has not answered yet: the process runs again, and another program is looked at.
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == false));
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = Other, ProcessName = "other.exe", TimestampUtc = DateTime.UtcNow });
        Assert.True(Until(() => host.Info(Other).Message.Contains("other.exe")), "detection stood still while the firewall was asked");
        Assert.False(release.IsCompleted, "the release answered before anybody knew what became of the block");

        _goOn.Set();
        var answer = await release.WaitAsync(TimeSpan.FromSeconds(60));
        Assert.True(answer is { Ok: true, Incomplete: false }, answer.Message);
        Assert.Contains(sink.All(), e => e.Trigger == BruceHost.AnalystActionTrigger && e.Message.Contains("analyst release"));
    }

    [Fact]
    public void A_block_that_could_not_be_removed_is_still_said_in_the_answer()
    {
        var (host, child, sink) = Suspended(() => ActionResult.Fail("access denied"));
        _goOn.Set();
        var r = host.Resume(child.Id);
        Assert.True(r is { Ok: true, Incomplete: true }, r.Message);
        Assert.Contains("still has no network access", r.Message);
        Assert.Contains(sink.All(), e => e.Trigger == BruceHost.AnalystActionIncompleteTrigger);
    }

    [Fact]
    public async Task A_process_suspended_again_while_its_release_waits_for_the_firewall_is_not_shown_as_released()
    {
        var (host, child, _) = Suspended(() => ActionResult.Success("firewall block removed"));
        var release = Task.Factory.StartNew(() => host.Resume(child.Id), TaskCreationOptions.LongRunning);
        Assert.True(_entered.Wait(60_000));
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == false));
        var again = host.Suspend(child.Id);
        Assert.True(again.Ok, again.Message);

        _goOn.Set();
        var answer = await release.WaitAsync(TimeSpan.FromSeconds(60));

        var row = host.ListProfiles(false).Single(p => p.Pid == child.Id);
        Assert.True(row.SuspendedByAnalyst);
        Assert.False(row.ReleasedByAnalyst);
        Assert.True(ResponseManager.IsFrozen(child.Id));
        Assert.Contains("suspended again", answer.Message);
        Assert.True(answer.Incomplete);
    }

    [Fact]
    public async Task A_stop_while_a_release_waits_for_the_firewall_answers_and_says_what_is_open()
    {
        var (host, child, sink) = Suspended(() => ActionResult.Success("firewall block removed"));
        var release = Task.Factory.StartNew(() => host.Resume(child.Id), TaskCreationOptions.LongRunning);
        Assert.True(_entered.Wait(60_000));
        var second = Task.Factory.StartNew(() => host.Resume(child.Id), TaskCreationOptions.LongRunning);
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == false));
        host.Stop();
        Assert.Contains(sink.All(), e => e.Trigger == BruceHost.UnconfirmedAtShutdownTrigger && e.Message.Contains("firewall block"));
        _goOn.Set();
        foreach (var answer in await Task.WhenAll(release, second).WaitAsync(TimeSpan.FromSeconds(60)))
            Assert.Contains("resume", answer.Message);
    }
}
