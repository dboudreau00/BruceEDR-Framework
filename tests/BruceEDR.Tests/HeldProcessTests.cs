using System.Diagnostics;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Native;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Any program of the same user can resume a process BruceEDR suspended, and the second process of a malware does. BruceEDR went on
/// showing "Suspended" for a process that ran. An event from such a process now makes BruceEDR look at it, and a contained one is
/// suspended again. Real processes, all of them ping.exe children of this test.
/// </summary>
[Collection("Exclusive suspension ledger")]
public sealed class HeldProcessTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    private readonly List<Process> _children = new();

    public void Dispose()
    {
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
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public string Actions() => string.Join(" | ", All().Where(e => e.Level == "ACTION").Select(e => e.Message));
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner { public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>(); }

    private static bool Until(Func<bool> condition, int ms = 15_000) => SpinWait.SpinUntil(condition, ms);

    private Process StartPing()
    {
        var child = Process.Start(new ProcessStartInfo("ping.exe", "-n 120 127.0.0.1")
        {
            CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true
        })!;
        _children.Add(child);
        while (child.StandardOutput.ReadLine() is { Length: 0 }) { }   // it runs once it prints
        return child;
    }

    private BruceHost NewHost(Sink sink, bool monitorOnly = false)
    {
        var log = new Logger(sink, TextWriter.Null, null);
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = monitorOnly, RefuseContainment = _ => null,
            Playbook = new Playbook(new[] { new PlaybookRule { Name = "t", MinScore = 70, Actions = new[] { PlaybookAction.Suspend } } })
        });
        _hosts.Add(host);
        host.Start();
        return host;
    }

    // No image path, so nothing here asks the firewall anything.
    private static ProfileSnapshot Convict(BruceHost host, Process child)
    {
        var start = child.StartTime.ToUniversalTime();
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = child.Id, ProcessName = "PING.EXE", TimestampUtc = start });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = child.Id, TimestampUtc = start.AddMilliseconds(1), FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = child.Id, TimestampUtc = start.AddMilliseconds(2), FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });
        Assert.True(Until(() => Row(host, child).Contained), "there was no contain verdict");
        return Row(host, child);
    }

    private static ProfileSnapshot Row(BruceHost host, Process child)
    {
        Until(() => host.ListProfiles(false).Any(p => p.Pid == child.Id));
        return host.ListProfiles(false).First(p => p.Pid == child.Id);
    }

    private (BruceHost Host, Process Child, Sink Sink) Contained()
    {
        var child = StartPing();
        var sink = new Sink();
        var host = NewHost(sink);
        Convict(host, child);
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == true), "the verdict did not freeze the child: " + sink.Actions());
        return (host, child, sink);
    }

    /// <summary>What any program of the same user can do to it, with no special rights.</summary>
    private static void AnotherProgramResumes(Process child)
    {
        Assert.Equal(0, NativeMethods.NtResumeProcess(child.Handle));
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == false), "the child did not run again");
    }

    /// <summary>An event of the process from a time at which it should have stood still, dealt with by the detection thread when this returns.</summary>
    private static void ItActs(BruceHost host, Process child, int secondsFromNow = 5)
    {
        long before = host.SignalsProcessed;
        host.Submit(new Signal
        {
            Kind = SignalKind.NetworkConnect, Pid = child.Id, RemoteAddress = "192.0.2.1", RemotePort = 443, TimestampUtc = DateTime.UtcNow.AddSeconds(secondsFromNow)
        });
        Assert.True(Until(() => host.SignalsProcessed > before));
        host.ListProfiles(false);
    }

    [Fact]
    public void A_contained_process_that_another_program_resumed_is_suspended_again()
    {
        var (host, child, sink) = Contained();
        AnotherProgramResumes(child);

        ItActs(host, child);

        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == true), "it runs on, shown as suspended: " + sink.Actions());
        Assert.True(Row(host, child).SuspendedByAnalyst);
        Assert.Contains(sink.All(), e => e.Level == "ACTION" && e.Pid == child.Id && e.Message.Contains("another program resumed it"));

        // One release lets it run, however often it was suspended: the count of what BruceEDR holds is the one Windows keeps.
        Assert.Equal(1, ResponseManager.SuspendsHeld(child.Id));
        var released = host.Resume(child.Id, Row(host, child).Generation);
        Assert.True(released.Ok, released.Message);
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == false), "one release did not let it run");
    }

    [Fact]
    public void A_process_suspended_before_it_ever_ran_counts_as_suspended()
    {
        // Its first thread is not parked yet, so its state does not say "suspended", and it cannot run all the same.
        for (int i = 0; i < 15; i++)
        {
            var child = Process.Start(new ProcessStartInfo("ping.exe", "-n 120 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
            _children.Add(child);
            Assert.True(ResponseManager.SuspendProcess(child.Id).Ok);
            Assert.True(ResponseManager.IsFrozen(child.Id));
            Assert.True(ResponseManager.ResumeProcess(child.Id).Ok);
            Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == false), "it was released and still counts as suspended");
        }
    }

    [Fact]
    public void A_process_the_owner_released_is_never_suspended_again()
    {
        var (host, child, sink) = Contained();
        var released = host.Resume(child.Id, Row(host, child).Generation);
        Assert.True(released.Ok, released.Message);
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == false));

        for (int i = 1; i <= 3; i++) ItActs(host, child, 5 * i);

        Assert.NotEqual(true, ResponseManager.IsFrozen(child.Id));
        Assert.Equal(0, ResponseManager.SuspendsHeld(child.Id));
        Assert.DoesNotContain(sink.All(), e => e.Message.Contains("another program resumed it"));
    }

    [Fact]
    public void With_automatic_response_off_it_is_reported_and_no_longer_shown_as_suspended()
    {
        var (host, child, sink) = Contained();
        host.SetMonitorOnly(true);
        AnotherProgramResumes(child);

        ItActs(host, child);

        Assert.NotEqual(true, ResponseManager.IsFrozen(child.Id));
        var row = Row(host, child);
        Assert.False(row.SuspendedByAnalyst, "it runs, and the row still says it is suspended");
        Assert.True(row is { Contained: true, ContainmentSkipped: true }, "monitor mode suspends nothing, so this is a 'would contain'");
        Assert.Contains(sink.All(), e => e.Level == "ACTION" && e.Pid == child.Id && e.Message.Contains("another program resumed it"));
    }

    [Fact]
    public void A_process_the_analyst_suspended_is_reported_and_can_be_suspended_again()
    {
        var child = StartPing();
        var sink = new Sink();
        var host = NewHost(sink, monitorOnly: true);
        var row = Convict(host, child);
        Assert.True(host.Suspend(child.Id, row.Generation).Ok);
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == true));
        AnotherProgramResumes(child);

        ItActs(host, child);

        Assert.NotEqual(true, ResponseManager.IsFrozen(child.Id));   // BruceEDR suspends nothing by itself in monitor mode
        Assert.False(Row(host, child).SuspendedByAnalyst);
        Assert.Contains(sink.All(), e => e.Level == "ACTION" && e.Pid == child.Id && e.Message.Contains("another program resumed it"));

        var again = host.Suspend(child.Id, row.Generation);
        Assert.True(again.Ok, again.Message);
        Assert.DoesNotContain("already suspended", again.Message);
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == true));
    }

    [Fact]
    public void Suspend_on_a_row_whose_process_runs_again_suspends_it_instead_of_saying_it_already_is()
    {
        var (host, child, _) = Contained();
        AnotherProgramResumes(child);
        long generation = Row(host, child).Generation;

        // No event of the process came, so nothing has told BruceEDR yet. A suspend made a moment ago is taken at its word.
        Assert.True(Until(() => !host.Suspend(child.Id, generation).Message.Contains("already suspended")), "it still answers 'already suspended'");
        Assert.True(Until(() => ResponseManager.IsFrozen(child.Id) == true));
    }
}
