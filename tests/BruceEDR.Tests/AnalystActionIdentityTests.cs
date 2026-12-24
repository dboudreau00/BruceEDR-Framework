using System.Text.RegularExpressions;
using System.Diagnostics;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Analyst Suspend/Resume/Kill from the GUI, console or control API act on a row that can
/// outlive its process. These run against a real child process the test owns, tracked under
/// a different name, so a regression can only ever touch that child.
/// </summary>
public sealed class AnalystActionIdentityTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();
    private readonly List<Process> _children = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
        foreach (var c in _children)
        {
            try { ResponseManager.ResumeProcess(c.Id); } catch { }
            try { if (!c.HasExited) c.Kill(entireProcessTree: true); } catch { }
            c.Dispose();
        }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private Process StartBystander()
    {
        var child = Process.Start(new ProcessStartInfo("ping.exe", "-n 120 127.0.0.1")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
        }) ?? throw new InvalidOperationException("could not start ping.exe");
        _children.Add(child);
        return child;
    }

    private sealed class Sink : BruceEDR.Telemetry.IEventSink
    {
        private readonly List<BruceEDR.Telemetry.BruceEvent> _events = new();
        public void Emit(BruceEDR.Telemetry.BruceEvent e) { lock (_events) _events.Add(e); }
        public List<BruceEDR.Telemetry.BruceEvent> All() { lock (_events) return _events.ToList(); }
        public void Dispose() { }
    }

    private BruceHost NewHost(Sink? sink = null, int warn = 40)
    {
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = warn, QuarantineThreshold = 70, TrustDiscount = 30 },
            _ => false,
            new EngineDependencies { ResolveProcessName = null });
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

    // The start time a kernel start event would carry for this process.
    private static DateTime StartOf(int pid)
    {
        using var p = Process.GetProcessById(pid);
        return p.StartTime.ToUniversalTime();
    }

    private static void Track(BruceHost host, int pid, string name, DateTime? startedUtc = null)
    {
        host.Submit(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name,
            ImagePath = @"C:\t\" + name, TimestampUtc = startedUtc ?? StartOf(pid),
        });
        var sw = Stopwatch.StartNew();
        while (!host.Info(pid).Ok && sw.ElapsedMilliseconds < 5000) Thread.Sleep(10);
        Assert.True(host.Info(pid).Ok, $"pid {pid} was never tracked");
    }

    [Fact]
    public void Analyst_kill_refuses_a_pid_now_owned_by_another_process()
    {
        var child = StartBystander();
        var host = NewHost();
        Track(host, child.Id, "stealer.exe");

        var r = host.Kill(child.Id);

        Assert.False(r.Ok);
        Assert.Contains("pid reused", r.Message);
        Assert.False(child.WaitForExit(300), "the bystander process was killed");
    }

    [Fact]
    public void Analyst_suspend_and_resume_refuse_a_pid_now_owned_by_another_process()
    {
        var child = StartBystander();
        var host = NewHost();
        Track(host, child.Id, "stealer.exe");

        var suspended = host.Suspend(child.Id);
        var resumed = host.Resume(child.Id);

        Assert.False(suspended.Ok);
        Assert.Contains("pid reused", suspended.Message);
        Assert.False(resumed.Ok);
        Assert.Contains("pid reused", resumed.Message);
    }

    [Fact]
    public void Info_on_a_listed_entry_shows_that_process_and_not_the_next_holder_of_its_pid()
    {
        var host = NewHost(warn: 1);   // so that one finding is enough for the entry to be listed
        var first = new DateTime(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
        const int pid = 70002;
        Track(host, pid, "first.exe", first);
        // A read of a browser's saved logins, so that the entry scores enough to be listed.
        host.Submit(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = pid, ProcessName = "first.exe", TimestampUtc = first.AddSeconds(1),
            FilePath = @"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        });
        Assert.True(SpinWait.SpinUntil(() => host.ListProfiles(false).Any(p => p.Pid == pid), TimeSpan.FromSeconds(10)));
        long generation = host.ListProfiles(false).Single(p => p.Pid == pid).Generation;
        host.Submit(new Signal { Kind = SignalKind.ProcessStop, Pid = pid, TimestampUtc = first.AddSeconds(5) });
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "second.exe", ImagePath = @"C:\t\second.exe", TimestampUtc = first.AddSeconds(9) });

        Assert.True(SpinWait.SpinUntil(() => host.Info(pid).Message.Contains("second.exe"), TimeSpan.FromSeconds(10)));
        Assert.Contains("first.exe", host.Info(pid, generation).Message);
    }

    [Fact]
    public void Analyst_kill_still_ends_the_process_it_is_tracking()
    {
        var child = StartBystander();
        var host = NewHost();
        Track(host, child.Id, "PING.EXE");

        var r = host.Kill(child.Id);

        Assert.True(r.Ok, r.Message);
        Assert.True(child.WaitForExit(5000));
    }
    // Puts the tracked process on the verdict list (monitor mode only reports) and returns the row the
    // analyst would see, with its generation.
    private static ProfileSnapshot Flag(BruceHost host, int pid, DateTime at)
    {
        host.Submit(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = at.AddSeconds(1),
            FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        });
        host.Submit(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = at.AddSeconds(2),
            FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip",
        });
        ProfileSnapshot? row = null;
        var sw = Stopwatch.StartNew();
        while (row is null && sw.ElapsedMilliseconds < 5000)
        {
            row = host.ListProfiles(onlyContained: false).FirstOrDefault(s => s.Pid == pid);
            if (row is null) Thread.Sleep(10);
        }
        Assert.NotNull(row);
        return row!;
    }

    private static void WaitUntil(Func<bool> condition)
    {
        var sw = Stopwatch.StartNew();
        while (!condition() && sw.ElapsedMilliseconds < 5000) Thread.Sleep(10);
        Assert.True(condition(), "the engine never got there");
    }

    [Fact]
    public void A_stale_row_is_refused_once_its_pid_belongs_to_another_process_even_one_with_the_same_name()
    {
        // The row was PING.EXE; Windows then gave its pid to another PING.EXE. The 3.3.0 name check passed
        // that, because it compared the live name with the engine's CURRENT profile, the new owner's.
        var child = StartBystander();
        var host = NewHost();
        var started = StartOf(child.Id);
        Track(host, child.Id, "PING.EXE", started);
        var row = Flag(host, child.Id, started);

        host.Submit(new Signal { Kind = SignalKind.ProcessStop, Pid = child.Id, ProcessName = "PING.EXE", TimestampUtc = started.AddSeconds(30) });
        host.Submit(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = child.Id, ProcessName = "PING.EXE",
            ImagePath = @"C:\t\PING.EXE", TimestampUtc = started.AddMinutes(1),
        });
        WaitUntil(() => host.Info(child.Id).Ok && !host.ListProfiles(false).Any(s => s.Generation == row.Generation && !s.Exited));

        var byRow = new[] { host.Kill(child.Id, row.Generation), host.Suspend(child.Id, row.Generation), host.Resume(child.Id, row.Generation) };
        foreach (var r in byRow)
        {
            Assert.False(r.Ok);
            Assert.Contains($"pid {child.Id} now belongs to another process", r.Message);
        }

        // A bare pid goes to the process BruceEDR follows there now. That one claims to have started a
        // minute after the real process did, so the handle check refuses it too, whatever the name.
        var bare = host.Kill(child.Id);
        Assert.False(bare.Ok);
        Assert.Contains("pid reused", bare.Message);

        Assert.False(child.WaitForExit(300), "the bystander process was killed");
        Assert.NotEqual(true, ResponseManager.IsFrozen(child.Id));
    }

    [Fact]
    public void A_row_whose_pid_BruceEDR_no_longer_follows_is_refused_instead_of_acting_unchecked()
    {
        var child = StartBystander();
        var host = NewHost();

        var r = host.Kill(child.Id, generation: 424242);

        Assert.False(r.Ok);
        Assert.Contains($"BruceEDR no longer follows pid {child.Id}", r.Message);
        Assert.False(child.WaitForExit(300), "the bystander process was killed");
    }

    [Fact]
    public void A_row_whose_process_has_ended_is_not_acted_on()
    {
        var child = StartBystander();
        var host = NewHost();
        var started = StartOf(child.Id);
        Track(host, child.Id, "PING.EXE", started);
        var row = Flag(host, child.Id, started);
        host.Submit(new Signal { Kind = SignalKind.ProcessStop, Pid = child.Id, ProcessName = "PING.EXE", TimestampUtc = started.AddSeconds(30) });
        WaitUntil(() => host.ListProfiles(false).Any(s => s.Generation == row.Generation && s.Exited));

        var suspended = host.Suspend(child.Id, row.Generation);
        var killed = host.Kill(child.Id, row.Generation);

        Assert.False(suspended.Ok);
        Assert.Contains("has already exited", suspended.Message);
        Assert.False(killed.Ok);
        Assert.False(child.WaitForExit(300), "the bystander process was killed");
        Assert.NotEqual(true, ResponseManager.IsFrozen(child.Id));
    }

    [Fact]
    public void The_rows_own_process_is_still_suspended_resumed_and_ended()
    {
        var child = StartBystander();
        var host = NewHost();
        var started = StartOf(child.Id);
        Track(host, child.Id, "PING.EXE", started);
        var row = Flag(host, child.Id, started);

        var suspended = host.Suspend(child.Id, row.Generation);
        Assert.True(suspended.Ok, suspended.Message);
        var resumed = host.Resume(child.Id, row.Generation);
        Assert.True(resumed.Ok, resumed.Message);
        var killed = host.Kill(child.Id, row.Generation);
        Assert.True(killed.Ok, killed.Message);
        Assert.True(child.WaitForExit(5000));
    }

    [Fact]
    public void The_response_checks_the_start_time_on_the_handle_it_acts_on()
    {
        // Same name, different process: only the creation time tells them apart.
        var child = StartBystander();
        var started = StartOf(child.Id);

        var wrong = ResponseManager.SuspendProcess(child.Id, new ProcessIdentity("PING.EXE", started.AddMinutes(-5)));
        Assert.False(wrong.Ok);
        Assert.Contains("pid reused", wrong.Message);
        Assert.NotEqual(true, ResponseManager.IsFrozen(child.Id));
        Assert.False(ResponseManager.KillProcess(child.Id, new ProcessIdentity("PING.EXE", started.AddMinutes(-5))).Ok);
        Assert.False(child.WaitForExit(300), "the bystander process was killed");

        var right = ResponseManager.SuspendProcess(child.Id, new ProcessIdentity("PING.EXE", started));
        Assert.True(right.Ok, right.Message);
        Assert.True(ResponseManager.ResumeProcess(child.Id, new ProcessIdentity("PING.EXE", started)).Ok);
    }
    [Fact]
    public void Every_analyst_action_writes_what_came_of_it_to_the_event_feed()
    {
        // Suspend, Release and End used to leave nothing in Live events: the only trace was a toast.
        var child = StartBystander();
        var sink = new Sink();
        var host = NewHost(sink);
        var started = StartOf(child.Id);
        Track(host, child.Id, "PING.EXE", started);
        var row = Flag(host, child.Id, started);

        Assert.True(host.Suspend(child.Id, row.Generation).Ok);
        Assert.True(host.Resume(child.Id, row.Generation).Ok);
        Assert.False(host.Kill(child.Id, row.Generation + 1000).Ok);

        var actions = sink.All().Where(e => e.Trigger.StartsWith("Analyst action", StringComparison.Ordinal)).ToList();
        Assert.Contains(actions, e => e.Level == "ACTION" && e.Trigger == BruceHost.AnalystActionTrigger && e.Pid == child.Id &&
                                      e.Message.StartsWith($"analyst suspend of pid {child.Id} (PING.EXE): ", StringComparison.Ordinal) &&
                                      e.IncidentId == row.IncidentId);
        // Without administrator rights netsh cannot be asked about the firewall block, and the release says it is incomplete.
        Assert.Contains(actions, e => (e.Trigger == BruceHost.AnalystActionTrigger &&
                                       e.Message.StartsWith($"analyst release of pid {child.Id} (PING.EXE): ", StringComparison.Ordinal)) ||
                                      (e.Trigger == BruceHost.AnalystActionIncompleteTrigger &&
                                       e.Message.StartsWith($"analyst release of pid {child.Id} (PING.EXE) only partly done: ", StringComparison.Ordinal)));
        Assert.Contains(actions, e => e.Trigger == BruceHost.AnalystActionFailedTrigger &&
                                      e.Message.Contains($"analyst end of pid {child.Id} FAILED: ", StringComparison.Ordinal));
        Assert.False(child.WaitForExit(300), "the bystander process was killed");
    }

    [Fact]
    public void A_release_that_left_the_firewall_block_in_place_is_reported_as_incomplete_not_as_success()
    {
        var partial = ActionResult.Partial("pid 1 resumed; WARNING: the outbound firewall block could not be removed");
        Assert.True(partial.Ok);
        Assert.True(partial.Incomplete);
        Assert.False(ActionResult.Success("pid 1 resumed").Incomplete);

        string host = File.ReadAllText(ProcessIdentityTests.RepoFile("Core", "BruceHost.cs"));
        Assert.Contains("return ActionResult.Partial(", host);
        Assert.Contains("r.Incomplete ? AnalystActionIncompleteTrigger", host);
    }
}
