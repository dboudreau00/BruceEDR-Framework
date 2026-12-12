using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The doctor's real view of a PC. Every member only reads, so these ask this machine: a service and a task that
/// cannot exist, a service every Windows has, the session limit, free space. Nothing of BruceEDR is started.
/// </summary>
public sealed class DoctorSystemTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-doctor-real-" + Guid.NewGuid().ToString("N"));
    private readonly WindowsDoctorSystem _pc = new();

    public DoctorSystemTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void A_service_that_does_not_exist_is_not_installed_and_one_Windows_always_runs_is_running()
    {
        Assert.Equal(DoctorServiceState.NotInstalled, _pc.Service("BruceEDR-no-such-service-" + Guid.NewGuid().ToString("N")));
        Assert.Equal(DoctorServiceState.Running, _pc.Service("EventLog"));
    }

    [Fact]
    public void A_task_that_does_not_exist_is_not_found_or_unknown_and_never_an_exception()
    {
        var state = _pc.ScheduledTask("BruceEDR-no-such-task-" + Guid.NewGuid().ToString("N"));
        Assert.Contains(state, new[] { DoctorTaskState.NotFound, DoctorTaskState.Unknown });
    }

    [Fact]
    public void The_plain_facts_are_read_without_changing_anything()
    {
        Assert.True(_pc.OsVersion.Major >= 10);
        Assert.True(_pc.Is64BitOs);
        Assert.InRange(_pc.EtwSessionLimit, 32, 256);
        Assert.True(_pc.FreeBytes(_dir) > 0);
        Assert.Null(_pc.HeartbeatAge(Path.Combine(_dir, "no-heartbeat")));
        Assert.True(_pc.DirectoryExists(_dir));
        Assert.False(_pc.FileExists(Path.Combine(_dir, "nothing.json")));

        // Asking who can write to a folder creates nothing in it, and asking about a missing file does not create it.
        _ = _pc.WriteRisk(_dir);
        _ = _pc.WriteRisk(Path.Combine(_dir, "nothing.json"));
        Assert.Empty(Directory.GetFileSystemEntries(_dir));
    }

    [Fact]
    public void Listing_event_tracing_sessions_starts_none_of_BruceEDRs()
    {
        var before = _pc.EtwSessions();
        var after = _pc.EtwSessions();
        if (before is null || after is null) return;   // not listable from this account: the check reports that
        Assert.Equal(before.Count(n => n.StartsWith("BruceEDR-", StringComparison.OrdinalIgnoreCase)),
                     after.Count(n => n.StartsWith("BruceEDR-", StringComparison.OrdinalIgnoreCase)));
    }

    [Fact]
    public void The_whole_doctor_runs_against_this_PC_and_every_check_completes()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, "{ \"response\": { \"mode\": \"monitor\" } }");
        var w = new StringWriter();

        int exit = Doctor.Run(config, _dir, _pc, Doctor.Checks, w);

        string output = w.ToString();
        Assert.InRange(exit, Doctor.ExitReady, Doctor.ExitProblems);
        Assert.DoesNotContain("This check could not be completed", output);
        Assert.Contains("Result: ", output);
        Assert.Equal(new[] { config }, Directory.GetFileSystemEntries(_dir));
    }
}
