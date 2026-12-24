using System.Diagnostics;
using BruceEDR.Response;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// <c>--cleanup</c> removed BruceEDR's firewall blocks and left the processes it had suspended frozen: the count of
/// suspends lived only in the engine's memory. A small record on disk now lets cleanup resume exactly those processes
/// (same pid and same creation time) and nothing else. The only real processes touched here are this test's own
/// ping.exe children; the record is a file in a temp folder, never the machine's.
/// </summary>
[Collection("Exclusive suspension ledger")]
public sealed class CleanupResumeTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-suspended-" + Guid.NewGuid().ToString("N"));
    private readonly List<Process> _children = new();
    private string File_ => Path.Combine(_dir, "suspended.json");

    public CleanupResumeTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        SuspendLedger.Use(null);
        foreach (var c in _children)
        {
            try { ResponseManager.ResumeProcess(c.Id); } catch { }
            try { if (!c.HasExited) c.Kill(entireProcessTree: true); } catch { }
            c.Dispose();
        }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private Process StartChild()
    {
        var child = Process.Start(new ProcessStartInfo("ping.exe", "-n 120 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })
                    ?? throw new InvalidOperationException("could not start ping.exe");
        _children.Add(child);
        // Let it finish starting: a process suspended in its first milliseconds can sit with a thread that is ready
        // but not yet parked, and on a busy machine "every thread suspended" then takes long to become true.
        Thread.Sleep(300);
        return child;
    }

    private static bool WaitFor(Func<bool> condition, int millis = 20000)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < millis)
        {
            if (condition()) return true;
            Thread.Sleep(20);
        }
        return condition();
    }

    private static string? Trusted(string _) => null;

    private void Write(params SuspendRecord[] records)
        => File.WriteAllText(File_, System.Text.Json.JsonSerializer.Serialize(records, new System.Text.Json.JsonSerializerOptions { PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase }));

    // ------------------------------------------------------------------ the record

    [Fact]
    public void Records_of_processes_that_have_ended_are_dropped_at_the_start_and_the_others_kept()
    {
        var child = StartChild();
        long created = ResponseManager.CreatedFileTime(child.Id)!.Value;
        Write(new SuspendRecord(child.Id, created, "ping.exe", 1, DateTime.UtcNow),
              new SuspendRecord(3_950_000, 1234, "gone.exe", 1, DateTime.UtcNow),
              new SuspendRecord(3_950_004, 1234, "unreadable.exe", 1, DateTime.UtcNow));
        SuspendLedger.Use(File_, Trusted);
        Assert.Equal(3, SuspendLedger.Health.Records);

        SuspendLedger.DropEnded(pid => pid == 3_950_004 ? throw new IOException("access denied") : ResponseManager.CreatedFileTime(pid));

        Assert.Equal(new[] { child.Id, 3_950_004 }, SuspendLedger.Read(File_)!.Select(r => r.Pid));
        Assert.Equal(2, SuspendLedger.Health.Records);

        // The same pid with another start time is another process.
        SuspendLedger.DropEnded(_ => created + 1);
        Assert.Empty(SuspendLedger.Read(File_)!);
    }

    [Fact]
    public void Nothing_is_recorded_until_an_engine_turns_the_record_on()
    {
        SuspendLedger.Use(null);
        SuspendLedger.Record(900_001, 123, "a.exe", DateTime.UtcNow);
        Assert.False(File.Exists(File_));
        Assert.False(File.Exists(SuspendLedger.MachinePath) && (SuspendLedger.Read(SuspendLedger.MachinePath)?.Any(r => r.Pid == 900_001) ?? false));
    }

    [Fact]
    public void A_suspend_is_recorded_counted_and_forgotten_on_resume()
    {
        SuspendLedger.Use(File_, Trusted);
        SuspendLedger.Record(900_002, 111, "a.exe", DateTime.UtcNow);
        SuspendLedger.Record(900_002, 111, "a.exe", DateTime.UtcNow);
        SuspendLedger.Record(900_003, 222, "b.exe", DateTime.UtcNow);

        var records = SuspendLedger.ReadSettled(File_)!;
        Assert.Equal(2, records.Single(r => r.Pid == 900_002).Count);
        Assert.Equal(1, records.Single(r => r.Pid == 900_003).Count);

        // The same pid with another creation time is a new process: the old record names nothing any more.
        SuspendLedger.Record(900_003, 333, "c.exe", DateTime.UtcNow);
        var reused = SuspendLedger.ReadSettled(File_)!.Single(r => r.Pid == 900_003);
        Assert.Equal(333, reused.Created);
        Assert.Equal("c.exe", reused.Name);

        SuspendLedger.Forget(900_002);
        Assert.DoesNotContain(SuspendLedger.ReadSettled(File_)!, r => r.Pid == 900_002);
    }

    [Fact]
    public void A_folder_that_cannot_be_trusted_gets_no_record()
    {
        SuspendLedger.Use(File_, _ => "owned by a standard user");
        SuspendLedger.Record(900_004, 111, "a.exe", DateTime.UtcNow);
        Assert.False(File.Exists(File_));
        Assert.Contains("owned by a standard user", SuspendLedger.LastProblem);
    }

    // ------------------------------------------------------------------ cleanup, with fakes

    [Fact]
    public void Cleanup_resumes_what_is_recorded_and_still_the_same_process_and_nothing_else()
    {
        Write(new SuspendRecord(900_010, 111, "evil.exe", 2, DateTime.UtcNow),      // still there
              new SuspendRecord(900_011, 222, "gone.exe", 1, DateTime.UtcNow),      // pid no longer exists
              new SuspendRecord(900_012, 333, "reused.exe", 1, DateTime.UtcNow));   // pid now belongs to another process
        var asked = new List<SuspendRecord>();
        long? Created(int pid) => pid switch { 900_010 => 111, 900_012 => 999, _ => null };

        var r = SuspendLedger.ResumeAll(File_, Trusted, engineRunning: false, Created,
            rec => { asked.Add(rec); return new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Resumed); });

        Assert.True(r.Ok, r.Message);
        Assert.Equal(new[] { 900_010 }, asked.Select(a => a.Pid));
        Assert.Equal(2, asked[0].Count);
        Assert.Contains("resumed 1 process(es) BruceEDR had suspended (pid 900010 evil.exe)", r.Message);
        Assert.Contains("2 recorded process(es) had already ended", r.Message);
        Assert.False(File.Exists(File_));
    }

    [Fact]
    public void A_process_that_could_not_be_resumed_stays_in_the_record_and_fails_the_cleanup()
    {
        Write(new SuspendRecord(900_020, 111, "stuck.exe", 1, DateTime.UtcNow), new SuspendRecord(900_021, 222, "fine.exe", 1, DateTime.UtcNow));
        var r = SuspendLedger.ResumeAll(File_, Trusted, engineRunning: false, pid => pid == 900_020 ? 111 : 222,
            rec => rec.Pid == 900_020
                ? new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Failed, "pid 900020: Windows denied access")
                : new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Resumed));

        Assert.False(r.Ok);
        Assert.Contains("1 could NOT be resumed: pid 900020: Windows denied access", r.Message);
        Assert.Contains("Resource Monitor", r.Message);
        Assert.Equal(new[] { 900_020 }, SuspendLedger.ReadSettled(File_)!.Select(x => x.Pid));
    }

    [Fact]
    public void While_an_engine_is_monitoring_cleanup_resumes_nothing_and_says_how_to_release()
    {
        Write(new SuspendRecord(900_030, 111, "held.exe", 1, DateTime.UtcNow));
        bool asked = false;
        var r = SuspendLedger.ResumeAll(File_, Trusted, engineRunning: true, _ => 111,
            _ => { asked = true; return new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Resumed); });

        Assert.False(r.Ok);
        Assert.False(asked);
        Assert.Contains("left suspended (pid 900030 held.exe)", r.Message);
        Assert.Contains("stop BruceEDR and run --cleanup again", r.Message);
        Assert.Single(SuspendLedger.ReadSettled(File_)!);
    }

    [Fact]
    public void A_record_a_standard_user_could_have_written_resumes_nothing()
    {
        Write(new SuspendRecord(900_040, 111, "planted.exe", 1, DateTime.UtcNow));
        bool asked = false;
        var r = SuspendLedger.ResumeAll(File_, _ => "owned by a standard user", engineRunning: false, _ => 111,
            _ => { asked = true; return new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Resumed); });
        Assert.False(r.Ok);
        Assert.False(asked);
        Assert.Contains("cannot be trusted (owned by a standard user)", r.Message);
        Assert.True(File.Exists(File_));
    }

    [Fact]
    public void A_record_that_cannot_be_read_resumes_nothing_and_no_record_is_a_clean_success()
    {
        var none = SuspendLedger.ResumeAll(File_, Trusted, false, _ => null, _ => throw new InvalidOperationException("must not be asked"));
        Assert.True(none.Ok);
        Assert.Contains("no process is recorded as suspended", none.Message);

        File.WriteAllText(File_, "{ not a record");
        var broken = SuspendLedger.ResumeAll(File_, Trusted, false, _ => 1, _ => throw new InvalidOperationException("must not be asked"));
        Assert.False(broken.Ok);
        Assert.Contains("could not be read", broken.Message);
    }

    // ------------------------------------------------------------------ cleanup, on this test's own child processes

    [Fact]
    public void A_process_BruceEDR_suspended_twice_runs_again_after_cleanup()
    {
        var child = StartChild();
        SuspendLedger.Use(File_, Trusted);
        Assert.True(ResponseManager.SuspendProcess(child.Id).Ok);
        Assert.True(ResponseManager.SuspendProcess(child.Id).Ok);
        Assert.True(WaitFor(() => ResponseManager.IsFrozen(child.Id) == true), "the child never froze");

        var record = SuspendLedger.ReadSettled(File_)!.Single(r => r.Pid == child.Id);
        Assert.Equal(2, record.Count);
        Assert.Equal(ResponseManager.CreatedFileTime(child.Id), record.Created);
        Assert.Equal("ping.exe", record.Name, ignoreCase: true);

        // The engine is gone (nothing in memory is consulted): only the file says what to resume. Other test classes
        // suspend their own children in this process while the record is on, so the file is cut back to this test's
        // record first: cleanup must not thaw a process another test is holding frozen.
        SuspendLedger.Use(null);
        Write(record);
        var r = SuspendLedger.ResumeAll(File_, Trusted, engineRunning: false, ResponseManager.CreatedFileTime, ResponseManager.ResumeRecorded);

        Assert.True(r.Ok, r.Message);
        Assert.Contains($"pid {child.Id}", r.Message);
        Assert.True(WaitFor(() => ResponseManager.IsFrozen(child.Id) == false), "the child is still frozen after cleanup");
        Assert.False(File.Exists(File_));
    }

    [Fact]
    public void A_frozen_process_that_is_not_in_the_record_or_has_another_start_time_is_left_frozen()
    {
        var notOurs = StartChild();
        var wrongTime = StartChild();
        SuspendLedger.Use(null);                       // suspended by "something else": nothing is recorded
        Assert.True(ResponseManager.SuspendProcess(notOurs.Id).Ok);
        Assert.True(ResponseManager.SuspendProcess(wrongTime.Id).Ok);
        Assert.True(WaitFor(() => ResponseManager.IsFrozen(notOurs.Id) == true && ResponseManager.IsFrozen(wrongTime.Id) == true));

        // A record that names the second pid with a creation time that is not its own: a process that ended, whose pid was reused.
        Write(new SuspendRecord(wrongTime.Id, ResponseManager.CreatedFileTime(wrongTime.Id)!.Value - 10_000_000, "old.exe", 1, DateTime.UtcNow));

        var r = SuspendLedger.ResumeAll(File_, Trusted, engineRunning: false, ResponseManager.CreatedFileTime, ResponseManager.ResumeRecorded);
        Assert.True(r.Ok, r.Message);
        Assert.Contains("no process needed resuming", r.Message);
        Assert.Equal(SuspendLedger.ResumeState.Gone,
            ResponseManager.ResumeRecorded(new SuspendRecord(wrongTime.Id, 1, "old.exe", 1, DateTime.UtcNow)).State);
        Thread.Sleep(300);
        Assert.True(ResponseManager.IsFrozen(notOurs.Id));
        Assert.True(ResponseManager.IsFrozen(wrongTime.Id));
    }

    [Fact]
    public void A_manual_release_preserves_holds_from_an_earlier_engine()
    {
        SuspendLedger.Use(File_, Trusted);
        var r = new SuspendRecord(900_053, 111, "one.exe", 3, DateTime.UtcNow);
        Write(r);
        SuspendLedger.Released(r with { Created = 222 }, 1);
        SuspendLedger.Released(r, 1);
        Assert.Equal(2, Assert.Single(SuspendLedger.ReadSettled(File_)!).Count);
    }

    [Fact]
    public void An_unreadable_identity_is_kept_without_blocking_other_releases()
    {
        var r = new SuspendRecord(900_054, 111, "one.exe", 1, DateTime.UtcNow);
        Write(r, r with { Pid = 900_055 });
        var result = SuspendLedger.ResumeAll(File_, Trusted, false,
            pid => pid == r.Pid ? throw new IOException("cannot verify") : 111,
            _ => new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Resumed));
        Assert.False(result.Ok);
        Assert.Contains("cannot verify", result.Message);
        Assert.Equal(r, Assert.Single(SuspendLedger.ReadSettled(File_)!));
    }

    [Fact]
    public void Retry_only_releases_the_remaining_count()
    {
        Write(new SuspendRecord(900_050, 111, "partial.exe", 3, DateTime.UtcNow),
              new SuspendRecord(900_051, 111, "held.exe", 1, DateTime.UtcNow));
        var result = SuspendLedger.ResumeAll(File_, Trusted, false, _ => 111,
            _ => new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Failed, "still frozen", 1));
        Assert.False(result.Ok);
        var remaining = Assert.Single(SuspendLedger.ReadSettled(File_)!);
        Assert.Equal(900_050, remaining.Pid);
        Assert.Equal(2, remaining.Count);
    }

    [Fact]
    public void Unreadable_or_duplicate_records_survive_edits_and_cleanup()
    {
        SuspendLedger.Use(File_, Trusted);
        var r = new SuspendRecord(900_052, 111, "one.exe", 1, DateTime.UtcNow);
        Write(r, r);
        var original = File.ReadAllText(File_);
        // Cleanup never acts on a record it cannot trust, and leaves it as it was.
        Assert.False(SuspendLedger.ResumeAll(File_, Trusted, false, _ => 111, _ => throw new Exception()).Ok);
        Assert.Equal(original, File.ReadAllText(File_));
        // An edit sets the damaged record aside whole (nothing in it is lost) and records from a fresh file.
        SuspendLedger.Forget(r.Pid);
        Assert.Contains("set aside", SuspendLedger.LastProblem);
        Assert.Equal(original, File.ReadAllText(Assert.Single(Directory.GetFiles(_dir, "suspended.json.corrupt-*"))));
    }

    [Fact]
    public void Volume_warning_preserves_the_oldest_record_and_counts_survive_restart()
    {
        var now = DateTime.UtcNow;
        Write(Enumerable.Range(1, 512).Select(i => new SuspendRecord(910000 + i, i, "saved.exe", 1, now)).ToArray());
        SuspendLedger.Use(File_, Trusted);
        Assert.True(SuspendLedger.Health.HighVolume);
        SuspendLedger.Record(920000, 900, "new.exe", now);
        SuspendLedger.Use(File_, Trusted);
        Assert.Equal(513, SuspendLedger.Health.Records);
        var records = SuspendLedger.ReadSettled(File_)!;
        Assert.Equal(910001, records.First().Pid);
        Assert.Equal(920000, records.Last().Pid);
        Assert.Contains("Plus 508 more", SuspendLedger.Preview(records));
    }

    [Fact]
    public void Interrupted_release_is_not_repeated_after_restart()
    {
        var first = new SuspendRecord(930001, 123, "held.exe", 1, DateTime.UtcNow);
        Write(first, first with { Pid = 930002 });
        SuspendLedger.Use(File_, Trusted);
        Assert.True(SuspendLedger.BeginRelease(first));
        SuspendLedger.Use(File_, Trusted);
        Assert.Equal(1, SuspendLedger.Health.PendingReview);
        var asked = new List<int>();
        var result = SuspendLedger.ResumeAll(File_, Trusted, false, _ => 123, r =>
        {
            asked.Add(r.Pid);
            return new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Resumed);
        });
        Assert.False(result.Ok);
        Assert.Equal(new[] { 930002 }, asked);
        var pending = Assert.Single(SuspendLedger.ReadSettled(File_)!);
        Assert.True(pending.ReleasePending);
        Assert.Contains("manual review", SuspendLedger.Preview(new[] { pending }));
        Assert.False(SuspendLedger.BeginRelease(first));
    }

    [Fact]
    public void A_damaged_record_is_set_aside_and_recording_carries_on()
    {
        // Damaged while the engine runs: set aside at the next write, and reported then.
        SuspendLedger.Use(File_, Trusted);
        var reported = new List<string>();
        SuspendLedger.ProblemReported = reported.Add;
        File.WriteAllText(File_, "[{\"pid\": 9301, \"creat");   // truncated mid-write
        SuspendLedger.Record(930201, 555, "next.exe", DateTime.UtcNow);
        SuspendLedger.ProblemReported = null;
        Assert.Contains(reported, r => r.Contains("set aside as"));

        var records = SuspendLedger.ReadSettled(File_)!;
        Assert.Equal(930201, Assert.Single(records).Pid);   // the new suspend was recorded
        var aside = Assert.Single(Directory.GetFiles(_dir, "suspended.json.corrupt-*"));
        Assert.Contains("creat", File.ReadAllText(aside));   // the damaged file is kept for a person to read
        Assert.Contains("set aside", SuspendLedger.LastProblem);
    }

    [Fact]
    public void A_record_damaged_before_the_engine_starts_is_set_aside_at_once_and_named()
    {
        File.WriteAllText(File_, "not a record");
        SuspendLedger.Use(File_, Trusted);
        Assert.Contains("set aside as", SuspendLedger.LastProblem);           // the start-up warning can name the file
        Assert.Single(Directory.GetFiles(_dir, "suspended.json.corrupt-*"));
        Assert.False(File.Exists(File_));
    }

    [Fact]
    public void A_record_that_cannot_be_written_does_not_block_a_release()
    {
        var record = new SuspendRecord(930101, 123, "held.exe", 1, DateTime.UtcNow);
        Write(record);
        SuspendLedger.Use(File_, _ => "the folder is not private");
        Assert.True(SuspendLedger.BeginRelease(record));
        Assert.NotNull(SuspendLedger.LastProblem);
    }

    [Fact]
    public void Cleanup_checkpoints_completed_work_and_leaves_untouched_entries_available()
    {
        var first = new SuspendRecord(940001, 321, "sample.exe", 1, DateTime.UtcNow);
        Write(first, first with { Pid = 940002 }, first with { Pid = 940003 });
        List<SuspendRecord>? checkpoint = null;
        var result = SuspendLedger.ResumeAll(File_, Trusted, false, _ => 321, r =>
        {
            if (r.Pid == 940002)
            {
                checkpoint = SuspendLedger.Read(File_);
                throw new IOException("interrupted");
            }
            return new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Resumed);
        });
        Assert.False(result.Ok);
        Assert.Equal(new[] { 940002, 940003 }, checkpoint!.Select(r => r.Pid));
        Assert.True(checkpoint![0].ReleasePending);
        Assert.False(checkpoint[1].ReleasePending);
        Assert.True(Assert.Single(SuspendLedger.Read(File_)!).ReleasePending);
    }

    // ------------------------------------------------------------------ wiring

    [Fact]
    public void Only_the_real_engine_start_turns_the_record_on_and_cleanup_calls_the_resume()
    {
        string hosting = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Hosting.cs"));
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(hosting, @"SuspendLedger\.UseMachineFile\(\)"));
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        Assert.Contains("SuspendLedger.Cleanup()", program);
        Assert.Contains("return cleaned.Ok && resumed.Ok ? 0 : 1;", program);
    }
}

[CollectionDefinition("Exclusive suspension ledger", DisableParallelization = true)]
public sealed class ExclusiveLedgerCollection { }
