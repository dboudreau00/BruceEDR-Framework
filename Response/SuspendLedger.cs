using System.Text.Json;
using BruceEDR.Core;
using BruceEDR.Security;

namespace BruceEDR.Response;

/// <summary>One process BruceEDR froze and has not resumed: enough to find that same process again, and no other.</summary>
/// <param name="Pid">The pid at the time. A pid alone names nothing: Windows hands it to the next process.</param>
/// <param name="Created">The creation time Windows reports for it (a FILETIME), read on the handle that suspended it.</param>
/// <param name="Name">The image name, for the message only.</param>
/// <param name="Count">How many suspends BruceEDR holds on it. Suspends are counted by Windows; each needs its own resume.</param>
/// <param name="SuspendedUtc">When the first of them was made.</param>
internal sealed record SuspendRecord(int Pid, long Created, string Name, int Count, DateTime SuspendedUtc)
{
    // An interrupted release has an unknown OS count. Never replay it automatically.
    public bool ReleasePending { get; init; }
}

public sealed record RecoveryHealth(int Records, int PendingReview, string? Problem)
{
    public bool HighVolume => Records >= SuspendLedger.VolumeWarning;
}

/// <summary>
/// A small record, on disk, of the processes BruceEDR suspended. The count of suspends used to live only in the
/// engine's memory, so once the engine stopped or crashed nothing knew which frozen programs were BruceEDR's, and
/// <c>--cleanup</c> removed the firewall blocks while the programs stayed frozen until someone found Resource Monitor.
///
/// The record lets cleanup resume exactly those processes: the same pid AND the same creation time, the recorded
/// number of resumes and no more. A process that is frozen but not in the record was frozen by something else (a
/// debugger, another security product) and is never touched.
///
/// The file sits in BruceEDR's folder under ProgramData, which must be private and owned by SYSTEM or Administrators:
/// whoever can write the record chooses which processes an administrator's cleanup resumes. A folder that cannot be
/// trusted means nothing is recorded and nothing is resumed (fail closed), and cleanup says so.
///
/// It is off until an engine that may start monitors turns it on (<see cref="UseMachineFile"/>), so a test or a replay
/// that suspends its own child process leaves no file behind.
/// </summary>
public static class SuspendLedger
{
    // The previous hard limit discarded live records. Use it as an alert threshold only.
    internal const int VolumeWarning = 512;
    private static volatile RecoveryHealth _health = new(0, 0, null);
    public static RecoveryHealth Health => _health;
    private static void Publish(List<SuspendRecord> records) =>
        _health = new(records.Count, records.Count(r => r.ReleasePending), null);

    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true };

    /// <summary>The machine's record: <c>%ProgramData%\BruceEDR\suspended.json</c>.</summary>
    public static string MachinePath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) is { Length: > 0 } pd ? pd : @"C:\ProgramData",
        "BruceEDR", "suspended.json");

    /// <summary>The file suspends are recorded in; null (the default) records nothing.</summary>
    internal static string? FilePath { get; private set; }
    private static Func<string, string?> _folderProblem = TrustedFolderProblem;

    internal static string? LastProblem
    {
        get => _health.Problem;
        private set => _health = _health with { Problem = value };
    }

    /// <summary>Turns recording on for this process, into the machine's file. Called by every mode that may start monitors.</summary>
    public static void UseMachineFile() => Use(MachinePath, TrustedFolderProblem);

    /// <summary>Test seam: record into <paramref name="path"/> (null turns recording off) with a stand-in for the folder check.</summary>
    internal static void Use(string? path, Func<string, string?>? folderProblem = null)
    {
        lock (Gate)
        {
            FilePath = path;
            _folderProblem = folderProblem ?? TrustedFolderProblem;
            _health = new(0, 0, null);
            if (path is null) return;
            try
            {
                if (!Exists(path)) return;
                if (_folderProblem(Path.GetDirectoryName(Path.GetFullPath(path))!) is { } problem)
                    LastProblem = problem;
                else if (SafePaths.FindLink(path) is not null)
                    LastProblem = "The suspension record cannot be verified (it is reached through a link).";
                else if (Read(path) is { } records)
                    Publish(records);
                else if (!Parses(path, out bool opened) && opened && SetAside(path) is { } aside)
                    LastProblem = SetAsideNote(path, aside);
                else
                    LastProblem = "The suspension record cannot be verified.";
            }
            catch (Exception ex) { LastProblem = ex.Message; }
        }
    }

    // File.Exists also returns false on access errors. Only genuine absence means an empty ledger.
    private static bool Exists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    /// <summary>Null when <paramref name="folder"/> is private and owned by SYSTEM or Administrators (it is created if missing).</summary>
    internal static string? TrustedFolderProblem(string folder)
        => SafePaths.EnsurePrivateDirectory(folder, requireAdministrativeOwner: true);

    /// <summary>Notes one more suspend of the process. Never throws: a record that cannot be written must not undo a containment.</summary>
    internal static void Record(int pid, long created, string name, DateTime nowUtc)
    {
        Change(list =>
        {
            int at = list.FindIndex(r => r.Pid == pid && r.Created == created);
            if (at >= 0) { list[at] = list[at] with { Count = checked(list[at].Count + 1) }; return; }
            // The same pid with another creation time is a process that has ended: its record names nothing now.
            list.RemoveAll(r => r.Pid == pid);
            list.Add(new SuspendRecord(pid, created, name, 1, nowUtc));
        });
    }

    /// <summary>Drops the record of <paramref name="pid"/>: it was resumed or ended.</summary>
    internal static void Forget(int pid) => Change(list => list.RemoveAll(r => r.Pid == pid));

    /// <summary>
    /// Drops the records of processes that have ended, at the start of an engine: after a restart of the PC, or once a frozen program was
    /// ended elsewhere, nothing is left to release, and every start still said that programs were suspended. The same pid with another
    /// creation time is another process. One that cannot be looked at keeps its record.
    /// </summary>
    internal static void DropEnded(Func<int, long?> createdOf)
    {
        if (_health is not { Records: > 0, Problem: null }) return;
        Change(list => list.RemoveAll(r =>
        {
            try { return createdOf(r.Pid) != r.Created; }
            catch { return false; }
        }));
    }

    // Commit the intent before calling Windows. If this process dies before Released, the next
    // cleanup will preserve the uncertain count for manual review instead of repeating the call.
    // Returns false only when this process already has an interrupted release on record. A record that cannot be
    // written does not block a release: the engine's own count is exact, and LastProblem says the record is behind.
    internal static bool BeginRelease(SuspendRecord record)
    {
        lock (Gate)
        {
            if (FilePath is null) return true;
            bool interrupted = false;
            Change(list =>
            {
                int at = list.FindIndex(r => r.Pid == record.Pid && r.Created == record.Created);
                if (at < 0) return; // a failed recording left only the in-memory count
                if (list[at].ReleasePending) { interrupted = true; return; }
                list[at] = list[at] with { ReleasePending = true };
            });
            if (interrupted) LastProblem = $"Review the interrupted release of pid {record.Pid} first.";
            return !interrupted;
        }
    }

    // The disk record may also include suspensions from an earlier engine.
    internal static void Released(SuspendRecord record, int count) => Change(list =>
    {
        int index = list.FindIndex(r => r.Pid == record.Pid && r.Created == record.Created);
        if (index < 0) return;
        var prior = list[index];
        if (prior.Count <= count) list.RemoveAt(index);
        else list[index] = prior with { Count = prior.Count - count, ReleasePending = false };
    });

    private static void Change(Action<List<SuspendRecord>> edit)
    {
        lock (Gate)
        {
            if (FilePath is not { } path) return;
            try
            {
                string folder = Path.GetDirectoryName(Path.GetFullPath(path)) ?? "";
                if (_folderProblem(folder) is { } problem)
                {
                    LastProblem = $"the record of suspended processes was not written: {problem}";
                    return;
                }
                if (SafePaths.FindLink(path) is { } link)
                    throw new IOException($"The suspension record is reached through a link ({link}).");
                string? note = null;
                var list = Exists(path) ? Read(path) : new List<SuspendRecord>();
                if (list is null)
                {
                    // A file that cannot be opened right now (a lock, a permission) is left alone. A file that was read
                    // but is not a record (truncated, hand-edited) would otherwise stop every later suspend from being
                    // recorded: it is set aside, kept for a person to look at, and recording starts a new file.
                    if (!Parses(path, out bool opened) && opened && SetAside(path) is { } aside)
                    {
                        note = SetAsideNote(path, aside);
                        list = new List<SuspendRecord>();
                    }
                    else
                    {
                        LastProblem = $"Could not read {path}. The existing suspension record was preserved.";
                        return;
                    }
                }
                int before = list.Count;
                edit(list);
                if (list.Count != 0 || before != 0 || Exists(path))
                    SafePaths.ReplacePrivateFile(path, JsonSerializer.SerializeToUtf8Bytes(list, Json));
                Publish(list);
                if (note is not null)
                {
                    LastProblem = note;
                    try { ProblemReported?.Invoke(note); } catch { }
                }
            }
            catch (Exception ex)
            {
                LastProblem = $"the record of suspended processes was not written: {ex.GetType().Name}: {ex.Message}";
            }
        }
    }

    /// <summary>
    /// Read only: how many records the machine's file holds and how many wait for a manual check, for <c>--doctor</c>.
    /// Null when the file cannot be read from here (not elevated, or not a record), (0, 0) when there is none.
    /// </summary>
    public static (int Records, int PendingReview)? Peek()
    {
        try
        {
            if (!Exists(MachinePath)) return (0, 0);
            if (SafePaths.FindLink(MachinePath) is not null || Read(MachinePath) is not { } records) return null;
            return (records.Count, records.Count(r => r.ReleasePending));
        }
        catch { return null; }
    }

    /// <summary><see cref="Read"/> while no write is in progress in this process (the tests share one process with other suspends).</summary>
    internal static List<SuspendRecord>? ReadSettled(string path)
    {
        lock (Gate) return File.Exists(path) ? Read(path) : new List<SuspendRecord>();
    }

    /// <summary>The records in <paramref name="path"/>; null when the file cannot be read as a record.</summary>
    /// <summary>Whether <paramref name="path"/> reads as a record; <paramref name="opened"/> says whether its bytes could be read at all.</summary>
    private static bool Parses(string path, out bool opened)
    {
        opened = false;
        byte[] bytes;
        try { bytes = File.ReadAllBytes(path); opened = true; }
        catch { return false; }
        try
        {
            var list = JsonSerializer.Deserialize<List<SuspendRecord>>(bytes, Json);
            var seen = new HashSet<int>();
            return list is not null && list.All(r => r is not null && r.Pid > 4 && r.Created > 0 && r.Count > 0 && seen.Add(r.Pid));
        }
        catch { return false; }
    }

    private static string SetAsideNote(string path, string aside)
        => $"{path} was damaged and was set aside as {aside}; suspensions are recorded in a new file from now on. " +
           "Check the set-aside file for processes that may still be suspended.";

    /// <summary>Told when the record had to be set aside while an engine runs, so the operator hears it then. The host logs it.</summary>
    public static Action<string>? ProblemReported { get; set; }

    /// <summary>Moves a damaged record beside itself as suspended.json.corrupt-yyyyMMddHHmmss; null when it could not.</summary>
    private static string? SetAside(string path)
    {
        try
        {
            string aside = path + ".corrupt-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture);
            File.Move(path, aside);
            return aside;
        }
        catch { return null; }
    }

    internal static List<SuspendRecord>? Read(string path)
    {
        try
        {
            var list = JsonSerializer.Deserialize<List<SuspendRecord>>(File.ReadAllBytes(path), Json);
            if (list is null) return null;
            var seen = new HashSet<int>();
            return list.All(r => r is not null && r.Pid > 4 && r.Created > 0 && r.Count > 0 && seen.Add(r.Pid))
                ? list : null;
        }
        catch { return null; }
    }

    /// <summary>What became of one record when cleanup tried to resume it.</summary>
    internal enum ResumeState
    {
        /// <summary>The recorded process runs again.</summary>
        Resumed,
        /// <summary>No process with that pid and creation time exists any more: it has ended.</summary>
        Gone,
        /// <summary>It is still there and could not be resumed; the record is kept.</summary>
        Failed
    }

    internal sealed record ResumeOutcome(ResumeState State, string Message = "", int Released = 0);

    /// <summary>
    /// Resumes every process in the machine's record. Used by <c>BruceEDR.exe --cleanup</c>. While an engine is
    /// monitoring it resumes nothing: that engine still tracks those processes as contained, and thawing them behind
    /// its back would leave it showing "suspended" for programs that run.
    /// </summary>
    public static ActionResult ResumeAll()
    {
        using var guard = EngineGuard.TryAcquire(EngineHolder.Cleanup, out string refusal);
        return guard is null ? ActionResult.Fail(refusal) : ResumeUnderGuard();
    }

    private static ActionResult ResumeUnderGuard()
        => ResumeAll(MachinePath, TrustedFolderProblem, false, ResponseManager.CreatedFileTime, ResponseManager.ResumeRecorded);

    /// <summary>Read-only summary for the confirmation dialog. Cleanup revalidates every process under the lock.</summary>
    public static string Preview()
    {
        try
        {
            if (!Exists(MachinePath)) return "No suspended processes are recorded.";
            if (SafePaths.FindLink(MachinePath) is null && SecretFiles.IsProtected(MachinePath)
                && Read(MachinePath) is { } records) return Preview(records);
        }
        catch { }
        return "The suspension list could not be verified. Check the cleanup result.";
    }

    internal static string Preview(IReadOnlyList<SuspendRecord> records)
    {
        if (records.Count == 0) return "No suspended processes are recorded.";
        // Display a bounded, single-line name. Never treat a stored name as identity.
        var names = records.Take(5).Select(r =>
            $"PID {r.Pid}  {new string((r.Name ?? "").Where(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_').Take(44).ToArray())}" +
            (r.ReleasePending ? " (manual review)" : ""));
        return $"Recorded processes ({records.Count}). Cleanup checks each start time again.\n" +
            string.Join("\n", names) + (records.Count > 5 ? $"\nPlus {records.Count - 5} more." : "");
    }

    /// <summary>Hold the machine lock across both steps so monitoring and other cleanups cannot overlap either.</summary>
    public static (ActionResult Firewall, ActionResult Resumed) Cleanup()
        => Cleanup(EngineGuard.MachineWideName, () => FirewallCleanup.RemoveAll(new Logger()), ResumeUnderGuard);

    internal static (ActionResult Firewall, ActionResult Resumed) Cleanup(string name, Func<ActionResult> firewall, Func<ActionResult> resume)
    {
        using var guard = EngineGuard.TryAcquire(EngineHolder.Cleanup, out _, name);
        if (guard is null)
            return (ActionResult.Fail("Cleanup did not start. " + Refusal(EngineGuard.CurrentHolder(name))),
                    ActionResult.Fail("No firewall rules or processes were changed."));
        return (firewall(), resume());
    }

    /// <summary>Why cleanup cannot start, and what to do, in the words of a clean-up (not of a second engine).</summary>
    internal static string Refusal(EngineHolder? holder) => holder switch
    {
        EngineHolder.Cleanup => "Another clean-up is running. Wait for it to finish.",
        EngineHolder.Service => "The BruceEDR service is monitoring this PC, and cleanup never undoes containment a running " +
                                "engine depends on. Stop it first, from an administrator prompt: schtasks /End /TN BruceEDRWatchdog, " +
                                "then sc stop BruceEDR. Then run the clean-up again.",
        EngineHolder.Console => "A BruceEDR console agent is monitoring this PC. Type quit in that console, then run the clean-up again.",
        EngineHolder.DesktopApp => "The BruceEDR desktop app is monitoring this PC. Press Stop monitoring there, then run the clean-up again.",
        _ => "A BruceEDR engine is monitoring this PC. Stop it, then run the clean-up again."
    };

    internal static ActionResult ResumeAll(string path, Func<string, string?> folderProblem, bool engineRunning,
        Func<int, long?> createdOf, Func<SuspendRecord, ResumeOutcome> resume)
    {
        const string ByHand = "To resume a program by hand: Resource Monitor (resmon), CPU tab, right-click it, Resume Process.";
        lock (Gate)
        {
            try
            {
                if (!Exists(path)) return ActionResult.Success("no process is recorded as suspended by BruceEDR");

                // Checked before the file is believed: a record a standard user could have written is a list of
                // processes that user wants resumed, not a list of what BruceEDR suspended.
                string folder = Path.GetDirectoryName(Path.GetFullPath(path)) ?? "";
                if (folderProblem(folder) is { } problem)
                    return ActionResult.Fail($"no process was resumed: the record of what BruceEDR suspended ({path}) cannot be " +
                                             $"trusted ({problem}). {ByHand}");
                if (SafePaths.FindLink(path) is { } link)
                    return ActionResult.Fail($"no process was resumed: the record of what BruceEDR suspended is reached through a link ({link}). {ByHand}");
                if (Read(path) is not { } records)
                    return ActionResult.Fail($"no process was resumed: the record of what BruceEDR suspended ({path}) could not be read. {ByHand}");

                var alive = new List<SuspendRecord>();
                var kept = new List<SuspendRecord>();
                var failures = new List<string>();
                int ended = 0;
                foreach (var r in records)
                {
                    try
                    {
                        if (createdOf(r.Pid) == r.Created) alive.Add(r);
                        else ended++;
                    }
                    catch (IOException ex)
                    {
                        kept.Add(r);
                        failures.Add(ex.Message);
                    }
                }
                if (engineRunning && alive.Count > 0)
                    return ActionResult.Fail(
                        $"{alive.Count} process(es) BruceEDR suspended were left suspended ({Names(alive)}), because BruceEDR is " +
                        "monitoring this PC and still tracks them. Release them on the Dashboard (or 'resume N' in the console), " +
                        "or stop BruceEDR and run --cleanup again.");

                var resumed = new List<SuspendRecord>();
                // Before each call, persist the previous outcomes and mark only this identity
                // uncertain. A restart can still recover the unprocessed tail.
                for (int i = 0; i < alive.Count; i++)
                {
                    var r = alive[i];
                    if (r.ReleasePending)
                    {
                        kept.Add(r);
                        failures.Add($"pid {r.Pid} needs manual review after an interrupted release");
                        continue;
                    }
                    var pending = r with { ReleasePending = true };
                    var checkpoint = kept.Append(pending).Concat(alive.Skip(i + 1));
                    SafePaths.ReplacePrivateFile(path, JsonSerializer.SerializeToUtf8Bytes(checkpoint, Json));
                    ResumeOutcome outcome;
                    try { outcome = resume(r); }
                    catch (Exception ex)
                    {
                        kept.Add(pending);
                        failures.Add($"pid {r.Pid}: {ex.Message}. Review the suspension before resuming manually");
                        continue;
                    }
                    if (outcome.State == ResumeState.Resumed) resumed.Add(r);
                    else if (outcome.State == ResumeState.Gone) ended++;
                    else
                    {
                        // A later cleanup must never repeat successful resumes, even if another tool still holds the process.
                        if (outcome.Released < r.Count) kept.Add(r with { Count = r.Count - outcome.Released });
                        failures.Add(outcome.Message);
                    }
                }

                // With an engine running the file is that engine's to write.
                if (!engineRunning)
                {
                    if (kept.Count == 0) SafePaths.DeleteFile(path);
                    else SafePaths.ReplacePrivateFile(path, JsonSerializer.SerializeToUtf8Bytes(kept, Json));
                    if (path == FilePath) Publish(kept);
                }

                var notes = new List<string>
                {
                    resumed.Count == 0
                        ? failures.Count == 0 ? "no process needed resuming" : "no process was confirmed resumed"
                        : $"resumed {resumed.Count} process(es) BruceEDR had suspended ({Names(resumed)})"
                };
                if (ended > 0) notes.Add($"{ended} recorded process(es) had already ended");
                if (failures.Count > 0)
                    notes.Add($"{failures.Count} could NOT be resumed: " + string.Join("; ", failures) +
                        ". Check which tool still holds each process before taking any action. " + ByHand);
                string message = string.Join("; ", notes);
                return failures.Count == 0 ? ActionResult.Success(message) : ActionResult.Fail(message);
            }
            catch (Exception ex)
            {
                return ActionResult.Fail($"resuming suspended processes failed: {ex.GetType().Name}: {ex.Message}. {ByHand}");
            }
        }
    }

    private static string Names(IEnumerable<SuspendRecord> records)
        => string.Join(", ", records.Select(r => $"pid {r.Pid} {r.Name}".TrimEnd()));
}
