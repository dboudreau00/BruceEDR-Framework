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
internal sealed record SuspendRecord(int Pid, long Created, string Name, int Count, DateTime SuspendedUtc);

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
    /// <summary>More suspended processes than this is not a state BruceEDR gets into; the oldest records are dropped first.</summary>
    internal const int MaxRecords = 512;

    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true };

    /// <summary>The machine's record: <c>%ProgramData%\BruceEDR\suspended.json</c>.</summary>
    public static string MachinePath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) is { Length: > 0 } pd ? pd : @"C:\ProgramData",
        "BruceEDR", "suspended.json");

    /// <summary>The file suspends are recorded in; null (the default) records nothing.</summary>
    internal static string? FilePath { get; private set; }
    private static Func<string, string?> _folderProblem = TrustedFolderProblem;

    /// <summary>Why the last write did not happen, or null. Read by <c>--doctor</c> and the tests.</summary>
    internal static string? LastProblem { get; private set; }

    /// <summary>Turns recording on for this process, into the machine's file. Called by every mode that may start monitors.</summary>
    public static void UseMachineFile() => Use(MachinePath, TrustedFolderProblem);

    /// <summary>Test seam: record into <paramref name="path"/> (null turns recording off) with a stand-in for the folder check.</summary>
    internal static void Use(string? path, Func<string, string?>? folderProblem = null)
    {
        lock (Gate)
        {
            FilePath = path;
            _folderProblem = folderProblem ?? TrustedFolderProblem;
            LastProblem = null;
        }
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
            if (at >= 0) { list[at] = list[at] with { Count = list[at].Count + 1 }; return; }
            // The same pid with another creation time is a process that has ended: its record names nothing now.
            list.RemoveAll(r => r.Pid == pid);
            list.Add(new SuspendRecord(pid, created, name, 1, nowUtc));
            if (list.Count > MaxRecords) list.RemoveRange(0, list.Count - MaxRecords);
        });
    }

    /// <summary>Drops the record of <paramref name="pid"/>: it was resumed or ended.</summary>
    internal static void Forget(int pid) => Change(list => list.RemoveAll(r => r.Pid == pid));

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
                var list = File.Exists(path) ? Read(path) ?? new List<SuspendRecord>() : new List<SuspendRecord>();
                int before = list.Count;
                edit(list);
                if (list.Count == 0 && before == 0 && !File.Exists(path)) return;
                SafePaths.ReplacePrivateFile(path, JsonSerializer.SerializeToUtf8Bytes(list, Json));
                LastProblem = null;
            }
            catch (Exception ex)
            {
                LastProblem = $"the record of suspended processes was not written: {ex.GetType().Name}: {ex.Message}";
            }
        }
    }

    /// <summary><see cref="Read"/> while no write is in progress in this process (the tests share one process with other suspends).</summary>
    internal static List<SuspendRecord>? ReadSettled(string path)
    {
        lock (Gate) return File.Exists(path) ? Read(path) : new List<SuspendRecord>();
    }

    /// <summary>The records in <paramref name="path"/>; null when the file cannot be read as a record.</summary>
    internal static List<SuspendRecord>? Read(string path)
    {
        try
        {
            var list = JsonSerializer.Deserialize<List<SuspendRecord>>(File.ReadAllBytes(path), Json);
            return list?.Where(r => r is not null && r.Pid > 4 && r.Created > 0 && r.Count > 0).ToList();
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

    internal sealed record ResumeOutcome(ResumeState State, string Message = "");

    /// <summary>
    /// Resumes every process in the machine's record. Used by <c>BruceEDR.exe --cleanup</c>. While an engine is
    /// monitoring it resumes nothing: that engine still tracks those processes as contained, and thawing them behind
    /// its back would leave it showing "suspended" for programs that run.
    /// </summary>
    public static ActionResult ResumeAll()
        => ResumeAll(MachinePath, TrustedFolderProblem, EngineGuard.IsHeld(), ResponseManager.CreatedFileTime, ResponseManager.ResumeRecorded);

    internal static ActionResult ResumeAll(string path, Func<string, string?> folderProblem, bool engineRunning,
        Func<int, long?> createdOf, Func<SuspendRecord, ResumeOutcome> resume)
    {
        const string ByHand = "To resume a program by hand: Resource Monitor (resmon), CPU tab, right-click it, Resume Process.";
        lock (Gate)
        {
            try
            {
                if (!File.Exists(path)) return ActionResult.Success("no process is recorded as suspended by BruceEDR");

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

                var alive = records.Where(r => createdOf(r.Pid) == r.Created).ToList();
                int ended = records.Count - alive.Count;
                if (engineRunning && alive.Count > 0)
                    return ActionResult.Fail(
                        $"{alive.Count} process(es) BruceEDR suspended were left suspended ({Names(alive)}), because BruceEDR is " +
                        "monitoring this PC and still tracks them. Release them on the Dashboard (or 'resume N' in the console), " +
                        "or stop BruceEDR and run --cleanup again.");

                var resumed = new List<SuspendRecord>();
                var kept = new List<SuspendRecord>();
                var failures = new List<string>();
                foreach (var r in alive)
                {
                    var outcome = resume(r);
                    if (outcome.State == ResumeState.Resumed) resumed.Add(r);
                    else if (outcome.State == ResumeState.Gone) ended++;
                    else { kept.Add(r); failures.Add(outcome.Message); }
                }

                // With an engine running the file is that engine's to write; every record left in it is of a
                // process that has ended, which the next cleanup drops.
                if (!engineRunning)
                {
                    if (kept.Count == 0) SafePaths.DeleteFile(path);
                    else SafePaths.ReplacePrivateFile(path, JsonSerializer.SerializeToUtf8Bytes(kept, Json));
                }

                var notes = new List<string>
                {
                    resumed.Count == 0
                        ? "no process needed resuming"
                        : $"resumed {resumed.Count} process(es) BruceEDR had suspended ({Names(resumed)})"
                };
                if (ended > 0) notes.Add($"{ended} recorded process(es) had already ended");
                if (failures.Count > 0) notes.Add($"{failures.Count} could NOT be resumed: " + string.Join("; ", failures) + ". " + ByHand);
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
