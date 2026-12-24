using System.Diagnostics;
using System.Runtime.InteropServices;
using BruceEDR.Core;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using static BruceEDR.Native.NativeMethods;

namespace BruceEDR.Response;

/// <summary>
/// Executes containment. Raw process actions are static and return a typed
/// ActionResult with a reason on failure. Contain() runs the slower steps
/// (firewall, quarantine, optional kill) on the response worker and reads only an
/// immutable snapshot. Trust decisions are delegated to the AuthenticodeVerifier.
/// </summary>
public sealed class ResponseManager
{
    private const int NetshTimeoutMs = 5000;

    private readonly Logger _log;
    private readonly AuthenticodeVerifier _verifier;
    private readonly string _quarantineDir;
    private readonly QuarantineVault? _vault;

    public ResponseManager(Logger log, AuthenticodeVerifier verifier, QuarantineVault? vault = null)
    {
        _log = log;
        _verifier = verifier;
        _vault = vault;
        _quarantineDir = Path.Combine(AppContext.BaseDirectory, "quarantine");
        try
        {
            if (BruceEDR.Security.SafePaths.EnsurePrivateDirectory(_quarantineDir,
                    requireAdministrativeOwner: BruceEDR.Security.SafePaths.ProcessIsAdministrative) is { } err)
                _log.Error($"quarantine dir not private: {err}", new UnauthorizedAccessException(err));
        }
        catch (Exception ex) { _log.Error("create quarantine dir", ex); }
    }

    public bool IsTrusted(int pid) => _verifier.IsTrusted(pid);

    /// <summary>Test seam: adds the outbound block for (image path, pid, file the rule is named after). Null asks the firewall.</summary>
    internal Func<string, int, string, ActionResult>? BlockProgram { get; init; }
    /// <summary>Test seam: whether the program at a path is installed for every user. Null reads its signature and who can write there.</summary>
    internal Func<string, bool>? IsInstalled { get; init; }

    private static bool InstalledForEveryone(string imagePath) => ImageStanding.Of(0, imagePath).Installed;

    /// <summary>Trigger of the ACTION event that closes a containment in which the process was frozen or ended.</summary>
    public const string ContainedTrigger = "Process contained";
    /// <summary>Trigger of the ACTION event that closes a containment in which the process kept running.</summary>
    public const string NotContainedTrigger = "Process not contained";

    /// <summary>
    /// Slow containment steps. The initial suspend already ran on the owner thread. Returns what
    /// was actually done, and ends with one ACTION line built from it: this line used to say
    /// "contained; awaiting analyst" whatever happened, including for a process the playbook only
    /// logged, one whose firewall block was skipped, and one whose files the vault refused.
    /// </summary>
    /// <param name="calledOff">
    /// Says why the rest must not run any more, or null while it should: the process was released, or automatic response was switched
    /// off, while this waited behind other responses. Asked before every step that touches the program, and once more after a
    /// firewall block, which takes long enough for a release to come in meanwhile.
    /// </param>
    /// <param name="refuse">The containment guard, for what the process had started; see <see cref="KillProcess(int, Func{int, string?})"/>.</param>
    public ContainmentOutcome Contain(ProfileSnapshot snap, bool alreadySuspended, bool autoKill,
        bool firewall = true, bool quarantineFiles = true, Func<string?>? calledOff = null, Func<int, string?>? refuse = null)
    {
        var steps = new List<string>();
        int failures = 0;
        bool killed = false;
        string? off = null;
        bool GoesOn() => (off ??= calledOff?.Invoke()) is null;

        // If the target was NOT frozen by the initial suspend, its PID may already have
        // been recycled by an unrelated process by the time this runs on the response
        // worker. Never resolve or kill by live PID in that case -- act only on the
        // trusted snapshot image path -- or we could firewall/kill an innocent process.
        var expected = ProcessIdentity.Of(snap);
        if (firewall && GoesOn())
        {
            string? imagePath = alreadySuspended
                ? ResolveImagePath(snap.Pid, expected) ?? NullIfMissing(snap.ImagePath)
                : NullIfMissing(snap.ImagePath);
            if (imagePath is null)
            {
                _log.Action($"pid {snap.Pid}: no resolvable image path; skipped firewall block");
                steps.Add("outbound block NOT added (no image path to block)");
                failures++;
            }
            // The block is on the program's path, so it would cut the program off for every user of the PC, and any of them can start an
            // installed program with words that earn it a verdict. The process is frozen: it sends nothing. What the owner put on the
            // watchlist by hand is still blocked.
            else if (alreadySuspended && !snap.ContainmentRequired && (IsInstalled ?? InstalledForEveryone)(imagePath))
                steps.Add("no outbound block: the program is installed for every user of this PC and a block is on its path; " +
                          "the process is frozen, so it sends nothing");
            else
            {
                // Named after the file the process was started from, which is the name Release looks for.
                string ruleFile = snap.ImagePath.Length > 0 ? snap.ImagePath : imagePath;
                var block = (BlockProgram ?? ((path, pid, file) => BlockProgramOutbound(path, pid, m => _log.Action(m), file)))(imagePath, snap.Pid, ruleFile);
                _log.Action(block.Ok
                    ? $"pid {snap.Pid}: outbound firewall block added"
                    : $"pid {snap.Pid}: outbound block for {Path.GetFileName(imagePath)} NOT added: {block.Message}");
                if (!block.Ok) { steps.Add($"outbound block NOT added ({block.Message})"); failures++; }
                else if (GoesOn()) steps.Add("outbound network blocked");
                else
                {
                    var lifted = RemoveOutboundFirewallBlock(snap.Pid, ruleFile);
                    _log.Action($"pid {snap.Pid}: {lifted.Message}");
                    if (!lifted.Ok) { steps.Add("outbound block added and NOT taken back"); failures++; }
                }
            }
        }

        if (quarantineFiles && snap.StagedArchives.Count > 0 && GoesOn())
        {
            var (moved, total) = QuarantineArchives(snap);
            if (total > 0)
            {
                steps.Add($"{moved} of {total} staged archive(s) quarantined");
                if (moved < total) failures++;
            }
        }

        if (autoKill && alreadySuspended && GoesOn())
        {
            var k = KillProcess(snap.Pid, expected, refuse);
            _log.Action(k.Ok ? $"pid {snap.Pid} terminated (auto-kill)"
                             : $"pid {snap.Pid} auto-kill failed: {k.Message}");
            killed = k.Ok;
            if (!k.Ok) { steps.Add("auto-kill FAILED"); failures++; }
            else if (k.Message.IndexOf("; ", StringComparison.Ordinal) is > 0 and var at) steps.Add(k.Message[(at + 2)..]);   // what was left running
        }
        else if (autoKill && !alreadySuspended && GoesOn())
        {
            _log.Action($"pid {snap.Pid} not frozen (suspend failed); auto-kill skipped to avoid acting on a reused PID");
        }

        if (!killed && !GoesOn())
        {
            string stopped = $"pid {snap.Pid} {snap.ProcessName}: {off}, so the rest of its containment was called off" +
                             (steps.Count > 0 ? "; done before that: " + string.Join("; ", steps) : "");
            _log.Action(new BruceEvent
            {
                Pid = snap.Pid, Process = snap.ProcessName, Image = snap.ImagePath, Score = snap.Score, IncidentId = snap.IncidentId,
                Trigger = NotContainedTrigger, Message = stopped
            });
            return new ContainmentOutcome(false, false, failures, stopped);
        }

        bool contained = alreadySuspended || killed;
        string state = killed ? "terminated" : alreadySuspended ? "frozen (suspended)" : "NOT frozen, still running";
        string next = killed ? ""
            : alreadySuspended ? "; awaiting an analyst (Release or End in the desktop app, resume or kill in the console)"
            : "";
        string summary = $"pid {snap.Pid} {snap.ProcessName}: {state}" +
                         (steps.Count > 0 ? "; " + string.Join("; ", steps) : "") + next;
        _log.Action(new BruceEvent
        {
            Pid = snap.Pid,
            Process = snap.ProcessName,
            Image = snap.ImagePath,
            Score = snap.Score,
            IncidentId = snap.IncidentId,
            Trigger = contained ? ContainedTrigger : NotContainedTrigger,
            Message = summary
        });
        return new ContainmentOutcome(contained, killed, failures, summary);
    }

    /// <summary>
    /// Suspends <paramref name="pid"/> only if the process running under it is still the
    /// one expected. A pid is a number Windows reuses within milliseconds of a process
    /// exiting; between the verdict and the freeze it can already belong to something
    /// else, and suspending by number alone would hit that bystander.
    /// </summary>
    public static ActionResult SuspendProcess(int pid, ProcessIdentity expected)
        => Pinned(pid, expected, "suspend", () => SuspendProcess(pid));

    /// <summary>Kill with the same identity check as <see cref="SuspendProcess(int, ProcessIdentity)"/>; see <see cref="KillProcess(int, Func{int, string?})"/>.</summary>
    public static ActionResult KillProcess(int pid, ProcessIdentity expected, Func<int, string?>? refuse = null)
        => Pinned(pid, expected, "end", () => KillProcess(pid, refuse));

    /// <summary>Resume with the same identity check as <see cref="SuspendProcess(int, ProcessIdentity)"/>.</summary>
    public static ActionResult ResumeProcess(int pid, ProcessIdentity expected)
        => Pinned(pid, expected, "resume", () => ResumeProcess(pid));

    /// <summary>
    /// How far the creation time Windows reports may sit from the start time the telemetry gave. The
    /// kernel's start event is written a few milliseconds after the process object is created, and the
    /// event clock can drift from the system clock by a little over a long session.
    /// </summary>
    internal static readonly TimeSpan StartTolerance = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Opens ONE handle to <paramref name="pid"/>, checks the process behind it is the one expected (its
    /// creation time when the start was seen, and its image name), and runs <paramref name="act"/> while
    /// the handle is still open. Windows does not give a pid to another process while any handle to the
    /// old one is open, so the action reaches exactly the process that was checked: there is no gap
    /// between the check and the act in which the pid could change hands. With nothing expected (a bare
    /// pid the caller typed, which BruceEDR does not follow) there is nothing to compare, and the action
    /// goes to whatever runs under that pid, as asked.
    /// </summary>
    private static ActionResult Pinned(int pid, ProcessIdentity expected, string verb, Func<ActionResult> act)
    {
        if (expected.IsEmpty) return act();
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return ActionResult.Fail(OpenFailure(verb, pid, Marshal.GetLastWin32Error()));
        try { return CheckIdentity(h, pid, expected) ?? act(); }
        finally { CloseHandle(h); }
    }

    /// <summary>
    /// Null when the process behind <paramref name="h"/> is the one expected; otherwise the refusal. The
    /// start time is the stronger check: two processes with the same name (svchost, powershell, conhost)
    /// can follow each other on one pid. A name that cannot be read is not held against the process (a
    /// protected process may deny it, and refusing to contain for that would be its own fail-open), but a
    /// start time that cannot be read when one is expected is: then nothing is done.
    /// </summary>
    private static ActionResult? CheckIdentity(IntPtr h, int pid, ProcessIdentity expected)
    {
        string expectedName = expected.Name ?? "";
        if (expected.StartedUtc is { } started)
        {
            if (!GetProcessTimes(h, out long created, out _, out _, out _))
                return ActionResult.Fail($"Could not read when pid {pid} started (Win32 error {Marshal.GetLastWin32Error()}), " +
                                         "so BruceEDR cannot tell it is still the same process. Nothing was done.");
            var createdUtc = DateTime.FromFileTimeUtc(created);
            if ((createdUtc - started.ToUniversalTime()).Duration() > StartTolerance)
                return ActionResult.Fail(
                    $"pid {pid} now belongs to another process (pid reused): it started at {createdUtc.ToLocalTime():HH:mm:ss}, " +
                    $"and the one BruceEDR saw{(expectedName.Length > 0 ? $" ({expectedName})" : "")} started at " +
                    $"{started.ToLocalTime():HH:mm:ss}. Nothing was done.");
        }

        if (string.IsNullOrWhiteSpace(expectedName)) return null;
        string? actual = ImageName(h);
        if (actual is null) return null;   // could not read the name; do not block containment on that
        // Either name will do. A process seen for the first time after its file was renamed is known by the later one.
        string wanted = Path.GetFileNameWithoutExtension(expectedName);
        return string.Equals(actual, wanted, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(ImageName(h, 0), wanted, StringComparison.OrdinalIgnoreCase)
            ? null
            : ActionResult.Fail($"pid {pid} is now '{actual}', not '{expectedName}' (pid reused); refusing to act on it");
    }

    /// <summary>
    /// The image file name, without its extension, of the process behind <paramref name="h"/>; null when it cannot be read. It is the
    /// name the process was started under (PROCESS_NAME_NATIVE), which stays the same for as long as it runs. The other form (0) is
    /// the file's present name, and any program may rename its own running file: BruceEDR then took the process for another one and
    /// refused to suspend, end or release it.
    /// </summary>
    private static string? ImageName(IntPtr h, uint form = 1)
    {
        var buffer = new char[32768];
        uint size = (uint)buffer.Length;
        if (!QueryFullProcessImageNameW(h, form, buffer, ref size) || size == 0) return null;
        return Path.GetFileNameWithoutExtension(new string(buffer, 0, (int)size));
    }

    // NtSuspendProcess is COUNTED: every call adds one to every thread's suspend count, and one
    // NtResumeProcess takes one away. Two suspends of the same process (two verdicts from one
    // watchlist hit did this) needed two resumes, so "resume" left it frozen and said "resumed".
    // Every suspend this agent makes is counted here, and a resume gives all of them back.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, SuspendRecord> OurSuspends = new();
    private static readonly object SuspendGate = new();

    internal static int SuspendsHeld(int pid) => OurSuspends.TryGetValue(pid, out var r) ? r.Count : 0;

    /// <summary>Since when this engine holds <paramref name="pid"/> suspended, or null when it does not.</summary>
    internal static DateTime? SuspendedSince(int pid) => OurSuspends.TryGetValue(pid, out var r) ? r.SuspendedUtc : null;

    /// <summary>
    /// Suspends a process another program has resumed behind BruceEDR's back. What is left of the earlier suspend is given back first:
    /// the other program may have resumed some threads only, and one release has to let all of them run again.
    /// </summary>
    internal static ActionResult SuspendAgain(int pid, ProcessIdentity expected)
        => Pinned(pid, expected, "suspend", () =>
        {
            lock (SuspendGate)
            {
                if (OurSuspends.ContainsKey(pid)) ResumeProcess(pid);
                return SuspendProcess(pid);
            }
        });

    public static ActionResult SuspendProcess(int pid)
    {
        // Identify the process on the same handle used for suspension. Never inherit a previous PID owner's count.
        IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return ActionResult.Fail(OpenFailure("suspend", pid, Marshal.GetLastWin32Error()));
        try
        {
            if (!GetProcessTimes(h, out long created, out _, out _, out _) || created <= 0)
                return ActionResult.Fail($"Could not verify the start time of pid {pid}. Nothing was suspended.");
            string name = ImageName(h) is { Length: > 0 } n ? n + ".exe" : "";
            lock (SuspendGate)
            {
                int status = NtSuspendProcess(h);
                if (status != 0) return ActionResult.Fail(NtFailure("suspend", pid, status));
                var record = new SuspendRecord(pid, created, name, 1, DateTime.UtcNow);
                OurSuspends.AddOrUpdate(pid, record, (_, prior) => prior.Created == created
                    ? prior with { Count = prior.Count + 1 } : record);
                SuspendLedger.Record(pid, created, name, record.SuspendedUtc);
                return ActionResult.Success($"pid {pid} suspended");
            }
        }
        finally { CloseHandle(h); }
    }

    /// <summary>The creation time (a FILETIME) of the process running as <paramref name="pid"/> now; null when there is none. An unreadable identity must leave the record intact.</summary>
    internal static long? CreatedFileTime(int pid)
    {
        if (pid <= 4) return null;
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero)
        {
            int error = Marshal.GetLastWin32Error();
            if (error == 87) return null;
            throw new IOException(OpenFailure("check", pid, error));
        }
        try
        {
            if (!GetProcessTimes(h, out long created, out _, out _, out _) || created <= 0)
                throw new IOException($"Could not verify the start time of pid {pid}.");
            // A process that has exited can still be opened while anything holds a handle to it. It is no longer in
            // the list of running processes, which is what this asks.
            try { using var p = Process.GetProcessById(pid); }
            catch (ArgumentException) { return null; }
            return created;
        }
        finally { CloseHandle(h); }
    }

    /// <summary>
    /// Resumes a process from the record on disk, for --cleanup: one handle, the creation time checked on it, then
    /// exactly the recorded number of resumes on that same handle. A process still frozen afterwards is held by
    /// something else as well, and is left that way.
    /// </summary>
    internal static SuspendLedger.ResumeOutcome ResumeRecorded(SuspendRecord record)
    {
        IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION, false, record.Pid);
        if (h == IntPtr.Zero)
        {
            int error = Marshal.GetLastWin32Error();
            return error == 87
                ? new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Gone)
                : new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Failed, OpenFailure("resume", record.Pid, error));
        }
        try
        {
            if (!GetProcessTimes(h, out long created, out _, out _, out _))
                return new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Failed, $"Could not verify the start time of pid {record.Pid}.");
            if (created != record.Created)
                return new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Gone);
            for (int i = 0; i < record.Count; i++)
            {
                int status = NtResumeProcess(h);
                if (unchecked((uint)status) == 0xC000010A)   // STATUS_PROCESS_IS_TERMINATING: it ended, nothing to resume
                    return new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Gone);
                if (status != 0)
                    return new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Failed, NtFailure("resume", record.Pid, status), i);
            }
            OurSuspends.TryRemove(record.Pid, out _);
            return StillFrozen(record.Pid)
                ? new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Failed,
                    $"pid {record.Pid} {record.Name} was given back every suspend BruceEDR made and is still frozen: something else keeps it suspended", record.Count)
                : new SuspendLedger.ResumeOutcome(SuspendLedger.ResumeState.Resumed);
        }
        finally { CloseHandle(h); }
    }

    /// <summary>
    /// Release only this engine's holds. A remaining suspension may belong to a debugger or another product.
    /// </summary>
    public static ActionResult ResumeProcess(int pid)
    {
        lock (SuspendGate)
        {
            if (!OurSuspends.TryGetValue(pid, out var record))
                return IsFrozen(pid) == false
                    ? ActionResult.Success($"pid {pid} was not suspended; nothing to resume")
                    : ActionResult.Fail($"This engine has no recorded suspension for pid {pid}. For an earlier run, stop monitoring and use --cleanup.");

            if (!SuspendLedger.BeginRelease(record))
                return ActionResult.Fail($"pid {pid} was not resumed: an earlier release of it was interrupted, so how many " +
                    "suspends are still held is not known. Check it in Resource Monitor before resuming it there.");
            var result = ResumeRecorded(record);
            if (result.State == SuspendLedger.ResumeState.Gone)
            {
                OurSuspends.TryRemove(pid, out _);
                SuspendLedger.Released(record, record.Count);
                return ActionResult.Fail($"The recorded process with pid {pid} has ended. No replacement process was resumed.");
            }
            int released = result.State == SuspendLedger.ResumeState.Resumed ? record.Count : result.Released;
            if (released > 0 && released < record.Count)
                OurSuspends[pid] = record with { Count = record.Count - released };
            SuspendLedger.Released(record, released);
            return result.State == SuspendLedger.ResumeState.Resumed
                ? ActionResult.Success($"pid {pid} resumed") : ActionResult.Fail(result.Message);
        }
    }

    /// <summary>True when every thread stays in the suspended wait for about half a second.</summary>
    private static bool StillFrozen(int pid)
    {
        for (int i = 0; i < 10; i++)
        {
            if (IsFrozen(pid) != true) return false;
            Thread.Sleep(50);
        }
        return true;
    }

    /// <summary>
    /// Whether every thread of <paramref name="pid"/> is suspended: true frozen, false running,
    /// null when it cannot be told (gone, no threads visible).
    /// </summary>
    internal static bool? IsFrozen(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            var threads = p.Threads;
            if (threads.Count == 0) return null;
            foreach (ProcessThread t in threads)
            {
                try
                {
                    if (t.ThreadState == System.Diagnostics.ThreadState.Wait &&
                        t.WaitReason == ThreadWaitReason.Suspended) continue;
                }
                catch (InvalidOperationException) { /* the thread left its wait meanwhile */ }
                if (!HasSuspends(t.Id)) return false;
            }
            return true;
        }
        catch { return null; }
    }

    /// <summary>
    /// Whether Windows counts a suspend on the thread. One that was suspended before it first ran, or inside the kernel, is not seen
    /// waiting as suspended, and still cannot run: judged by its state alone, such a process looked as if something had resumed it.
    /// </summary>
    private static bool HasSuspends(int threadId)
    {
        IntPtr h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, (uint)threadId);
        if (h == IntPtr.Zero) return false;
        try { return NtQueryInformationThread(h, ThreadSuspendCount, out uint count, sizeof(uint), out _) == 0 && count > 0; }
        finally { CloseHandle(h); }
    }

    /// <summary>
    /// Ends the process and what it had started. <paramref name="refuse"/> is the containment guard (null is the built-in one). Every
    /// caller has asked it about the process itself; here it is asked about each child, because a child can be a program BruceEDR
    /// promises never to end: the Explorer an installer restarted, a backup agent its updater launched. One that is refused is left
    /// running, with everything it has started, and the result names it.
    /// </summary>
    public static ActionResult KillProcess(int pid, Func<int, string?>? refuse = null)
    {
        // Open until the children are dealt with: while it is, Windows gives this pid to no other process.
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return ActionResult.Fail(OpenFailure("end", pid, Marshal.GetLastWin32Error()));
        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill();   // first, so that it starts nothing more
            string rest = GetProcessTimes(h, out long created, out _, out _, out _)
                ? EndChildren(pid, created, refuse ?? ContainmentGuard.Refusal) : "";
            if (!p.WaitForExit(3000))
                return ActionResult.Fail($"pid {pid} was told to end but is still running after 3 s (it may be " +
                                         "protected or hung). Refresh in a moment to see whether it ended.");
            lock (SuspendGate) OurSuspends.TryRemove(pid, out _);
            SuspendLedger.Forget(pid);
            return ActionResult.Success($"pid {pid} terminated" + rest);
        }
        catch (ArgumentException) { return ActionResult.Fail($"no process with pid {pid}"); }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 5)
        {
            return ActionResult.Fail($"Could not end pid {pid}: Windows denied access (a protected or system process).");
        }
        catch (Exception ex) { return ActionResult.Fail($"Could not end pid {pid}: {ex.Message}"); }
        finally { CloseHandle(h); }
    }

    /// <summary>
    /// Ends what the process <paramref name="pid"/> had started, and what that had started, except what the guard refuses. Returns what
    /// to add to the result about those still running, or "". A child is told by its parent's pid and by having been created after it,
    /// and a handle to each one is kept until the end, so that none of these pids passes to another process meanwhile.
    /// </summary>
    private static string EndChildren(int pid, long created, Func<int, string?> refuse)
    {
        var ended = new Dictionary<int, long> { [pid] = created };
        var seen = new HashSet<int> { pid };
        var open = new List<IntPtr>();
        var left = new List<string>();
        var consoles = new List<int>();
        int failed = 0;
        void End(int child)
        {
            try
            {
                using var p = Process.GetProcessById(child);
                p.Kill();
                lock (SuspendGate)
                    if (OurSuspends.TryRemove(child, out _)) SuspendLedger.Forget(child);
            }
            catch (ArgumentException) { /* it has ended by itself */ }
            catch (InvalidOperationException) { /* the same */ }
            catch { failed++; }
        }
        try
        {
            // One that was ended may have been starting another at that moment, so Windows is asked again until nothing new turns up.
            for (bool more = true, first = true; more && (first || seen.Count < 1000); first = false)
            {
                more = false;
                foreach (var (child, parent, born, handle) in RunningProcesses())   // oldest first, so a parent comes before its children
                {
                    open.Add(handle);
                    if (!ended.TryGetValue(parent, out long parentBorn) || born < parentBorn || !seen.Add(child)) continue;
                    more = true;
                    if ((child == Environment.ProcessId ? "it is the BruceEDR agent itself" : refuse(child)) is { } why)
                    {
                        left.Add($"{ImageName(handle) ?? "a program"} (pid {child}): {why}");
                        continue;
                    }
                    ended[child] = born;
                    if (string.Equals(ContainmentGuard.RunningImage(child)?.ImagePath, ConsoleHost, StringComparison.OrdinalIgnoreCase)) consoles.Add(child);
                    else End(child);
                }
            }
            // Windows ends every program of a console window with its console host, so one that a program left running may need stays.
            foreach (int console in consoles)
            {
                if (left.Count == 0) End(console);
                else left.Add($"conhost (pid {console}): a program left running may be using its console");
            }
        }
        finally { foreach (var handle in open) CloseHandle(handle); }

        return (failed > 0 ? $"; {failed} child process(es) could not be ended and are still running" : "") +
               (left.Count > 0
                   ? $"; {left.Count} program(s) it had started are still running, because BruceEDR does not end them: " +
                     string.Join("; ", left.Take(3)) + (left.Count > 3 ? $"; and {left.Count - 3} more" : "")
                   : "");
    }

    private static readonly string ConsoleHost = Path.Combine(Environment.SystemDirectory, "conhost.exe");

    /// <summary>Every process Windows lets us look at, oldest first, each with a handle the caller closes.</summary>
    private static List<(int Pid, int Parent, long Created, IntPtr Handle)> RunningProcesses()
    {
        var list = new List<(int Pid, int Parent, long Created, IntPtr Handle)>();
        foreach (var p in Process.GetProcesses())
        {
            int id = p.Id;
            p.Dispose();
            IntPtr h = id <= 4 ? IntPtr.Zero : OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, id);
            if (h == IntPtr.Zero) continue;
            if (GetProcessTimes(h, out long created, out _, out _, out _) && created > 0 &&
                NtQueryInformationProcess(h, 0, out PROCESS_BASIC_INFORMATION info, Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _) == 0)
                list.Add((id, (int)info.InheritedFromUniqueProcessId.ToInt64(), created, h));
            else CloseHandle(h);
        }
        list.Sort((a, b) => a.Created.CompareTo(b.Created));
        return list;
    }

    private static string OpenFailure(string verb, int pid, int error) => error switch
    {
        5 => $"Could not {verb} pid {pid}: Windows denied access. It may be protected or run by a more privileged account.",
        87 => $"no process with pid {pid}",
        _ => $"Could not {verb} pid {pid}: OpenProcess failed (Win32 error {error})"
    };

    private static string NtFailure(string verb, int pid, int status) => unchecked((uint)status) switch
    {
        0xC000010A => $"pid {pid} is already exiting; nothing to {verb} (0x{status:X8})",
        0xC0000022 => $"Could not {verb} pid {pid}: Windows denied access (0x{status:X8})",
        _ => $"Could not {verb} pid {pid} (NTSTATUS 0x{status:X8})"
    };

    /// <summary>
    /// The rule name used for the per-binary outbound block. Add and remove MUST derive
    /// the name the same way -- netsh cannot delete by wildcard, so a name that differs
    /// by one character leaves the binary blocked forever.
    /// </summary>
    public static string OutboundBlockRuleName(int pid, string imagePath)
        => FirewallRuleName.Sanitize($"BruceEDR Block {Path.GetFileName(imagePath)} {pid}");

    /// <summary>
    /// Removes the outbound block rule this class installs for a contained binary, so
    /// releasing a false positive actually restores its network access instead of only
    /// un-suspending it. Safe to call when no rule exists.
    ///
    /// Limitation: the rule name embeds the PID, so this only removes the rule added for
    /// THAT containment. <see cref="ReleaseOutboundBlock"/> looks for the others on the same program.
    /// </summary>
    public static ActionResult RemoveOutboundFirewallBlock(int pid, string imagePath)
        => RemoveOutboundFirewallBlock(pid, imagePath, FirewallWays.Real);

    private static ActionResult RemoveOutboundFirewallBlock(int pid, string imagePath, FirewallWays ways)
    {
        string ruleName = OutboundBlockRuleName(pid, imagePath);
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var store = ways.Store();
                if (!HasRule(store, ruleName))
                    return ActionResult.Success($"no firewall block named '{ruleName}' to remove");
                if (RemoveRule(store, ruleName)) return ActionResult.Success($"firewall block '{ruleName}' removed");
                return ActionResult.Fail($"firewall block '{ruleName}' NOT removed, so the program still has no network access");
            }
            catch { /* fall back to netsh when firewall COM API is unavailable */ }
        }
        var args = new[] { "advfirewall", "firewall", "delete", "rule", $"name={ruleName}" };

        var (removed, detail, exitCode, output) = ways.Netsh(args);
        if (removed) return ActionResult.Success($"firewall block '{ruleName}' removed");

        // netsh exits 1 for "No rules match the specified criteria", the normal outcome when
        // the binary was never blocked (or was already released). It also exits 1 for access
        // denied and every other failure, so only that text means "nothing to remove": anything
        // else is a block that is still in place, and the analyst must hear netsh's own words.
        return exitCode > 0 && NoRuleMatched(output)
            ? ActionResult.Success($"no firewall block named '{ruleName}' to remove")
            : ActionResult.Fail($"firewall block '{ruleName}' NOT removed, so the program still has no network access: {detail}");
    }

    /// <summary>netsh's answer when a delete names no existing rule. English text: netsh prints no code for it.</summary>
    internal static bool NoRuleMatched(string netshOutput)
        => netshOutput.Contains("No rules match", StringComparison.OrdinalIgnoreCase);

    /// <summary>How the firewall is asked, so that a test can stand in for it.</summary>
    internal sealed record FirewallWays(Func<IFirewallRuleStore> Store,
        Func<IReadOnlyList<string>, (bool Ok, string Detail, int ExitCode, string Output)> Netsh, Func<string?> LocalRulesIgnored)
    {
        public static readonly FirewallWays Real = new(() => new ComFirewallRuleStore(),
            args => (RunNetsh(args, out string detail, out int exitCode, out string output), detail, exitCode, output),
            ComFirewallRuleStore.LocalRulesIgnored);
    }

    private static bool HasRule(IFirewallRuleStore store, string name)
        => store.RuleNames().Any(n => string.Equals(n, name, StringComparison.Ordinal));

    /// <summary>Removes every rule of that name (one call may take only one of several); false when some are left.</summary>
    private static bool RemoveRule(IFirewallRuleStore store, string name)
    {
        for (int pass = 0; pass < FirewallCleanup.MaxPasses; pass++)
        {
            if (!HasRule(store, name)) return true;
            store.Remove(name);
        }
        return !HasRule(store, name);
    }

    /// <summary>
    /// Release's half of <see cref="BlockProgramOutbound"/>. A block is on the program's path, so the blocks of other processes of the
    /// same program keep the released one offline as well. Those whose process has ended go with it: the owner has just let the program
    /// go. One whose process still runs stays, because that process is contained in its own right, and the result says so.
    /// </summary>
    internal static ActionResult ReleaseOutboundBlock(int pid, string imagePath, FirewallWays? ways = null, Func<int, string, bool>? stillRuns = null)
    {
        ways ??= FirewallWays.Real;
        stillRuns ??= (other, program) => string.Equals(ContainmentGuard.RunningImage(other)?.ImagePath, program, StringComparison.OrdinalIgnoreCase);
        string own = OutboundBlockRuleName(pid, imagePath);
        IFirewallRuleStore? store = null;
        IReadOnlyList<(string Name, string Program)> rules = Array.Empty<(string, string)>();
        try { store = ways.Store(); rules = store.BlockRules(); }
        catch { /* netsh removes the one rule that is known by name */ }
        var programs = rules.Where(r => r.Name == own).Select(r => r.Program).Append(imagePath).Where(p => p.Length > 0)
                            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var others = rules.Where(r => r.Name != own && programs.Contains(r.Program)).Distinct().ToList();

        var removed = RemoveOutboundFirewallBlock(pid, imagePath, ways);
        if (!removed.Ok || store is null) return removed;
        var kept = new List<string>();
        int gone = 0;
        foreach (var (name, program) in others)
        {
            bool known = int.TryParse(name.AsSpan(name.LastIndexOf(' ') + 1), out int other);
            try
            {
                if (known && stillRuns(other, program)) kept.Add($"pid {other}");
                else if (RemoveRule(store, name)) gone++;
                else kept.Add($"the rule '{name}'");
            }
            catch { kept.Add($"the rule '{name}'"); }
        }
        string message = removed.Message + (gone > 0 ? $"; {gone} more block(s) on the same program, of processes that have ended, removed" : "");
        return kept.Count == 0 ? ActionResult.Success(message)
            : ActionResult.Partial($"{message}; the program is still offline, because another block is on the same program: " +
                                   $"{string.Join(", ", kept)}. Release that as well");
    }

    /// <summary>
    /// The per-program outbound block, under the same rule name containment uses, so Release and --cleanup remove it.
    /// Scout's FirewallBlock step calls it with the path read from the pinned process handle. <paramref name="ruleFile"/> is the file
    /// the rule is named after, when that is not the one the program has now.
    /// </summary>
    internal static ActionResult BlockProgramOutbound(string imagePath, int pid, Action<string>? note = null, string? ruleFile = null,
                                                      FirewallWays? ways = null)
    {
        if (SafePaths.OpensAnotherFile(imagePath)) return ActionResult.Fail(SafePaths.AnotherFileProblem(imagePath) + ", and the block would be on that one");
        ways ??= FirewallWays.Real;
        if (ways.LocalRulesIgnored() is { } ignored) return ActionResult.Fail(ignored + ", so a block would do nothing");
        ruleFile ??= imagePath;
        string ruleName = OutboundBlockRuleName(pid, ruleFile);

        // Delete-then-add. netsh 'add rule' will happily create a SECOND rule with the
        // same name, so containing the same binary repeatedly would otherwise accumulate
        // duplicates that an analyst has to unpick by hand.
        var removed = RemoveOutboundFirewallBlock(pid, ruleFile, ways);
        if (!removed.Ok) note?.Invoke($"firewall: pre-add cleanup failed: {removed.Message}");

        var args = new[]
        {
            "advfirewall", "firewall", "add", "rule",
            $"name={ruleName}",
            "dir=out", "action=block", $"program={imagePath}", "enable=yes"
        };

        var added = ActionResult.Success($"outbound traffic of {Path.GetFileName(imagePath)} blocked by firewall rule '{ruleName}' (Release or --cleanup removes it)");
        var (ok, detail, _, _) = ways.Netsh(args);
        if (ok) return added;
        // On a busy PC netsh can run out of time after it has added the rule, or before. The firewall itself knows which.
        try
        {
            var store = ways.Store();
            if (!HasRule(store, ruleName)) store.AddOutboundBlock(ruleName, imagePath);
            if (HasRule(store, ruleName)) return added;
        }
        catch (Exception ex) { detail += $"; the firewall's own interface failed as well ({ex.Message})"; }
        return ActionResult.Fail(detail);
    }

    /// <summary>
    /// Runs one netsh command. Arguments go through ArgumentList so each element is
    /// quoted by the runtime and a rule name containing spaces stays one argument;
    /// concatenating a command string here would be an injection bug.
    /// <paramref name="exitCode"/> is -1 when netsh could not be started, timed out, or
    /// threw, which is how callers tell "the command ran and said no" from "it never ran".
    /// </summary>
    /// <remarks><paramref name="output"/> is what netsh printed, and a failure's <paramref name="detail"/> carries it.</remarks>
    private static bool RunNetsh(IReadOnlyList<string> args, out string detail, out int exitCode, out string output)
    {
        detail = "";
        output = "";
        exitCode = -1;
        try
        {
            string netsh = Path.Combine(Environment.SystemDirectory, "netsh.exe");
            var psi = new ProcessStartInfo(netsh)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            if (proc is null) { detail = "failed to launch netsh"; return false; }

            // Drain both pipes concurrently with the wait; a full pipe buffer would
            // otherwise deadlock the wait against the child.
            var stdout = proc.StandardOutput.ReadToEndAsync();
            var stderr = proc.StandardError.ReadToEndAsync();

            if (!proc.WaitForExit(NetshTimeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                detail = $"netsh timed out after {NetshTimeoutMs} ms";
                return false;
            }

            exitCode = proc.ExitCode;
            try
            {
                if (stdout.Wait(1000)) output = stdout.Result;
                if (stderr.Wait(1000)) output += " " + stderr.Result;
            }
            catch { }
            output = NetworkIsolation.Collapse(output);
            if (exitCode == 0) return true;
            detail = output.Length > 0 ? $"{output} (netsh exit code {exitCode})" : $"netsh exit code {exitCode}";
            return false;
        }
        catch (Exception ex)
        {
            detail = $"{ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }

    /// <summary>Moves the snapshot's staged archives out of reach. Returns how many were moved, of how many still on disk.</summary>
    private (int Moved, int Total) QuarantineArchives(ProfileSnapshot snap)
    {
        int moved = 0, total = 0;
        var clock = Stopwatch.StartNew();
        foreach (var archive in snap.StagedArchives)
        {
            if (!BoundedRead.IsLocal(archive))
            {
                if (!Path.IsPathFullyQualified(archive)) continue;
                total++;
                _log.Action($"quarantine refused {archive}: it is not on this PC; the file was left in place");
                continue;
            }
            // The file the program made, not the one Windows opens for a name that ends in a dot: that one may be the user's own.
            string file = SafePaths.Literal(archive);
            if (!File.Exists(file)) continue;
            total++;
            // Another program can hold a lock on the archive and never let go, and the end of this process, and every other
            // containment, waits for this step. An archive that takes too long is left where it is.
            var left = ArchivesMayTake - clock.Elapsed;
            if (left > TimeSpan.Zero &&
                BoundedRead.Try("archive|" + archive, () => QuarantineArchive(snap, file), out bool done, atLeast: left, giveUp: left))
            {
                if (done) moved++;
            }
            else _log.Action($"quarantine of {archive} was given up because it took too long (another program may hold a lock on it); " +
                             "the containment goes on without it");
        }
        return (moved, total);
    }

    /// <summary>How long one containment may spend on all of its archives.</summary>
    internal TimeSpan ArchivesMayTake { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Moves one staged archive out of reach; true when nothing of it is left in place.</summary>
    private bool QuarantineArchive(ProfileSnapshot snap, string archive)
    {
        try
        {
            // Preferred path: move the bytes into the encrypted vault, where the payload
            // is no longer a runnable file and cannot be re-detected by another scanner
            // as a live threat. A vault that refuses the file (a junction, a link, a
            // hard link, too big) has a reason: it is logged and the file is left alone,
            // never handed to a weaker path-based move that would follow the same link.
            if (_vault is not null)
            {
                var entry = _vault.Store(archive, $"staged by pid {snap.Pid}", snap.Pid, snap.ProcessName, true, out string vaultError);
                if (entry is not null)
                {
                    _log.Action(string.IsNullOrEmpty(vaultError)
                        ? $"vaulted archive {Path.GetFileName(archive)} as {entry.Id}"
                        : $"vaulted archive {Path.GetFileName(archive)} as {entry.Id}; {vaultError}");
                    return string.IsNullOrEmpty(vaultError);   // it is set when the original is still there
                }
                _log.Action($"vault store refused {archive}: {vaultError}; the file was left in place");
                return false;
            }

            // No vault configured: copy the bytes, read through a handle proven to be the
            // archive itself, into a private file in the agent's quarantine folder, then
            // delete the original through that same handle. A ".quarantined" suffix so
            // nothing opens it by association. The old File.Move by path followed a
            // junction the suspect process left in place of the archive's folder.
            using var source = QuarantineVault.OpenSource(archive, out byte[] bytes, out string readError);
            if (source is null)
            {
                _log.Action($"quarantine refused {archive}: {readError}; the file was left in place");
                return false;
            }
            string dest = Path.Combine(_quarantineDir,
                $"{DateTime.UtcNow:yyyyMMddHHmmssfff}_{Guid.NewGuid():n}_{Path.GetFileName(archive)}.quarantined");
            try { BruceEDR.Security.SecretFiles.CreateProtected(dest, bytes); }
            finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
            bool deleted = QuarantineVault.TryDeleteSource(source, archive, out string deleteError);
            _log.Action(deleted
                ? $"quarantined archive (plain, ACL-restricted): {Path.GetFileName(archive)}"
                : $"quarantined archive (plain, ACL-restricted), but the original could not be deleted ({deleteError}): {archive}");
            return deleted;
        }
        catch (Exception ex) { _log.Error($"quarantine {Path.GetFileName(archive)}", ex); return false; }
    }

    private static string? ResolveImagePath(int pid, ProcessIdentity expected)
    {
        if (pid <= 4) return null;
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            if (!expected.IsEmpty && CheckIdentity(h, pid, expected) is not null) return null;
            var buffer = new char[32768];
            uint size = (uint)buffer.Length;
            return QueryFullProcessImageNameW(h, 0, buffer, ref size) && size > 0
                ? new string(buffer, 0, (int)size)
                : null;
        }
        catch { return null; }
        finally { CloseHandle(h); }
    }

    // A program on another computer is blocked by its path as well, but not looked for: that would sign this service in to its server.
    private static string? NullIfMissing(string path)
        => !string.IsNullOrEmpty(path) && (path.StartsWith(@"\\", StringComparison.Ordinal) || File.Exists(path)) ? path : null;

}

/// <summary>What one automatic containment really did, so nothing reports "contained" for a process that kept running.</summary>
/// <param name="Contained">The process was frozen or ended. False for a Log-only or firewall-only response.</param>
/// <param name="Killed">Auto-kill ended it.</param>
/// <param name="FailedSteps">Steps the playbook asked for that did not happen (block not added, archive left, kill failed).</param>
/// <param name="Summary">The closing ACTION line.</param>
public sealed record ContainmentOutcome(bool Contained, bool Killed, int FailedSteps, string Summary);
