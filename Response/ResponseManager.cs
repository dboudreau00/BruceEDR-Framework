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
    public ContainmentOutcome Contain(ProfileSnapshot snap, bool alreadySuspended, bool autoKill,
        bool firewall = true, bool quarantineFiles = true)
    {
        var steps = new List<string>();
        int failures = 0;
        bool killed = false;

        // If the target was NOT frozen by the initial suspend, its PID may already have
        // been recycled by an unrelated process by the time this runs on the response
        // worker. Never resolve or kill by live PID in that case -- act only on the
        // trusted snapshot image path -- or we could firewall/kill an innocent process.
        var expected = ProcessIdentity.Of(snap);
        if (firewall)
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
            else if (AddOutboundFirewallBlock(imagePath, snap.Pid)) steps.Add("outbound network blocked");
            else { steps.Add("outbound block NOT added (netsh failed)"); failures++; }
        }

        if (quarantineFiles && snap.StagedArchives.Count > 0)
        {
            var (moved, total) = QuarantineArchives(snap);
            if (total > 0)
            {
                steps.Add($"{moved} of {total} staged archive(s) quarantined");
                if (moved < total) failures++;
            }
        }

        if (autoKill && alreadySuspended)
        {
            var k = KillProcess(snap.Pid, expected);
            _log.Action(k.Ok ? $"pid {snap.Pid} terminated (auto-kill)"
                             : $"pid {snap.Pid} auto-kill failed: {k.Message}");
            killed = k.Ok;
            if (!k.Ok) { steps.Add("auto-kill FAILED"); failures++; }
        }
        else if (autoKill)
        {
            _log.Action($"pid {snap.Pid} not frozen (suspend failed); auto-kill skipped to avoid acting on a reused PID");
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

    /// <summary>Kill with the same identity check as <see cref="SuspendProcess(int, ProcessIdentity)"/>.</summary>
    public static ActionResult KillProcess(int pid, ProcessIdentity expected)
        => Pinned(pid, expected, "end", () => KillProcess(pid));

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
        return string.Equals(actual, Path.GetFileNameWithoutExtension(expectedName), StringComparison.OrdinalIgnoreCase)
            ? null
            : ActionResult.Fail($"pid {pid} is now '{actual}', not '{expectedName}' (pid reused); refusing to act on it");
    }

    /// <summary>The image file name, without its extension, of the process behind <paramref name="h"/>; null when it cannot be read.</summary>
    private static string? ImageName(IntPtr h)
    {
        var buffer = new char[1024];
        uint size = (uint)buffer.Length;
        if (!QueryFullProcessImageNameW(h, 0, buffer, ref size) || size == 0) return null;
        return Path.GetFileNameWithoutExtension(new string(buffer, 0, (int)size));
    }

    // NtSuspendProcess is COUNTED: every call adds one to every thread's suspend count, and one
    // NtResumeProcess takes one away. Two suspends of the same process (two verdicts from one
    // watchlist hit did this) needed two resumes, so "resume" left it frozen and said "resumed".
    // Every suspend this agent makes is counted here, and a resume gives all of them back.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, SuspendRecord> OurSuspends = new();
    private static readonly object SuspendGate = new();

    internal static int SuspendsHeld(int pid) => OurSuspends.TryGetValue(pid, out var r) ? r.Count : 0;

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
                    if (t.ThreadState != System.Diagnostics.ThreadState.Wait ||
                        t.WaitReason != ThreadWaitReason.Suspended) return false;
                }
                catch (InvalidOperationException) { return false; }   // the thread left its wait meanwhile
            }
            return true;
        }
        catch { return null; }
    }

    public static ActionResult KillProcess(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            try { p.Kill(entireProcessTree: true); }
            catch (AggregateException ex)
            {
                // Thrown when ANY process in the tree could not be ended, the target included or
                // not. Whether the target itself ended is what the analyst asked about.
                if (p.WaitForExit(3000))
                {
                    lock (SuspendGate) OurSuspends.TryRemove(pid, out _);
                    SuspendLedger.Forget(pid);
                    return ActionResult.Success($"pid {pid} terminated; {ex.InnerExceptions.Count} child process(es) " +
                                                "could not be ended and are still running");
                }
                return ActionResult.Fail($"Could not end pid {pid}: {ex.InnerExceptions.FirstOrDefault()?.Message ?? ex.Message}");
            }
            if (!p.WaitForExit(3000))
                return ActionResult.Fail($"pid {pid} was told to end but is still running after 3 s (it may be " +
                                         "protected or hung). Refresh in a moment to see whether it ended.");
            lock (SuspendGate) OurSuspends.TryRemove(pid, out _);
            SuspendLedger.Forget(pid);
            return ActionResult.Success($"pid {pid} terminated");
        }
        catch (ArgumentException) { return ActionResult.Fail($"no process with pid {pid}"); }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 5)
        {
            return ActionResult.Fail($"Could not end pid {pid}: Windows denied access (a protected or system process).");
        }
        catch (Exception ex) { return ActionResult.Fail($"Could not end pid {pid}: {ex.Message}"); }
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
    /// THAT containment. A block left behind by an earlier agent instance (different PID)
    /// has to be removed by name from the firewall UI or netsh.
    /// </summary>
    public static ActionResult RemoveOutboundFirewallBlock(int pid, string imagePath)
    {
        string ruleName = OutboundBlockRuleName(pid, imagePath);
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var store = new ComFirewallRuleStore();
                bool existed = store.RuleNames().Any(n => string.Equals(n, ruleName, StringComparison.Ordinal));
                if (!existed)
                    return ActionResult.Success($"no firewall block named '{ruleName}' to remove");
                for (int pass = 0; pass < FirewallCleanup.MaxPasses; pass++)
                {
                    if (!store.RuleNames().Any(n => string.Equals(n, ruleName, StringComparison.Ordinal)))
                        return ActionResult.Success($"firewall block '{ruleName}' removed");
                    store.Remove(ruleName);
                }
                return ActionResult.Fail($"firewall block '{ruleName}' NOT removed, so the program still has no network access");
            }
            catch { /* fall back to netsh when firewall COM API is unavailable */ }
        }
        var args = new[] { "advfirewall", "firewall", "delete", "rule", $"name={ruleName}" };

        if (RunNetsh(args, out string detail, out int exitCode, out string output))
            return ActionResult.Success($"firewall block '{ruleName}' removed");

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

    private bool AddOutboundFirewallBlock(string imagePath, int pid)
    {
        var r = BlockProgramOutbound(imagePath, pid, m => _log.Action(m));
        _log.Action(r.Ok
            ? $"pid {pid}: outbound firewall block added"
            : $"pid {pid}: outbound block for {Path.GetFileName(imagePath)} NOT added: {r.Message}");
        return r.Ok;
    }

    /// <summary>
    /// The per-program outbound block, under the same rule name containment uses, so Release and --cleanup remove it.
    /// Scout's FirewallBlock step calls it with the path read from the pinned process handle.
    /// </summary>
    internal static ActionResult BlockProgramOutbound(string imagePath, int pid, Action<string>? note = null)
    {
        string ruleName = OutboundBlockRuleName(pid, imagePath);

        // Delete-then-add. netsh 'add rule' will happily create a SECOND rule with the
        // same name, so containing the same binary repeatedly would otherwise accumulate
        // duplicates that an analyst has to unpick by hand.
        var removed = RemoveOutboundFirewallBlock(pid, imagePath);
        if (!removed.Ok) note?.Invoke($"firewall: pre-add cleanup failed: {removed.Message}");

        var args = new[]
        {
            "advfirewall", "firewall", "add", "rule",
            $"name={ruleName}",
            "dir=out", "action=block", $"program={imagePath}", "enable=yes"
        };

        return RunNetsh(args, out string detail, out _)
            ? ActionResult.Success($"outbound traffic of {Path.GetFileName(imagePath)} blocked by firewall rule '{ruleName}' (Release or --cleanup removes it)")
            : ActionResult.Fail(detail);
    }

    /// <summary>
    /// Runs one netsh command. Arguments go through ArgumentList so each element is
    /// quoted by the runtime and a rule name containing spaces stays one argument;
    /// concatenating a command string here would be an injection bug.
    /// <paramref name="exitCode"/> is -1 when netsh could not be started, timed out, or
    /// threw, which is how callers tell "the command ran and said no" from "it never ran".
    /// </summary>
    private static bool RunNetsh(IReadOnlyList<string> args, out string detail, out int exitCode)
        => RunNetsh(args, out detail, out exitCode, out _);

    /// <summary>As above; <paramref name="output"/> is what netsh printed, and a failure's <paramref name="detail"/> carries it.</summary>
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
        foreach (var archive in snap.StagedArchives)
        {
            try
            {
                if (!File.Exists(archive)) continue;
                total++;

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
                        moved++;
                        continue;
                    }
                    _log.Action($"vault store refused {archive}: {vaultError}; the file was left in place");
                    continue;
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
                    continue;
                }
                string dest = Path.Combine(_quarantineDir,
                    $"{DateTime.UtcNow:yyyyMMddHHmmssfff}_{Guid.NewGuid():n}_{Path.GetFileName(archive)}.quarantined");
                try { BruceEDR.Security.SecretFiles.CreateProtected(dest, bytes); }
                finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
                bool deleted = QuarantineVault.TryDeleteSource(source, archive, out string deleteError);
                _log.Action(deleted
                    ? $"quarantined archive (plain, ACL-restricted): {Path.GetFileName(archive)}"
                    : $"quarantined archive (plain, ACL-restricted), but the original could not be deleted ({deleteError}): {archive}");
                if (deleted) moved++;
            }
            catch (Exception ex) { _log.Error($"quarantine {Path.GetFileName(archive)}", ex); }
        }
        return (moved, total);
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

    private static string? NullIfMissing(string path)
        => !string.IsNullOrEmpty(path) && File.Exists(path) ? path : null;

}

/// <summary>What one automatic containment really did, so nothing reports "contained" for a process that kept running.</summary>
/// <param name="Contained">The process was frozen or ended. False for a Log-only or firewall-only response.</param>
/// <param name="Killed">Auto-kill ended it.</param>
/// <param name="FailedSteps">Steps the playbook asked for that did not happen (block not added, archive left, kill failed).</param>
/// <param name="Summary">The closing ACTION line.</param>
public sealed record ContainmentOutcome(bool Contained, bool Killed, int FailedSteps, string Summary);
