using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using static BruceEDR.Native.ScoutNative;

namespace BruceEDR.Scout;

/// <summary>
/// Starts a RunCommand plan with CreateProcessW: suspended, no window, a fresh Unicode environment, and an explicit
/// handle list holding only the write end of one output pipe and a NUL stdin, so the child inherits nothing else of the
/// agent's. The process goes into a new job (kill on close, die on unhandled exception, no breakaway) before it is
/// resumed, so a timeout, a cancel or an agent crash ends it and everything it started. Never run by a test.
/// </summary>
public sealed class WindowsProcessLauncher : IScoutProcessLauncher
{
    public ScoutLaunchResult Run(ScoutLaunchPlan plan, CancellationToken cancel)
    {
        var sw = Stopwatch.StartNew();
        var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(), bInheritHandle = 1 };
        if (!CreatePipe(out var readEnd, out var writeEnd, ref sa, 0))
            return new ScoutLaunchResult { Error = $"the output pipe could not be made (Win32 error {Marshal.GetLastWin32Error()})" };
        using var read = readEnd;
        using var write = writeEnd;
        SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0);
        using var nul = CreateFileW("NUL", 0x80000000 /* GENERIC_READ */, 3, ref sa, 3 /* OPEN_EXISTING */, 0, IntPtr.Zero);
        if (nul.IsInvalid) return new ScoutLaunchResult { Error = "NUL could not be opened for stdin" };

        using var job = CreateJobObjectW(IntPtr.Zero, null);
        if (job.IsInvalid) return new ScoutLaunchResult { Error = $"the job object could not be made (Win32 error {Marshal.GetLastWin32Error()})" };
        var limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref limits, Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()))
            return new ScoutLaunchResult { Error = $"the job limits could not be set (Win32 error {Marshal.GetLastWin32Error()})" };

        IntPtr size = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
        IntPtr attrs = Marshal.AllocHGlobal(size);
        IntPtr handles = Marshal.AllocHGlobal(IntPtr.Size * 2);
        var pi = new PROCESS_INFORMATION();
        bool added = false, created = false;
        try
        {
            if (!InitializeProcThreadAttributeList(attrs, 1, 0, ref size))
                return new ScoutLaunchResult { Error = $"the attribute list could not be made (Win32 error {Marshal.GetLastWin32Error()})" };
            Marshal.WriteIntPtr(handles, 0, write.DangerousGetHandle());
            Marshal.WriteIntPtr(handles, IntPtr.Size, nul.DangerousGetHandle());
            if (!UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, new IntPtr(IntPtr.Size * 2), IntPtr.Zero, IntPtr.Zero))
                return new ScoutLaunchResult { Error = $"the handle list could not be set (Win32 error {Marshal.GetLastWin32Error()})" };
            added = true;

            var si = new STARTUPINFOEXW();
            si.StartupInfo.cb = Marshal.SizeOf<STARTUPINFOEXW>();
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = nul.DangerousGetHandle();
            si.StartupInfo.hStdOutput = write.DangerousGetHandle();
            si.StartupInfo.hStdError = write.DangerousGetHandle();
            si.lpAttributeList = attrs;
            var line = (plan.CommandLine + "\0").ToCharArray();
            created = CreateProcessW(plan.ApplicationName, line, IntPtr.Zero, IntPtr.Zero, true,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                ScoutCommands.EnvironmentBlock(plan.Environment), plan.WorkingDirectory, ref si, out pi);
            if (!created) return new ScoutLaunchResult { Error = $"CreateProcessW failed (Win32 error {Marshal.GetLastWin32Error()})" };
            if (!AssignProcessToJobObject(job, pi.hProcess))
            {
                TerminateProcess(pi.hProcess, 1);
                return new ScoutLaunchResult { Error = $"the command could not be put in its job (Win32 error {Marshal.GetLastWin32Error()}); it was ended before it ran" };
            }
            write.Dispose();   // the child holds the only write end now, so the reader sees the end when it exits
            var output = Task.Run(() => Drain(read));
            ResumeThread(pi.hThread);

            bool timedOut = false, cancelled = false;
            var deadline = DateTime.UtcNow.AddSeconds(plan.TimeoutSeconds);
            while (true)
            {
                uint w = WaitForSingleObject(pi.hProcess, 200);
                if (w == WAIT_OBJECT_0) break;
                if (cancel.IsCancellationRequested) { cancelled = true; break; }
                if (DateTime.UtcNow >= deadline) { timedOut = true; break; }
            }
            if (timedOut || cancelled) TerminateJobObject(job, 1);
            QueryInformationJobObject(job, JobObjectBasicAccountingInformation, out var acct, Marshal.SizeOf<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(), IntPtr.Zero);
            int? exit = null;
            if (!timedOut && !cancelled && GetExitCodeProcess(pi.hProcess, out uint code)) exit = unchecked((int)code);
            // Programs the command started may still hold the pipe; ending the job closes it.
            if (!output.Wait(TimeSpan.FromSeconds(5))) { TerminateJobObject(job, 1); output.Wait(TimeSpan.FromSeconds(5)); }
            return new ScoutLaunchResult
            {
                Started = true, ExitCode = exit, TimedOut = timedOut, Cancelled = cancelled, ProcessesInJob = (int)acct.TotalProcesses,
                Output = output.IsCompleted ? output.Result : "", Duration = sw.Elapsed
            };
        }
        finally
        {
            if (added) DeleteProcThreadAttributeList(attrs);
            Marshal.FreeHGlobal(attrs);
            Marshal.FreeHGlobal(handles);
            if (created) { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        }
    }

    /// <summary>Reads the pipe to its end whatever its size (a full pipe would block the child), keeping the head and the tail.</summary>
    internal static string Drain(SafeFileHandle read)
    {
        const int Keep = 16 * 1024;
        var head = new MemoryStream();
        var tail = new byte[Keep];
        int tailLength = 0, tailStart = 0;
        long dropped = 0;
        var buffer = new byte[8192];
        using var fs = new FileStream(read, FileAccess.Read, 1, false);
        int n;
        try
        {
            while ((n = fs.Read(buffer, 0, buffer.Length)) > 0)
            {
                int take = (int)Math.Min(n, Keep - head.Length);
                if (take > 0) head.Write(buffer, 0, take);
                for (int i = take; i < n; i++)
                {
                    tail[(tailStart + tailLength) % Keep] = buffer[i];
                    if (tailLength < Keep) tailLength++;
                    else { tailStart = (tailStart + 1) % Keep; dropped++; }
                }
            }
        }
        catch (IOException) { /* the pipe broke when the job ended */ }
        string h = ScoutCommands.Decode(head.ToArray(), (int)head.Length);
        var ordered = new byte[tailLength];
        for (int i = 0; i < tailLength; i++) ordered[i] = tail[(tailStart + i) % Keep];
        string t = ScoutCommands.Decode(ordered, tailLength);
        return ScoutCommands.CleanOutput(h, t, dropped);
    }
}
