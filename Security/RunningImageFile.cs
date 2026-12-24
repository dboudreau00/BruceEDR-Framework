using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using static BruceEDR.Native.NativeMethods;

namespace BruceEDR.Security;

/// <summary>
/// Whether an open file is the one a process was started from. A signature is read through a path, and a path says little: a program
/// can move its own file away, put a genuine one there while the signature is read, and move its own back, so that the path is the same
/// before and after. The kernel compares the files themselves. Asked for every handle a signature is read through, so that whatever was
/// at the path at that moment is either the running program or not used.
/// </summary>
internal sealed class RunningImageFile
{
    private readonly int _pid;
    private readonly DateTime _createdUtc;
    private volatile bool _another;

    /// <param name="pid">The running process.</param>
    /// <param name="createdUtc">When it was created: a later process under the same pid is not asked.</param>
    public RunningImageFile(int pid, DateTime createdUtc) => (_pid, _createdUtc) = (pid, createdUtc);

    /// <summary>For the process that has <paramref name="pid"/> now; null when none can be read.</summary>
    public static RunningImageFile? Of(int pid)
        => Response.ContainmentGuard.CreatedUtc(pid) is { } created ? new RunningImageFile(pid, created) : null;

    /// <summary>True once a file was shown that is not the one the process was started from.</summary>
    public bool WasAnother => _another;

    /// <summary>
    /// False when <paramref name="file"/> is certainly not the process's own. True when it is, and when Windows does not answer: a protected
    /// process may not be asked, and one that has just ended cannot be. The paths compared before and after are the check then.
    /// </summary>
    /// <param name="file">An open handle that may read the file.</param>
    /// <param name="path">The path it was opened by.</param>
    public bool Allows(SafeFileHandle file, string path)
    {
        bool? own = Compare(_pid, _createdUtc, file, out bool denied);
        // Windows lets administrators read the program of some Store apps and not execute it, and there no standard user can swap a file.
        // Where one can, a file that may not be executed was given an access list to keep this question from being asked.
        if (denied) own = Driver.KernelPolicy.WriteRisk(path) is null ? null : false;
        if (own != false || !Usable.Value) return true;
        _another = true;
        return false;
    }

    // A driver that shows each program its own view of a file (some encryption and virtualisation products) would make every file look
    // like another one. BruceEDR's own running file tells: where that does not compare, nothing is concluded from any other.
    private static readonly Lazy<bool> Usable = new(static () =>
    {
        try
        {
            if (Environment.ProcessPath is not { } self) return false;
            using var file = File.OpenHandle(self, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Compare(Environment.ProcessId, null, file, out _) == true;
        }
        catch { return false; }
    });

    /// <summary>
    /// True or false as the kernel says; null when it could not be asked. It wants a handle that may execute the file:
    /// <paramref name="denied"/> says that the file's access list refuses that.
    /// </summary>
    internal static bool? Compare(int pid, DateTime? createdUtc, SafeFileHandle file, out bool denied)
    {
        using var executable = ReOpenFile(file, FILE_EXECUTE, FILE_SHARE_ALL, 0);
        denied = executable.IsInvalid && Marshal.GetLastPInvokeError() == ERROR_ACCESS_DENIED;
        if (executable.IsInvalid) return null;

        IntPtr process = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid);
        if (process == IntPtr.Zero) return null;
        try
        {
            if (createdUtc is { } created &&
                (!GetProcessTimes(process, out long started, out _, out _, out _) || started != created.ToFileTimeUtc())) return null;
            IntPtr asked = executable.DangerousGetHandle();
            return NtQueryInformationProcess(process, ProcessImageFileMapping, ref asked, IntPtr.Size, IntPtr.Zero) switch
            {
                0 => true,
                STATUS_UNSUCCESSFUL => false,
                _ => null
            };
        }
        finally { CloseHandle(process); }
    }

    private const uint FILE_EXECUTE = 0x20, FILE_SHARE_ALL = 0x7;
    private const int ERROR_ACCESS_DENIED = 5, ProcessImageFileMapping = 44, STATUS_UNSUCCESSFUL = unchecked((int)0xC0000001);
}
