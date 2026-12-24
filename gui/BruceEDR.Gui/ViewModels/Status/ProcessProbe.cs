using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BruceEDR.Gui.ViewModels;

/// <summary>What Windows says about a pid now.</summary>
/// <param name="Gone">Nothing runs under it any more.</param>
/// <param name="CreatedUtc">When the process that runs under it now was created; null when that could not be read.</param>
public readonly record struct ProcessLook(bool Gone, DateTime? CreatedUtc);

/// <summary>
/// Asks Windows whether a pid is still in use and since when. It opens the process for its times only, which works for processes of
/// other accounts and for protected ones; one it may not open is "cannot tell", never "gone".
/// </summary>
public static class ProcessProbe
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int ErrorInvalidParameter = 87;   // OpenProcess: no process has this pid

    public static ProcessLook Look(int pid)
    {
        if (pid <= 4 || !OperatingSystem.IsWindows()) return default;
        using var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process.IsInvalid) return new ProcessLook(Marshal.GetLastPInvokeError() == ErrorInvalidParameter, null);
        if (!GetProcessTimes(process, out long created, out long exited, out _, out _) || created <= 0) return default;
        // Ended, and its pid is only taken because something holds a handle to it: the exit time is set.
        return exited != 0 ? new ProcessLook(true, null) : new ProcessLook(false, DateTime.FromFileTimeUtc(created));
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long exited, out long kernel, out long user);
}
