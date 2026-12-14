using System.Diagnostics;
using System.Runtime.InteropServices;

namespace BruceEDR.AvBridgeExe;

/// <summary>One running process as the bridge needs it: its pid, when Windows created it and the full path of its program.</summary>
public sealed record RunningProcess(int Pid, DateTime CreatedUtc, string ImagePath);

/// <summary>
/// What the antivirus bridge asks Windows about running processes. It has no engine and no process tree, so a detection that names a
/// program, or a process with no recorded start time, is tied to a process by looking at the PC. Tests pass a fake.
/// </summary>
public interface IProcessProbe
{
    /// <summary>The process that holds <paramref name="pid"/> now, or null when none does or it cannot be read.</summary>
    RunningProcess? Find(int pid);

    /// <summary>Every process whose creation time and program path can be read.</summary>
    IReadOnlyList<RunningProcess> Running();
}

/// <summary>The real thing: <c>OpenProcess</c> with limited query rights (enough for a protected process), its times and its image name. Reads only.</summary>
internal sealed class WindowsProcessProbe : IProcessProbe
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, char[] name, ref uint size);

    public RunningProcess? Find(int pid)
    {
        if (pid <= 4) return null;
        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            if (!GetProcessTimes(handle, out long created, out long exited, out _, out _) || created <= 0 || exited > 0) return null;
            var buffer = new char[32768];
            uint size = (uint)buffer.Length;
            string image = QueryFullProcessImageNameW(handle, 0, buffer, ref size) && size > 0 ? new string(buffer, 0, (int)size) : "";
            return new RunningProcess(pid, DateTime.FromFileTimeUtc(created), image);
        }
        finally { CloseHandle(handle); }
    }

    public IReadOnlyList<RunningProcess> Running()
    {
        var list = new List<RunningProcess>();
        Process[] all;
        try { all = Process.GetProcesses(); }
        catch { return list; }
        foreach (var p in all)
        {
            try { if (Find(p.Id) is { ImagePath.Length: > 0 } found) list.Add(found); }
            catch { /* a process that ended while it was listed */ }
            finally { p.Dispose(); }
        }
        return list;
    }
}
