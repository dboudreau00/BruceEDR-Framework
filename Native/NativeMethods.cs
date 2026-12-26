using System.Runtime.InteropServices;

namespace BruceEDR.Native;

/// <summary>
/// Thin P/Invoke surface. Internal so the rest of the assembly can use the nested
/// MEMORY_BASIC_INFORMATION struct without exposing it publicly. x64 only.
/// </summary>
internal static class NativeMethods
{
    // Process access rights
    public const uint PROCESS_TERMINATE = 0x0001;
    public const uint PROCESS_VM_READ = 0x0010;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint PROCESS_SUSPEND_RESUME = 0x0800;

    // Memory state / protection flags
    public const uint MEM_COMMIT = 0x1000;
    public const uint MEM_PRIVATE = 0x20000;
    public const uint MEM_MAPPED = 0x40000;
    public const uint MEM_IMAGE = 0x1000000;
    public const uint PAGE_NOACCESS = 0x01;
    public const uint PAGE_GUARD = 0x100;
    public const uint PAGE_READONLY = 0x02;
    public const uint PAGE_READWRITE = 0x04;
    public const uint PAGE_WRITECOPY = 0x08;
    public const uint PAGE_EXECUTE_READ = 0x20;
    public const uint PAGE_EXECUTE_READWRITE = 0x40;
    public const uint PAGE_EXECUTE_WRITECOPY = 0x80;
    /// <summary>Every protection value that permits ReadProcessMemory.</summary>
    public const uint PAGE_READABLE_MASK = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                           PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

    /// <summary>Highest user-mode virtual address on x64.</summary>
    public static readonly IntPtr MaxUserAddress = new(0x00007FFFFFFFFFFF);

    // On x64 the CLR inserts natural alignment padding after AllocationProtect so
    // RegionSize (pointer-sized) is 8-byte aligned, matching the native layout.
    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ReadProcessMemory(
        IntPtr hProcess,
        IntPtr lpBaseAddress,
        byte[] lpBuffer,
        int nSize,
        out IntPtr lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern int VirtualQueryEx(
        IntPtr hProcess,
        IntPtr lpAddress,
        out MEMORY_BASIC_INFORMATION lpBuffer,
        uint dwLength);

    // Undocumented but ABI-stable ntdll exports; the standard way to atomically
    // freeze / thaw every thread in a target process. Returns NTSTATUS (0 == OK).
    [DllImport("ntdll.dll", SetLastError = true)]
    public static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll", SetLastError = true)]
    public static extern int NtResumeProcess(IntPtr processHandle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, [Out] char[] lpExeName, ref uint lpdwSize);

    /// <summary>The process's creation time (and the others) as FILETIMEs. Needs PROCESS_QUERY_LIMITED_INFORMATION.</summary>
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetProcessTimes(IntPtr hProcess, out long creationTime, out long exitTime, out long kernelTime, out long userTime);

    // PROCESS_INFORMATION_CLASS.ProcessProtectionLevelInfo and PROTECTION_LEVEL_NONE (processthreadsapi.h)
    public const int ProcessProtectionLevelInfo = 7;
    public const uint PROTECTION_LEVEL_NONE = 0xFFFFFFFE;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetProcessInformation(IntPtr hProcess, int processInformationClass, out uint processInformation, uint processInformationSize);

    public const uint THREAD_TERMINATE = 0x0001;

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenThread(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwThreadId);

    public const uint THREAD_QUERY_LIMITED_INFORMATION = 0x0800;
    public const int ThreadSuspendCount = 35;

    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationThread(IntPtr threadHandle, int threadInformationClass, out uint threadInformation,
        int threadInformationLength, out int returnLength);

    [DllImport("kernel32.dll")]
    public static extern uint GetCurrentThreadId();

    /// <summary>Ends what the thread waits for in a synchronous file operation. Needs a THREAD_TERMINATE handle; false when it waits for none.</summary>
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CancelSynchronousIo(IntPtr hThread);

    /// <summary>
    /// EVENT_TRACE_PROPERTIES of evntrace.h with its WNODE_HEADER written out, as ControlTrace fills it for a query. Two names follow it
    /// in the buffer, at the offsets the last two members give.
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct EVENT_TRACE_PROPERTIES
    {
        public uint WnodeBufferSize;
        public uint WnodeProviderId;
        public ulong WnodeHistoricalContext;
        public long WnodeTimeStamp;
        public Guid WnodeGuid;
        public uint WnodeClientContext;
        public uint WnodeFlags;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    public const uint EVENT_TRACE_CONTROL_QUERY = 0;

    /// <summary>Returns the Win32 error itself, 0 when it worked.</summary>
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint ControlTraceW(ulong traceHandle, string instanceName, IntPtr properties, uint controlCode);

    public const uint TOKEN_QUERY = 0x0008;
    public const int TokenUser = 1;

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetTokenInformation(IntPtr tokenHandle, int tokenInformationClass, IntPtr tokenInformation,
        int tokenInformationLength, out int returnLength);

    /// <summary>PROCESS_BASIC_INFORMATION; the two NTSTATUS/KPRIORITY members are padded to pointer size on x64.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass,
        out PROCESS_BASIC_INFORMATION processInformation, int processInformationLength, out int returnLength);

    /// <summary>For the classes that take a handle in the buffer (ProcessImageFileMapping: is this file the process's image?).</summary>
    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass,
        ref IntPtr processInformation, int processInformationLength, IntPtr returnLength);

    /// <summary>Another handle to the file an open handle is on, with other rights; the path is not looked at again.</summary>
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern Microsoft.Win32.SafeHandles.SafeFileHandle ReOpenFile(
        Microsoft.Win32.SafeHandles.SafeFileHandle hOriginalFile, uint dwDesiredAccess, uint dwShareMode, uint dwFlagsAndAttributes);

    /// <summary>The long form of a path with 8.3 names in it. Fails when the file or folder is not there.</summary>
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetLongPathNameW(string lpszShortPath, [Out] char[] lpszLongPath, uint cchBuffer);
}
