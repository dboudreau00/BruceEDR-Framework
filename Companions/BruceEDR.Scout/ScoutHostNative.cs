using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BruceEDR.Native;

/// <summary>
/// The Windows calls the Scout companion's actuators make to change the PC (sessions, DNS, power, USB storage, adapters) and to
/// read the machine before it does (firmware, storage bus, devices). The calls the core shares live in <c>ScoutNative</c> in the
/// core assembly. Every import is resolved from System32 only (<see cref="DefaultDllImportSearchPathsAttribute"/>), so a DLL dropped
/// beside the program is never loaded in its place. Nothing here is called by a test: tests drive Scout through fakes of
/// <c>IScoutActuators</c>. Struct layouts that can be checked without touching the machine (their sizes) are checked by tests.
/// </summary>
internal static class ScoutHostNative
{

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern ulong GetTickCount64();

    // ------------------------------------------------------------------ storage bus (UsbLock refusal)

    public const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
    public const int BusTypeUsb = 7;

    [StructLayout(LayoutKind.Sequential)]
    public struct STORAGE_PROPERTY_QUERY
    {
        public int PropertyId;      // StorageDeviceProperty = 0
        public int QueryType;       // PropertyStandardQuery = 0
        public byte AdditionalParameters;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool DeviceIoControl(SafeFileHandle device, uint code, ref STORAGE_PROPERTY_QUERY input, int inputSize,
        byte[] output, int outputSize, out int returned, IntPtr overlapped);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition,
        uint flags, IntPtr template);

    // ------------------------------------------------------------------ DNS

    [DllImport("dnsapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool DnsFlushResolverCache();

    // ------------------------------------------------------------------ sessions

    public const int WTSActive = 0;
    public const uint MB_ICONWARNING = 0x30;
    public const uint MB_SETFOREGROUND = 0x10000;

    [StructLayout(LayoutKind.Sequential)]
    public struct WTS_SESSION_INFOW
    {
        public int SessionId;
        public IntPtr WinStationName;
        public int State;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool WTSEnumerateSessionsW(IntPtr server, int reserved, int version, out IntPtr sessions, out int count);

    [DllImport("wtsapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern void WTSFreeMemory(IntPtr memory);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool WTSSendMessageW(IntPtr server, int sessionId, string title, int titleBytes, string message,
        int messageBytes, uint style, int timeout, out int response, bool wait);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool WTSDisconnectSession(IntPtr server, int sessionId, bool wait);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool WTSLogoffSession(IntPtr server, int sessionId, bool wait);

    [DllImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool LockWorkStation();

    // ------------------------------------------------------------------ shutdown

    public const uint TOKEN_ADJUST_PRIVILEGES = 0x20;
    public const uint TOKEN_QUERY = 0x8;
    public const uint SE_PRIVILEGE_ENABLED = 0x2;
    public const uint SHUTDOWN_FORCE_OTHERS = 0x1;
    public const uint SHUTDOWN_FORCE_SELF = 0x2;
    public const uint SHUTDOWN_POWEROFF = 0x8;
    public const uint SHUTDOWN_GRACE_OVERRIDE = 0x20;
    public const uint SHTDN_REASON_MAJOR_OTHER = 0x0;
    public const uint SHTDN_REASON_MINOR_SECURITY = 0x13;

    /// <summary>One privilege. Windows lays it out packed to 4 bytes (16 bytes in all); the default layout pads the LUID
    /// to 8 and makes it 24, and AdjustTokenPrivileges then returns TRUE with ERROR_NOT_ALL_ASSIGNED.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    public struct TOKEN_PRIVILEGES
    {
        public int PrivilegeCount;
        public long Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll, ref TOKEN_PRIVILEGES state,
        int length, IntPtr previous, IntPtr returnLength);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int InitiateShutdownW(string? machine, string message, int gracePeriod, uint flags, uint reason);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern IntPtr GetCurrentProcess();

    // ------------------------------------------------------------------ firmware (hypervisor detection)

    public const uint RSMB = 0x52534D42;   // 'RSMB'

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern uint GetSystemFirmwareTable(uint provider, uint tableId, byte[]? buffer, uint size);

    public delegate void IpInterfaceChangeCallback(IntPtr context, IntPtr row, int notificationType);

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int NotifyIpInterfaceChange(ushort family, IpInterfaceChangeCallback callback, IntPtr context,
        bool initialNotification, out IntPtr handle);

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int CancelMibChangeNotify2(IntPtr handle);

    // ------------------------------------------------------------------ devices (UsbLock)

    public const uint DIGCF_PRESENT = 0x2;
    public const uint DIGCF_ALLCLASSES = 0x4;
    public const uint SPDRP_SERVICE = 0x4;
    public const uint SPDRP_CLASS = 0x7;
    public const uint DIF_PROPERTYCHANGE = 0x12;
    public const uint DICS_ENABLE = 0x1;
    public const uint DICS_DISABLE = 0x2;
    public const uint DICS_FLAG_GLOBAL = 0x1;
    public const uint DI_NEEDREBOOT = 0x100;
    public const uint DI_NEEDRESTART = 0x80;

    [StructLayout(LayoutKind.Sequential)]
    public struct SP_DEVINFO_DATA
    {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SP_CLASSINSTALL_HEADER
    {
        public uint cbSize;
        public uint InstallFunction;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SP_PROPCHANGE_PARAMS
    {
        public SP_CLASSINSTALL_HEADER ClassInstallHeader;
        public uint StateChange;
        public uint Scope;
        public uint HwProfile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SP_DEVINSTALL_PARAMS_W
    {
        public uint cbSize;
        public uint Flags;
        public uint FlagsEx;
        public IntPtr hwndParent;
        public IntPtr InstallMsgHandler;
        public IntPtr InstallMsgHandlerContext;
        public IntPtr FileQueue;
        public UIntPtr ClassInstallReserved;
        public uint Reserved;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string DriverPath;
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern IntPtr SetupDiGetClassDevsW(IntPtr classGuid, string? enumerator, IntPtr parent, uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool SetupDiEnumDeviceInfo(IntPtr set, uint index, ref SP_DEVINFO_DATA data);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool SetupDiGetDeviceRegistryPropertyW(IntPtr set, ref SP_DEVINFO_DATA data, uint property,
        out uint type, byte[]? buffer, uint size, out uint required);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool SetupDiGetDeviceInstanceIdW(IntPtr set, ref SP_DEVINFO_DATA data, char[] buffer, uint size, out uint required);

    [DllImport("setupapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool SetupDiSetClassInstallParamsW(IntPtr set, ref SP_DEVINFO_DATA data, ref SP_PROPCHANGE_PARAMS parameters, int size);

    [DllImport("setupapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool SetupDiCallClassInstaller(uint function, IntPtr set, ref SP_DEVINFO_DATA data);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool SetupDiGetDeviceInstallParamsW(IntPtr set, ref SP_DEVINFO_DATA data, ref SP_DEVINSTALL_PARAMS_W parameters);

    [DllImport("setupapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);

    public const uint CR_SUCCESS = 0;
    public const uint DN_HAS_PROBLEM = 0x400;
    public const uint CM_PROB_NEED_RESTART = 14;
    public const uint CM_PROB_DISABLED = 22;
    public const uint CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE = 0;

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern uint CM_Locate_DevNodeW(out uint devInst, string deviceId, uint flags);

    [DllImport("cfgmgr32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern uint CM_Get_DevNode_Status(out uint status, out uint problem, uint devInst, uint flags);

    /// <summary>CM_NOTIFY_FILTER for a device interface class: 416 bytes, the size field first.</summary>
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct CM_NOTIFY_FILTER
    {
        public uint cbSize;
        public uint Flags;
        public uint FilterType;
        public uint Reserved;
        public Guid ClassGuid;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 384)] public byte[] Padding;
    }

    public delegate uint CmNotifyCallback(IntPtr notify, IntPtr context, int action, IntPtr eventData, uint eventDataSize);

    [DllImport("cfgmgr32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern uint CM_Register_Notification(ref CM_NOTIFY_FILTER filter, IntPtr context, CmNotifyCallback callback, out IntPtr handle);

    [DllImport("cfgmgr32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern uint CM_Unregister_Notification(IntPtr handle);

    public static readonly Guid GUID_DEVINTERFACE_DISK = new("53f56307-b6bf-11d0-94f2-00a0c91efb8b");
}
