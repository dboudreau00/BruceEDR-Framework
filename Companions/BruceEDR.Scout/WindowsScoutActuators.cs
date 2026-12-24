using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using BruceEDR.Core;
using BruceEDR.Native;
using BruceEDR.Response;
using BruceEDR.Security;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using static BruceEDR.Native.ScoutHostNative;
using static BruceEDR.Native.ScoutNative;

namespace BruceEDR.Scout;

/// <summary>
/// The real actuators of the Scout companion. Every one of them changes this machine, so none is ever called by a test, by replay,
/// by <c>--selftest</c> or by a dry run; each is listed with its lab-VM check in the hand-back. Child programs Scout starts
/// (netsh, pnputil, ipconfig) are started by full path under System32, through ArgumentList, with a timeout and both
/// pipes drained. The steps that must stay consistent with the core engine's records (suspend, end, triage, memory dump, the
/// firewall block, the vault and host isolation) are not done here: they are asked of the core through
/// <see cref="IScoutCoreActions"/> (the hub, docs/COMPANIONS.md), which re-checks the identity of the process and says
/// "needs the core engine" when the core cannot be reached.
/// </summary>
public sealed class WindowsScoutActuators : IScoutActuators
{
    private readonly IScoutCoreActions _core;
    private readonly string _engineHost;

    public WindowsScoutActuators(IScoutCoreActions core, string engineHost)
    {
        _core = core;
        _engineHost = engineHost;
        Launcher = new WindowsProcessLauncher();
    }

    /// <summary>For an unlock with no core: the reversible primitives work; the steps that need the core engine say so.</summary>
    public static WindowsScoutActuators ForOfflineUse() => new(new NoCoreActions(), ScoutEngineHosts.Console);

    public string Account => _engineHost;
    public IScoutProcessLauncher Launcher { get; }

    // ------------------------------------------------------------------ process-level: asked of the core engine

    public ScoutActResult Suspend(ScoutMatch m) => _core.Suspend(m);
    public ScoutActResult Kill(ScoutMatch m) => _core.Kill(m);
    public ScoutActResult CollectTriage(ScoutMatch m) => _core.CollectTriage(m);
    public ScoutActResult MemoryDump(ScoutMatch m, int maxMegabytes) => _core.MemoryDump(m, maxMegabytes);
    public ScoutActResult FirewallBlock(ScoutMatch m) => _core.FirewallBlock(m);
    public ScoutActResult QuarantineImage(ScoutMatch m) => _core.QuarantineImage(m);

    // ------------------------------------------------------------------ sessions

    public IReadOnlyList<int> ActiveSessions()
    {
        var list = new List<int>();
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out IntPtr buffer, out int count)) return list;
        try
        {
            int size = Marshal.SizeOf<WTS_SESSION_INFOW>();
            for (int i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WTS_SESSION_INFOW>(buffer + i * size);
                if (info.State == WTSActive && info.SessionId != 0) list.Add(info.SessionId);
            }
        }
        finally { WTSFreeMemory(buffer); }
        return list;
    }

    public ScoutActResult MessageUser(int session, string title, string text)
    {
        if (session <= 0) return ScoutActResult.Failed("session 0 is never a target");
        bool ok = WTSSendMessageW(IntPtr.Zero, session, title, title.Length * 2, text, text.Length * 2,
            MB_ICONWARNING | MB_SETFOREGROUND, 0, out _, false);
        return ok ? ScoutActResult.Done($"message shown in session {session}") : ScoutActResult.Failed($"session {session}: Win32 error {Marshal.GetLastWin32Error()}");
    }

    public ScoutActResult LockSession(int session)
    {
        if (session <= 0) return ScoutActResult.Failed("session 0 is never a target");
        return WTSDisconnectSession(IntPtr.Zero, session, false)
            ? ScoutActResult.Done($"session {session} disconnected to the sign-in screen")
            : ScoutActResult.Failed($"session {session}: Win32 error {Marshal.GetLastWin32Error()}");
    }

    public ScoutActResult LogOffUser(int session)
    {
        if (session <= 0) return ScoutActResult.Failed("session 0 is never a target");
        return WTSLogoffSession(IntPtr.Zero, session, false)
            ? ScoutActResult.Done($"session {session} logged off")
            : ScoutActResult.Failed($"session {session}: Win32 error {Marshal.GetLastWin32Error()}");
    }

    // ------------------------------------------------------------------ DNS, power, uptime

    public ScoutActResult FlushDns(bool recordCache, out IReadOnlyList<string> names)
    {
        names = Array.Empty<string>();
        if (recordCache)
        {
            try
            {
                using var searcher = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT Entry FROM MSFT_DnsClientCache");
                names = searcher.Get().Cast<ManagementBaseObject>().Select(o => o["Entry"] as string).OfType<string>()
                    .Distinct(StringComparer.OrdinalIgnoreCase).Take(Configuration.ScoutLimits.RecordedDnsNames).ToArray();
            }
            catch (Exception ex) { names = new[] { $"(the cache could not be read: {ex.GetType().Name})" }; }
        }
        try { if (DnsFlushResolverCache()) return ScoutActResult.Done("DNS cache flushed"); }
        catch (EntryPointNotFoundException) { }
        catch (DllNotFoundException) { }
        var r = RunSystemTool("ipconfig.exe", new[] { "/flushdns" }, 15_000);
        return r.ExitCode == 0 ? ScoutActResult.Done("DNS cache flushed (ipconfig)") : ScoutActResult.Failed("the DNS cache was not flushed (is the DNS Client service running?): " + r.Output);
    }

    public ScoutActResult PowerOff(string message, bool immediate)
    {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out var token))
            return ScoutActResult.Failed($"the shutdown privilege could not be enabled (Win32 error {Marshal.GetLastWin32Error()})");
        using (token)
        {
            if (!LookupPrivilegeValueW(null, "SeShutdownPrivilege", out long luid))
                return ScoutActResult.Failed($"the shutdown privilege could not be found (Win32 error {Marshal.GetLastWin32Error()})");
            var tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = SE_PRIVILEGE_ENABLED };
            bool adjusted = AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();
            if (!adjusted) return ScoutActResult.Failed($"the shutdown privilege could not be enabled (Win32 error {error})");
            if (error == 1300) return ScoutActResult.Failed("this account does not hold the shutdown privilege (Win32 error 1300)");
        }
        if (immediate)
        {
            int status = NtShutdownSystem(ShutdownPowerOff);
            return ScoutActResult.Failed($"NtShutdownSystem returned 0x{status:X8} instead of powering off");
        }
        int rc = InitiateShutdownW(null, message, 0, SHUTDOWN_POWEROFF | SHUTDOWN_FORCE_OTHERS | SHUTDOWN_FORCE_SELF | SHUTDOWN_GRACE_OVERRIDE,
            SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_SECURITY);
        return rc == 0 ? ScoutActResult.Done("forced shutdown and power-off requested")
            : ScoutActResult.Failed(rc switch { 1314 => "the shutdown privilege is not held (1314)", 1115 => "a shutdown is already in progress (1115)", _ => $"InitiateShutdownW failed ({rc})" });
    }

    private const int ShutdownPowerOff = 2;

    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NtShutdownSystem(int action);

    public TimeSpan Uptime() => TimeSpan.FromMilliseconds(GetTickCount64());

    /// <summary>When the System process (pid 4) was made. Windows stamps it once at boot and never moves it when the clock is set.</summary>
    public string BootId()
    {
        try
        {
            using var system = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, 4);
            return !system.IsInvalid && GetProcessTimes(system, out long created, out _, out _, out _) && created > 0
                ? created.ToString(System.Globalization.CultureInfo.InvariantCulture) : "";
        }
        catch { return ""; }
    }

    public HypervisorFacts Hypervisor()
    {
        var facts = new HypervisorFacts();
        try
        {
            if (System.Runtime.Intrinsics.X86.X86Base.IsSupported)
            {
                var (_, _, ecx, _) = System.Runtime.Intrinsics.X86.X86Base.CpuId(1, 0);
                bool bit = (ecx & (1 << 31)) != 0;
                string? vendor = null;
                bool? create = null;
                if (bit)
                {
                    var (_, b, c, d) = System.Runtime.Intrinsics.X86.X86Base.CpuId(0x40000000, 0);
                    var bytes = new byte[12];
                    BitConverter.GetBytes(b).CopyTo(bytes, 0);
                    BitConverter.GetBytes(c).CopyTo(bytes, 4);
                    BitConverter.GetBytes(d).CopyTo(bytes, 8);
                    vendor = System.Text.Encoding.ASCII.GetString(bytes);
                    if (vendor == "Microsoft Hv")
                    {
                        var (_, ebx, _, _) = System.Runtime.Intrinsics.X86.X86Base.CpuId(0x40000003, 0);
                        create = (ebx & 1) != 0;
                    }
                }
                facts = facts with { CpuIdSupported = true, HypervisorBit = bit, HypervisorVendor = vendor, CreatePartitionsPrivilege = create };
            }
        }
        catch { facts = facts with { CpuIdSupported = false }; }
        try
        {
            uint size = GetSystemFirmwareTable(RSMB, 0, null, 0);
            if (size > 0 && size < 1 << 20)
            {
                var buffer = new byte[size];
                if (GetSystemFirmwareTable(RSMB, 0, buffer, size) == size)
                {
                    var (man, prod) = ScoutChoices.ParseSmbiosSystem(buffer);
                    facts = facts with { SmbiosManufacturer = man, SmbiosProduct = prod };
                }
            }
        }
        catch { }
        return facts;
    }

    // ------------------------------------------------------------------ IFEO

    private const string Ifeo = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\";

    public string? ImageDebugger(string name, bool wow64)
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, wow64 ? RegistryView.Registry32 : RegistryView.Registry64);
        using var key = root.OpenSubKey(Ifeo + name);
        return key?.GetValue("Debugger") as string;
    }

    public void SetImageDebugger(string name, bool wow64, string value)
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, wow64 ? RegistryView.Registry32 : RegistryView.Registry64);
        using var key = root.CreateSubKey(Ifeo + name, writable: true);
        key.SetValue("Debugger", value, RegistryValueKind.String);
    }

    public void DeleteImageDebugger(string name, bool wow64)
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, wow64 ? RegistryView.Registry32 : RegistryView.Registry64);
        using var key = root.OpenSubKey(Ifeo + name, writable: true);
        key?.DeleteValue("Debugger", throwOnMissingValue: false);
    }

    // ------------------------------------------------------------------ isolation

    /// <summary>Host isolation is the core's: the core applies its own <c>response.isolationAllowlist</c>, so the list given here is not sent.</summary>
    public ScoutActResult Isolate(IReadOnlyList<string> allowlist) => _core.Isolate(allowlist);

    /// <summary>
    /// Releasing is asked of the core first, which keeps its records straight. When the core cannot be reached the release is done here with
    /// the same firewall code, so an unlock never waits for the core (the owner must always be able to get the PC back).
    /// </summary>
    public ScoutActResult ReleaseIsolation()
    {
        var viaCore = _core.ReleaseIsolation();
        if (viaCore.Ok) return viaCore;
        var direct = ScoutActResult.From(new NetworkIsolation(new Logger()).Release());
        return direct.Ok ? ScoutActResult.Done(direct.Message + " (released here: " + viaCore.Message + ")") : direct;
    }

    public bool? IsIsolated()
    {
        try { return IsolationInForce(NetworkIsolation.WasAppliedByBruceEdr, OutboundBlocked); }
        catch { return null; }
    }

    /// <summary>
    /// BruceEDR's own mark says that it isolated this PC, not that the PC still is: Windows' own tools can put the firewall back and
    /// leave the mark. So the firewall is asked as well; null when it does not answer.
    /// </summary>
    internal static bool? IsolationInForce(Func<bool> marked, Func<bool?> outboundBlocked) => marked() ? outboundBlocked() : false;

    /// <summary>True when the firewall is on and blocks outbound traffic by default in all three profiles, which is what isolation sets. Read-only.</summary>
    private static bool? OutboundBlocked()
    {
        const int block = 0;   // NET_FW_ACTION_BLOCK
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: false);
        if (type is null || Activator.CreateInstance(type) is not { } policy) return null;
        try
        {
            object? Get(string name, int profile)
                => type.InvokeMember(name, System.Reflection.BindingFlags.GetProperty, null, policy, new object[] { profile });
            foreach (int profile in new[] { 1, 2, 4 })   // domain, private, public
                if (!Convert.ToBoolean(Get("FirewallEnabled", profile)) || Convert.ToInt32(Get("DefaultOutboundAction", profile)) != block) return false;
            return true;
        }
        finally { Marshal.FinalReleaseComObject(policy); }
    }

    // ------------------------------------------------------------------ adapters

    public IReadOnlyList<ScoutAdapter> Adapters() => ScoutAdapterList.Read(pnpIds: true);

    private static ManagementObject? NetAdapter(Guid guid)
    {
        using var s = new ManagementObjectSearcher(@"root\StandardCimv2", $"SELECT * FROM MSFT_NetAdapter WHERE InterfaceGuid = '{{{guid.ToString("D").ToUpperInvariant()}}}'");
        return s.Get().Cast<ManagementObject>().FirstOrDefault();
    }

    private static ScoutActResult AdapterMethod(Guid guid, string alias, string method, string netshState)
    {
        string cim;
        try
        {
            using var adapter = NetAdapter(guid);
            if (adapter is not null)
            {
                var r = adapter.InvokeMethod(method, null, null);
                uint rc = Convert.ToUInt32(r?["ReturnValue"] ?? 1u);
                if (rc == 0) return ScoutActResult.Done($"adapter '{alias}' {method.ToLowerInvariant()}d");
                cim = $"MSFT_NetAdapter.{method} returned {rc}";
            }
            else cim = "the adapter is not listed by MSFT_NetAdapter";
        }
        catch (Exception ex) { cim = $"MSFT_NetAdapter failed ({ex.GetType().Name})"; }
        if (string.IsNullOrEmpty(alias)) return ScoutActResult.Failed(cim);
        var n = RunSystemTool("netsh.exe", new[] { "interface", "set", "interface", "name=" + alias, "admin=" + netshState }, 15_000);
        return n.ExitCode == 0 ? ScoutActResult.Done($"adapter '{alias}' {netshState} (netsh; {cim})")
            : ScoutActResult.Failed($"{cim}; netsh: {n.Output}") with { MayStillRun = n.TimedOut };
    }

    public ScoutActResult DisableAdapter(ScoutAdapter a) => AdapterMethod(a.InterfaceGuid, a.Alias, "Disable", "disabled");
    public ScoutActResult EnableAdapter(Guid interfaceGuid, string alias) => AdapterMethod(interfaceGuid, alias, "Enable", "enabled");

    public bool? AdapterDisabled(Guid interfaceGuid)
    {
        try
        {
            using var adapter = NetAdapter(interfaceGuid);
            if (adapter is null) return null;
            // MSFT_NetAdapter.State: 0 unknown, 1 present, 2 started, 3 disabled.
            return Convert.ToUInt32(adapter["State"] ?? 0u) == 3;
        }
        catch { return null; }
    }

    // ------------------------------------------------------------------ USB storage

    public int? ServiceStart(string service)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + service);
        return key?.GetValue("Start") is int v ? v : null;
    }

    public void SetServiceStart(string service, int value)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + service, writable: true)
                        ?? throw new InvalidOperationException($"{service} is not installed");
        key.SetValue("Start", value, RegistryValueKind.DWord);
    }

    public IReadOnlyList<ScoutDevice> Devices()
    {
        var list = new List<ScoutDevice>();
        IntPtr set = SetupDiGetClassDevsW(IntPtr.Zero, null, IntPtr.Zero, DIGCF_ALLCLASSES | DIGCF_PRESENT);
        if (set == new IntPtr(-1)) return list;
        try
        {
            var data = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
            for (uint i = 0; SetupDiEnumDeviceInfo(set, i, ref data); i++)
            {
                string service = Property(set, ref data, SPDRP_SERVICE);
                string cls = Property(set, ref data, SPDRP_CLASS);
                var id = new char[512];
                if (!SetupDiGetDeviceInstanceIdW(set, ref data, id, (uint)id.Length, out uint n)) continue;
                list.Add(new ScoutDevice(new string(id, 0, (int)Math.Max(0, n - 1)), service, cls));
            }
        }
        finally { SetupDiDestroyDeviceInfoList(set); }
        return list;
    }

    private static string Property(IntPtr set, ref SP_DEVINFO_DATA data, uint property)
    {
        var buffer = new byte[1024];
        if (!SetupDiGetDeviceRegistryPropertyW(set, ref data, property, out _, buffer, (uint)buffer.Length, out uint required)) return "";
        return System.Text.Encoding.Unicode.GetString(buffer, 0, (int)Math.Min(required, (uint)buffer.Length)).TrimEnd('\0');
    }

    /// <summary>Opens a device-info set holding only <paramref name="instanceId"/>.</summary>
    private static (IntPtr Set, SP_DEVINFO_DATA Data)? Open(string instanceId)
    {
        // Every device Windows knows, present or not (a disabled device must be found to enable it again).
        IntPtr set = SetupDiGetClassDevsW(IntPtr.Zero, null, IntPtr.Zero, DIGCF_ALLCLASSES);
        if (set == new IntPtr(-1)) return null;
        var data = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
        for (uint i = 0; SetupDiEnumDeviceInfo(set, i, ref data); i++)
        {
            var id = new char[512];
            if (SetupDiGetDeviceInstanceIdW(set, ref data, id, (uint)id.Length, out uint n) &&
                string.Equals(new string(id, 0, (int)Math.Max(0, n - 1)), instanceId, StringComparison.OrdinalIgnoreCase))
                return (set, data);
        }
        SetupDiDestroyDeviceInfoList(set);
        return null;
    }

    private static ScoutActResult ChangeDevice(string instanceId, uint state, out bool needsRestart)
    {
        needsRestart = false;
        var opened = Open(instanceId);
        string why;
        if (opened is { } o)
        {
            var (set, data) = o;
            try
            {
                var p = new SP_PROPCHANGE_PARAMS
                {
                    ClassInstallHeader = new SP_CLASSINSTALL_HEADER { cbSize = (uint)Marshal.SizeOf<SP_CLASSINSTALL_HEADER>(), InstallFunction = DIF_PROPERTYCHANGE },
                    StateChange = state, Scope = DICS_FLAG_GLOBAL, HwProfile = 0
                };
                if (SetupDiSetClassInstallParamsW(set, ref data, ref p, Marshal.SizeOf<SP_PROPCHANGE_PARAMS>()) &&
                    SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, set, ref data))
                {
                    var ip = new SP_DEVINSTALL_PARAMS_W { cbSize = (uint)Marshal.SizeOf<SP_DEVINSTALL_PARAMS_W>() };
                    if (SetupDiGetDeviceInstallParamsW(set, ref data, ref ip) && (ip.Flags & (DI_NEEDREBOOT | DI_NEEDRESTART)) != 0) needsRestart = true;
                    return ScoutActResult.Done($"{instanceId} {(state == DICS_DISABLE ? "disabled" : "enabled")}");
                }
                why = $"SetupAPI failed (Win32 error {Marshal.GetLastWin32Error()})";
            }
            finally { SetupDiDestroyDeviceInfoList(set); }
        }
        else why = "the device is not present";
        var r = RunSystemTool("pnputil.exe", new[] { state == DICS_DISABLE ? "/disable-device" : "/enable-device", instanceId }, 30_000);
        if (r.ExitCode == 0) return ScoutActResult.Done($"{instanceId} {(state == DICS_DISABLE ? "disabled" : "enabled")} (pnputil)");
        if (r.ExitCode == 3010) { needsRestart = true; return ScoutActResult.Done($"{instanceId}: Windows finishes it at the next restart"); }
        return ScoutActResult.Failed($"{instanceId}: {why}; pnputil: {r.Output}");
    }

    public ScoutActResult DisableDevice(string instanceId, out bool needsRestart) => ChangeDevice(instanceId, DICS_DISABLE, out needsRestart);
    public ScoutActResult EnableDevice(string instanceId) => ChangeDevice(instanceId, DICS_ENABLE, out _);

    public bool? DeviceDisabled(string instanceId)
    {
        if (CM_Locate_DevNodeW(out uint dev, instanceId, 0) != CR_SUCCESS) return null;
        if (CM_Get_DevNode_Status(out uint status, out uint problem, dev, 0) != CR_SUCCESS) return null;
        if ((status & DN_HAS_PROBLEM) != 0 && problem == CM_PROB_NEED_RESTART) return null;   // it is on until the restart that switches it off
        return (status & DN_HAS_PROBLEM) != 0 && problem == CM_PROB_DISABLED;
    }

    private const string StoragePolicyKey = @"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\";

    public int? StoragePolicy(string classGuid, string valueName)
    {
        using var key = Registry.LocalMachine.OpenSubKey(StoragePolicyKey + classGuid);
        return key?.GetValue(valueName) is int v ? v : null;
    }

    public void SetStoragePolicy(string classGuid, string valueName, int? value)
    {
        if (value is null)
        {
            using var existing = Registry.LocalMachine.OpenSubKey(StoragePolicyKey + classGuid, writable: true);
            existing?.DeleteValue(valueName, throwOnMissingValue: false);
            return;
        }
        using var key = Registry.LocalMachine.CreateSubKey(StoragePolicyKey + classGuid, writable: true);
        key.SetValue(valueName, value.Value, RegistryValueKind.DWord);
    }

    public bool? SystemDiskOnUsb(out string detail)
    {
        string root = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? "C:\\";
        string volume = @"\\.\" + root.TrimEnd('\\');
        using var h = CreateFileW(volume, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) { detail = $"{volume} could not be opened (Win32 error {Marshal.GetLastWin32Error()})"; return null; }
        var query = new STORAGE_PROPERTY_QUERY { PropertyId = 0, QueryType = 0 };
        var output = new byte[1024];
        if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, ref query, Marshal.SizeOf<STORAGE_PROPERTY_QUERY>(), output, output.Length, out int got, IntPtr.Zero) || got < 32)
        {
            detail = $"the bus of {volume} could not be read (Win32 error {Marshal.GetLastWin32Error()})";
            return null;
        }
        int bus = BitConverter.ToInt32(output, 28);
        detail = $"{root} bus type {bus}";
        return bus == BusTypeUsb;
    }

    // ------------------------------------------------------------------ watchers

    public IDisposable? WatchDiskArrivals(Action onArrival)
    {
        var filter = new CM_NOTIFY_FILTER
        {
            cbSize = (uint)Marshal.SizeOf<CM_NOTIFY_FILTER>(), FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, ClassGuid = GUID_DEVINTERFACE_DISK,
            Padding = new byte[384]
        };
        CmNotifyCallback callback = (_, _, action, _, _) => { if (action == 0 /* CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL */) onArrival(); return 0; };
        if (CM_Register_Notification(ref filter, IntPtr.Zero, callback, out IntPtr handle) != CR_SUCCESS) return null;
        return new Watch(() => CM_Unregister_Notification(handle), callback);
    }

    public IDisposable? WatchAdapterChanges(Action onChange)
    {
        IpInterfaceChangeCallback callback = (_, _, _) => onChange();
        if (NotifyIpInterfaceChange(0 /* AF_UNSPEC */, callback, IntPtr.Zero, false, out IntPtr handle) != 0) return null;
        return new Watch(() => CancelMibChangeNotify2(handle), callback);
    }

    /// <summary>Keeps the callback delegate alive while Windows holds a pointer to it, and unregisters on dispose.</summary>
    private sealed class Watch : IDisposable
    {
        private Action? _cancel;
        private readonly object _keepAlive;
        public Watch(Action cancel, object keepAlive) { _cancel = cancel; _keepAlive = keepAlive; }
        public void Dispose() { Interlocked.Exchange(ref _cancel, null)?.Invoke(); GC.KeepAlive(_keepAlive); }
    }

    // ------------------------------------------------------------------ system tools

    internal readonly record struct ToolResult(int ExitCode, string Output, bool TimedOut = false);

    /// <summary>Runs a System32 tool by full path, ArgumentList only, with a timeout and both pipes drained.</summary>
    internal static ToolResult RunSystemTool(string exe, IReadOnlyList<string> args, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, exe))
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p is null) return new ToolResult(-1, "it could not be started");
            var o = p.StandardOutput.ReadToEndAsync();
            var e = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch { } return new ToolResult(-1, $"timed out after {timeoutMs / 1000} s", TimedOut: true); }
            string output = (o.Wait(1000) ? o.Result : "") + " " + (e.Wait(1000) ? e.Result : "");
            return new ToolResult(p.ExitCode, NetworkIsolation.Collapse(output));
        }
        catch (Exception ex) { return new ToolResult(-1, ex.GetType().Name + ": " + ex.Message); }
    }
}
