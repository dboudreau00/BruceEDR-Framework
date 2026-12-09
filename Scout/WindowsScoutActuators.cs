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
using static BruceEDR.Native.ScoutNative;

namespace BruceEDR.Scout;

/// <summary>Kinds of process action Scout asks the host for.</summary>
public enum ScoutProcessAction { Suspend, Kill }

/// <summary>What the real actuators need from the composition: the host, the vault, the firewall isolation, triage.</summary>
public sealed class ScoutHostBridge
{
    /// <summary>BruceHost.ScoutAct: identity-pinned, guard-checked, keeps the engine's bookkeeping right.</summary>
    public Func<ScoutProcessAction, int, ProcessIdentity, string, ActionResult>? HostAct { get; init; }
    public Func<int, string?>? RefuseContainment { get; init; }
    public Func<ScoutMatch, ActionResult>? CollectTriage { get; init; }
    public QuarantineVault? Vault { get; init; }
    public AuthenticodeVerifier? Verifier { get; init; }
    public NetworkIsolation? Isolation { get; init; }
    public ScoutPaths Paths { get; init; } = ScoutPaths.Machine;
    public bool InDesktopApp { get; init; }
    /// <summary>Where the engine runs (<see cref="ScoutEngineHosts"/>); it names the account commands run as.</summary>
    public string EngineHost { get; init; } = ScoutEngineHosts.Service;
}

/// <summary>
/// The real actuators. Every one of them changes this machine, so none is ever called by a test, by replay, by
/// <c>--selftest</c> or by a dry run; each is listed with its lab-VM check in the hand-back. Child programs Scout starts
/// (netsh, pnputil, ipconfig) are started by full path under System32, through ArgumentList, with a timeout and both
/// pipes drained.
/// </summary>
public sealed class WindowsScoutActuators : IScoutActuators
{
    private readonly ScoutHostBridge _bridge;

    public WindowsScoutActuators(ScoutHostBridge bridge)
    {
        _bridge = bridge;
        Launcher = new WindowsProcessLauncher();
    }

    /// <summary>For an unlock with no engine: the reversible primitives work, the process-level ones refuse.</summary>
    public static WindowsScoutActuators ForOfflineUse() => new(new ScoutHostBridge { Isolation = new NetworkIsolation(new Logger()) });

    public string Account => _bridge.EngineHost;
    public IScoutProcessLauncher Launcher { get; }

    // ------------------------------------------------------------------ process-level

    private ScoutActResult Host(ScoutProcessAction kind, ScoutMatch m)
        => _bridge.HostAct is { } act ? ScoutActResult.From(act(kind, m.Pid, m.Identity, m.RunId))
            : ScoutActResult.Failed("no engine is running to act on the process");

    public ScoutActResult Suspend(ScoutMatch m) => Host(ScoutProcessAction.Suspend, m);
    public ScoutActResult Kill(ScoutMatch m) => Host(ScoutProcessAction.Kill, m);

    public ScoutActResult CollectTriage(ScoutMatch m)
        => _bridge.CollectTriage is { } c ? ScoutActResult.From(c(m)) : ScoutActResult.Failed("no engine is running to collect triage");

    private string? Refusal(int pid) => _bridge.RefuseContainment?.Invoke(pid) ?? ContainmentGuard.Refusal(pid);

    /// <summary>Opens the pid and checks it is still the matched process (creation time and name), or says why not.</summary>
    private static SafeProcessHandle? OpenChecked(ScoutMatch m, uint access, out string why)
    {
        why = "";
        var h = OpenProcess(access | PROCESS_QUERY_LIMITED_INFORMATION, false, m.Pid);
        if (h.IsInvalid) { why = $"pid {m.Pid} could not be opened (Win32 error {Marshal.GetLastWin32Error()})"; h.Dispose(); return null; }
        if (!GetProcessTimes(h, out long created, out _, out _, out _) || m.ProcessStartUtc is not { } start ||
            (DateTime.FromFileTimeUtc(created) - start.ToUniversalTime()).Duration() > TimeSpan.FromSeconds(2))
        {
            why = $"pid {m.Pid} is no longer the matched process (its start time differs); refused";
            h.Dispose();
            return null;
        }
        return h;
    }

    private static string? ImagePathOf(SafeProcessHandle h)
    {
        var buffer = new char[32768];
        uint size = (uint)buffer.Length;
        return QueryFullProcessImageNameW(h, 0, buffer, ref size) && size > 0 ? new string(buffer, 0, (int)size) : null;
    }

    public ScoutActResult MemoryDump(ScoutMatch m, int maxMegabytes)
    {
        if (m.Pid == Environment.ProcessId) return ScoutActResult.Failed("refused: that is this agent");
        if (Refusal(m.Pid) is { } refusal) return ScoutActResult.Failed("refused: " + refusal);
        using var h = OpenChecked(m, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE, out string why);
        if (h is null) return ScoutActResult.Failed(why);
        if (!GetProcessMemoryInfo(h, out var counters, (uint)Marshal.SizeOf<PROCESS_MEMORY_COUNTERS_EX>()))
            return ScoutActResult.Failed($"the process's memory size could not be read (Win32 error {Marshal.GetLastWin32Error()})");
        long estimate = (long)counters.PrivateUsage;
        long cap = (long)Math.Min(maxMegabytes, QuarantineVault.MaxItemBytes / (1024 * 1024)) * 1024 * 1024;
        if (estimate > cap)
            return ScoutActResult.Failed($"refused: the process holds {estimate / (1024 * 1024)} MB of private memory, above the {cap / (1024 * 1024)} MB limit");
        string dir = _bridge.Paths.Dumps;
        if (_bridge.Paths.SubFolderProblem(dir) is { } folder) return ScoutActResult.Failed("the dump folder cannot be trusted: " + folder);
        if (GetDiskFreeSpaceExW(dir, out ulong free, out _, out _) && (long)free < estimate * 2 + (1L << 30))
            return ScoutActResult.Failed($"refused: the disk has {free / (1024 * 1024)} MB free, less than twice the dump plus 1 GB");
        string file = Path.Combine(dir, $"{m.RunId}-{m.Pid}.dmp");
        try
        {
            SecretFiles.CreateProtected(file, Array.Empty<byte>());
            using (var fs = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                if (!SafePaths.HandleIs(fs.SafeFileHandle, file, out string? actual))
                    return ScoutActResult.Failed($"refused: the dump file resolves to {actual}");
                if (!MiniDumpWriteDump(h, m.Pid, fs.SafeFileHandle, MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo | MiniDumpWithHandleData |
                                                                        MiniDumpWithThreadInfo | MiniDumpWithUnloadedModules, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero))
                {
                    int err = Marshal.GetLastWin32Error();
                    fs.Dispose();
                    SafePaths.DeleteFile(file);
                    return ScoutActResult.Failed($"the dump failed (Win32 error {err}; a protected process denies memory reads)");
                }
            }
            long size = new FileInfo(file).Length;
            string sha;
            using (var read = File.OpenRead(file)) sha = Convert.ToHexString(SHA256.HashData(read));
            if (_bridge.Vault is { } vault)
            {
                var entry = vault.Store(file, $"Scout memory dump of {m.ProcessName} (pid {m.Pid}), run {m.RunId}", m.Pid, m.ProcessName, true, out string error);
                if (entry is null) return ScoutActResult.Failed($"the dump was written but the vault refused it ({error}); it stays as an admin-only file in {dir}");
                RetainDumps(vault, entry.Id);
                return ScoutActResult.Done($"memory dump stored in the vault as {entry.Id} ({size} bytes, SHA-256 {sha})");
            }
            return ScoutActResult.Done($"memory dump written ({size} bytes, SHA-256 {sha}); the vault is off, so it stays as an admin-only file in the Scout dumps folder");
        }
        catch (Exception ex)
        {
            try { SafePaths.DeleteFile(file); } catch { }
            return ScoutActResult.Failed($"the dump failed: {ex.GetType().Name}");
        }
    }

    /// <summary>Keeps the dumps of the last 5 runs in the vault; older ones are purged.</summary>
    private void RetainDumps(QuarantineVault vault, string newId)
    {
        try
        {
            string list = Path.Combine(_bridge.Paths.Root, "dumps.json");
            var ids = File.Exists(list) ? ScoutJson.Read<string[]>(File.ReadAllBytes(list)) ?? Array.Empty<string>() : Array.Empty<string>();
            var all = ids.Append(newId).ToList();
            while (all.Count > 5) { vault.Purge(all[0], out _); all.RemoveAt(0); }
            SafePaths.ReplacePrivateFile(list, ScoutJson.Bytes(all.ToArray()));
        }
        catch { /* retention is housekeeping; the dump itself is stored */ }
    }

    public ScoutActResult FirewallBlock(ScoutMatch m)
    {
        if (m.Pid == Environment.ProcessId) return ScoutActResult.Failed("refused: that is this agent");
        if (Refusal(m.Pid) is { } refusal) return ScoutActResult.Failed("refused: " + refusal);
        string? path;
        using (var h = OpenChecked(m, 0, out string why))
        {
            if (h is null) return ScoutActResult.Failed(why);
            path = ImagePathOf(h);
        }
        if (path is null) return ScoutActResult.Failed("the program's path could not be read from the process");
        return ScoutActResult.From(ResponseManager.BlockProgramOutbound(path, m.Pid));
    }

    public ScoutActResult QuarantineImage(ScoutMatch m)
    {
        if (string.IsNullOrEmpty(m.ImagePath) || !Path.IsPathFullyQualified(m.ImagePath))
            return ScoutActResult.Failed("the program's path was not captured when it started");
        string path = m.ImagePath;
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (win.Length > 0 && path.StartsWith(win.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            return ScoutActResult.Failed("refused: the file is under the Windows folder");
        if (_bridge.Verifier?.IsTrustedFile(path) == true)
            return ScoutActResult.Failed("refused: the file is signed by a publisher you trust");
        try { if (new FileInfo(path).Length > QuarantineVault.MaxItemBytes) return ScoutActResult.Failed("refused: the file is above 512 MB"); }
        catch (Exception ex) { return ScoutActResult.Failed($"the file could not be read ({ex.GetType().Name})"); }
        // A running image is mapped and cannot be deleted: wait up to 5 s for the process to have exited.
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline && StillRunning(m)) Thread.Sleep(250);
        if (StillRunning(m)) return ScoutActResult.Failed("the program is still running (put a Kill before QuarantineImage); its file cannot be moved");
        if (_bridge.Vault is not { } vault) return ScoutActResult.Failed("the encrypted vault is off (response.useEncryptedVault), so nothing was moved");
        var entry = vault.Store(path, $"Scout rule '{m.RuleId}' matched {m.ConfiguredName}", m.Pid, m.ProcessName, true, out string error);
        if (entry is null) return ScoutActResult.Failed("the vault refused the file: " + error);
        return error.Length > 0 ? ScoutActResult.Failed($"stored as {entry.Id}, but the original could not be deleted: {error}")
            : ScoutActResult.Done($"moved into the vault as {entry.Id} (restore with BruceEDR.exe vault restore)");
    }

    private static bool StillRunning(ScoutMatch m)
    {
        using var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, m.Pid);
        if (h.IsInvalid) return false;
        return GetProcessTimes(h, out long created, out long exit, out _, out _) && exit == 0 && m.ProcessStartUtc is { } s &&
               (DateTime.FromFileTimeUtc(created) - s).Duration() <= TimeSpan.FromSeconds(2);
    }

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
        if (_bridge.InDesktopApp && ProcessIdToSessionId(Environment.ProcessId, out int own) && own == session)
            return LockWorkStation() ? ScoutActResult.Done($"session {session} locked") : ScoutActResult.Failed($"session {session}: Win32 error {Marshal.GetLastWin32Error()}");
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

    public ScoutActResult Isolate(IReadOnlyList<string> allowlist)
        => _bridge.Isolation is { } i ? ScoutActResult.From(i.Isolate(allowlist)) : ScoutActResult.Failed("firewall isolation is not available here");

    public ScoutActResult ReleaseIsolation()
        => _bridge.Isolation is { } i ? ScoutActResult.From(i.Release()) : ScoutActResult.Failed("firewall isolation is not available here");

    public bool? IsIsolated() { try { return NetworkIsolation.WasAppliedByBruceEdr(); } catch { return null; } }

    // ------------------------------------------------------------------ adapters

    public IReadOnlyList<ScoutAdapter> Adapters() => ListAdapters(pnpIds: true);

    /// <summary>
    /// The network adapters Windows lists (GetIfTable2). Reads only. <paramref name="pnpIds"/> also asks WMI for each one's
    /// PnP instance id, which the lockdown records; the desktop app's adapter picker does not need it and skips the queries.
    /// </summary>
    public static IReadOnlyList<ScoutAdapter> ListAdapters(bool pnpIds)
    {
        var list = new List<ScoutAdapter>();
        if (GetIfTable2(out IntPtr table) != 0) return list;
        try
        {
            int count = Marshal.ReadInt32(table);
            int size = Marshal.SizeOf<MIB_IF_ROW2>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_IF_ROW2>(table + 8 + i * size);
                list.Add(new ScoutAdapter
                {
                    InterfaceGuid = row.InterfaceGuid, Alias = row.Alias ?? "", Description = row.Description ?? "", IfIndex = row.InterfaceIndex,
                    IfType = row.Type, Hardware = (row.InterfaceAndOperStatusFlags & FlagHardwareInterface) != 0,
                    Filter = (row.InterfaceAndOperStatusFlags & FlagFilterInterface) != 0, AdminUp = row.AdminStatus == NET_IF_ADMIN_STATUS_UP,
                    PnpInstanceId = pnpIds ? PnpOf(row.InterfaceGuid) : ""
                });
            }
        }
        finally { FreeMibTable(table); }
        return list;
    }

    private static string PnpOf(Guid guid)
    {
        try
        {
            using var s = new ManagementObjectSearcher(@"root\StandardCimv2", $"SELECT PnPDeviceID FROM MSFT_NetAdapter WHERE InterfaceGuid = '{{{guid.ToString("D").ToUpperInvariant()}}}'");
            return s.Get().Cast<ManagementBaseObject>().Select(o => o["PnPDeviceID"] as string).FirstOrDefault() ?? "";
        }
        catch { return ""; }
    }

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
            : ScoutActResult.Failed($"{cim}; netsh: {n.Output}");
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

    internal readonly record struct ToolResult(int ExitCode, string Output);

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
            if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch { } return new ToolResult(-1, $"timed out after {timeoutMs / 1000} s"); }
            string output = (o.Wait(1000) ? o.Result : "") + " " + (e.Wait(1000) ? e.Result : "");
            return new ToolResult(p.ExitCode, NetworkIsolation.Collapse(output));
        }
        catch (Exception ex) { return new ToolResult(-1, ex.GetType().Name + ": " + ex.Message); }
    }
}

/// <summary>Running processes, read off the owner thread for the reload scan and the truncated-name check.</summary>
public sealed class WindowsProcessReader : IScoutProcessReader
{
    public IReadOnlyList<ScoutRunningProcess> Running()
    {
        var list = new List<ScoutRunningProcess>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (p.Id <= 4) continue;
                var live = ContainmentGuard.Describe(p.Id);
                if (live is null) continue;
                list.Add(new ScoutRunningProcess(p.Id, Path.GetFileName(live.ImagePath ?? live.Name + ".exe"), live.ImagePath, live.CreatedUtc));
            }
        }
        return list;
    }

    public string? FullImageName(int pid, DateTime? expectedStart)
    {
        var live = ContainmentGuard.Describe(pid);
        if (live?.ImagePath is null) return null;
        if (expectedStart is { } s && live.CreatedUtc is { } c && (c - s).Duration() > TimeSpan.FromSeconds(2)) return null;
        return live.ImagePath;
    }

    public int SessionOf(int pid) => ProcessIdToSessionId(pid, out int s) ? s : -1;
}

/// <summary>
/// Opens a RunCommand file with FileShare.Read only, so it cannot be written, replaced or deleted until the command
/// ends, proves the handle is the path (no link on the way), hashes it through the handle and checks its ACL again.
/// </summary>
public sealed class WindowsCommandFiles : IScoutCommandFiles
{
    public ScoutCommandLease? Open(string fullPath, out string? problem)
    {
        problem = null;
        SafeFileHandle? handle = null;
        try
        {
            handle = File.OpenHandle(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!SafePaths.HandleIs(handle, fullPath, out string? actual)) { problem = $"it resolves to {actual}"; handle.Dispose(); return null; }
            // Hashed through the handle with RandomAccess, which leaves the handle open for the lease.
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[81920];
            long offset = 0;
            int read;
            while ((read = RandomAccess.Read(handle, buffer, offset)) > 0) { hash.AppendData(buffer, 0, read); offset += read; }
            string sha = Convert.ToHexString(hash.GetHashAndReset());
            if (ScoutCommandPath.MachineProblem(fullPath) is { } risk) { problem = risk; handle.Dispose(); return null; }
            var info = new FileInfo(fullPath);
            string owner;
            try { owner = info.GetAccessControl().GetOwner(typeof(NTAccount))?.Value ?? "unknown"; } catch { owner = "unknown"; }
            var lease = new ScoutCommandLease(new HandleHolder(handle), sha, owner, info.Length, info.LastWriteTimeUtc);
            handle = null;
            return lease;
        }
        catch (Exception ex)
        {
            handle?.Dispose();
            problem = $"it could not be opened ({ex.GetType().Name})";
            return null;
        }
    }

    private sealed class HandleHolder : IDisposable
    {
        private readonly SafeFileHandle _h;
        public HandleHolder(SafeFileHandle h) => _h = h;
        public void Dispose() => _h.Dispose();
    }
}
