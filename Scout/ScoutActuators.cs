using BruceEDR.Core;

namespace BruceEDR.Scout;

/// <summary>
/// The process a rule matched, as captured from the start signal on the owner thread (never re-read later by pid
/// alone). Every value except <see cref="ConfiguredName"/> comes from the matched process and is attacker-controlled.
/// </summary>
public sealed record ScoutMatch
{
    public string RunId { get; init; } = "";
    public string RuleId { get; init; } = "";
    /// <summary>The name in the rule that matched, as the operator wrote it.</summary>
    public string ConfiguredName { get; init; } = "";
    public int Pid { get; init; }
    /// <summary>The image file name the process reported (attacker-controlled).</summary>
    public string ProcessName { get; init; } = "";
    /// <summary>The image path the process reported (attacker-controlled).</summary>
    public string ImagePath { get; init; } = "";
    public int ParentPid { get; init; }
    /// <summary>When the process started; null when it could not be captured, which refuses every process-level step.</summary>
    public DateTime? ProcessStartUtc { get; init; }
    /// <summary>The session the process runs in, read when the match was handled; -1 when unknown.</summary>
    public int SessionId { get; init; } = -1;
    public bool FromStartupScan { get; init; }

    /// <summary>True when a process-level step can be checked against this process on a pinned handle.</summary>
    public bool IdentityCaptured => Pid > 0 && ProcessStartUtc is not null;

    public ProcessIdentity Identity => new(ProcessName, ProcessStartUtc);
}

/// <summary>What one actuator call did. <see cref="Ok"/> is true only when the change really happened.</summary>
public readonly record struct ScoutActResult(bool Ok, string Message)
{
    public static ScoutActResult Done(string message) => new(true, message);
    public static ScoutActResult Failed(string message) => new(false, message);
    public static ScoutActResult From(ActionResult r) => new(r.Ok && !r.Incomplete, r.Message);
}

/// <summary>A network adapter as Windows lists it (GetIfTable2), with what NetworkCut needs to choose and record it.</summary>
public sealed record ScoutAdapter
{
    public Guid InterfaceGuid { get; init; }
    public string Alias { get; init; } = "";
    public string Description { get; init; } = "";
    public uint IfIndex { get; init; }
    public uint IfType { get; init; }
    public bool Hardware { get; init; }
    public bool Filter { get; init; }
    public bool AdminUp { get; init; }
    public string PnpInstanceId { get; init; } = "";
}

/// <summary>A device node as SetupAPI lists it: its instance id, function driver (service) and class.</summary>
public sealed record ScoutDevice(string InstanceId, string Service, string Class);

/// <summary>What the hypervisor checks read. Each part null when it could not be read.</summary>
public sealed record HypervisorFacts
{
    public bool CpuIdSupported { get; init; }
    public bool HypervisorBit { get; init; }
    public string? HypervisorVendor { get; init; }
    /// <summary>For "Microsoft Hv": whether this partition holds CreatePartitions (only the root partition does).</summary>
    public bool? CreatePartitionsPrivilege { get; init; }
    public string? SmbiosManufacturer { get; init; }
    public string? SmbiosProduct { get; init; }
}

/// <summary>A command the RunCommand launcher would start: everything decided, nothing started.</summary>
public sealed record ScoutLaunchPlan
{
    /// <summary>The program CreateProcessW is given (the file itself, cmd.exe or powershell.exe), by full path.</summary>
    public string ApplicationName { get; init; } = "";
    /// <summary>The whole command line, built with the runtime's argument quoting.</summary>
    public string CommandLine { get; init; } = "";
    /// <summary>The script or program the step names, by full path.</summary>
    public string Script { get; init; } = "";
    /// <summary>The fresh environment block, sorted by name.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Environment { get; init; } = Array.Empty<KeyValuePair<string, string>>();
    public string WorkingDirectory { get; init; } = "";
    public int TimeoutSeconds { get; init; }
}

/// <summary>What a started command did.</summary>
public sealed record ScoutLaunchResult
{
    public bool Started { get; init; }
    public string Error { get; init; } = "";
    public int? ExitCode { get; init; }
    public bool TimedOut { get; init; }
    public bool Cancelled { get; init; }
    public int ProcessesInJob { get; init; }
    public string Output { get; init; } = "";
    public TimeSpan Duration { get; init; }
}

/// <summary>Starts a planned command. The real one uses CreateProcessW in a kill-on-close job; tests record the plan.</summary>
public interface IScoutProcessLauncher
{
    ScoutLaunchResult Run(ScoutLaunchPlan plan, CancellationToken cancel);
}

/// <summary>
/// Every change Scout can make to the machine or to a process. The real implementation calls Windows; tests, replay and
/// <c>--selftest</c> never get it (they use fakes), and a dry run never calls anything here. The reversible changes are
/// small get/set primitives, so the lockdown logic (record first, apply, check, restore, re-apply) is Scout's own,
/// testable code.
/// </summary>
public interface IScoutActuators
{
    /// <summary>Where the engine runs (one of <see cref="ScoutEngineHosts"/>), which decides who every command runs as.</summary>
    string Account { get; }

    // ---- process-level, through the host's identity- and guard-checked path
    ScoutActResult Suspend(ScoutMatch m);
    ScoutActResult Kill(ScoutMatch m);
    ScoutActResult CollectTriage(ScoutMatch m);
    ScoutActResult MemoryDump(ScoutMatch m, int maxMegabytes);
    ScoutActResult FirewallBlock(ScoutMatch m);
    ScoutActResult QuarantineImage(ScoutMatch m);

    // ---- people and the session
    IReadOnlyList<int> ActiveSessions();
    ScoutActResult MessageUser(int session, string title, string text);
    ScoutActResult LockSession(int session);
    ScoutActResult LogOffUser(int session);

    // ---- one-shot machine actions
    ScoutActResult FlushDns(bool recordCache, out IReadOnlyList<string> names);
    /// <summary>
    /// Powers the machine off: the forced InitiateShutdownW request, or with <paramref name="immediate"/> NtShutdownSystem
    /// (ShutdownPowerOff), which tells no program first. Both enable SeShutdownPrivilege first.
    /// </summary>
    ScoutActResult PowerOff(string message, bool immediate);
    TimeSpan Uptime();
    HypervisorFacts Hypervisor();

    // ---- reversible primitives
    /// <summary>The IFEO Debugger value for <paramref name="name"/> in the 64-bit or 32-bit view, null when absent.</summary>
    string? ImageDebugger(string name, bool wow64);
    void SetImageDebugger(string name, bool wow64, string value);
    void DeleteImageDebugger(string name, bool wow64);

    ScoutActResult Isolate(IReadOnlyList<string> allowlist);
    ScoutActResult ReleaseIsolation();
    bool? IsIsolated();

    IReadOnlyList<ScoutAdapter> Adapters();
    ScoutActResult DisableAdapter(ScoutAdapter adapter);
    ScoutActResult EnableAdapter(Guid interfaceGuid, string alias);
    /// <summary>True when the adapter is disabled, false when enabled, null when it is gone or cannot be read.</summary>
    bool? AdapterDisabled(Guid interfaceGuid);

    /// <summary>The service's Start value; null when the service key is absent.</summary>
    int? ServiceStart(string service);
    void SetServiceStart(string service, int value);

    IReadOnlyList<ScoutDevice> Devices();
    /// <summary>Disables a device node; <paramref name="needsRestart"/> when Windows will only finish it at the next restart.</summary>
    ScoutActResult DisableDevice(string instanceId, out bool needsRestart);
    ScoutActResult EnableDevice(string instanceId);
    bool? DeviceDisabled(string instanceId);

    /// <summary>A removable-storage policy DWORD under the class key; null when absent.</summary>
    int? StoragePolicy(string classGuid, string valueName);
    void SetStoragePolicy(string classGuid, string valueName, int? value);

    /// <summary>True when the Windows system disk sits on a USB bus, false when not, null when it could not be read.</summary>
    bool? SystemDiskOnUsb(out string detail);

    /// <summary>Calls <paramref name="onArrival"/> when a disk interface arrives; null when the watch could not be set.</summary>
    IDisposable? WatchDiskArrivals(Action onArrival);
    /// <summary>Calls <paramref name="onChange"/> when a network interface changes; null when the watch could not be set.</summary>
    IDisposable? WatchAdapterChanges(Action onChange);

    IScoutProcessLauncher Launcher { get; }
}

/// <summary>Pure choices the actuators make, kept apart so they can be tested with fake inputs.</summary>
public static class ScoutChoices
{
    /// <summary>Function drivers UsbLock may disable. Chosen by this allowlist, never by excluding other classes.</summary>
    public static readonly IReadOnlyList<string> StorageServices = new[] { "USBSTOR", "UASPStor" };

    /// <summary>Removable disks, and the two portable-device classes (phones and media players).</summary>
    public static readonly IReadOnlyList<string> RemovableStorageClasses = new[]
    {
        "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}", "{6AC27878-A6FA-4155-BA85-F98F491D4F33}", "{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}"
    };

    public static readonly IReadOnlyList<uint> CutTypes = new uint[] { 6, 71, 243, 244 };

    /// <summary>The device nodes UsbLock disables: those whose function driver is USBSTOR or UASPStor. Nothing else, ever.</summary>
    public static IReadOnlyList<ScoutDevice> StorageDevices(IEnumerable<ScoutDevice> devices)
        => devices.Where(d => StorageServices.Contains(d.Service, StringComparer.OrdinalIgnoreCase)).ToArray();

    /// <summary>
    /// The adapters NetworkCut disables. With no names: hardware, not a filter, administratively up, of type Ethernet,
    /// Wi-Fi or mobile broadband, whatever the media state. With names: exactly the adapters named by alias or GUID,
    /// and <paramref name="unmatched"/> lists names that matched nothing (which fails the step).
    /// </summary>
    public static IReadOnlyList<ScoutAdapter> AdaptersToCut(IEnumerable<ScoutAdapter> adapters, IReadOnlyList<string>? names,
        out IReadOnlyList<string> unmatched)
    {
        var all = adapters.ToArray();
        if (names is null || names.Count == 0)
        {
            unmatched = Array.Empty<string>();
            return all.Where(a => a.Hardware && !a.Filter && a.AdminUp && CutTypes.Contains(a.IfType))
                .GroupBy(a => a.InterfaceGuid).Select(g => g.First()).ToArray();
        }
        var chosen = new List<ScoutAdapter>();
        var missing = new List<string>();
        foreach (var n in names)
        {
            string name = (n ?? "").Trim();
            var hit = all.Where(a => string.Equals(a.Alias, name, StringComparison.OrdinalIgnoreCase) ||
                                     (Guid.TryParse(name, out var g) && g == a.InterfaceGuid)).ToArray();
            if (hit.Length == 0) missing.Add(name);
            foreach (var a in hit) if (!chosen.Any(c => c.InterfaceGuid == a.InterfaceGuid)) chosen.Add(a);
        }
        unmatched = missing;
        return chosen;
    }

    private static readonly string[] HypervisorVendors =
        { "Microsoft Hv", "VMwareVMware", "KVMKVMKVM", "VBoxVBoxVBox", "XenVMMXenVMM", "TCGTCGTCGTCG", " prl hyperv  ", "bhyve bhyve " };

    /// <summary>
    /// True only when every check agrees this is a virtual machine; otherwise false with the check that said no. The
    /// CPUID "hypervisor present" bit alone is wrong on Windows: a physical PC running Hyper-V, VBS, Credential Guard,
    /// WSL 2 or Windows Sandbox runs its own OS on the hypervisor (the root partition) and sees the bit.
    /// </summary>
    public static bool IsVirtualMachine(HypervisorFacts f, out string why)
    {
        if (!f.CpuIdSupported) { why = "CPUID is not available (ARM64 or an old CPU), so this is treated as a physical machine"; return false; }
        if (!f.HypervisorBit) { why = "the CPU reports no hypervisor"; return false; }
        string vendor = f.HypervisorVendor ?? "";
        if (!HypervisorVendors.Contains(vendor, StringComparer.Ordinal))
        {
            why = $"the hypervisor vendor '{vendor.Trim()}' is not one BruceEDR knows";
            return false;
        }
        if (vendor == "Microsoft Hv" && f.CreatePartitionsPrivilege != false)
        {
            why = f.CreatePartitionsPrivilege is null
                ? "the Hyper-V partition privileges could not be read"
                : "this is the Hyper-V root partition (a physical PC running Hyper-V, VBS or WSL 2), not a guest";
            return false;
        }
        string man = (f.SmbiosManufacturer ?? "").Trim();
        string prod = (f.SmbiosProduct ?? "").Trim();
        if (f.SmbiosManufacturer is null && f.SmbiosProduct is null) { why = "the firmware's system manufacturer could not be read"; return false; }
        bool vm = (man.Equals("Microsoft Corporation", StringComparison.OrdinalIgnoreCase) && prod.Contains("Virtual Machine", StringComparison.OrdinalIgnoreCase))
                  || man.StartsWith("VMware", StringComparison.OrdinalIgnoreCase) || prod.StartsWith("VMware", StringComparison.OrdinalIgnoreCase)
                  || man.Equals("innotek GmbH", StringComparison.OrdinalIgnoreCase) || prod.Equals("VirtualBox", StringComparison.OrdinalIgnoreCase)
                  || man.Contains("QEMU", StringComparison.OrdinalIgnoreCase) || prod.Contains("QEMU", StringComparison.OrdinalIgnoreCase)
                  || man.Contains("Xen", StringComparison.OrdinalIgnoreCase) || prod.Contains("HVM domU", StringComparison.OrdinalIgnoreCase)
                  || man.StartsWith("Parallels", StringComparison.OrdinalIgnoreCase)
                  || man.Equals("KVM", StringComparison.OrdinalIgnoreCase) || prod.Equals("KVM", StringComparison.OrdinalIgnoreCase);
        if (!vm)
        {
            why = $"the firmware names '{man}' '{prod}', not a virtual machine, so the CPU and the firmware disagree";
            return false;
        }
        why = $"a virtual machine ({vendor.Trim()}, {man} {prod})";
        return true;
    }

    /// <summary>
    /// The manufacturer and product of SMBIOS structure type 1 in a raw <c>GetSystemFirmwareTable('RSMB')</c> buffer;
    /// nulls when it is not there or the buffer is malformed.
    /// </summary>
    public static (string? Manufacturer, string? Product) ParseSmbiosSystem(byte[]? raw)
    {
        if (raw is null || raw.Length < 8) return (null, null);
        int length = BitConverter.ToInt32(raw, 4);
        int end = Math.Min(raw.Length, 8 + Math.Max(0, length));
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = raw[p];
            byte len = raw[p + 1];
            if (len < 4 || p + len > end) return (null, null);
            int strings = p + len;
            var list = new List<string>();
            int q = strings;
            while (q < end)
            {
                int start = q;
                while (q < end && raw[q] != 0) q++;
                if (q >= end) return (null, null);
                if (q == start) { q++; if (list.Count == 0 && q < end && raw[q] == 0) q++; break; }
                list.Add(System.Text.Encoding.ASCII.GetString(raw, start, q - start));
                q++;
                if (q < end && raw[q] == 0) { q++; break; }
            }
            if (type == 1 && len >= 6)
            {
                string? Pick(int index) => index >= 1 && index <= list.Count ? list[index - 1] : null;
                return (Pick(raw[p + 4]), Pick(raw[p + 5]));
            }
            if (type == 127) break;
            p = q;
        }
        return (null, null);
    }
}
