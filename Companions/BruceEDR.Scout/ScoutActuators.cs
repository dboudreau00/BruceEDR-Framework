using BruceEDR.Core;

namespace BruceEDR.Scout;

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
    /// <summary>A text that is the same for as long as the PC runs and another one after every restart, whatever the clock says; "" when it cannot be told.</summary>
    string BootId() => "";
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
