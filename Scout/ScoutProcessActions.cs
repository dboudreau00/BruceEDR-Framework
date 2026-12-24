using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BruceEDR.Core;
using BruceEDR.Native;
using BruceEDR.Response;
using BruceEDR.Security;
using Microsoft.Win32.SafeHandles;
using static BruceEDR.Native.ScoutNative;

namespace BruceEDR.Scout;

/// <summary>What the core's Scout process actions need from the composition: the vault, the signature check, the containment guard.</summary>
public sealed class ScoutHostBridge
{
    public Func<int, string?>? RefuseContainment { get; init; }
    public QuarantineVault? Vault { get; init; }
    public AuthenticodeVerifier? Verifier { get; init; }
    public ScoutPaths Paths { get; init; } = ScoutPaths.Machine;
}

/// <summary>
/// The three Scout steps that stay inside the core because they write the encrypted vault and the firewall rules the core's own
/// <c>--cleanup</c> removes: the memory dump, the firewall block and the quarantine of the program file. The Scout companion asks for
/// them through the hub (<c>docs/COMPANIONS.md</c>, actions <c>memory-dump</c>, <c>firewall-block</c> and <c>quarantine-image</c>), which
/// re-checks the identity of the process and runs them here. Every one of them changes this machine, so none is ever called by a
/// test with a real process, by replay, by <c>--selftest</c> or by a dry run.
/// </summary>
public sealed class ScoutProcessActions
{
    private readonly ScoutHostBridge _bridge;

    public ScoutProcessActions(ScoutHostBridge bridge) => _bridge = bridge;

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
        if (CommittedBytes(h) is not { } committed)
            return ScoutActResult.Failed($"the process's memory map could not be read (Win32 error {Marshal.GetLastWin32Error()})");
        string dir = _bridge.Paths.Dumps;
        if (_bridge.Paths.SubFolderProblem(dir) is { } folder) return ScoutActResult.Failed("the dump folder cannot be trusted: " + folder);
        long? free = GetDiskFreeSpaceExW(dir, out ulong bytes, out _, out _) ? (long)Math.Min(bytes, long.MaxValue) : null;
        if (DumpRefusal((long)counters.PrivateUsage, committed, free, maxMegabytes) is { } tooLarge) return ScoutActResult.Failed("refused: " + tooLarge);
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
            if (size > QuarantineVault.MaxItemBytes)
            {
                // The process mapped more memory between the look at its size and the dump.
                SafePaths.DeleteFile(file);
                return ScoutActResult.Failed($"refused: the dump came to {size >> 20} MB, above the {QuarantineVault.MaxItemBytes >> 20} MB a dump may have; it was deleted");
            }
            string sha;
            using (var read = File.OpenRead(file)) sha = Convert.ToHexString(SHA256.HashData(read));
            if (_bridge.Vault is { } vault)
            {
                var entry = vault.Store(file, $"Scout memory dump of {m.ProcessName} (pid {m.Pid}), run {m.RunId}", m.Pid, m.ProcessName, true, out string error);
                if (entry is null) PruneDumpFiles(dir);
                if (entry is null) return ScoutActResult.Failed($"the dump was written but the vault refused it ({error}); it stays as an admin-only file in {dir}");
                RetainDumps(vault, entry.Id);
                return ScoutActResult.Done($"memory dump stored in the vault as {entry.Id} ({size} bytes, SHA-256 {sha})");
            }
            PruneDumpFiles(dir);
            return ScoutActResult.Done($"memory dump written ({size} bytes, SHA-256 {sha}); the vault is off, so it stays as an admin-only file in the Scout dumps folder");
        }
        catch (Exception ex)
        {
            try { SafePaths.DeleteFile(file); } catch { }
            return ScoutActResult.Failed($"the dump failed: {ex.GetType().Name}");
        }
    }

    private const int KeptDumps = 5;

    /// <summary>
    /// Why a dump of this size is not made, or null. The rule's limit is on private memory, which is what tells programs apart. The file
    /// holds every committed page, mapped files and program images included, so that sum is held against what the vault takes and
    /// against the free disk space: a program that maps one huge file has little private memory.
    /// </summary>
    internal static string? DumpRefusal(long privateBytes, long committedBytes, long? freeBytes, int maxMegabytes)
    {
        long most = QuarantineVault.MaxItemBytes;
        long cap = Math.Min(maxMegabytes * 1024L * 1024, most);
        if (privateBytes > cap) return $"the process holds {privateBytes >> 20} MB of private memory, above the {cap >> 20} MB limit";
        if (committedBytes > most) return $"a dump would hold {committedBytes >> 20} MB with the files and programs mapped into the process, above the {most >> 20} MB a dump may have";
        return freeBytes < committedBytes * 2 + (1L << 30) ? $"the disk has {freeBytes >> 20} MB free, less than twice the dump plus 1 GB" : null;
    }

    /// <summary>The sum of the committed memory regions of a process, whatever is behind them; null when its memory map cannot be read.</summary>
    internal static long? CommittedBytes(SafeProcessHandle process)
    {
        long sum = 0, address = 0;
        uint size = (uint)Marshal.SizeOf<NativeMethods.MEMORY_BASIC_INFORMATION>();
        while (NativeMethods.VirtualQueryEx(process.DangerousGetHandle(), new IntPtr(address), out var region, size) != 0)
        {
            if (region.State == NativeMethods.MEM_COMMIT) sum += (long)region.RegionSize;
            long next = (long)region.BaseAddress + (long)region.RegionSize;
            if (next <= address) break;
            address = next;
        }
        return address == 0 ? null : sum;
    }

    /// <summary>Keeps the newest dump files that did not go to the vault (it is off, or refused them), as many as the vault keeps.</summary>
    internal static void PruneDumpFiles(string dir)
    {
        try
        {
            foreach (var old in new DirectoryInfo(dir).GetFiles("*.dmp").OrderByDescending(f => f.LastWriteTimeUtc).Skip(KeptDumps))
                try { SafePaths.DeleteFile(old.FullName); } catch { /* the next dump tries again */ }
        }
        catch { /* housekeeping; the dump itself is written */ }
    }

    /// <summary>Keeps the dumps of the last 5 runs in the vault; older ones are purged.</summary>
    private void RetainDumps(QuarantineVault vault, string newId)
    {
        try
        {
            string list = Path.Combine(_bridge.Paths.Root, "dumps.json");
            var ids = File.Exists(list) ? ScoutJson.Read<string[]>(File.ReadAllBytes(list)) ?? Array.Empty<string>() : Array.Empty<string>();
            var all = ids.Append(newId).ToList();
            while (all.Count > KeptDumps) { vault.Purge(all[0], out _); all.RemoveAt(0); }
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
}

/// <summary>The network adapters Windows lists. Read only; the desktop app's adapter picker and the Scout companion's NetworkCut both use it.</summary>
public static class ScoutAdapterList
{
    /// <summary>
    /// The network adapters Windows lists (GetIfTable2). Reads only. <paramref name="pnpIds"/> also asks WMI for each one's
    /// PnP instance id, which the lockdown records; the desktop app's adapter picker does not need it and skips the queries.
    /// </summary>
    public static IReadOnlyList<ScoutAdapter> Read(bool pnpIds)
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
            using var s = new System.Management.ManagementObjectSearcher(@"root\StandardCimv2", $"SELECT PnPDeviceID FROM MSFT_NetAdapter WHERE InterfaceGuid = '{{{guid.ToString("D").ToUpperInvariant()}}}'");
            return s.Get().Cast<System.Management.ManagementBaseObject>().Select(o => o["PnPDeviceID"] as string).FirstOrDefault() ?? "";
        }
        catch { return ""; }
    }
}
