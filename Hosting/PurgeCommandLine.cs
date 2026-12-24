using System.Diagnostics;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Microsoft.Win32;

namespace BruceEDR.Hosting;

/// <summary>The empty <c>HKLM\SOFTWARE\BruceEDR\Repair</c> key that a repair or an upgrade leaves behind (#109).</summary>
internal interface IRepairKey
{
    /// <summary>True when the key is there and holds no value and no key.</summary>
    bool ExistsEmpty { get; }

    /// <summary>Deletes it if it is still empty, and then <c>HKLM\SOFTWARE\BruceEDR</c> if that is empty too. Null when done, otherwise why not.</summary>
    string? Delete();
}

/// <summary>
/// The machine's <c>Repair</c> key. <c>--purge</c> uses it, and so does <see cref="RegistryServiceMemory"/>: the key goes with the last
/// value it holds, so an upgrade, a repair or an uninstall leaves no BruceEDR key behind (#109).
/// </summary>
internal sealed class MachineRepairKey : IRepairKey
{
    private const string Parent = @"SOFTWARE\BruceEDR";

    private readonly RegistryKey _root;
    private readonly string _keyPath;
    private readonly string _parentPath;

    public MachineRepairKey() : this(Registry.LocalMachine, RegistryServiceMemory.KeyPath, Parent) { }

    /// <summary>The same logic on another key: a test passes a scratch one under HKCU in place of HKLM.</summary>
    internal MachineRepairKey(RegistryKey root, string keyPath, string parentPath)
    {
        _root = root;
        _keyPath = keyPath;
        _parentPath = parentPath;
    }

    public bool ExistsEmpty
    {
        get
        {
            try
            {
                using var key = _root.OpenSubKey(_keyPath);
                return key is not null && key.ValueCount == 0 && key.SubKeyCount == 0;
            }
            catch { return false; }
        }
    }

    public string? Delete()
    {
        try
        {
            // Checked again just before: a value written meanwhile (a repair) keeps the key.
            if (!ExistsEmpty) return null;
            _root.DeleteSubKey(_keyPath, throwOnMissingSubKey: false);
            // While BruceEDR is installed the parent holds the installer's Version value (and, while a host is isolated, the isolation
            // marker), so it stays.
            using (var parent = _root.OpenSubKey(_parentPath))
                if (parent is null || parent.ValueCount > 0 || parent.SubKeyCount > 0) return null;
            _root.DeleteSubKey(_parentPath, throwOnMissingSubKey: false);
            return null;
        }
        catch (Exception ex) { return ex.Message; }
    }
}

/// <summary>What <c>--purge</c> reads from this PC, as seams a test replaces. Every member only reads, except <see cref="RepairKey"/>'s Delete.</summary>
internal sealed record PurgeMachine
{
    /// <summary>The desktop app's data for the account that runs the command: <c>%LOCALAPPDATA%\BruceEDR</c>.</summary>
    public required string UserData { get; init; }
    /// <summary>The engine's data: <c>%ProgramData%\BruceEDR</c>.</summary>
    public required string MachineData { get; init; }
    /// <summary>The folder BruceEDR.exe runs from; relative paths in the config are resolved against it.</summary>
    public required string InstallDirectory { get; init; }
    public string GuardName { get; init; } = EngineGuard.MachineWideName;
    /// <summary>The record of processes BruceEDR suspended: (records, waiting for a manual check), or null when it cannot be read.</summary>
    public Func<(int Records, int PendingReview)?> Suspensions { get; init; } = () => null;
    /// <summary>Whether a Scout lockdown is in place, or why that could not be read.</summary>
    public Func<(bool Active, string? Problem)> ScoutLockdown { get; init; } = () => (false, "not read");
    /// <summary>True while a BruceEDR desktop app window is open (it saves its settings when it closes).</summary>
    public Func<bool> AppOpen { get; init; } = () => true;
    /// <summary>The service names of the companions that run now.</summary>
    public Func<IReadOnlyList<string>> RunningCompanions { get; init; } = Array.Empty<string>;
    public required IRepairKey RepairKey { get; init; }

    public static PurgeMachine ThisPc()
    {
        var doctor = new WindowsDoctorSystem();
        return new PurgeMachine
        {
            UserData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BruceEDR"),
            MachineData = FoldersCheck.DataFolder,
            InstallDirectory = AppContext.BaseDirectory,
            Suspensions = doctor.SuspensionRecords,
            ScoutLockdown = () => { var (active, _, problem) = doctor.ScoutLockdown(); return (active, problem); },
            AppOpen = () =>
            {
                var windows = Process.GetProcessesByName("BruceEDR.Gui");
                foreach (var p in windows) p.Dispose();
                return windows.Length > 0;
            },
            RunningCompanions = () => new[] { (CompanionNames.AvBridge, "BruceEDRAvBridge"), (CompanionNames.Forwarder, "BruceEDRForwarder"), (CompanionNames.Scout, "BruceEDRScout") }
                .Where(c => CompanionStatusFile.Read(c.Item1).Running).Select(c => c.Item2).ToArray(),
            RepairKey = new MachineRepairKey()
        };
    }
}

/// <summary>
/// <c>BruceEDR.exe --purge [--include-vault] [--yes]</c>: deletes BruceEDR's data from this PC (U20). Uninstalling leaves the app's data,
/// ProgramData and the logs, so a reinstall was not a fresh start. This lists exactly what it will delete and what it keeps, asks, and
/// then deletes: <c>%LOCALAPPDATA%\BruceEDR</c> for the account that runs it, <c>%ProgramData%\BruceEDR</c>, the incident and audit logs
/// with their rolled-over files, the audit key and anchor, triage packages and the service's spare heartbeat folder, and the quarantine
/// vault only with <c>--include-vault</c>. Never the config or the program files: the installer owns them. What stays, stays wherever it
/// is: a data folder that holds the config, the program or a vault that is kept is emptied around it. A folder the config names
/// outside BruceEDR's own folders is named and left alone. It holds the one-engine lock while it works and refuses while anything that
/// would need the data runs or would put it back: an engine, the app, a companion, processes BruceEDR suspended, a Scout lockdown.
/// </summary>
public static class PurgeCommandLine
{
    /// <summary>One thing to delete: what it is in words, and its files. With <paramref name="Folder"/> a path may be a folder, which goes whole.</summary>
    private sealed record Item(string Description, IReadOnlyList<string> Paths, bool Folder);

    /// <summary>Folders the release ships under the install folder; a config path into one of them is never deleted.</summary>
    private static readonly string[] Shipped =
        { "rules", "safe-processes", "integrations", "scout", "Replay", "Education", "companions", "intel", "docs", "installer", "runtimes" };

    public static int Run(string configPath, IReadOnlyList<string> args, TextReader input, TextWriter output)
        => Run(configPath, args, input, output, PurgeMachine.ThisPc());

    internal static int Run(string configPath, IReadOnlyList<string> args, TextReader input, TextWriter output, PurgeMachine pc)
    {
        bool Has(string flag) => args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));
        bool includeVault = Has("--include-vault");
        output.WriteLine("BruceEDR purge: remove BruceEDR's data from this PC");

        // Strict: a config that does not parse must not send this to folders it does not name.
        BruceConfig config;
        try { config = ConfigLoader.Load(configPath); }
        catch (Exception ex)
        {
            output.WriteLine(ConfigPreflight.Describe(configPath, ex));
            return 1;
        }

        using var guard = EngineGuard.TryAcquire(EngineHolder.Cleanup, out _, pc.GuardName);
        if (guard is null)
        {
            output.WriteLine("Nothing was deleted. " + HeldBy(EngineGuard.CurrentHolder(pc.GuardName)));
            return 2;
        }
        if (Refusal(pc) is { } refused)
        {
            output.WriteLine("Nothing was deleted. " + refused);
            return 2;
        }

        var (items, notDeleted, kept) = Plan(config, configPath, pc, includeVault);
        string configFull = Full(configPath);
        bool repairKey = pc.RepairKey.ExistsEmpty;
        if (items.Count == 0 && !repairKey)
        {
            output.WriteLine("There is nothing of BruceEDR's to delete on this PC.");
            foreach (var line in kept) output.WriteLine("  It keeps " + line);
            return 0;
        }

        output.WriteLine("It deletes:");
        foreach (var item in items) output.WriteLine("  - " + item.Description);
        if (repairKey) output.WriteLine(@"  - the empty registry key HKLM\SOFTWARE\BruceEDR\Repair, left by a repair or an upgrade");
        output.WriteLine("It keeps:");
        foreach (var line in kept) output.WriteLine("  - " + line);
        foreach (var line in notDeleted) output.WriteLine("  - Not deleted: " + line);

        if (!Has("--yes"))
        {
            output.Write("Type yes and press Enter to delete these, or anything else to stop: ");
            string? answer = input.ReadLine();
            if (!string.Equals(answer?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
            {
                output.WriteLine("Nothing was deleted.");
                return 1;
            }
        }

        var failed = new List<string>();
        foreach (var item in items)
            foreach (var path in item.Paths)
            {
                try
                {
                    if (item.Folder && Directory.Exists(path)) Directory.Delete(path, recursive: true);
                    else if (File.Exists(path)) File.Delete(path);
                }
                catch (Exception ex) { failed.Add($"{path}: {ex.Message}"); }
            }
        if (repairKey && pc.RepairKey.Delete() is { } why) failed.Add(@"HKLM\SOFTWARE\BruceEDR\Repair: " + why);

        if (failed.Count == 0)
        {
            output.WriteLine("Done: everything listed was deleted. To remove BruceEDR as well, uninstall it now (Apps, BruceEDR, Uninstall) and then " +
                             $"delete {configFull} by hand: uninstalling keeps the config. To keep using BruceEDR, start any companion service you " +
                             "stopped for this (for example: sc start BruceEDRAvBridge) and open the app, which opens as on a first start.");
            return 0;
        }
        output.WriteLine($"{failed.Count} item(s) could not be deleted:");
        foreach (var f in failed) output.WriteLine("  - " + f);
        output.WriteLine("A file in use is usually held by a BruceEDR program that is still open; close it and run BruceEDR.exe --purge again.");
        return 1;
    }

    /// <summary>Why nothing may be deleted yet, or null. Each would leave something broken behind, or put the data straight back.</summary>
    private static string? Refusal(PurgeMachine pc)
    {
        if (pc.AppOpen())
            return "Close the BruceEDR app first (also from the tray icon): it saves its settings when it closes, which would put some of these files back.";
        var companions = pc.RunningCompanions();
        if (companions.Count > 0)
            return $"The companion service(s) {string.Join(", ", companions)} are running and keep writing their status and logs in {pc.MachineData}. " +
                   $"Stop them first, from an administrator prompt: {string.Join("   ", companions.Select(c => "sc stop " + c))}. Then run BruceEDR.exe --purge again (the installer removes them).";
        switch (pc.Suspensions())
        {
            case null:
                return "The record of processes BruceEDR suspended could not be read, so whether any are still frozen is not known. " +
                       "Run BruceEDR.exe --cleanup first (it resumes them), then run --purge again.";
            case { Records: > 0 } r:
                return $"{r.Records} process(es) BruceEDR suspended are on its record. Deleting the record would leave them frozen with nothing " +
                       "to resume them: run BruceEDR.exe --cleanup first (it resumes them), then run --purge again.";
        }
        var (active, problem) = pc.ScoutLockdown();
        if (problem is not null)
            return $"Whether a Scout lockdown is in place could not be read ({problem}). Lift any lockdown first with BruceEDR.exe --scout-unlock, then run --purge again.";
        if (active)
            return "A Scout lockdown is in place, and its record is what lifts it. Lift it first with BruceEDR.exe --scout-unlock, then run --purge again.";
        return null;
    }

    private static (List<Item> Items, List<string> NotDeleted, List<string> Kept) Plan(BruceConfig config, string configPath, PurgeMachine pc, bool includeVault)
    {
        var items = new List<Item>();
        var notDeleted = new List<string>();
        string configFull = Full(configPath);
        string install = Full(pc.InstallDirectory);
        string Resolve(string? p) => Full(Path.Combine(install, p ?? ""));

        // What stays, wherever it is. An operator can keep the config or the vault inside one of the data folders below, and those used to
        // go whole, with a vault and a config this command had just said it keeps.
        string vault = Resolve(config.Response.QuarantineVaultPath);
        var stays = new List<string> { configFull, install };
        if (!includeVault && Directory.Exists(vault)) stays.Add(vault);

        // A data folder goes whole when nothing in it stays. Otherwise everything in it goes but the entries that are, or hold, what stays.
        void Data(string folder, string what)
        {
            if (!Directory.Exists(folder)) return;
            if (stays.Any(s => Same(s, folder)))
            {
                notDeleted.Add($"{folder} ({what}): " + (Same(install, folder) ? "BruceEDR runs from it" : "it is the quarantine vault as well"));
                return;
            }
            bool Holds(string entry) => stays.Any(s => Same(s, entry) || Under(s, entry));
            string[] all;
            try { all = Holds(folder) ? Directory.GetFileSystemEntries(folder) : Array.Empty<string>(); }
            catch (Exception ex) { notDeleted.Add($"{folder} ({what}): it could not be listed ({ex.Message})"); return; }
            var left = all.Where(Holds).ToList();
            if (left.Count == 0)
            {
                items.Add(new($"{folder} ({Size(folder)}): {what}", new[] { folder }, true));
                return;
            }
            // The whole folder is deleted as a link when it is one. Its entries would be the entries of the folder behind the link.
            if (SafePaths.FindLink(folder) is { } link)
            {
                notDeleted.Add($"{folder} ({what}): {link} is a link (a junction or symbolic link), which is not followed");
                return;
            }
            var goes = all.Except(left).ToList();
            if (goes.Count > 0)
                items.Add(new($"everything in {folder} except {string.Join(" and ", left.Select(Path.GetFileName))} ({Size(goes.Sum(SizeOf))}): {what}", goes, true));
        }
        Data(pc.UserData, "the app's data for this account, its saved runs, the incident library, the assistant key, learning progress and the set-up state");
        var secrets = SafeFiles(pc.MachineData).Select(Path.GetFileName)
            .Where(n => n!.EndsWith(".key", StringComparison.OrdinalIgnoreCase) || n.Contains("secret", StringComparison.OrdinalIgnoreCase)).ToList();
        Data(pc.MachineData, "the engine's data, saved sessions, the heartbeat, Scout's files, the companions' status and logs and the control token" +
                             (secrets.Count > 0 ? $", and the keys and secrets stored there ({string.Join(", ", secrets)}), which the config may still name" : ""));

        // The logs, with their rolled-over files; the audit log with its key, its anchor and any damaged records set aside.
        void Logs(string what, string path, IEnumerable<string> beside)
        {
            if (IsProtected(path, configFull)) return;
            // Every number a roll-over can give, not only those before the first one missing: a file somebody moved away ends that run.
            var files = new[] { path }.Concat(Enumerable.Range(1, LogRotation.MaxKeep + 1).Select(n => LogRotation.Numbered(path, n))).Concat(beside)
                .Where(File.Exists).Where(f => !IsProtected(f, configFull)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (files.Count == 0) return;
            items.Add(new(files[0] + (files.Count > 1 ? $" and beside it {string.Join(", ", files.Skip(1).Select(Path.GetFileName))}" : "") +
                          $" ({Size(files.Sum(Length))}): {what}", files, false));
        }
        string incidents = Resolve(config.Telemetry.JsonlPath);
        Logs("the incident log", incidents, Array.Empty<string>());
        string audit = Resolve(config.Telemetry.AuditPath);
        string auditDir = Path.GetDirectoryName(audit) ?? install;
        var auditBeside = new[] { audit + ".key", audit + ".anchor", audit + ".anchor.tmp", AuditLogSink.RequestPath(audit) }
            .Concat(Directory.Exists(auditDir) ? SafeFiles(auditDir).Where(f => Path.GetFileName(f).StartsWith(Path.GetFileName(audit) + ".corrupt-", StringComparison.OrdinalIgnoreCase)) : Array.Empty<string>());
        Logs("the audit log", audit, auditBeside);

        // Folders the config names: deleted only when they are inside BruceEDR's own folders. One that goes with the app's or the engine's
        // data above is not listed twice; one of those folders themselves, or the install folder, is never a folder of this kind.
        var roots = new[] { install, Full(pc.MachineData), Full(pc.UserData) };
        void Folder(string what, string path)
        {
            if (!Directory.Exists(path) || roots.Any(r => Same(r, path)) ||
                items.Any(i => i.Folder && i.Paths.Any(p => Same(p, path) || Under(path, p)))) return;
            if (FolderProblem(path, install, roots, stays) is { } why) { notDeleted.Add($"{path} ({what}): {why}"); return; }
            items.Add(new($"{path} ({Size(path)}): {what}", new[] { path }, true));
        }
        Folder("triage packages", Resolve(config.Response.TriageOutputPath));
        if (!string.IsNullOrWhiteSpace(config.Telemetry.SessionsPath)) Folder("saved sessions", Resolve(config.Telemetry.SessionsPath));
        Folder("the service's spare heartbeat folder", Path.Combine(install, "state"));

        var kept = new List<string>
        {
            $"the config {configFull} and the program files in {install}: uninstalling removes the program files and keeps the config, so for a completely fresh start delete the config by hand after uninstalling"
        };
        if (Directory.Exists(vault))
        {
            if (includeVault) Folder("the quarantine vault, with every file containment moved into it", vault);
            else kept.Add($"the quarantine vault {vault}, which holds the files containment moved (add --include-vault to delete it too)");
        }
        // While the vault is off, or cannot be opened, containment moves files to this folder, wherever the vault is.
        string plain = Path.Combine(install, "quarantine");
        if (!Same(plain, vault) && HasEntries(plain))
        {
            if (includeVault) Folder("files containment moved while the vault was off", plain);
            else kept.Add($"the folder {plain}, where containment puts files while the vault is off (add --include-vault to delete it too)");
        }
        return (items, notDeleted, kept);
    }

    /// <summary>Why a folder the config names is not deleted, or null when it may be. <paramref name="stays"/> is what this command keeps.</summary>
    private static string? FolderProblem(string path, string install, string[] roots, IReadOnlyList<string> stays)
    {
        if (!roots.Any(r => Under(path, r)))
            return "it is outside BruceEDR's own folders; delete it yourself if it holds only BruceEDR's files";
        if (SafePaths.FindLink(path) is { } link)
            return $"{link} is a link (a junction or symbolic link), which is not followed";
        if (Under(path, install))
        {
            string top = Path.GetRelativePath(install, path).Split(Path.DirectorySeparatorChar)[0];
            if (Shipped.Contains(top, StringComparer.OrdinalIgnoreCase)) return "it is part of the program files";
        }
        if (File.Exists(Path.Combine(path, "BruceEDR.exe")) || stays.Any(s => Same(s, path) || Under(s, path)))
            return "it holds the config, the program or the quarantine vault, which this command keeps";
        return null;
    }

    /// <summary>The config and anything that is a program is never deleted, whatever a path in the config says.</summary>
    private static bool IsProtected(string path, string configFull)
        => Same(path, configFull) || path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);

    /// <summary>Why nothing may be deleted while an engine holds the lock, and how to stop it.</summary>
    internal static string HeldBy(EngineHolder? holder) => holder switch
    {
        EngineHolder.DesktopApp => "The BruceEDR app is monitoring this PC. Press Stop monitoring there and close the app, then run BruceEDR.exe --purge again.",
        EngineHolder.Service => "The BruceEDR service is monitoring this PC. Stop it first, from an administrator prompt: schtasks /End /TN BruceEDRWatchdog, " +
                                "then sc stop BruceEDR. Then run BruceEDR.exe --purge again.",
        EngineHolder.Console => "A BruceEDR console agent is monitoring this PC. Type quit in that console, then run BruceEDR.exe --purge again.",
        EngineHolder.Cleanup => "A BruceEDR clean-up, purge or vault command is running. Wait for it to finish, then run BruceEDR.exe --purge again.",
        _ => "A BruceEDR engine is monitoring this PC. Stop it, then run BruceEDR.exe --purge again."
    };

    private static string Full(string path) => Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

    private static bool Same(string a, string b) => string.Equals(Full(a), Full(b), StringComparison.OrdinalIgnoreCase);

    private static bool Under(string path, string root)
        => Full(path).StartsWith(Full(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static IEnumerable<string> SafeFiles(string folder)
    {
        try { return Directory.GetFiles(folder); }
        catch { return Array.Empty<string>(); }
    }

    /// <summary>True for a folder with something in it, and for one that cannot be listed: that is said rather than taken for empty.</summary>
    private static bool HasEntries(string folder)
    {
        try { return Directory.Exists(folder) && Directory.EnumerateFileSystemEntries(folder).Any(); }
        catch { return true; }
    }

    private static long Length(string file)
    {
        try { return new FileInfo(file).Length; } catch { return 0; }
    }

    private static string Size(string folder) => Size(SizeOf(folder));

    /// <summary>The size of a file, or of a folder with every file in it; a folder that cannot be read counts what could be.</summary>
    private static long SizeOf(string folder)
    {
        if (File.Exists(folder)) return Length(folder);
        long bytes = 0;
        try
        {
            foreach (var f in new DirectoryInfo(folder).EnumerateFiles("*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }))
                bytes += f.Length;
        }
        catch { }
        return bytes;
    }

    private static string Size(long bytes)
        => bytes >= 1L << 30 ? $"{bytes / (double)(1L << 30):0.#} GB" : bytes >= 1L << 20 ? $"{bytes / (1L << 20)} MB" : bytes >= 1024 ? $"{bytes / 1024} KB" : bytes == 1 ? "1 byte" : $"{bytes} bytes";
}
