using System.IO;
using System.Management;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Scout;

namespace BruceEDR.Gui.Services;

// The real answers to the two picker questions the Scout tab asks (see ViewModels/ScoutEditor/ScoutSources.cs). They only read:
// they change no adapter and write no file. Which programs run now is asked of Scout's own service, not here. Both use the
// engine's own code, so the picker and the engine cannot disagree about which adapters a cut takes or whether a command file
// would be refused.

/// <summary>
/// The adapters of the kind a NetworkCut step takes (the engine's own choice: hardware Ethernet, Wi-Fi and mobile broadband
/// adapters, no filter or virtual adapter), by interface GUID, which is what a step stores. An adapter that is disabled now is
/// listed and marked (<see cref="ScoutAdapterPicker.Choices"/>): the list used to hold only adapters that were switched on, so it
/// was empty during the very lockdown that had cut the network.
/// </summary>
public sealed class SystemAdapterSource : IScoutAdapterSource
{
    // The screen asks several times in a row when it opens (once per source it is given, once per load). One read answers them.
    private static readonly TimeSpan Fresh = TimeSpan.FromSeconds(3);
    private IReadOnlyList<ScoutAdapterInfo>? _last;
    private DateTime _lastUtc;

    public IReadOnlyList<ScoutAdapterInfo> Present()
    {
        if (_last is not null && DateTime.UtcNow - _lastUtc < Fresh) return _last;
        try
        {
            _last = ScoutAdapterPicker.Choices(WindowsScoutActuators.ListAdapters(pnpIds: false), PnpAdapters());
            _lastUtc = DateTime.UtcNow;
            return _last;
        }
        catch (Exception ex)
        {
            AppLog.Error("scout adapters", ex);
            return Array.Empty<ScoutAdapterInfo>();
        }
    }

    /// <summary>
    /// Every adapter Plug and Play lists, disabled ones included (MSFT_NetAdapter; State 3 is disabled). One read-only query with a
    /// short timeout. When it fails the picker still has the interface table, so the failure is logged and the list is empty.
    /// </summary>
    private static IReadOnlyList<ScoutPnpAdapter> PnpAdapters()
    {
        var rows = new List<ScoutPnpAdapter>();
        try
        {
            using var searcher = new ManagementObjectSearcher(new ManagementScope(@"root\StandardCimv2"),
                new ObjectQuery("SELECT * FROM MSFT_NetAdapter"),
                new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(3), ReturnImmediately = false });
            using var found = searcher.Get();
            foreach (ManagementBaseObject o in found)
                using (o)
                {
                    if (!Guid.TryParse(o["InterfaceGuid"] as string, out var guid)) continue;
                    // A device that is not there any more (an adapter that was removed) is still listed, hidden.
                    // It cannot be cut, so it is not offered.
                    if (IsHidden(o)) continue;
                    rows.Add(new ScoutPnpAdapter(guid, o["Name"] as string ?? "", o["InterfaceDescription"] as string ?? "",
                        Convert.ToUInt32(o["InterfaceType"] ?? 0u), o["HardwareInterface"] as bool? ?? false, o["IMFilter"] as bool? ?? false,
                        Convert.ToUInt32(o["State"] ?? 0u) == 3));
                }
        }
        catch (Exception ex) { AppLog.Error("scout adapters (plug and play list)", ex); }
        return rows;
    }

    private static bool IsHidden(ManagementBaseObject o)
    {
        try { return o["Hidden"] as bool? ?? false; }
        catch (ManagementException) { return false; }   // a Windows that does not report it: offer the adapter
    }
}

/// <summary>
/// The files in scout\commands beside the app, each with the verdict of the engine's own checks: the shape of the name
/// (<see cref="ScoutCommandPath.ShapeProblem"/>) and the machine check RunCommand makes before it runs one
/// (<see cref="ScoutCommandPath.MachineProblem"/>: a local fixed drive, no link, only administrators can change it).
/// </summary>
public sealed class CommandFolderSource : IScoutCommandFileSource
{
    public IReadOnlyList<ScoutCommandFile> List()
    {
        try
        {
            string folder = ScoutCommandPath.CommandsFolder(AppContext.BaseDirectory);
            if (!Directory.Exists(folder)) return Array.Empty<ScoutCommandFile>();
            var files = new List<ScoutCommandFile>();
            foreach (var path in Directory.EnumerateFiles(folder).OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
            {
                string name = Path.GetFileName(path);
                if (!ScoutCommandPath.Extensions.Contains(Path.GetExtension(name).ToLowerInvariant())) continue;
                string? problem = ScoutCommandPath.ShapeProblem(name) ?? ScoutCommandPath.MachineProblem(ScoutCommandPath.Resolve(name, AppContext.BaseDirectory));
                files.Add(problem is null
                    ? new ScoutCommandFile(name, path, true, "Only administrators can change this file or its folder.")
                    : new ScoutCommandFile(name, path, false, "Not safe to run: " + problem));
            }
            return files;
        }
        catch (Exception ex)
        {
            AppLog.Error("scout command files", ex);
            return Array.Empty<ScoutCommandFile>();
        }
    }
}
