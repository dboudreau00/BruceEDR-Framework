using System.IO;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Scout;

namespace BruceEDR.Gui.Services;

// The real answers to the two picker questions the Scout tab asks (see ViewModels/ScoutEditor/ScoutSources.cs). They only read:
// they change no adapter and write no file. Which programs run now is asked of Scout's own service, not here. Both use the
// engine's own code, so the picker and the engine cannot disagree about which adapters a cut takes or whether a command file
// would be refused.

/// <summary>
/// The adapters a NetworkCut step with no adapter list would disable now (the engine's own choice: hardware Ethernet, Wi-Fi and
/// mobile broadband adapters that are switched on, no filter or virtual adapter), by interface GUID, which is what a step stores.
/// </summary>
public sealed class SystemAdapterSource : IScoutAdapterSource
{
    public IReadOnlyList<ScoutAdapterInfo> Present()
    {
        try
        {
            return ScoutChoices.AdaptersToCut(WindowsScoutActuators.ListAdapters(pnpIds: false), null, out _)
                .Select(a => new ScoutAdapterInfo(a.InterfaceGuid.ToString("B").ToUpperInvariant(), a.Alias, a.Description))
                .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch (Exception ex)
        {
            AppLog.Error("scout adapters", ex);
            return Array.Empty<ScoutAdapterInfo>();
        }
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
