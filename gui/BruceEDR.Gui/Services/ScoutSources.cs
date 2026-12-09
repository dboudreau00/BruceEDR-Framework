using System.IO;
using System.Net.NetworkInformation;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Services;

// The real answers to the two picker questions the Scout tab asks (see ViewModels/ScoutEditor/ScoutSources.cs). They only read:
// they change no adapter and write no file. Which programs run now is asked of Scout's own service, not here.

/// <summary>The Ethernet, Wi-Fi and mobile broadband adapters present now, by interface GUID (what a NetworkCut step stores).</summary>
public sealed class SystemAdapterSource : IScoutAdapterSource
{
    public IReadOnlyList<ScoutAdapterInfo> Present()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211
                                                   or NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2)
                .Select(n => new ScoutAdapterInfo(n.Id, n.Name, n.Description))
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

/// <summary>The files in scout\commands beside the app, each with the verdict of the write-access check RunCommand makes before it runs one.</summary>
public sealed class CommandFolderSource : IScoutCommandFileSource
{
    private static readonly string[] Extensions = { ".exe", ".cmd", ".bat", ".ps1" };

    public IReadOnlyList<ScoutCommandFile> List()
    {
        try
        {
            string folder = Path.Combine(AppContext.BaseDirectory, "scout", "commands");
            if (!Directory.Exists(folder)) return Array.Empty<ScoutCommandFile>();
            var files = new List<ScoutCommandFile>();
            foreach (var path in Directory.EnumerateFiles(folder).OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
            {
                if (!Extensions.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase)) continue;
                string? risk = Driver.KernelPolicy.WriteRisk(path);
                files.Add(risk is null
                    ? new ScoutCommandFile(Path.GetFileName(path), path, true, "Only administrators can change this file or its folder.")
                    : new ScoutCommandFile(Path.GetFileName(path), path, false, "Not safe to run: " + risk));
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
