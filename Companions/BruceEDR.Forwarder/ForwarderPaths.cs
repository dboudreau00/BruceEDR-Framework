namespace BruceEDR.Telemetry;

/// <summary>
/// Where the Forwarder finds the agent's files. It runs from <c>companions\</c> beside <c>BruceEDR.exe</c> (or beside it in a zip), but a relative
/// path in <c>bruce.config.json</c> means "beside the agent", so it is resolved against the agent's folder, not this program's.
/// </summary>
internal static class ForwarderPaths
{
    /// <summary>The folder of <c>BruceEDR.exe</c>: this program's folder, or the one above it when that is where the agent is.</summary>
    public static string InstallDirectory(string? baseDirectory = null)
    {
        string here = baseDirectory ?? AppContext.BaseDirectory;
        try
        {
            if (File.Exists(Path.Combine(here, "BruceEDR.exe"))) return here;
            string parent = Path.GetFullPath(Path.Combine(here, ".."));
            if (File.Exists(Path.Combine(parent, "BruceEDR.exe")) || File.Exists(Path.Combine(parent, "bruce.config.json"))) return parent;
        }
        catch { /* fall back to this folder */ }
        return here;
    }

    /// <summary>A config path as the agent resolves it: relative to <paramref name="installDirectory"/>.</summary>
    public static string Resolve(string path, string? installDirectory = null)
    {
        string dir = installDirectory ?? InstallDirectory();
        if (string.IsNullOrWhiteSpace(path)) return dir;
        return Path.IsPathRooted(path) ? path : Path.Combine(dir, path);
    }
}
