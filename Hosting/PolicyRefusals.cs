using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Response;

namespace BruceEDR.Hosting;

/// <summary>
/// The parts of a config that load without a finding and are thrown away only when an engine is built: a watchlist entry or an
/// exception it cannot use, and a playbook it cannot read, for which the built-in one acts instead. --selftest and --doctor ask here,
/// with the engine's own readers, so neither calls such a config fine. Reads only.
/// </summary>
internal static class PolicyRefusals
{
    /// <summary>True for a relative path that leads out of <paramref name="folder"/>: the agent refuses such a folder.</summary>
    internal static bool LeavesFolder(string folder, string path)
    {
        if (string.IsNullOrWhiteSpace(path) || Path.IsPathRooted(path)) return false;
        string root = Path.GetFullPath(folder).TrimEnd('\\', '/');
        string full = Path.GetFullPath(Path.Combine(root, path)).TrimEnd('\\', '/');
        return !string.Equals(root, full, StringComparison.OrdinalIgnoreCase) &&
               !full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>One line each; <c>BuiltInPlaybook</c> is true when the playbook the operator named would not be the one that acts.</summary>
    internal static IReadOnlyList<(string Text, bool BuiltInPlaybook)> Of(BruceConfig cfg, string installDirectory, Func<string, bool> isAdminOnlyPath)
    {
        var found = new List<(string, bool)>();
        if (cfg.Watchlist.Enabled)
            Watchlist.Compile(cfg.Watchlist.Entries, m => found.Add(("watchlist: " + m, false)), cfg.Watchlist.AlertOnEveryHit);
        DetectionExceptionList.Compile(cfg.Detection.Exceptions, isAdminOnlyPath, m => found.Add(("exceptions: " + m, false)));

        string playbook = cfg.Response.PlaybookPath;
        if (string.IsNullOrWhiteSpace(playbook)) return found;
        try
        {
            string path = Path.IsPathRooted(playbook) ? playbook : Path.Combine(installDirectory, playbook);
            if (!File.Exists(path))
            {
                found.Add(($"playbook '{path}' is not there", true));
                return found;
            }
            Playbook.FromJson(File.ReadAllText(path), out var errors);
            bool replaced = errors.Any(e => e.Contains("default playbook", StringComparison.Ordinal));
            foreach (var e in errors) found.Add(("playbook: " + e, replaced));
        }
        catch (Exception ex)
        {
            found.Add(($"playbook '{playbook}' cannot be read ({ex.Message})", true));
        }
        return found;
    }
}
