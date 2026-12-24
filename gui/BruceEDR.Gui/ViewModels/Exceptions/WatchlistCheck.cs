using BruceEDR.Configuration;
using BruceEDR.Detection;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// What only the whole watchlist shows. Each row alone can be fine and the engine still arms one entry less: of two for the same name
/// (or path, hash, command line) it keeps the first and drops the second, so "quarantine" under "warn" did nothing while the page
/// said it was armed.
/// </summary>
public static class WatchlistCheck
{
    /// <summary>
    /// One text per entry: why the engine would drop it because of an earlier enabled one, or "". The engine's own compiler decides,
    /// so there is no second copy of what counts as the same. An entry that is off, or wrong by itself, is not judged here.
    /// </summary>
    public static IReadOnlyList<string> Duplicates(IReadOnlyList<WatchlistEntryConfig> entries)
    {
        var problems = new string[entries.Count];
        var armed = new List<WatchlistEntryConfig>();
        for (int i = 0; i < entries.Count; i++)
        {
            problems[i] = "";
            var entry = entries[i];
            if (!entry.Enabled || Watchlist.Compile(new[] { entry }).Count == 0) continue;
            var earlier = armed.FirstOrDefault(a => Watchlist.Compile(new[] { a, entry }).Count == 1);
            if (earlier is null) armed.Add(entry);
            else problems[i] = $"Another row for {earlier.Value.Trim()} comes first ({earlier.Action}), " +
                                "so the engine would ignore this one. Keep only one of them.";
        }
        return problems;
    }
}
