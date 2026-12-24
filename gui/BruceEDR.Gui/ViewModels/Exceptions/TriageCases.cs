using BruceEDR.Assistant;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ProgramAllow.cs).

/// <summary>Which recorded detection of the triage library explains a Dashboard row.</summary>
public static class CaseLookup
{
    /// <summary>
    /// The case of this very process: the one with the key the library gives it (the run, the pid and the process's generation), else one
    /// with the same incident id about the same program. Never by pid alone: Windows gives a pid to the next process soon after, and the
    /// library keeps earlier runs and replays, so a pid opened another program's incident as if it were the explanation.
    /// </summary>
    public static T? Find<T>(IReadOnlyCollection<T> library, Func<T, IncidentCase> caseOf, IncidentCase wanted) where T : class
        => library.FirstOrDefault(i => string.Equals(caseOf(i).Key, wanted.Key, StringComparison.OrdinalIgnoreCase))
           ?? (wanted.IncidentId.Length == 0 ? null : library.FirstOrDefault(i =>
                  string.Equals(caseOf(i).IncidentId, wanted.IncidentId, StringComparison.OrdinalIgnoreCase)
                  && string.Equals(caseOf(i).ImagePath, wanted.ImagePath, StringComparison.OrdinalIgnoreCase)));
}

/// <summary>
/// The cases a person deleted from the triage library while the run they belong to went on. The window hands the library every flagged
/// process at each refresh, so a deleted case was back within two seconds. It now stays away while the process does nothing new; a
/// technique it had not shown before is new evidence, as for a verdict marked reviewed (<see cref="ReviewedIncidents"/>).
/// </summary>
public sealed class RemovedCases
{
    private readonly Dictionary<string, HashSet<string>> _techniquesByKey = new(StringComparer.OrdinalIgnoreCase);

    public void Add(IncidentCase removed) => _techniquesByKey[removed.Key] = new(removed.Techniques, StringComparer.OrdinalIgnoreCase);

    /// <summary>The person asked for this case again (Explain in incident triage).</summary>
    public void Forget(string key) => _techniquesByKey.Remove(key);

    /// <summary>True while the case was deleted and has nothing new. One that has is forgotten here, so it is kept from then on.</summary>
    public bool StaysRemoved(IncidentCase c)
    {
        if (!_techniquesByKey.TryGetValue(c.Key, out var had)) return false;
        if (c.Techniques.All(had.Contains)) return true;
        _techniquesByKey.Remove(c.Key);
        return false;
    }
}
