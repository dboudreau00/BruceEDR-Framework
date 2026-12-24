using System.IO;
using BruceEDR.Core;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ProgramAllow.cs). Kept in a file only administrators can write (ReviewStore.cs),
// never in bruce.config.json: setting a verdict aside changes what this window lists, not what the engine scores.

/// <summary>One verdict the person set aside, and what it had done by then.</summary>
public sealed class ReviewedIncident
{
    /// <summary>The engine's incident id, or "generation N" for a verdict that carried none.</summary>
    public string Key { get; set; } = "";
    public string ImagePath { get; set; } = "";
    /// <summary>The ATT&amp;CK techniques and the rules it had scored by when it was set aside.</summary>
    public List<string> Techniques { get; set; } = new();
    public List<string> RuleIds { get; set; } = new();
    public DateTime SetAsideUtc { get; set; }
    /// <summary><see cref="ReviewedIncidents.FalsePositive"/> or <see cref="ReviewedIncidents.Excepted"/>.</summary>
    public string Reason { get; set; } = "";
}

/// <summary>What a set-aside verdict is doing now.</summary>
public enum ReviewState
{
    /// <summary>Not set aside: list it as usual.</summary>
    Listed,
    /// <summary>Set aside, and it has done nothing new since: keep it off the list and out of the header.</summary>
    Hidden,
    /// <summary>It was set aside and has since scored a technique or a rule it had not: it is listed again, and forgotten here.</summary>
    CameBack,
}

/// <summary>
/// The verdicts taken off the Dashboard by hand: marked reviewed as a false positive, or answered with an exception that took the
/// process under the warn score. A verdict stays off the list, and stops keeping the header red, while it scores nothing new; once
/// the same process scores a technique or a rule it had not scored before, it comes back, because that is new evidence nobody
/// reviewed. Entries are kept for <see cref="KeepFor"/>, at most <see cref="Keep"/> of them.
/// </summary>
public sealed class ReviewedIncidents
{
    public const string FalsePositive = "false positive";
    public const string Excepted = "exception";
    public const int Keep = 300;
    public static readonly TimeSpan KeepFor = TimeSpan.FromDays(30);

    private readonly Dictionary<string, ReviewedIncident> _byKey = new(StringComparer.OrdinalIgnoreCase);

    public ReviewedIncidents(IEnumerable<ReviewedIncident>? saved = null, DateTime? nowUtc = null)
    {
        var now = nowUtc ?? DateTime.UtcNow;
        foreach (var r in saved ?? Array.Empty<ReviewedIncident>())
        {
            if (r is null || string.IsNullOrWhiteSpace(r.Key) || now - r.SetAsideUtc > KeepFor) continue;
            r.Techniques ??= new();
            r.RuleIds ??= new();
            r.ImagePath ??= "";
            r.Reason ??= "";
            _byKey[r.Key] = r;
        }
        Trim();
    }

    public int Count => _byKey.Count;

    /// <summary>The key a verdict is remembered by: its incident id, or its profile generation when it carried no id.</summary>
    public static string KeyOf(string? incidentId, long generation)
        => !string.IsNullOrWhiteSpace(incidentId) ? incidentId.Trim() : "generation " + generation.ToString(System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Sets a verdict aside with what it has scored so far (rules with points only).</summary>
    public void Mark(string? incidentId, long generation, string? imagePath, IEnumerable<string> techniques, IEnumerable<string> ruleIds,
                     string reason, DateTime nowUtc)
    {
        string key = KeyOf(incidentId, generation);
        _byKey[key] = new ReviewedIncident
        {
            Key = key,
            ImagePath = (imagePath ?? "").Trim(),
            Techniques = techniques.Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            RuleIds = ruleIds.Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            SetAsideUtc = nowUtc,
            Reason = reason,
        };
        Trim();
    }

    /// <summary>
    /// An exception for this program was removed, so its rule counts again: verdicts that exception took off the list are listed
    /// again. Without a path (an exception by hash only) nothing says whose they are, so every one set aside by an exception is.
    /// Returns how many.
    /// </summary>
    public int ForgetExcepted(string? imagePath)
    {
        string path = Environment.ExpandEnvironmentVariables((imagePath ?? "").Trim());
        try { if (Path.IsPathFullyQualified(path)) path = Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException) { }
        var gone = _byKey.Values.Where(r => r.Reason == Excepted
            && (path.Length == 0 || string.Equals(r.ImagePath, path, StringComparison.OrdinalIgnoreCase))).Select(r => r.Key).ToList();
        foreach (var key in gone) _byKey.Remove(key);
        return gone.Count;
    }

    /// <summary>Why the verdict was set aside, or null when it was not.</summary>
    public string? ReasonFor(string? incidentId, long generation)
        => _byKey.TryGetValue(KeyOf(incidentId, generation), out var r) ? r.Reason : null;

    /// <summary>
    /// What to do with a verdict the engine lists now. <see cref="ReviewState.CameBack"/> is said once: the entry is forgotten, so the
    /// caller can undo whatever setting it aside did (the false-positive tag on the incident).
    /// </summary>
    public ReviewState Check(ProfileSnapshot s)
    {
        string key = KeyOf(s.IncidentId, s.Generation);
        if (!_byKey.TryGetValue(key, out var r)) return ReviewState.Listed;
        // The same id on another program is not the verdict that was reviewed. An entry that names no program covers only a verdict
        // that names none either: ids are easy to foretell (the date, a counter from 1, the pid), so an id alone must hide nothing.
        if (!string.Equals(r.ImagePath, (s.ImagePath ?? "").Trim(), StringComparison.OrdinalIgnoreCase)) return ReviewState.Listed;
        bool newTechnique = s.Techniques.Any(t => !r.Techniques.Contains(t, StringComparer.OrdinalIgnoreCase));
        bool newRule = s.ReasonLog.Any(e => e.Points > 0 && e.RuleId.Length > 0 && !r.RuleIds.Contains(e.RuleId, StringComparer.OrdinalIgnoreCase));
        if (!newTechnique && !newRule) return ReviewState.Hidden;
        _byKey.Remove(key);
        return ReviewState.CameBack;
    }

    /// <summary>
    /// True when BruceEDR may hold something of this process: it froze it, or in enforce mode its playbook may have blocked its
    /// network, and nobody has released it since. Such a verdict is never set aside, so Release stays one click away.
    /// </summary>
    public static bool MayHold(ProfileSnapshot s, bool monitorOnly)
        => s.SuspendedByAnalyst || (!s.ReleasedByAnalyst && s.Contained && (!s.ContainmentSkipped || !monitorOnly));

    /// <summary>The entries to keep for the next start, newest first.</summary>
    public IReadOnlyList<ReviewedIncident> Saved => _byKey.Values.OrderByDescending(r => r.SetAsideUtc).ToList();

    private void Trim()
    {
        if (_byKey.Count <= Keep) return;
        foreach (var old in _byKey.Values.OrderByDescending(r => r.SetAsideUtc).Skip(Keep).ToList())
            _byKey.Remove(old.Key);
    }
}
