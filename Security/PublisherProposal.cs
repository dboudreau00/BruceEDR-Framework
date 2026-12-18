namespace BruceEDR.Security;

/// <summary>
/// The trusted publishers the first-start baseline scan proposes on the set-up screen, kept until the user saves them. 3.4.6 held
/// them only in the box: a replay, Stop monitoring or reopening set-up re-read the config and dropped them, and the scan never
/// proposed them again, so a learner who tried the replay first went live trusting only Microsoft.
///
/// Nothing is trusted without being seen. The set-up page names them (<see cref="Describe"/>), and they are written to the config
/// only once the person has seen them: opened the review page, or ticked "Trust these N publishers found on this PC"
/// (<see cref="Accept"/>). Until then a save leaves them out (<see cref="ToSave"/>) and they stay proposed. A name the user takes
/// out is not proposed again, and once they are saved the proposal is done. (3.10 saved them with Start without showing them: the
/// names were only on the second page.)
/// </summary>
public sealed class PublisherProposal
{
    private readonly List<string> _pending = new();

    /// <summary>Names proposed and not yet saved or taken out by the user.</summary>
    public IReadOnlyList<string> Pending => _pending;

    public bool IsEmpty => _pending.Count == 0;

    /// <summary>The person has seen the pending names (opened the review page) or ticked the box that trusts them.</summary>
    public bool Accepted { get; private set; }

    /// <summary>Records that the pending names were seen and accepted, or (false) that the tick was taken back.</summary>
    public void Accept(bool accepted = true) => Accepted = accepted;

    /// <summary>Proposes the publishers the scan verified that the box does not list yet. New names have to be seen again.</summary>
    public void Propose(IEnumerable<string> verified, string box)
    {
        var listed = new HashSet<string>(Lines(box), StringComparer.OrdinalIgnoreCase);
        foreach (var name in verified)
        {
            string n = name.Trim();
            if (n.Length == 0 || listed.Contains(n) || _pending.Contains(n, StringComparer.OrdinalIgnoreCase)) continue;
            _pending.Add(n);
            Accepted = false;
        }
    }

    /// <summary>The box with every pending name it lacks added at the end, in the order they were proposed.</summary>
    public string ApplyTo(string box)
    {
        var lines = Lines(box).ToList();
        var listed = new HashSet<string>(lines, StringComparer.OrdinalIgnoreCase);
        foreach (var n in _pending)
            if (listed.Add(n)) lines.Add(n);
        return string.Join(Environment.NewLine, lines);
    }

    /// <summary>The user changed the box: a pending name they took out is no longer proposed.</summary>
    public void UserEdited(string box)
    {
        var listed = new HashSet<string>(Lines(box), StringComparer.OrdinalIgnoreCase);
        _pending.RemoveAll(n => !listed.Contains(n));
    }

    /// <summary>The publishers to write: the box as shown, less the pending names until they were seen (<see cref="Accepted"/>).</summary>
    public string[] ToSave(string box)
    {
        var lines = Lines(box).ToList();
        if (Accepted || _pending.Count == 0) return lines.ToArray();
        var pending = new HashSet<string>(_pending, StringComparer.OrdinalIgnoreCase);
        return lines.Where(l => !pending.Contains(l)).ToArray();
    }

    /// <summary>The config was saved with these publishers. True when nothing proposed is left unsaved.</summary>
    public bool Saved(IEnumerable<string> savedPublishers)
    {
        var saved = new HashSet<string>(savedPublishers.Select(p => p.Trim()), StringComparer.OrdinalIgnoreCase);
        _pending.RemoveAll(saved.Contains);
        return _pending.Count == 0;
    }

    /// <summary>
    /// The set-up page's line about trust: the publishers trusted now, and, until they were seen, the ones the scan found, by name
    /// (a long list shortened with "and N more").
    /// </summary>
    public string Describe(string box)
    {
        var listed = Lines(box).ToList();
        var pending = listed.Where(l => _pending.Contains(l, StringComparer.OrdinalIgnoreCase)).ToList();
        if (pending.Count > 0 && Accepted) return "Trusted when you start: " + Names(listed) + ".";
        var trusted = listed.Where(l => !pending.Contains(l, StringComparer.OrdinalIgnoreCase)).ToList();
        string now = trusted.Count == 0 ? "No publisher is trusted yet: every program is scored in full." : "Trusted: " + Names(trusted) + ".";
        if (pending.Count == 0) return now;
        return now + $" Found on this PC and not trusted yet: {Names(pending)}. Tick the box, or review them, to trust them.";
    }

    private static string Names(IReadOnlyList<string> names, int shown = 3)
    {
        if (names.Count > shown) return string.Join(", ", names.Take(shown)) + $" and {names.Count - shown} more";
        return names.Count switch
        {
            0 => "",
            1 => names[0],
            _ => string.Join(", ", names.Take(names.Count - 1)) + " and " + names[^1],
        };
    }

    private static IEnumerable<string> Lines(string? box)
        => (box ?? "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0);
}
