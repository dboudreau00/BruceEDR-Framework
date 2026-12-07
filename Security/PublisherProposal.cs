namespace BruceEDR.Security;

/// <summary>
/// The trusted publishers the first-start baseline scan puts in the set-up screen's publishers box, kept until the user
/// saves them. 3.4.6 held them only in the box: a replay, Stop monitoring or reopening set-up re-read the config and
/// dropped them, and the scan never proposed them again, so a learner who tried the replay first went live trusting
/// only Microsoft.
///
/// Nothing is trusted without being seen: the names stay in the box (and are written to the config only when the user
/// starts or saves from that screen), a name the user takes out is not proposed again, and once they are saved the
/// proposal is done.
/// </summary>
public sealed class PublisherProposal
{
    private readonly List<string> _pending = new();

    /// <summary>Names proposed and not yet saved or taken out by the user.</summary>
    public IReadOnlyList<string> Pending => _pending;

    public bool IsEmpty => _pending.Count == 0;

    /// <summary>Proposes the publishers the scan verified that the box does not list yet.</summary>
    public void Propose(IEnumerable<string> verified, string box)
    {
        var listed = new HashSet<string>(Lines(box), StringComparer.OrdinalIgnoreCase);
        foreach (var name in verified)
        {
            string n = name.Trim();
            if (n.Length == 0 || listed.Contains(n) || _pending.Contains(n, StringComparer.OrdinalIgnoreCase)) continue;
            _pending.Add(n);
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

    /// <summary>The config was saved with these publishers. True when nothing proposed is left unsaved.</summary>
    public bool Saved(IEnumerable<string> savedPublishers)
    {
        var saved = new HashSet<string>(savedPublishers.Select(p => p.Trim()), StringComparer.OrdinalIgnoreCase);
        _pending.RemoveAll(saved.Contains);
        return _pending.Count == 0;
    }

    private static IEnumerable<string> Lines(string? box)
        => (box ?? "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0);
}
