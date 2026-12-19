using BruceEDR.Core;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ServiceWatch.cs): the test project compiles it, so what the Dashboard lists is
// decided where a test can run it, and MainViewModel.MergeThreats only asks.

/// <summary>
/// Which verdicts the Dashboard lists (issue 131). The engine lists a process while its counted score reaches the warn score, but a
/// trusted publisher's discount comes off that score each time a verdict is decided, so a signed program could sit on the list at
/// "Ended, score 25" with no verdict behind it (the 3.11.0 lab: about 25 such rows from one false positive). A row now stays while
/// the score the verdict used still reaches warn, or while something holds the process; otherwise it leaves, as an allowed program does.
/// </summary>
public static class DashboardRows
{
    /// <summary>
    /// True when the row stays on the list. A row whose process BruceEDR or the analyst holds, or whose end is on record, stays at any
    /// score: Release has to stay one click away, and a contain verdict is never taken off the page by a number.
    /// </summary>
    public static bool Keeps(ProfileSnapshot s, int warnAt)
        => IsServiceRow(s) || s.VerdictScore >= warnAt || Holds(s);

    /// <summary>
    /// True when the process is held or its fate is recorded: frozen or would-contain (a contain verdict stands), suspended by the
    /// analyst, terminated, or convicted by a watchlist entry (which is contained at score 0). It covers everything
    /// <see cref="ReviewedIncidents.MayHold"/> says BruceEDR may hold.
    /// </summary>
    public static bool Holds(ProfileSnapshot s)
        => s.Contained || s.SuspendedByAnalyst || s.Terminated || s.ContainmentRequired;

    /// <summary>
    /// A row built from the service's incident log. That log gets a line when the service decides a verdict (at warn or contain) and
    /// none when a score later falls, so such a row holds the number of its verdict and not today's: this list cannot say it fell
    /// under warn. (Its counted score and discount are also only what the line printed, which is not always what the engine used.)
    /// The log's rows are numbered from <see cref="ServiceIncidentBook.GenerationBase"/>, apart from an engine of this app's.
    /// </summary>
    public static bool IsServiceRow(ProfileSnapshot s) => s.Generation >= ServiceIncidentBook.GenerationBase;

    /// <summary>The rows that stay, in the order they came. The same list comes back when every row stays.</summary>
    public static IReadOnlyList<ProfileSnapshot> Listed(IReadOnlyList<ProfileSnapshot> snaps, int warnAt)
    {
        List<ProfileSnapshot>? kept = null;
        for (int i = 0; i < snaps.Count; i++)
        {
            if (Keeps(snaps[i], warnAt)) { kept?.Add(snaps[i]); continue; }
            kept ??= snaps.Take(i).ToList();
        }
        return kept ?? snaps;
    }
}
