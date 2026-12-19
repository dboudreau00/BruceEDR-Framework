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
    /// True when Incident triage makes (and goes on refreshing) a case for the process: the engine has raised a verdict about it, or
    /// something holds it. The engine gives a process its IncidentId in the very step in which it raises its first warning or contain
    /// verdict, so the id is its own record that an incident happened, and the case follows it: a warning that reached the log, the
    /// balloon and Live events always has its case, even when a later discount or decay leaves the score under warn, and a program a
    /// trusted publisher signed that the engine lists only because its COUNTED score reaches warn (counted 50 to 55, discounted by 30,
    /// so no verdict) has none. Following the list instead (<see cref="Keeps"/>) would lose a warning whose discount lands before the
    /// next refresh. A held process has an id in every real run: holding is the guard for a snapshot that lacks one.
    /// </summary>
    public static bool IsIncident(ProfileSnapshot s) => s.IncidentId.Length > 0 || Holds(s);

    /// <summary>
    /// A row built from the service's incident log. That log gets a line when the service decides a verdict (at warn or contain) and
    /// none when a score later falls, so such a row holds the number of its verdict and not today's: this list cannot say it fell
    /// under warn. (A line written before 3.11.1 also has only the usual discount its reason lists, not the one the engine took.)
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
