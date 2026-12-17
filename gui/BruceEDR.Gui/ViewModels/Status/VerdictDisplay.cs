using System.Globalization;
using BruceEDR.Activity;
using BruceEDR.Core;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// What a Dashboard row says about a flagged process: its score, its state word and its colour. Plain C# (see the note at the
/// top of ServiceWatch.cs), so the numbers and words on the row are tested by running this and not only by reading the XAML.
/// </summary>
public static class VerdictDisplay
{
    /// <summary>
    /// The score the verdict used. The engine keeps the raw score and takes the trusted-signer discount off each time it decides
    /// (never below zero), so for a trusted program the raw score is higher than the number that was compared with the warn and
    /// contain scores. The Dashboard showed the raw one: a signed program sat at 85 with a contain score of 80 and no verdict.
    /// </summary>
    public static int Score(ProfileSnapshot s, int trustDiscount) => Score(s.Score, s.Trusted, trustDiscount);

    /// <summary>The same for a screen that holds the counted score and the trust flag without the engine's snapshot (the process map).</summary>
    public static int Score(int counted, bool trusted, int trustDiscount)
        => trusted ? Math.Max(0, counted - Math.Max(0, trustDiscount)) : counted;

    /// <summary>The line under the score for a trusted program: the raw score, the discount, and what is left. "" when nothing was taken off.</summary>
    public static string ScoreNote(ProfileSnapshot s, int trustDiscount) => ScoreNote(s.Score, s.Trusted, trustDiscount);

    public static string ScoreNote(int counted, bool trusted, int trustDiscount)
    {
        int shown = Score(counted, trusted, trustDiscount);
        if (shown == counted) return "";
        string raw = counted.ToString(CultureInfo.InvariantCulture);
        string off = (counted - shown).ToString(CultureInfo.InvariantCulture);
        return $"{raw} points of activity, minus {off} because a trusted publisher signed it. The verdict uses {shown.ToString(CultureInfo.InvariantCulture)}.";
    }

    // -------------------------------------------------------------- the process map
    /// <summary>
    /// Puts the score the verdict used on every process node of a built map. The map builder writes the counted score as the
    /// node's badge; for a program a trusted publisher signed that is not the number the verdict was decided on.
    /// </summary>
    public static void DiscountBadges(MapNode? root, int trustDiscount)
    {
        if (root is null) return;
        var open = new Stack<MapNode>();
        open.Push(root);
        while (open.Count > 0)
        {
            var node = open.Pop();
            // A folded node shows how many it hides in the same place; the canvas picks that over the badge by itself.
            if (node.Tag is ProcessInfo { Trusted: true, Score: > 0 } p)
                node.Badge = Score(p.Score, true, trustDiscount).ToString(CultureInfo.InvariantCulture);
            foreach (var child in node.Children) open.Push(child);
        }
    }

    // -------------------------------------------------------------- Live events
    /// <summary>The reason the engine logs when it finds a trusted publisher's signature. Its points are the discount it then applies.</summary>
    public const string TrustReason = "Signed by a trusted publisher";

    /// <summary>
    /// What the engine takes off this event's score when it decides: the points of the trusted-publisher reason the event
    /// carries ("[-30] Signed by a trusted publisher"). 0 for an event about a program that is not trusted. An event is a
    /// record of one moment, so its discount is read from the event itself and not from today's config.
    /// </summary>
    public static int EventDiscount(IReadOnlyList<string>? reasons)
    {
        if (reasons is null) return 0;
        foreach (var reason in reasons)
        {
            if (reason is null || !reason.StartsWith("[-", StringComparison.Ordinal)) continue;
            int close = reason.IndexOf(']');
            if (close < 3 || !reason.AsSpan(close + 1).TrimStart().StartsWith(TrustReason, StringComparison.Ordinal)) continue;
            if (int.TryParse(reason.AsSpan(2, close - 2), NumberStyles.None, CultureInfo.InvariantCulture, out int off)) return off;
        }
        return 0;
    }

    /// <summary>The score a Live events row shows: the event's counted score minus the discount the event itself records.</summary>
    public static int EventScore(int counted, IReadOnlyList<string>? reasons)
        => Math.Max(0, counted - EventDiscount(reasons));

    /// <summary>The same sentence as <see cref="ScoreNote(int, bool, int)"/>, for the hover text of a Live events row. "" when nothing was taken off.</summary>
    public static string EventScoreNote(int counted, IReadOnlyList<string>? reasons)
    {
        int off = EventDiscount(reasons);
        return off > 0 ? ScoreNote(counted, true, off) : "";
    }

    /// <summary>
    /// The state word for the line the engine writes in monitor mode after a contain verdict ("monitor mode, nothing done;
    /// enforce would run 'x' -> Log"): "Would contain" when enforce mode would suspend the process, "Would not contain" when it
    /// would refuse, only log or block the network, or do nothing. "" for every other line. The Live events row leads with it,
    /// so the word is the same one the Dashboard, the process map and triage use for that verdict.
    /// </summary>
    public static string MonitorActionWord(string? message)
    {
        if (string.IsNullOrEmpty(message)) return "";
        if (message.Contains(MonitorNoAction, StringComparison.Ordinal)) return ContainmentWord.WouldNotContain;
        if (message.Contains(MonitorWouldRefuse, StringComparison.Ordinal)) return ContainmentWord.WouldNotContain;
        int at = message.IndexOf(MonitorWouldRun, StringComparison.Ordinal);
        if (at < 0) return "";
        int arrow = message.IndexOf("' -> ", at, StringComparison.Ordinal);
        if (arrow < 0) return "";
        var actions = message[(arrow + 5)..].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        // Enforce mode contains only by suspending; Kill and auto-kill act on a process it has already frozen.
        return actions.Contains(nameof(BruceEDR.Response.PlaybookAction.Suspend), StringComparer.Ordinal) ? "Would contain" : ContainmentWord.WouldNotContain;
    }

    /// <summary>The three shapes of the engine's monitor-mode line (Core/BruceHost.cs). A test reads that file for each.</summary>
    public const string MonitorNoAction = ": monitor mode, no action (playbook '";
    public const string MonitorWouldRefuse = ": monitor mode, nothing done; enforce would refuse '";
    public const string MonitorWouldRun = ": monitor mode, nothing done; enforce would run '";

    /// <summary>
    /// The state word of the row. A contain verdict takes the one word every screen uses (<see cref="ContainmentWord"/>), which
    /// in monitor mode is "Would not contain" for a verdict enforce mode would refuse or only log.
    /// </summary>
    public static string State(ProfileSnapshot s, bool monitorOnly)
        => s.Terminated ? "Terminated"
         : s.Exited ? "Ended"
         : s.SuspendedByAnalyst ? "Suspended"
         : s.ReleasedByAnalyst ? "Released"
         : s.Contained ? ContainmentWord.Of(s, monitorOnly)
         : "Flagged";

    /// <summary>Why the row says "Would not contain", as a sentence. "" for every other state.</summary>
    public static string StateNote(ProfileSnapshot s, bool monitorOnly)
        => State(s, monitorOnly) == ContainmentWord.WouldNotContain
            ? "Enforce mode would not contain this process: " + s.WouldNotContain.TrimEnd('.') + ". The verdict is recorded either way."
            : "";

    /// <summary>
    /// neutral | watch | threat | ended: the colour of the row, from the score the verdict used. A row is on the list because the engine
    /// flagged it, so none of them is "safe": a program a trusted publisher signed is neutral (grey), and green is left to what is healthy.
    /// </summary>
    public static string Severity(ProfileSnapshot s, int containAt, int trustDiscount)
        => s.Terminated || s.Exited ? "ended"
         : s.Contained ? "threat"
         : s.Trusted ? "neutral"
         : Score(s, trustDiscount) >= containAt ? "threat"
         : "watch";

    /// <summary>
    /// How many verdicts the "WOULD CONTAIN" tile counts in monitor mode: the skipped ones enforce mode would really contain.
    /// One that enforce mode would refuse or only log is still a detection, and is not counted as a containment that would happen.
    /// </summary>
    public static int WouldContainCount(IEnumerable<ProfileSnapshot> snaps)
        => snaps.Count(s => s.Contained && !s.Terminated && s.ContainmentSkipped && s.WouldNotContain.Length == 0);
}
