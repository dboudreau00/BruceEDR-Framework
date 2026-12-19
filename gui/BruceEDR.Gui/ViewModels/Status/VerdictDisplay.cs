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
    /// The score the verdict used, as the engine decided it: what it counted minus what it took off for a trusted publisher's signature
    /// (<see cref="ProfileSnapshot.VerdictScore"/>). The engine takes the discount off each time it decides, and takes less than the usual
    /// amount, or none, when part of the score is one a signature does not excuse (the rules that switch off Windows recovery, and the
    /// rules marked undiscounted), so the number is read from the snapshot and never worked out here from the configured discount: that
    /// showed a warning at 50 as "score 20". The counted score is higher than this for a trusted program, and the Dashboard once showed
    /// the counted one: a signed program sat at 85 with a contain score of 80 and no verdict.
    /// </summary>
    public static int Score(ProfileSnapshot s) => s.VerdictScore;

    /// <summary>
    /// The same for a process the process map knows. The map records the discount each verdict took (<see cref="ProcessInfo.TrustDiscount"/>);
    /// a session saved before it was recorded has none, and then <paramref name="discountIfNotRecorded"/> (the config's) stands in for a
    /// trusted program, as it did before.
    /// </summary>
    public static int Score(ProcessInfo p, int discountIfNotRecorded) => Score(p.Score, TakenOff(p, discountIfNotRecorded));

    /// <summary>What a counted score comes to once <paramref name="takenOff"/> points are taken off it, never below zero.</summary>
    public static int Score(int counted, int takenOff) => Math.Max(0, counted - Math.Max(0, takenOff));

    /// <summary>What the verdict took off for a process on the map: its recorded discount, else the config's for a trusted program, else nothing.</summary>
    public static int TakenOff(ProcessInfo p, int discountIfNotRecorded)
        => !p.Trusted ? 0 : Math.Max(0, p.TrustDiscount ?? discountIfNotRecorded);

    /// <summary>
    /// The line under the score for a trusted program: what was counted, what the signature took off, and what is left. Three shapes
    /// besides "": the whole usual discount came off, part of it did (a signature does not excuse every rule), or none did.
    /// </summary>
    public static string ScoreNote(ProfileSnapshot s) => ScoreNote(s.Score, s.Trusted, s.TrustDiscount, EventDiscount(s.Reasons));

    /// <summary>The same for a process on the map. The usual discount is the one its own reasons list, else the config's.</summary>
    public static string ScoreNote(ProcessInfo p, int discountIfNotRecorded)
        => ScoreNote(p.Score, p.Trusted, TakenOff(p, discountIfNotRecorded),
            EventDiscount(p.Reasons) is var line and > 0 ? line : Math.Max(0, discountIfNotRecorded));

    /// <param name="counted">What the engine counted.</param>
    /// <param name="trusted">A trusted publisher signed the program.</param>
    /// <param name="takenOff">What the verdict took off.</param>
    /// <param name="usual">What a signature usually takes off (the "[-30]" reason it lists); 0 when that is not known.</param>
    public static string ScoreNote(int counted, bool trusted, int takenOff, int usual)
    {
        if (!trusted || counted <= 0) return "";
        int taken = Math.Min(Math.Max(0, takenOff), counted);
        string raw = counted.ToString(CultureInfo.InvariantCulture);
        if (taken == 0)
            return usual > 0
                ? $"{raw} points of activity. A trusted publisher signed it, but a signature does not excuse what these rules found, so nothing came off. The verdict uses {raw}."
                : "";
        string off = taken.ToString(CultureInfo.InvariantCulture);
        string shown = Score(counted, taken).ToString(CultureInfo.InvariantCulture);
        string less = taken < Math.Min(Math.Max(0, usual), counted)
            ? $" A signature does not excuse every rule, so less than the usual {usual.ToString(CultureInfo.InvariantCulture)} came off."
            : "";
        return $"{raw} points of activity, minus {off} because a trusted publisher signed it.{less} The verdict uses {shown}.";
    }

    // -------------------------------------------------------------- the process map
    /// <summary>
    /// Puts the score the verdict used on every process node of a built map. The map builder writes the counted score as the
    /// node's badge; for a program a trusted publisher signed that is not the number the verdict was decided on.
    /// </summary>
    public static void DiscountBadges(MapNode? root, int discountIfNotRecorded)
    {
        if (root is null) return;
        var open = new Stack<MapNode>();
        open.Push(root);
        while (open.Count > 0)
        {
            var node = open.Pop();
            // A folded node shows how many it hides in the same place; the canvas picks that over the badge by itself.
            if (node.Tag is ProcessInfo { Trusted: true, Score: > 0 } p)
                node.Badge = Score(p, discountIfNotRecorded).ToString(CultureInfo.InvariantCulture);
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

    /// <summary>
    /// What the verdict took off an event's score: the discount the event records (<see cref="BruceEDR.Telemetry.BruceEvent.TrustDiscount"/>),
    /// which is less than the reason says when part of the score is one a signature does not excuse; for a line written before the event
    /// carried it, the reason's own points.
    /// </summary>
    public static int EventDiscount(int? recorded, IReadOnlyList<string>? reasons)
        => recorded is { } taken ? Math.Max(0, taken) : EventDiscount(reasons);

    /// <summary>The score a Live events row shows: the event's counted score minus what the verdict took off, as the event records it.</summary>
    public static int EventScore(int counted, int? recorded, IReadOnlyList<string>? reasons)
        => Math.Max(0, counted - EventDiscount(recorded, reasons));

    /// <summary>The score of a line that records no discount of its own: the reason's points are what came off.</summary>
    public static int EventScore(int counted, IReadOnlyList<string>? reasons) => EventScore(counted, null, reasons);

    /// <summary>The same sentences as <see cref="ScoreNote(int, bool, int, int)"/>, for the hover text of a Live events row. "" for a program nobody trusts.</summary>
    public static string EventScoreNote(int counted, int? recorded, IReadOnlyList<string>? reasons)
    {
        int usual = EventDiscount(reasons);
        return ScoreNote(counted, trusted: recorded.HasValue || usual > 0, takenOff: EventDiscount(recorded, reasons), usual);
    }

    public static string EventScoreNote(int counted, IReadOnlyList<string>? reasons) => EventScoreNote(counted, null, reasons);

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
    /// flagged it, so none of them is "safe": a program a trusted publisher signed is neutral (grey) while that signature took off the
    /// whole of its usual discount, and green is left to what is healthy. When the signature excused none or only part of the score
    /// (<see cref="SignatureCalmedIt"/>), the row has the colour of its verdict.
    /// </summary>
    public static string Severity(ProfileSnapshot s, int containAt)
        => s.Terminated || s.Exited ? "ended"
         : s.Contained ? "threat"
         : SignatureCalmedIt(s) ? "neutral"
         : Score(s) >= containAt ? "threat"
         : "watch";

    /// <summary>
    /// True when a trusted publisher's signature took off all that it usually takes (the "[-30]" reason the snapshot lists), or all there
    /// was to take: a small score counted under the discount comes off whole. False for a program nobody trusts, and when part of the
    /// score is one a signature does not excuse, which is then the verdict's own colour.
    /// </summary>
    public static bool SignatureCalmedIt(ProfileSnapshot s)
        => s.Trusted && s.TrustDiscount > 0 && s.TrustDiscount >= Math.Min(EventDiscount(s.Reasons), s.Score);

    /// <summary>
    /// How many verdicts the "WOULD CONTAIN" tile counts in monitor mode: the skipped ones enforce mode would really contain.
    /// One that enforce mode would refuse or only log is still a detection, and is not counted as a containment that would happen.
    /// </summary>
    public static int WouldContainCount(IEnumerable<ProfileSnapshot> snaps)
        => snaps.Count(s => s.Contained && !s.Terminated && s.ContainmentSkipped && s.WouldNotContain.Length == 0);
}
