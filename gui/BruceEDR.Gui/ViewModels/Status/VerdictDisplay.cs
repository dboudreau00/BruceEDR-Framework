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
    public static int Score(ProfileSnapshot s, int trustDiscount)
        => s.Trusted ? Math.Max(0, s.Score - Math.Max(0, trustDiscount)) : s.Score;

    /// <summary>The line under the score for a trusted program: the raw score, the discount, and what is left. "" when nothing was taken off.</summary>
    public static string ScoreNote(ProfileSnapshot s, int trustDiscount)
    {
        int shown = Score(s, trustDiscount);
        if (shown == s.Score) return "";
        string raw = s.Score.ToString(CultureInfo.InvariantCulture);
        string off = (s.Score - shown).ToString(CultureInfo.InvariantCulture);
        return $"{raw} points of activity, minus {off} because a trusted publisher signed it. The verdict uses {shown.ToString(CultureInfo.InvariantCulture)}.";
    }

    /// <summary>
    /// The state word of the row. A contain verdict takes the one word every screen uses (<see cref="ContainmentWord"/>), which
    /// in monitor mode is "Would not contain" for a verdict enforce mode would refuse or only log.
    /// </summary>
    public static string State(ProfileSnapshot s, bool monitorOnly)
        => s.Terminated ? "Terminated"
         : s.Exited ? "Ended"
         : s.SuspendedByAnalyst ? "Suspended"
         : s.Contained ? ContainmentWord.Of(s, monitorOnly)
         : "Flagged";

    /// <summary>Why the row says "Would not contain", as a sentence. "" for every other state.</summary>
    public static string StateNote(ProfileSnapshot s, bool monitorOnly)
        => State(s, monitorOnly) == ContainmentWord.WouldNotContain
            ? "Enforce mode would not contain this process: " + s.WouldNotContain.TrimEnd('.') + ". The verdict is recorded either way."
            : "";

    /// <summary>safe | watch | threat | ended: the colour of the row, from the score the verdict used.</summary>
    public static string Severity(ProfileSnapshot s, int containAt, int trustDiscount)
        => s.Terminated || s.Exited ? "ended"
         : s.Contained ? "threat"
         : s.Trusted ? "safe"
         : Score(s, trustDiscount) >= containAt ? "threat"
         : "watch";

    /// <summary>
    /// How many verdicts the "WOULD CONTAIN" tile counts in monitor mode: the skipped ones enforce mode would really contain.
    /// One that enforce mode would refuse or only log is still a detection, and is not counted as a containment that would happen.
    /// </summary>
    public static int WouldContainCount(IEnumerable<ProfileSnapshot> snaps)
        => snaps.Count(s => s.Contained && !s.Terminated && s.ContainmentSkipped && s.WouldNotContain.Length == 0);
}
