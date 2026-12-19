using BruceEDR.Hosting;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ServiceWatch.cs): the test project compiles it, so the words are tested by running this.

/// <summary>
/// What the replay banner and the set-up page say about the scores a replay is judged by (issue 107), in the words the rest of the
/// window uses: "warn" and "contain", and "this PC's settings" for the two scores on the Settings page.
/// </summary>
public static class ReplayScoringWords
{
    /// <summary>The banner's line: whose scores judge the replay that is playing, and what that changes.</summary>
    public static string Sentence(ReplayScoring s)
    {
        if (s.Lesson)
        {
            string own = s.PcWarn == s.Warn && s.PcContain == s.Contain
                ? "These are also this PC's settings."
                : $"This PC's own settings (warn {s.PcWarn}, contain {s.PcContain}) apply when you monitor it.";
            return $"Scored as the lessons score it: it warns at {s.Warn} and contains at {s.Contain}, so you see the verdict each lesson teaches. {own}";
        }
        string lessons = s.Warn == ReplayScoring.LessonWarn && s.Contain == ReplayScoring.LessonContain
            ? "These are the same scores the lessons use."
            : $"The lessons use {ReplayScoring.LessonWarn} and {ReplayScoring.LessonContain}, so the same behaviour can end lower here.";
        return $"Scored with this PC's settings: it warns at {s.Warn} and contains at {s.Contain}. {lessons}";
    }

    /// <summary>The line under the set-up page's list of recorded scenarios, before any of them is chosen.</summary>
    public static string SetupNote
        => $"Scenarios that come with BruceEDR are scored as the lessons score them (warn at {ReplayScoring.LessonWarn}, contain at " +
           $"{ReplayScoring.LessonContain}), so each ends at the verdict its lesson teaches. A Windows event recording you add beside " +
           "them is scored with this PC's settings.";
}
