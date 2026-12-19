using BruceEDR.Configuration;
using BruceEDR.Replay;

namespace BruceEDR.Hosting;

/// <summary>
/// The scores a replay judges a scenario by, and whose they are (issue 107). The lessons, the Detection lab, the Exercises page and
/// <c>--selftest</c> judge every scenario at warn 40 and contain 70, and the scenarios that ship with BruceEDR are tuned to those
/// scores. The desktop app's set-up replay used this PC's own scores, which a new install sets to warn 50 and contain 80, so
/// scenarios 03, 05 and 08 ended without a warning and 07 without a containment. A scenario file in the app's own scenario folder
/// (the ones it ships, and one a learner adds there, as docs/FIRST_RULE.md says) is now replayed at the lesson scores, as
/// <c>--selftest</c> replays it; a Windows event recording the user brings is judged by this PC's, as monitoring is. The replay
/// banner says which.
/// </summary>
/// <param name="Lesson">True when the lesson scores judge this replay.</param>
/// <param name="Warn">The score at which the replay warns.</param>
/// <param name="Contain">The score at which the replay contains (in a replay, would contain).</param>
/// <param name="PcWarn">This PC's own warn score, for the banner.</param>
/// <param name="PcContain">This PC's own contain score, for the banner.</param>
public sealed record ReplayScoring(bool Lesson, int Warn, int Contain, int PcWarn, int PcContain)
{
    /// <summary>The scores <c>Education/IncidentEngine.cs</c> and <c>Hosting/SelfTest.cs</c> build their engines with (a test reads both files).</summary>
    public const int LessonWarn = 40;
    public const int LessonContain = 70;

    /// <summary>Where the scenarios that ship with the app are (Replay\scenarios beside the program, and its education folder).</summary>
    public static string ShippedFolder => Path.Combine(AppContext.BaseDirectory, "Replay", "scenarios");

    /// <summary>The scores that judge <paramref name="scenarioPath"/> when this PC's config is <paramref name="cfg"/>. The config is not changed.</summary>
    public static ReplayScoring ForScenario(BruceConfig cfg, string scenarioPath, string? shippedFolder = null)
    {
        int warn = cfg.Detection.WarnThreshold, contain = cfg.Detection.QuarantineThreshold;
        return IsLessonScenario(scenarioPath, shippedFolder)
            ? new ReplayScoring(true, LessonWarn, LessonContain, warn, contain)
            : new ReplayScoring(false, warn, contain, warn, contain);
    }

    /// <summary>This PC's own scores, as <paramref name="cfg"/> has them.</summary>
    public static ReplayScoring ThisPc(BruceConfig cfg)
        => new(false, cfg.Detection.WarnThreshold, cfg.Detection.QuarantineThreshold, cfg.Detection.WarnThreshold, cfg.Detection.QuarantineThreshold);

    /// <summary>Puts these scores in a config that was loaded for this replay alone. Never call it on the config a monitoring engine runs.</summary>
    public void ApplyTo(BruceConfig cfg)
    {
        cfg.Detection.WarnThreshold = Warn;
        cfg.Detection.QuarantineThreshold = Contain;
    }

    /// <summary>
    /// True for a BruceEDR scenario file among the ones the set-up page lists (<see cref="ReplayLoader.FindShipped"/>): the four
    /// scenarios and the education incidents that ship, and any scenario a learner adds beside them, which <c>--selftest</c> replays
    /// at the lesson scores too. A Windows event recording put beside them, a file in another folder, a file that is not there and
    /// anything that cannot be read are not: unknown means this PC's own scores.
    /// </summary>
    public static bool IsLessonScenario(string scenarioPath, string? shippedFolder = null)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(scenarioPath)) return false;
            string folder = shippedFolder ?? ShippedFolder;
            if (!Directory.Exists(folder)) return false;
            string full = Path.GetFullPath(scenarioPath);
            if (!File.Exists(full) || ReplayLoader.IsWindowsEventRecording(full)) return false;
            return ReplayLoader.FindShipped(folder).Any(f => string.Equals(Path.GetFullPath(f), full, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception)
        {
            return false;
        }
    }
}
