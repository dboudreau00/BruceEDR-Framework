namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// The few words the Learn page's look is decided by, kept here as plain code (no WPF) so a test can read them: the level
/// word a grade letter or an earned certificate draws in (the same four words every view model uses: plain, watch, safe,
/// threat), and the one sentence under the Learn heading on the four-module page.
/// </summary>
public static class LearnLevels
{
    /// <summary>The sentence under the heading on the four-module page.</summary>
    public const string HomeSentence = "Four modules from your first alert to writing detections.";

    /// <summary>A, B read green, C and D amber, F red, as on the report and on an incident row; no grade yet is plain.</summary>
    public static string ForGrade(string? grade) => grade switch
    {
        "A" or "B" => "safe",
        "C" or "D" => "watch",
        "F" => "threat",
        _ => "plain",
    };

    /// <summary>An earned certificate reads green; one not earned yet stays plain (it is not a fault).</summary>
    public static string ForEarned(bool earned) => earned ? "safe" : "plain";

    /// <summary>The sentence the heading shows: the page's own sentence, except on the four-module page.</summary>
    public static string Sentence(LearnPage page, string? pageSummary) => page == LearnPage.Home ? HomeSentence : pageSummary ?? "";
}
