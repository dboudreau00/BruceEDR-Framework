using BruceEDR.Core;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj).

/// <summary>
/// What the app says about undoing what BruceEDR leaves on a PC after it stops: the outbound firewall blocks it added
/// and the processes it suspended. Since 3.7.0 <c>BruceEDR.exe --cleanup</c> resumes those processes from the record
/// the engine keeps, so nobody has to be sent to Resource Monitor; the Settings button does the same two things.
/// </summary>
public static class CleanupWording
{
    /// <summary>The name of the Settings action, as the button's row and the crash messages give it.</summary>
    public const string ActionName = "Undo what BruceEDR left behind";

    /// <summary>For a message shown while BruceEDR is going down: how to get suspended processes and blocked programs back.</summary>
    public const string AfterStop =
        "To resume what it suspended and remove the outbound blocks it added, run BruceEDR.exe --cleanup from an administrator " +
        "prompt once BruceEDR has stopped, or open the app again and use Settings, \"" + ActionName + "\".";

    /// <summary>The question asked before the Settings button does anything.</summary>
    public const string Confirm =
        "This undoes what BruceEDR left on this PC, the same as BruceEDR.exe --cleanup:\n\n" +
        "1. Every outbound firewall block BruceEDR added is deleted, and host isolation is lifted if BruceEDR put it in place.\n" +
        "2. Every process BruceEDR suspended is resumed. While BruceEDR is monitoring, none is: release those on the Dashboard.\n\n" +
        "A program that was contained gets its network access back and runs again.\n\nGo ahead?";

    /// <summary>One line for both halves. It starts with "Not finished:" when either half failed, which the page shows in red.</summary>
    public static string Result(ActionResult firewall, ActionResult resumed)
        => (firewall.Ok && resumed.Ok ? "Done: " : "Not finished: ") + Sentence(firewall.Message) + " " + Sentence(resumed.Message);

    private static string Sentence(string? text)
    {
        string t = (text ?? "").Trim();
        if (t.Length == 0) return "";
        t = char.ToUpperInvariant(t[0]) + t[1..];
        return t.EndsWith('.') ? t : t + ".";
    }
}
