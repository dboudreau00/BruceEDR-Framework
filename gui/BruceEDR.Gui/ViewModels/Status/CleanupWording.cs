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

    public static string SuspensionReminder(int? count) => count switch
    {
        0 => "",
        null => " Some processes may still be suspended. " + AfterStop,
        1 => " 1 process was left suspended. " + AfterStop,
        _ => $" {count} processes were left suspended. " + AfterStop
    };

    public static string Busy(EngineHolder? holder) => holder switch
    {
        EngineHolder.Cleanup => "Cleanup is already running. Wait for it to finish.",
        EngineHolder.DesktopApp => "Stop monitoring before cleanup. To release one process, use the Dashboard.",
        EngineHolder.Service => "The BruceEDR service is monitoring this PC. Stop it first, from an administrator prompt: schtasks /End /TN BruceEDRWatchdog, then sc stop BruceEDR. Then clean up.",
        EngineHolder.Console => "The console agent is monitoring this PC. Use the console to release one process or quit the agent before cleanup.",
        _ => "BruceEDR is busy. Check monitoring status and try again."
    };

    /// <summary>
    /// The busy line after another look at the engine lock (issue 89). The line is a reading of who held the lock when Clean up was
    /// pressed, and it stayed red after that engine stopped. Returns "" once no engine holds the lock (the line goes), the line for
    /// whoever holds it now, or null while the line shown is still right.
    /// </summary>
    public static string? BusyNow(string shown, bool heldNow, EngineHolder? holderNow)
    {
        string now = heldNow ? Busy(holderNow) : "";
        return string.Equals(now, shown, StringComparison.Ordinal) ? null : now;
    }

    /// <summary>The question asked before the Settings button does anything.</summary>
    public const string Confirm =
        "Contained programs may run again and regain network access.\n\n" +
        "Cleanup removes BruceEDR firewall blocks, lifts host isolation applied by BruceEDR and releases recorded suspensions. " +
        "Other tools may still keep a program suspended.\n\n" +
        "While monitoring is active, cleanup makes no changes.";

    public static string Confirmation(string preview) => Confirm + "\n\n" + preview + "\n\nContinue with cleanup?";

    /// <summary>Show both outcomes separately, even when only one step succeeded.</summary>
    public static string Result(ActionResult firewall, ActionResult resumed)
        => $"Firewall · {(firewall.Ok ? "Done" : "Incomplete")}: {Sentence(firewall.Message)}\n" +
           $"Processes · {(resumed.Ok ? "Done" : "Incomplete")}: {Sentence(resumed.Message)}";

    private static string Sentence(string? text)
    {
        string t = (text ?? "").Trim();
        if (t.Length == 0) return "";
        t = char.ToUpperInvariant(t[0]) + t[1..];
        return t.EndsWith('.') ? t : t + ".";
    }
}
