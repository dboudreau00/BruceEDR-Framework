using System.Globalization;
using System.Text.RegularExpressions;

namespace BruceEDR.Activity;

/// <summary>How an analyst action ended, in the three ways a person has to be told apart.</summary>
public enum NoticeLevel
{
    /// <summary>It did what was asked.</summary>
    Done,
    /// <summary>It did what was asked, but something that went with it did not (a firewall block that stayed, a child that kept running).</summary>
    Warning,
    /// <summary>It did not do what was asked.</summary>
    Failed,
}

/// <summary>
/// What the desktop app says after Suspend, Release or End. The host answers with a success flag and a sentence; a
/// success that carries a warning in its sentence ("resumed; WARNING: the firewall block could not be removed") used
/// to be drawn as plain success, so the part that did not work was easy to miss. The words are read here, once, and
/// the screen styles the level.
/// </summary>
public static class ActionNotice
{
    // What the host writes when the main step worked and a side step did not (Response/ResponseManager.cs, Core/BruceHost.cs).
    private static readonly string[] PartialMarkers =
    {
        "WARNING", "could not be", "NOT removed", "still running", "still has no network",
    };

    public static NoticeLevel Classify(bool ok, string? message)
    {
        if (!ok) return NoticeLevel.Failed;
        message ??= "";
        foreach (var marker in PartialMarkers)
            if (message.Contains(marker, StringComparison.Ordinal)) return NoticeLevel.Warning;
        return NoticeLevel.Done;
    }

    /// <summary>One line that says when, which process and what happened: "11:42:07  chrome.exe: pid 4400 suspended".</summary>
    public static string Line(DateTime localTime, string process, string? message)
    {
        string text = (message ?? "").Trim();
        string who = string.IsNullOrWhiteSpace(process) ? "" : process.Trim() + ": ";
        return localTime.ToString("HH:mm:ss", CultureInfo.CurrentCulture) + "  " + who + text;
    }

    /// <summary>
    /// Release gives back what BruceEDR may be holding: a suspended process, and the firewall block that goes with a
    /// containment that did not suspend it or with a process that has since ended. It is off only where nothing was
    /// done ("Flagged", and "Would contain" in monitor mode). Suspend and End need one that is not already
    /// suspended (Suspend) or ended (both). The row's state word is the one the dashboard shows.
    /// </summary>
    public static bool CanRelease(string state) => state is "Suspended" or "Contained" or "Not contained" or "Terminated" or "Ended";

    public static bool CanSuspend(string state) => state is not ("Suspended" or "Terminated" or "Ended");

    public static bool CanEnd(string state) => state is not ("Terminated" or "Ended");
}

/// <summary>The one word for a contain verdict's outcome, so every screen, the console and the AI context agree.</summary>
public static class ContainmentWord
{
    /// <summary>
    /// "Contained" only when the process was frozen or ended. A verdict whose containment was skipped is "Would contain"
    /// in monitor mode, where nothing is ever done; in enforce mode it is "Not contained" (the playbook only logged it or
    /// blocked its network, or the guard refused), which must never read as "would", as if enforce had not been on.
    /// In monitor mode it is "Would not contain" when enforce mode would not have frozen the process either (the guard would
    /// refuse it, or the playbook would only log it or block its network): "would contain" promised something that enforce
    /// mode does not do. "" when the process has no contain verdict.
    /// </summary>
    public static string Of(BruceEDR.Core.ProfileSnapshot s, bool monitorOnly)
        => !s.Contained ? "" : !s.ContainmentSkipped ? "Contained"
         : !monitorOnly ? "Not contained"
         : s.WouldNotContain.Length > 0 ? WouldNotContain : "Would contain";

    /// <summary>The monitor-mode word for a contain verdict that enforce mode would refuse or only log.</summary>
    public const string WouldNotContain = "Would not contain";
}

/// <summary>The words that tell a reader why an event row is there.</summary>
public static class EventReason
{
    private static readonly Regex Rendered = new(@"^\[(?<pts>[+-]?\d+)\]\s*(?<text>.*?)(?:\s*\{[^}]*\})?\s*$",
        RegexOptions.CultureInvariant | RegexOptions.Singleline);

    /// <summary>
    /// The reason an event row should show: for a verdict, the one that added the most points; for a later update,
    /// the newest one, because that is what changed. The engine's rendered "[+45] text {T1059}" line becomes
    /// "text (+45)" so the technique id and the brackets do not crowd the row. "" when the event carries no reasons.
    /// </summary>
    public static string Top(IReadOnlyList<string>? reasons, bool isUpdate)
    {
        if (reasons is null || reasons.Count == 0) return "";
        string? pick = null;
        int best = int.MinValue;
        for (int i = 0; i < reasons.Count; i++)
        {
            if (!Parse(reasons[i], out int points, out _)) continue;
            // Ties go to the later reason.
            if (isUpdate || points >= best) { best = points; pick = reasons[i]; }
        }
        if (pick is null) return "";
        Parse(pick, out int p, out string text);
        return $"{text} ({(p >= 0 ? "+" : "")}{p.ToString(CultureInfo.InvariantCulture)})";
    }

    private static bool Parse(string line, out int points, out string text)
    {
        points = 0;
        text = "";
        var m = Rendered.Match(line ?? "");
        if (!m.Success || m.Groups["text"].Value.Length == 0) return false;
        if (!int.TryParse(m.Groups["pts"].Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out points)) return false;
        text = m.Groups["text"].Value;
        return true;
    }

    private static readonly Regex LeadingPid = new(@"^pid (?<pid>\d{1,10})\b", RegexOptions.CultureInvariant);

    /// <summary>
    /// The pid an event is about: its own, or, for an action line that names the process only in its sentence
    /// ("pid 4816: monitor mode, nothing done"), the one that sentence starts with. 0 when there is none.
    /// </summary>
    public static int PidOf(int eventPid, string? message)
    {
        if (eventPid > 0) return eventPid;
        var m = LeadingPid.Match(message ?? "");
        return m.Success && int.TryParse(m.Groups["pid"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int pid) && pid > 0 ? pid : 0;
    }
}

/// <summary>What the set-up screen says when the BruceEDR Windows service is already monitoring this PC.</summary>
public static class ServiceNotice
{
    /// <summary>
    /// "Nothing is being monitored yet" is true of the app on its own and false of the PC when the service runs: an upgrade
    /// that puts the service back, or one started by hand, leaves it monitoring while the set-up screen says otherwise.
    /// "" when the service is not running.
    /// </summary>
    public static string Describe(bool serviceRunning, bool configIsEnforce, string serviceName = "BruceEDR")
        => !serviceRunning ? ""
         : $"The {serviceName} Windows service is running and monitoring this PC (its config says {(configIsEnforce ? "enforce" : "monitor")} mode). " +
           "Only one engine can run at a time, so Start here is refused while it runs. To monitor from this app, stop the watchdog and then the service " +
           $"(as Administrator: schtasks /End /TN BruceEDRWatchdog, then sc stop {serviceName}); stopping the service alone is not " +
           "enough, because the watchdog starts it again within about 30 seconds; replaying a recorded attack needs no engine and works now.";

    /// <summary>The line under the title of the set-up screen.</summary>
    public static string Headline(bool serviceRunning, string serviceName = "BruceEDR")
        => serviceRunning ? $"The {serviceName} service is already monitoring this PC." : "Nothing is being monitored yet.";
}
