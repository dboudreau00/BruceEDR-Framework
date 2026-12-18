namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj). MainWindow asks the question in a dialog card.

/// <summary>The three answers to "closing stops monitoring".</summary>
public enum CloseChoice
{
    /// <summary>The window hides to the tray and this app's engine keeps monitoring. The default, and what Enter picks.</summary>
    KeepInTray,
    /// <summary>The existing check for suspended processes runs, then monitoring stops and the app closes.</summary>
    StopAndClose,
    /// <summary>Nothing changes. Escape and a click beside the card answer this.</summary>
    Cancel,
}

/// <summary>
/// Closing the window used to stop monitoring without a word (usage review U6): the X, Alt+F4 and the tray's Exit all ended this app's
/// engine, and nothing started it again after a sign-out. While this app's own engine monitors, closing asks first.
/// </summary>
public static class ClosePrompt
{
    public const string Title = "Closing stops monitoring";

    public const string Message =
        "BruceEDR monitors this PC from this app only while the app is open. Keep it running in the tray (the notification area) " +
        "to go on monitoring, or stop monitoring and close it. To monitor even when the app is closed and after a restart, use " +
        "\"Monitor even when this app is closed\" on the set-up page or in Settings.";

    public const string Keep = "Keep monitoring in the tray";
    public const string Stop = "Stop monitoring and close";
    public const string Cancel = "Cancel";

    /// <summary>The buttons, in order. The first is the default.</summary>
    public static IReadOnlyList<string> Labels { get; } = new[] { Keep, Stop, Cancel };

    public const int DefaultIndex = 0;
    public const int CancelIndex = 2;

    /// <summary>
    /// Asked only while this app's own engine monitors: not during a replay (nothing on this PC is watched), not with no engine (the
    /// service, if any, goes on), and not again once the answer was "stop and close".
    /// </summary>
    public static bool ShouldAsk(bool engineLiveHere, bool replay, bool alreadyAnswered)
        => engineLiveHere && !replay && !alreadyAnswered;

    /// <summary>The button pressed (its index in <see cref="Labels"/>), or null for Escape, a click beside the card, or no card.</summary>
    public static CloseChoice Choice(int? pressed) => pressed switch
    {
        0 => CloseChoice.KeepInTray,
        1 => CloseChoice.StopAndClose,
        _ => CloseChoice.Cancel,
    };
}
