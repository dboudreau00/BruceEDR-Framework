namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// The words of the tray icon's tooltip: one sentence, built from the state as it is now. It used to be two lines taken from two
/// places ("not monitoring" from the icon's first text, then the service's own line), which a screen reader read together as
/// "BruceEDR: not monitoring" and "BruceEDR: the service is monitoring". Now the icon starts with the product name only, claims
/// nothing until the window knows the state, and every later text is one sentence, with Scout's own switch after a semicolon.
/// </summary>
public static class TrayTooltip
{
    /// <summary>What the icon says before the window has read any state: no claim either way.</summary>
    public const string Starting = "BruceEDR";

    /// <summary>NotifyIcon allows 127 characters; one less than the cut the icon applies.</summary>
    public const int MaxLength = 120;

    /// <param name="isLive">An engine runs in this app.</param>
    /// <param name="monitorOnly">That engine only watches (true) or also acts (false).</param>
    /// <param name="serviceLine">The service's own line (ServiceWatchState.TrayLine), used while no engine runs here.</param>
    /// <param name="scoutLine">Scout's line ("" when this build has no Scout).</param>
    public static string Compose(bool isLive, bool monitorOnly, string serviceLine, string scoutLine)
    {
        string engine = !isLive ? serviceLine.Trim()
                      : monitorOnly ? "BruceEDR: monitoring (monitor only)"
                      : "BruceEDR: monitoring (enforcing)";
        if (engine.Length == 0) engine = Starting;
        string scout = scoutLine.Trim();
        string line = scout.Length == 0 ? engine : engine + "; " + scout;
        return line.Length > MaxLength ? line[..MaxLength] : line;
    }
}
