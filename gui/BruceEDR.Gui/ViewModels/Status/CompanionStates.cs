using BruceEDR.Companions;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj).

/// <summary>Where a companion program stands on this PC, as the window can tell from files only.</summary>
public enum CompanionState
{
    /// <summary>Its program is not beside BruceEDR: the installer feature was not chosen.</summary>
    NotInstalled,
    /// <summary>Installed, but its status file is missing or old: it is not running.</summary>
    NotRunning,
    Running,
}

/// <summary>
/// Since 3.9 the antivirus second opinion, Microsoft Defender's detections and the syslog and webhook outputs are done by companion
/// programs that the installer offers as features. A switch that is on while its companion is missing did nothing and said nothing
/// (usage review U3, U11, U14). These are the words every screen uses for it.
/// </summary>
public static class CompanionWords
{
    /// <summary>How to add a companion that is not installed: the installer's own Modify, from Windows Settings.</summary>
    public static string AddIt(string feature)
        => $"add it with Apps > BruceEDR > Modify (Windows Settings), then choose the {feature} feature";

    public static string BridgeMissing(string what)
        => $"{what} needs the AvBridge companion, which is not installed: " + AddIt("AvBridge") + ".";

    public const string ForwarderMissing =
        "Syslog and the webhook are sent by the Forwarder companion, which is not installed, so nothing is sent there. To send them, ";

    /// <summary>The Forwarder's state for Settings, Alert forwarding: a title, a sentence, and safe, watch or info for its colour.</summary>
    public static (string Title, string Text, string Level) Forwarder(CompanionState state) => state switch
    {
        CompanionState.Running => ("The Forwarder companion is running",
            "Syslog and webhook events below are sent by it as BruceEDR writes them. Send test event on the Integrations page checks each one.",
            "safe"),
        CompanionState.NotRunning => ("The Forwarder companion is installed but not running",
            "Nothing is sent to syslog or the webhook until it runs. Its service starts with Windows; to start it now, run " +
            "BruceEDR.Forwarder.exe --install as administrator. The doctor (Check this PC) says more.",
            "watch"),
        _ => ("The Forwarder companion is not installed",
            ForwarderMissing + AddIt("Forwarder") + ". The event log and the audit log need nothing: they are written on this PC. " +
            "Send test event on the Integrations page stays off until it is installed.",
            "info"),
    };
}

/// <summary>
/// The companions' states for the window (Settings, Alert forwarding; the Dashboard's health row). Reads two small files per companion
/// (is its program there, is its status fresh); <see cref="Refresh"/> is called on a timer.
/// </summary>
public sealed class CompanionStatesViewModel : ScoutObservable
{
    private readonly Func<string, bool> _installed;
    private readonly Func<string, bool> _running;

    /// <param name="installed">Whether the companion's program is installed beside BruceEDR (by its name: "forwarder", "avbridge").</param>
    /// <param name="running">Whether its status file is fresh.</param>
    public CompanionStatesViewModel(Func<string, bool> installed, Func<string, bool> running)
    {
        _installed = installed;
        _running = running;
        Refresh();
    }

    public const string ForwarderName = CompanionNames.Forwarder;
    public const string BridgeName = CompanionNames.AvBridge;

    private CompanionState _forwarder = CompanionState.NotInstalled;
    public CompanionState Forwarder { get => _forwarder; private set { if (Set(ref _forwarder, value)) RaiseForwarder(); } }

    private CompanionState _bridge = CompanionState.NotInstalled;
    public CompanionState Bridge { get => _bridge; private set { if (Set(ref _bridge, value)) OnPropertyChanged(nameof(BridgeInstalled)); } }

    public bool BridgeInstalled => _bridge != CompanionState.NotInstalled;

    public string ForwarderTitle => CompanionWords.Forwarder(_forwarder).Title;
    public string ForwarderText => CompanionWords.Forwarder(_forwarder).Text;
    public string ForwarderLevel => CompanionWords.Forwarder(_forwarder).Level;

    public void Refresh()
    {
        Forwarder = Read(ForwarderName);
        Bridge = Read(BridgeName);
    }

    private CompanionState Read(string name)
    {
        try
        {
            if (!_installed(name)) return CompanionState.NotInstalled;
            return _running(name) ? CompanionState.Running : CompanionState.NotRunning;
        }
        catch (Exception) { return CompanionState.NotRunning; }   // cannot tell: never "running"
    }

    private void RaiseForwarder()
    {
        OnPropertyChanged(nameof(ForwarderTitle));
        OnPropertyChanged(nameof(ForwarderText));
        OnPropertyChanged(nameof(ForwarderLevel));
    }
}
