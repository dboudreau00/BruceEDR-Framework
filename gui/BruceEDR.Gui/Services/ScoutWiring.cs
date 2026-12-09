using BruceEDR.Hosting;
using BruceEDR.Scout;

namespace BruceEDR.Gui.Services;

/// <summary>
/// The one place the desktop app learns where Scout lives. While this app runs its own engine the Scout tab talks to that engine's
/// service (<c>Composition.Scout</c>); otherwise it talks to the offline one (<c>ScoutService.Offline</c>), which works from the
/// config file, the lockdown state and the history file, and reads the status file a running service writes every 30 s, so the tab
/// says whether the service is watching. An unlock through either never needs an engine or the network.
/// </summary>
internal static class ScoutWiring
{
    /// <summary>Who the offline service names in its events (a password set, an unlock, an acknowledgement).</summary>
    internal const string OfflineCaller = "the desktop app";

    /// <summary>The service of the engine this app runs, or null when there is none.</summary>
    public static IScoutService? ForEngine(Composition engine) => engine.Scout;

    /// <summary>The service that works without an engine in this process.</summary>
    public static IScoutService? Offline(string configPath) => ScoutService.Offline(configPath, OfflineCaller);

    /// <summary>
    /// What records the PowerOff acknowledgement, lists the rules whose power-off is held back and re-arms one (owner decisions 1a and
    /// 1b). A service that implements <see cref="BruceEDR.Gui.ViewModels.IScoutPowerOffGate"/> itself is used as it is.
    /// </summary>
    public static BruceEDR.Gui.ViewModels.IScoutPowerOffGate? PowerOffGate(IScoutService? service)
        => service as BruceEDR.Gui.ViewModels.IScoutPowerOffGate;
}
