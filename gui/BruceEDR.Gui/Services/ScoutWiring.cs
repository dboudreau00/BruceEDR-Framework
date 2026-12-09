using BruceEDR.Hosting;
using BruceEDR.Scout;

namespace BruceEDR.Gui.Services;

/// <summary>
/// The one place the desktop app learns where Scout lives. While this app runs its own engine the Scout tab talks to that engine's
/// service; otherwise it talks to the offline one, which works from the config file, the lockdown state and the history file, so an
/// unlock never needs an engine or the network. Both come from the engine's side of the contract (Composition.Scout and
/// ScoutService.Offline), which is not on this branch: until it is, both answers are null and the tab says "Scout engine not
/// available in this build" and edits nothing. When the engine's code is merged, these two lines are the only change here:
/// <c>engine.Scout</c> and <c>ScoutService.Offline(configPath)</c>.
/// </summary>
internal static class ScoutWiring
{
    /// <summary>The service of the engine this app runs, or null when there is none.</summary>
    public static IScoutService? ForEngine(Composition engine) => null;

    /// <summary>The service that works without an engine in this process, or null when this build has none.</summary>
    public static IScoutService? Offline(string configPath) => null;

    /// <summary>
    /// What records the PowerOff acknowledgement, lists the rules whose power-off is held back and re-arms one (owner decisions 1a and
    /// 1b). The engine's contract commit for them is not on this branch, so there is none; when it lands, this wraps the service's
    /// three calls in an <see cref="BruceEDR.Gui.ViewModels.IScoutPowerOffGate"/>. A service that implements the interface itself is used as it is.
    /// </summary>
    public static BruceEDR.Gui.ViewModels.IScoutPowerOffGate? PowerOffGate(IScoutService? service)
        => service as BruceEDR.Gui.ViewModels.IScoutPowerOffGate;
}
