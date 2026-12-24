using BruceEDR.Companions;
using BruceEDR.Scout;

namespace BruceEDR.Hosting;

public sealed partial class Composition
{
    /// <summary>
    /// The door to the companion programs (docs/COMPANIONS.md): the local pipe, the numbered event stream and what the engine does
    /// for a companion. Null when <c>companions.hub.enabled</c> is false. It opens its pipe only when the engine starts.
    /// </summary>
    public CompanionHub? CompanionHub { get; private set; }

    /// <summary>The code that dumps memory, blocks a program at the firewall and vaults a program file. The hub's actions run it for the Scout companion.</summary>
    internal ScoutProcessActions? HostActuators { get; private set; }

    /// <summary>
    /// Connects the hub to this engine and opens its pipe. False when the hub is off or could not open (the hub logs why, and the
    /// engine runs on without companions). <paramref name="pipeName"/> is for tests, which never use the real pipe.
    /// </summary>
    internal bool StartCompanionHub(string? pipeName = null)
    {
        var hub = CompanionHub;
        if (hub is null) return false;
        var actuators = HostActuators;
        hub.Backend = new CompanionBackend(new CompanionBackend.Parts
        {
            Log = Log, Host = Host, Config = () => Config,
            Triage = ScoutTriage,
            MemoryDump = (m, max) => actuators?.MemoryDump(m, max) ?? ScoutActResult.Failed("memory dumps are not available in this engine"),
            FirewallBlock = m => actuators?.FirewallBlock(m) ?? ScoutActResult.Failed("the firewall block is not available in this engine"),
            QuarantineImage = m => actuators?.QuarantineImage(m) ?? ScoutActResult.Failed("the vault is not available in this engine"),
            Isolate = allow => Isolation.Isolate(allow),
            ReleaseIsolation = () => Isolation.Release()
        });
        if (pipeName is not null) hub.UsePipeName(pipeName);
        else
        {
            // Without the companions' folder no companion ever ran here and nobody asks: the core does not make it for this alone.
            var paths = CompanionPaths.Machine;
            hub.RunMemory = new CompanionCursorStore(paths.CursorFile("core"), () => Directory.Exists(paths.Root) ? paths.FolderProblem() : "no companion has run on this PC");
        }
        // What the core found while it was being built (config errors, refused rule packs) was logged before the pipe could open.
        hub.Earlier = () => Events.Recent(512).Reverse();
        // The hub numbers this run's events from the clock, starting with what was logged before it listens. A companion that was running
        // across a restart reports the numbers between its last event and this run as a gap; this line, with the run before's
        // "companion hub stopped" line, says which of them were events (docs/COMPANIONS.md). Only a companion needs it, so it is
        // written when the first one connects, not at every start of a PC that has none (U14).
        long first = hub.Status().Seq + 1;
        hub.FirstConnection = () => Log.Info($"companion hub: the events of this run are numbered from {first}. A companion that was running across a restart " +
                                             $"reports a gap ending at {first - 1}; of that gap, only the numbers up to the last one in the run before's " +
                                             "\"companion hub stopped\" line were events.");
        return hub.Start();
    }
}
