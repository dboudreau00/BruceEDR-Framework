using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Gui.ViewModels;

// Small read-only questions the Scout screen asks, each through one of these interfaces, never by the view model reading the
// machine itself. Which programs run now under a watched name goes to Scout's own service (IScoutService.RunningMatches), so
// the arming confirmation lists what the engine would act on. The adapter and command-file pickers have real versions in
// Services/ScoutSources.cs; the tests and the offscreen harness use fakes.

/// <summary>The answer to "what is running now that this rule watches": the list, or why it could not be read (never a silent empty list).</summary>
public sealed record ScoutRunningScan(bool Ok, string Problem, IReadOnlyList<ScoutRunningProcess> Processes)
{
    public static ScoutRunningScan Found(IReadOnlyList<ScoutRunningProcess> processes) => new(true, "", processes);
    public static ScoutRunningScan Failed(string problem) => new(false, problem, Array.Empty<ScoutRunningProcess>());
}

public interface IScoutRunningProcessSource
{
    /// <summary>
    /// The processes running now whose image file name equals one of <paramref name="names"/>, compared whole and without
    /// regard to case, like Scout's own matcher.
    /// </summary>
    ScoutRunningScan Find(IReadOnlyCollection<string> names);
}

/// <summary>
/// Asks Scout's service which processes run now under the names (<see cref="IScoutService.RunningMatches"/>). When the service
/// cannot list them, or there is no service, the answer says so and why, so the confirmation never reads "none running" for
/// "unknown".
/// </summary>
public sealed class ScoutServiceProcessSource : IScoutRunningProcessSource
{
    private readonly Func<IScoutService?> _service;

    public ScoutServiceProcessSource(Func<IScoutService?> service) => _service = service;

    public ScoutRunningScan Find(IReadOnlyCollection<string> names)
    {
        var svc = _service();
        if (svc is null) return ScoutRunningScan.Failed("Scout's service is not available");
        try
        {
            var found = svc.RunningMatches(new ScoutRuleConfig { Names = names.ToArray() });
            return ScoutRunningScan.Found(found.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Pid).ToList());
        }
        catch (Exception ex)
        {
            return ScoutRunningScan.Failed(ex.Message);
        }
    }
}

/// <summary>
/// A network adapter present now. <see cref="Id"/> is its interface GUID, which is what a NetworkCut step stores.
/// <see cref="Disabled"/> is true for one that is switched off now (by a lockdown that cut the network, or by hand): it is still
/// listed, so a step can be given its adapters while the network is cut, and the picker marks it.
/// </summary>
public sealed record ScoutAdapterInfo(string Id, string Name, string Description, bool Disabled = false);

/// <summary>
/// One adapter as Plug and Play knows it (a row of MSFT_NetAdapter), which still lists an adapter that is disabled.
/// <see cref="Disabled"/> is its State 3.
/// </summary>
public sealed record ScoutPnpAdapter(Guid InterfaceGuid, string Name, string Description, uint InterfaceType, bool Hardware, bool Filter, bool Disabled);

/// <summary>Which adapters the NetworkCut picker offers. Pure, so it runs in the tests with invented adapters.</summary>
public static class ScoutAdapterPicker
{
    /// <summary>
    /// The adapters of the kind NetworkCut takes, whatever their state. The kind is the engine's own choice
    /// (<see cref="ScoutChoices.AdaptersToCut"/> with no names: hardware, no filter, Ethernet, Wi-Fi or mobile broadband), asked
    /// as if every adapter were switched on, because "switched on now" is a fact about this moment and not about which adapters a
    /// step may name. During a lockdown that cut the network every such adapter is off, and the picker used to be empty.
    /// <paramref name="pnp"/> adds an adapter the interface table no longer lists, by the same rule, and says which are disabled.
    /// </summary>
    public static IReadOnlyList<ScoutAdapterInfo> Choices(IEnumerable<ScoutAdapter> interfaces, IEnumerable<ScoutPnpAdapter> pnp)
    {
        var rows = pnp.ToArray();
        // The interface table still lists the leftover of a device that was removed (seen in the 3.7.0 VM test as a
        // second "Ethernet 2"), and Plug and Play does not. When Plug and Play answered, only what it lists is offered.
        var present = new HashSet<Guid>(rows.Select(r => r.InterfaceGuid));
        var all = interfaces.Where(a => rows.Length == 0 || present.Contains(a.InterfaceGuid)).ToArray();
        var off = new HashSet<Guid>(all.Where(a => !a.AdminUp).Select(a => a.InterfaceGuid));
        off.UnionWith(rows.Where(r => r.Disabled).Select(r => r.InterfaceGuid));

        var list = ScoutChoices.AdaptersToCut(all.Select(a => a with { AdminUp = true }), null, out _)
            .Select(a => new ScoutAdapterInfo(IdOf(a.InterfaceGuid), a.Alias, a.Description, off.Contains(a.InterfaceGuid)))
            .ToList();
        // An adapter the interface table lists was judged above, chosen or not: Plug and Play gets no second opinion on it.
        var judged = new HashSet<Guid>(all.Select(a => a.InterfaceGuid));
        foreach (var r in rows)
            if (judged.Add(r.InterfaceGuid) && r.Hardware && !r.Filter && ScoutChoices.CutTypes.Contains(r.InterfaceType))
                list.Add(new ScoutAdapterInfo(IdOf(r.InterfaceGuid), r.Name, r.Description, r.Disabled));
        return list.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>The spelling a step stores: braces, upper case.</summary>
    public static string IdOf(Guid interfaceGuid) => interfaceGuid.ToString("B").ToUpperInvariant();
}

public interface IScoutAdapterSource
{
    IReadOnlyList<ScoutAdapterInfo> Present();
}

/// <summary>A file in the scout\commands folder with the verdict of the same write-access check RunCommand makes before it runs.</summary>
public sealed record ScoutCommandFile(string Name, string FullPath, bool Safe, string Verdict);

public interface IScoutCommandFileSource
{
    IReadOnlyList<ScoutCommandFile> List();
}

/// <summary>What the screen uses when nothing better is attached: it says it cannot list processes, and knows no adapters or command files.</summary>
public sealed class NoScoutSources : IScoutRunningProcessSource, IScoutAdapterSource, IScoutCommandFileSource
{
    public static readonly NoScoutSources Instance = new();
    public ScoutRunningScan Find(IReadOnlyCollection<string> names) => ScoutRunningScan.Failed("no process list is attached to this screen");
    IReadOnlyList<ScoutAdapterInfo> IScoutAdapterSource.Present() => Array.Empty<ScoutAdapterInfo>();
    IReadOnlyList<ScoutCommandFile> IScoutCommandFileSource.List() => Array.Empty<ScoutCommandFile>();
}
