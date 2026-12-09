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

/// <summary>A network adapter present now. <see cref="Id"/> is its interface GUID, which is what a NetworkCut step stores.</summary>
public sealed record ScoutAdapterInfo(string Id, string Name, string Description);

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
