namespace BruceEDR.Gui.ViewModels;

// Three things the Scout screen needs to show that IScoutService does not offer. Each is a small read-only question that
// the screen asks through one of these interfaces, never by the view model reading the machine itself. Real versions that read
// the machine are in Services/ScoutSources.cs; the tests and the offscreen harness use fakes.

/// <summary>A process running now, named by pid and image file name. Nothing else about it is read.</summary>
public sealed record ScoutRunningProcess(int Pid, string Name);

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
    /// regard to case, like Scout's own matcher. Reads names only: it opens no process.
    /// </summary>
    ScoutRunningScan Find(IReadOnlyCollection<string> names);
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
