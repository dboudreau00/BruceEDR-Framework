using System.IO;

namespace BruceEDR.Gui.Services;

/// <summary>Where the desktop app keeps per-analyst data: %LOCALAPPDATA%\BruceEDR.</summary>
public static class AppPaths
{
    private static string? _root;

    /// <summary>The offscreen harness points this at a throwaway folder before building the window.</summary>
    public static string DataRoot
    {
        get => _root ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BruceEDR");
        set => _root = value;
    }

    private static string? _machineRoot;

    /// <summary>
    /// The machine's data, where only SYSTEM and administrators can write: <c>%ProgramData%\BruceEDR</c>. What decides whether a
    /// verdict is shown is kept here (ReviewStore), not under <see cref="DataRoot"/>, which every program of the user can write. The
    /// offscreen harness points it at a throwaway folder too.
    /// </summary>
    public static string MachineRoot
    {
        get => _machineRoot ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BruceEDR");
        set => _machineRoot = value;
    }

    public static string TriageRoot => Path.Combine(DataRoot, "triage");
    /// <summary>Process trees and file histories of earlier runs, for the process map, the file map and Insights.</summary>
    public static string SessionRoot => Path.Combine(DataRoot, "sessions");
    public static string KeyRoot => Path.Combine(DataRoot, "assistant");
}
