namespace BruceEDR.Replay;

/// <summary>A replay file as loaded: the scenario, the problems found in it, and plain notes about what was left out.</summary>
/// <param name="Warnings">Problems: something the file says that the replay will not do. The self-test fails on each one.</param>
/// <param name="Notes">Information only, such as how many Windows events had no BruceEDR signal and were skipped.</param>
/// <param name="Import">For a Windows event recording, the full account of the import; null for a <c>.jsonl</c> scenario.</param>
public sealed record ReplayFile(TraceScenario Scenario, IReadOnlyList<string> Warnings, IReadOnlyList<string> Notes,
    WindowsEventImport? Import = null);

/// <summary>
/// The one place that turns a file into a replay scenario, so every replay path (the self-test, the console's
/// <c>replay</c> command, the desktop app's replay and session viewer, and <c>--convert-replay</c>) accepts the same files:
/// a BruceEDR <c>.jsonl</c> scenario, a <c>.evtx</c> event log, a Sysmon or Security XML export, or a Security-Datasets
/// JSON export (plain, or inside a <c>.zip</c>).
/// </summary>
public static class ReplayLoader
{
    /// <summary>The file extensions a replay can be loaded from.</summary>
    public static readonly IReadOnlyList<string> Extensions = new[] { ".jsonl", ".evtx", ".xml", ".json", ".zip" };

    public static bool IsReplayFile(string? path)
        => Extensions.Contains(Path.GetExtension(path ?? "").ToLowerInvariant());

    /// <summary>Every replay file in <paramref name="directory"/>, in name order.</summary>
    public static string[] FindIn(string directory, SearchOption option = SearchOption.TopDirectoryOnly)
    {
        var files = Directory.GetFiles(directory, "*", option).Where(IsReplayFile).ToArray();
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);
        return files;
    }

    /// <summary>
    /// The replays that ship beside the agent: the scenarios in <paramref name="directory"/>, then the education incidents in
    /// its <c>education</c> folder (the desktop app lists both). A missing folder is skipped.
    /// </summary>
    public static string[] FindShipped(string directory)
    {
        var files = FindIn(directory).ToList();
        string education = Path.Combine(directory, "education");
        if (Directory.Exists(education)) files.AddRange(FindIn(education));
        return files.ToArray();
    }

    /// <summary>True when the file is a Windows event recording rather than a BruceEDR scenario.</summary>
    public static bool IsWindowsEventRecording(string path)
        => WindowsEventReplay.IsEventFile(path) ||
           (Path.GetExtension(path).Equals(".jsonl", StringComparison.OrdinalIgnoreCase) && WindowsEventReplay.LooksLikeEventJsonLines(path));

    /// <summary>
    /// Loads any replay file. Content problems come back as warnings; a missing or unreadable file, or an extension that is
    /// not a replay file, throws, so a broken path never turns into an empty scenario that passes.
    /// </summary>
    public static ReplayFile Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!IsReplayFile(path))
            throw new InvalidDataException($"'{Path.GetFileName(path)}' is not a file BruceEDR replays: use a .jsonl scenario, " +
                                           "a .evtx event log, a Sysmon .xml export, or a .json or .zip Windows event export");
        if (!File.Exists(path)) throw new FileNotFoundException("no such replay file", Path.GetFullPath(path));

        if (IsWindowsEventRecording(path))
        {
            var import = path.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase)
                ? WindowsEventReplay.LoadJson(path)
                : WindowsEventReplay.Load(path);
            return new ReplayFile(import.Scenario, import.Warnings, import.Notes(), import);
        }

        var scenario = TraceFormat.Load(path, out var warnings);
        return new ReplayFile(scenario, warnings, Array.Empty<string>());
    }

    /// <summary>The scenario alone, for callers that show warnings elsewhere or not at all.</summary>
    public static TraceScenario LoadScenario(string path) => Load(path).Scenario;
}
