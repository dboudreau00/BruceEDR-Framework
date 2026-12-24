using System.Security.Principal;
using System.Text;
using BruceEDR.Configuration;
using BruceEDR.Security;

namespace BruceEDR.Scout;

/// <summary>
/// The typed acknowledgement of <see cref="ScoutWarnings.CustomCommands"/>: <c>commands.ack</c> in the private Scout
/// folder, written only with the exact phrase. It is consent, not security (an administrator can write the file); its
/// job is that nobody turns custom commands on without reading the words.
/// </summary>
public sealed class ScoutAckStore
{
    private readonly ScoutPaths _paths;

    public ScoutAckStore(ScoutPaths paths) => _paths = paths;

    public sealed record AckFile
    {
        public int Version { get; init; }
        public DateTime AcknowledgedUtc { get; init; }
        public string Account { get; init; } = "";
        public string Machine { get; init; } = "";
        public string Via { get; init; } = "";
    }

    /// <summary>The recorded acknowledgement, or null when there is none or it cannot be read.</summary>
    public AckFile? Read()
    {
        try
        {
            if (!File.Exists(_paths.Ack) || SafePaths.FindLink(_paths.Ack) is not null) return null;
            return ScoutJson.Read<AckFile>(File.ReadAllBytes(_paths.Ack));
        }
        catch { return null; }
    }

    /// <summary>True when an acknowledgement for the current warning version is on record.</summary>
    public bool IsAcknowledged => Read() is { } a && a.Version == ScoutWarnings.CustomCommandsVersion;

    /// <summary>Records the acknowledgement; refused unless <paramref name="typedPhrase"/> is exactly the phrase.</summary>
    public ScoutResult Acknowledge(string typedPhrase, string via, DateTime nowUtc)
    {
        if (!string.Equals(typedPhrase, ScoutWarnings.CustomCommandsPhrase, StringComparison.Ordinal))
            return ScoutResult.Fail($"Not recorded: type exactly {ScoutWarnings.CustomCommandsPhrase} (capital letters) to acknowledge the warning.");
        if (_paths.FolderProblem() is { } problem)
            return ScoutResult.Fail("Not recorded: the Scout folder cannot be trusted (" + problem + ").");
        string account;
        try { using var id = WindowsIdentity.GetCurrent(); account = id.Name; }
        catch { account = Environment.UserName; }
        var file = new AckFile
        {
            Version = ScoutWarnings.CustomCommandsVersion, AcknowledgedUtc = nowUtc, Account = account,
            Machine = Environment.MachineName, Via = via
        };
        try { SafePaths.ReplacePrivateFile(_paths.Ack, ScoutJson.Bytes(file)); }
        catch (Exception ex) { return ScoutResult.Fail($"Not recorded: the acknowledgement file could not be written ({ex.GetType().Name})."); }
        return ScoutResult.Success($"Recorded: {account} acknowledged the custom commands warning (version {ScoutWarnings.CustomCommandsVersion}).");
    }
}

/// <summary>
/// The multi-stage acknowledgement of <see cref="ScoutWarnings.PowerOffStages"/>: <c>poweroff.ack</c> in the private
/// Scout folder, with the time, the account and the text's version, like the custom commands one. Without it a rule's
/// <c>powerOffOnRunningMatch</c> and a step's <c>immediate</c> are reported as errors and run as if off, so a config
/// edited by hand cannot skip it.
/// </summary>
public sealed class ScoutPowerOffAckStore
{
    private readonly ScoutPaths _paths;

    public ScoutPowerOffAckStore(ScoutPaths paths) => _paths = paths;

    private string FilePath => Path.Combine(_paths.Root, "poweroff.ack");

    public ScoutAckStore.AckFile? Read()
    {
        try
        {
            if (!File.Exists(FilePath) || SafePaths.FindLink(FilePath) is not null) return null;
            return ScoutJson.Read<ScoutAckStore.AckFile>(File.ReadAllBytes(FilePath));
        }
        catch { return null; }
    }

    public bool IsAcknowledged => Read() is { } a && a.Version == ScoutWarnings.PowerOffVersion;

    /// <summary>Records it; refused unless every stage was ticked (one true per stage, nothing else).</summary>
    public ScoutResult Acknowledge(IReadOnlyList<bool>? stagesTicked, string via, DateTime nowUtc)
    {
        if (stagesTicked is null || stagesTicked.Count != ScoutWarnings.PowerOffStages.Count || stagesTicked.Any(t => !t))
            return ScoutResult.Fail($"Not recorded: all {ScoutWarnings.PowerOffStages.Count} consequences must be ticked.");
        if (_paths.FolderProblem() is { } problem)
            return ScoutResult.Fail("Not recorded: the Scout folder cannot be trusted (" + problem + ").");
        string account;
        try { using var id = WindowsIdentity.GetCurrent(); account = id.Name; }
        catch { account = Environment.UserName; }
        var file = new ScoutAckStore.AckFile
        {
            Version = ScoutWarnings.PowerOffVersion, AcknowledgedUtc = nowUtc, Account = account, Machine = Environment.MachineName, Via = via
        };
        try { SafePaths.ReplacePrivateFile(FilePath, ScoutJson.Bytes(file)); }
        catch (Exception ex) { return ScoutResult.Fail($"Not recorded: the acknowledgement file could not be written ({ex.GetType().Name})."); }
        return ScoutResult.Success($"Recorded: {account} acknowledged the PowerOff override (version {ScoutWarnings.PowerOffVersion}).");
    }
}

/// <summary>
/// The run history, <c>history.jsonl</c> in the private Scout folder: one line per run as it starts and again when it
/// ends (the later line wins), so the desktop app can show it while the service owns the engine, and the hourly cap
/// is rebuilt after a restart. The last 500 runs are kept.
/// </summary>
public sealed class ScoutHistoryStore
{
    public const int Kept = 500;
    private readonly ScoutPaths _paths;
    private readonly object _gate = new();
    private int _linesSinceTrim;

    public ScoutHistoryStore(ScoutPaths paths) => _paths = paths;

    /// <summary>Appends a run. Never throws: a history line that cannot be written is reported by the caller's event, not lost silently.</summary>
    public bool Append(ScoutRun run, out string? problem)
    {
        problem = null;
        lock (_gate)
        {
            try
            {
                if (_paths.FolderProblem() is { } folder) { problem = folder; return false; }
                byte[] line = Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(run, ScoutJson.Options) + "\n");
                if (!File.Exists(_paths.History)) SecretFiles.CreateProtected(_paths.History, line);
                else
                {
                    if (SafePaths.FindLink(_paths.History) is { } link) { problem = $"{link} is a link"; return false; }
                    using var fs = new FileStream(_paths.History, FileMode.Append, FileAccess.Write, FileShare.Read);
                    fs.Write(line, 0, line.Length);
                }
                if (++_linesSinceTrim >= Kept) { _linesSinceTrim = 0; Trim(); }
                return true;
            }
            catch (Exception ex) { problem = $"{ex.GetType().Name}: {ex.Message}"; return false; }
        }
    }

    /// <summary>The runs on record, newest first, each run once (its last line).</summary>
    public IReadOnlyList<ScoutRun> Read(int max = Kept)
    {
        var byId = new Dictionary<string, (int Order, ScoutRun Run)>(StringComparer.Ordinal);
        try
        {
            if (!File.Exists(_paths.History) || SafePaths.FindLink(_paths.History) is not null) return Array.Empty<ScoutRun>();
            string[] lines;
            using (var fs = new FileStream(_paths.History, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var reader = new StreamReader(fs, Encoding.UTF8))
                lines = reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            int order = 0;
            foreach (var l in lines)
            {
                ScoutRun? run;
                try { run = System.Text.Json.JsonSerializer.Deserialize<ScoutRun>(l, ScoutJson.Options); }
                catch { continue; }   // a torn last line after a crash
                if (run is null || run.RunId.Length == 0) continue;
                byId[run.RunId] = (order++, run);
            }
        }
        catch { return Array.Empty<ScoutRun>(); }
        return byId.Values.OrderByDescending(v => v.Order).Select(v => v.Run).Take(Math.Max(0, max)).ToArray();
    }

    private void Trim()
    {
        var keep = Read(Kept).Reverse().ToArray();
        var sb = new StringBuilder();
        foreach (var r in keep) sb.Append(System.Text.Json.JsonSerializer.Serialize(r, ScoutJson.Options)).Append('\n');
        SafePaths.ReplacePrivateFile(_paths.History, Encoding.UTF8.GetBytes(sb.ToString()));
    }

    /// <summary>
    /// How long ago a run that counts against the hourly cap began, or null when it no longer counts. One dated after now (the clock was
    /// ahead when it ran) counts as just now: for an hour at most, not until the clock has caught up with it.
    /// </summary>
    public static TimeSpan? AgeInCap(ScoutRun run, DateTime nowUtc)
    {
        if (!CountsAgainstCap(run)) return null;
        var age = nowUtc - run.TriggeredUtc;
        return age >= TimeSpan.FromHours(1) ? null : age < TimeSpan.Zero ? TimeSpan.Zero : age;
    }

    /// <summary>
    /// True when a run counts against the hourly cap: at least one host-level step was meant to run for real (it ran,
    /// failed, was waiting or was cancelled), not one that was skipped or only shown as a dry run.
    /// </summary>
    public static bool CountsAgainstCap(ScoutRun run)
        => !run.DryRun && run.Steps.Any(s => ScoutActions.IsHostLevel(s.Action) &&
                                             s.Outcome is ScoutStepOutcome.Pending or ScoutStepOutcome.Running or ScoutStepOutcome.Done
                                                 or ScoutStepOutcome.Failed or ScoutStepOutcome.Cancelled);
}
