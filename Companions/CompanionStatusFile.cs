using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BruceEDR.Security;

namespace BruceEDR.Companions;

/// <summary>States a companion reports about itself.</summary>
public static class CompanionStates
{
    public const string Starting = "starting";
    public const string Running = "running";
    /// <summary>Running, but something it should do is not working (the reason is in <see cref="CompanionStatus.LastProblem"/>).</summary>
    public const string Degraded = "degraded";
    public const string Stopping = "stopping";
}

/// <summary>What a companion writes about itself every few seconds to <c>companions\&lt;name&gt;.status.json</c>. Never a secret.</summary>
public sealed record CompanionStatus
{
    public string Name { get; init; } = "";
    public string Version { get; init; } = "";
    public int Pid { get; init; }
    public DateTime StartedUtc { get; init; }
    public DateTime WrittenUtc { get; init; }
    /// <summary>One of <see cref="CompanionStates"/>.</summary>
    public string State { get; init; } = CompanionStates.Starting;
    /// <summary>"connected" when the core's hub answers, "retrying" while it does not. A companion works without the core where it can.</summary>
    public string Hub { get; init; } = "retrying";
    public string? HubVersion { get; init; }
    /// <summary>The number of the last core event the companion handled; 0 before the first.</summary>
    public long LastEventSeq { get; init; }
    public Dictionary<string, long> Counters { get; init; } = new();
    public string? LastProblem { get; init; }
    /// <summary>One line from the companion about what it is doing (its own <see cref="ICompanion.StatusDetail"/>).</summary>
    public string? Detail { get; init; }
}

public enum CompanionFreshness
{
    /// <summary>Written in the last 20 seconds and its process still exists.</summary>
    Fresh,
    /// <summary>Written, but not recently or its process is gone: the companion is not running now.</summary>
    Stale,
    /// <summary>No status file: the companion was never installed or never ran.</summary>
    Missing,
    /// <summary>The file is not a status file (cut off, edited, not JSON).</summary>
    Damaged,
    /// <summary>The file exists and this account cannot read it (it is for SYSTEM and Administrators).</summary>
    Unreadable
}

public sealed record CompanionStatusReading(CompanionFreshness Freshness, CompanionStatus? Status, string? Problem)
{
    /// <summary>True when the companion is running now.</summary>
    public bool Running => Freshness == CompanionFreshness.Fresh;
}

/// <summary>Reads and writes the status files. The reader is what the core, the desktop app and the doctor use, and it never throws.</summary>
public static class CompanionStatusFile
{
    /// <summary>A status written longer ago than this is stale.</summary>
    public static readonly TimeSpan FreshFor = TimeSpan.FromSeconds(20);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    /// <summary>The status of the companion called <paramref name="name"/> on this PC.</summary>
    public static CompanionStatusReading Read(string name) => Read(CompanionPaths.Machine, name);

    public static CompanionStatusReading Read(CompanionPaths paths, string name, DateTime? nowUtc = null, Func<int, DateTime?, bool>? processExists = null)
    {
        string path = paths.StatusFile(name);
        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(path);
        }
        // Not asked with File.Exists first: it says "not there" of a file this account may not see, and a running companion was "not installed".
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return new CompanionStatusReading(CompanionFreshness.Missing, null, null);
        }
        catch (UnauthorizedAccessException)
        {
            return new CompanionStatusReading(CompanionFreshness.Unreadable, null, "this account cannot read the status file; run as administrator");
        }
        catch (Exception ex)
        {
            return new CompanionStatusReading(CompanionFreshness.Unreadable, null, $"{ex.GetType().Name}: {ex.Message}");
        }

        CompanionStatus? status;
        try { status = JsonSerializer.Deserialize<CompanionStatus>(bytes, Json); }
        catch (Exception ex) { return new CompanionStatusReading(CompanionFreshness.Damaged, null, "the status file is not valid: " + ex.Message); }
        if (status is null || string.IsNullOrWhiteSpace(status.Name) || status.WrittenUtc == default)
            return new CompanionStatusReading(CompanionFreshness.Damaged, null, "the status file is empty or incomplete");
        if (!string.Equals(status.Name, name, StringComparison.OrdinalIgnoreCase))
            return new CompanionStatusReading(CompanionFreshness.Damaged, null, $"the status file says it is '{status.Name}', not '{name}'");

        status = status with { Counters = status.Counters ?? new Dictionary<string, long>() };
        var now = nowUtc ?? DateTime.UtcNow;
        bool recent = now - status.WrittenUtc.ToUniversalTime() <= FreshFor && status.WrittenUtc.ToUniversalTime() <= now + TimeSpan.FromSeconds(5);
        bool alive = (processExists ?? ProcessExists)(status.Pid, status.StartedUtc);
        return new CompanionStatusReading(recent && alive ? CompanionFreshness.Fresh : CompanionFreshness.Stale, status, null);
    }

    /// <summary>Writes the status (replacing the file whole, with its access list set from the start). Never throws; false, with the reason, when it failed.</summary>
    public static bool TryWrite(CompanionPaths paths, CompanionStatus status, out string? problem)
    {
        problem = null;
        try
        {
            if (paths.FolderProblem() is { } folder) { problem = folder; return false; }
            SafePaths.ReplacePrivateFile(paths.StatusFile(status.Name), JsonSerializer.SerializeToUtf8Bytes(status, Json));
            return true;
        }
        catch (Exception ex) { problem = $"{ex.GetType().Name}: {ex.Message}"; return false; }
    }

    /// <summary>True when a process with this id exists and started no later than the companion says it did (a reused id is another process).</summary>
    internal static bool ProcessExists(int pid, DateTime? startedUtc)
    {
        if (pid <= 0) return false;
        try
        {
            using var p = Process.GetProcessById(pid);
            if (p.HasExited) return false;
            if (startedUtc is { } started)
            {
                try { return p.StartTime.ToUniversalTime() <= started.ToUniversalTime() + TimeSpan.FromSeconds(5); }
                catch { return true; }                       // the start time of a protected process cannot be read: it exists
            }
            return true;
        }
        catch (ArgumentException) { return false; }
        catch { return false; }
    }

    /// <summary>The plain-words line the console, the doctor and the app show for a reading.</summary>
    public static string Describe(string name, CompanionStatusReading r) => r.Freshness switch
    {
        CompanionFreshness.Missing => $"{name}: not installed, or it has never run",
        CompanionFreshness.Damaged => $"{name}: its status file is damaged ({r.Problem})",
        CompanionFreshness.Unreadable => $"{name}: status unknown ({r.Problem})",
        CompanionFreshness.Stale => $"{name}: not running (last seen {r.Status!.WrittenUtc.ToUniversalTime():yyyy-MM-dd HH:mm:ss} UTC)",
        _ => $"{name}: {r.Status!.State}, version {r.Status.Version}, core {(r.Status.Hub == "connected" ? "connected" : "not connected")}" +
             (string.IsNullOrWhiteSpace(r.Status.LastProblem) ? "" : $", problem: {r.Status.LastProblem}")
    };
}
