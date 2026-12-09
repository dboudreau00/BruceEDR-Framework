using BruceEDR.Security;

namespace BruceEDR.Scout;

/// <summary>The kinds of reversible change a lockdown records.</summary>
public static class LockdownKinds
{
    /// <summary>A network adapter disabled by NetworkCut. Target: interface GUID.</summary>
    public const string Adapter = "adapter";
    /// <summary>A storage driver's Start value set to 4 by UsbLock. Target: USBSTOR or UASPStor.</summary>
    public const string UsbService = "usb-service";
    /// <summary>A USB mass-storage device node disabled by UsbLock. Target: device instance id.</summary>
    public const string UsbDevice = "usb-device";
    /// <summary>A removable-storage policy value set by UsbLock. Target: "{class guid}\Deny_Read".</summary>
    public const string StoragePolicy = "storage-policy";
    /// <summary>An Image File Execution Options Debugger value written by BlockImage. Target: "64\name" or "32\name".</summary>
    public const string ImageBlock = "image-block";
    /// <summary>Firewall isolation applied by IsolateHost. Target: "firewall".</summary>
    public const string Isolation = "isolation";
    /// <summary>RequireUnlock: no change, only the lockdown itself.</summary>
    public const string Marker = "require-unlock";
}

public static class LockdownStatus
{
    public const string Intent = "intent";
    public const string Applied = "applied";
    public const string RestoreFailed = "restore-failed";
}

/// <summary>One reversible change in the lockdown state.</summary>
public sealed record LockdownEntry
{
    public long Seq { get; init; }
    public string Kind { get; init; } = "";
    public string Target { get; init; } = "";
    /// <summary>What was there before the change, in the kind's own words ("3", "absent", "enabled").</summary>
    public string Previous { get; init; } = "";
    public string Status { get; init; } = LockdownStatus.Intent;
    /// <summary>Plain words for the banner ("network adapter 'Ethernet0' disabled"), plus what restore needs (an alias).</summary>
    public string Detail { get; init; } = "";
    public DateTime TimeUtc { get; init; }
}

/// <summary>The lockdown state file: what Scout changed, so unlock can undo exactly that.</summary>
public sealed record LockdownState
{
    public int Version { get; init; } = 1;
    public DateTime SinceUtc { get; init; }
    public string RuleId { get; init; } = "";
    public string RunId { get; init; } = "";
    public LockdownEntry[] Entries { get; init; } = Array.Empty<LockdownEntry>();
}

/// <summary>
/// The lockdown state on disk (<c>state.json</c>), written ahead of every change: an <c>intent</c> entry is replaced
/// atomically and flushed BEFORE the change is made, then updated to <c>applied</c>. A crash between the two leaves an
/// intent entry, which unlock undoes like an applied one. If the intent cannot be written the change is not made.
/// Every read-modify-write holds the machine-wide Scout mutex.
/// </summary>
public sealed class ScoutLockdownStore
{
    private static readonly TimeSpan LockWait = TimeSpan.FromSeconds(30);
    private readonly ScoutPaths _paths;

    public ScoutLockdownStore(ScoutPaths paths) => _paths = paths;

    public ScoutPaths Paths => _paths;

    /// <summary>Runs <paramref name="work"/> under the machine-wide Scout mutex. Re-entrant on the same thread.</summary>
    public T WithLock<T>(Func<T> work)
    {
        using var held = ScoutStateLock.Acquire(_paths.MutexName, LockWait, _paths.MutexOwnerAllowed);
        return work();
    }

    public void WithLock(Action work) => WithLock<object?>(() => { work(); return null; });

    /// <summary>The state, or null when no lockdown is recorded. Throws when the file exists but cannot be read.</summary>
    public LockdownState? Read()
    {
        if (!File.Exists(_paths.State)) return null;
        if (SafePaths.FindLink(_paths.State) is { } link) throw new IOException($"{link} is a link; the lockdown state is not read through it");
        var bytes = File.ReadAllBytes(_paths.State);
        var state = ScoutJson.Read<LockdownState>(bytes) ?? throw new IOException("the lockdown state file is empty");
        return state with { Entries = state.Entries ?? Array.Empty<LockdownEntry>() };
    }

    /// <summary>The state, or null; a file that cannot be read is returned as the reason in <paramref name="problem"/>.</summary>
    public LockdownState? TryRead(out string? problem)
    {
        problem = null;
        try { return Read(); }
        catch (Exception ex)
        {
            problem = $"the lockdown state file {_paths.State} could not be read ({ex.GetType().Name}: {ex.Message})";
            return null;
        }
    }

    private void Write(LockdownState state)
    {
        if (_paths.FolderProblem() is { } problem) throw new IOException("the Scout folder cannot be trusted: " + problem);
        SafePaths.ReplacePrivateFile(_paths.State, ScoutJson.Bytes(state));
    }

    /// <summary>
    /// Records the intent to make a change, durably, and returns its sequence number. Throws when it cannot be
    /// recorded: the caller must then not make the change.
    /// </summary>
    public long AddIntent(string ruleId, string runId, string kind, string target, string previous, string detail, DateTime nowUtc)
        => WithLock(() =>
        {
            var state = Read() ?? new LockdownState { SinceUtc = nowUtc, RuleId = ruleId, RunId = runId };
            long seq = state.Entries.Length == 0 ? 1 : state.Entries.Max(e => e.Seq) + 1;
            var entry = new LockdownEntry
            {
                Seq = seq, Kind = kind, Target = target, Previous = previous, Status = LockdownStatus.Intent, Detail = detail, TimeUtc = nowUtc
            };
            Write(state with { Entries = state.Entries.Append(entry).ToArray() });
            return seq;
        });

    /// <summary>Marks an entry applied. Returns false (the change is made, the step is done with a warning) when the update fails.</summary>
    public bool MarkApplied(long seq) => Update(seq, e => e with { Status = LockdownStatus.Applied });

    public bool MarkRestoreFailed(long seq, string reason)
        => Update(seq, e => e with { Status = LockdownStatus.RestoreFailed, Detail = StripReason(e.Detail) + " | restore failed: " + reason });

    /// <summary>Updates the record of an entry whose target changed (an adapter alias learned later); best effort.</summary>
    public bool Update(long seq, Func<LockdownEntry, LockdownEntry> change)
    {
        try
        {
            return WithLock(() =>
            {
                var state = Read();
                if (state is null || !state.Entries.Any(e => e.Seq == seq)) return false;
                Write(state with { Entries = state.Entries.Select(e => e.Seq == seq ? change(e) : e).ToArray() });
                return true;
            });
        }
        catch { return false; }
    }

    /// <summary>Removes a restored entry; deletes the file when nothing is left.</summary>
    public void Remove(long seq) => WithLock(() =>
    {
        var state = Read();
        if (state is null) return;
        var left = state.Entries.Where(e => e.Seq != seq).ToArray();
        if (left.Length == 0) SafePaths.DeleteFile(_paths.State);
        else Write(state with { Entries = left });
    });

    /// <summary>Deletes an empty state file. Never deletes one that still lists a change.</summary>
    public void DeleteIfEmpty() => WithLock(() =>
    {
        var state = Read();
        if (state is not null && state.Entries.Length == 0) SafePaths.DeleteFile(_paths.State);
    });

    private static string StripReason(string detail)
    {
        int i = detail.IndexOf(" | restore failed: ", StringComparison.Ordinal);
        return i < 0 ? detail : detail[..i];
    }

    /// <summary>The banner line of an entry: its plain-words part.</summary>
    public static string Describe(LockdownEntry e)
    {
        string d = e.Detail;
        int i = d.IndexOf(" | ", StringComparison.Ordinal);
        string head = i < 0 ? d : d[..i];
        if (head.Length == 0) head = $"{e.Kind} {e.Target}";
        return e.Status switch
        {
            LockdownStatus.Intent => head + " (recorded before the change; it may or may not have been made)",
            LockdownStatus.RestoreFailed => head + " (unlock could not undo it: " + (d.Contains("restore failed: ") ? d[(d.IndexOf("restore failed: ", StringComparison.Ordinal) + 16)..] : "") + ")",
            _ => head
        };
    }
}
