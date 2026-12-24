using System.Globalization;
using System.Text;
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
/// <para>
/// While the record exists, a marker (<see cref="ScoutPaths.LockdownMarker"/>) says so too, and nothing more: it holds no secret and no
/// list of changes, any account may read it and only SYSTEM and Administrators change it. The installer looks for it before it
/// removes Scout, from a window that is not elevated and so cannot see the private folder (#102). The record stays the truth: the marker
/// is written after it and removed before it, so the worst a crash leaves is a record without a marker, which the installer's later check
/// (run as SYSTEM) still refuses on, and <see cref="SyncMarker"/> puts right. A marker that cannot be written never stops a change.
/// </para>
/// </summary>
public sealed class ScoutLockdownStore
{
    private static readonly TimeSpan LockWait = TimeSpan.FromSeconds(30);
    private readonly ScoutPaths _paths;

    public ScoutLockdownStore(ScoutPaths paths) => _paths = paths;

    public ScoutPaths Paths => _paths;

    private volatile string? _markerProblem;

    /// <summary>
    /// Why the marker could not be kept right at the last attempt (a link where its folder should be, a folder a standard user
    /// owns, a write that failed), or null. The lockdown itself is recorded all the same; only the installer's early warning is missing.
    /// </summary>
    public string? MarkerProblem => _markerProblem;

    /// <summary>Runs <paramref name="work"/> under the machine-wide Scout mutex. Re-entrant on the same thread.</summary>
    public T WithLock<T>(Func<T> work)
    {
        using var held = ScoutStateLock.Acquire(_paths.MutexName, LockWait, _paths.MutexOwnerAllowed, _paths.LockScope);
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
        Retry(() => SafePaths.ReplacePrivateFile(_paths.State, ScoutJson.Bytes(state)));
        PublishMarker(state.SinceUtc);
    }

    /// <summary>
    /// Windows refuses to replace or delete a file while another program has it open, and the app, the core and the service all read the
    /// record for their status every few seconds. Such a read lasts a moment, so a refused write is tried again for about half a second.
    /// </summary>
    private static void Retry(Action write)
    {
        for (int attempt = 1; ; attempt++)
        {
            try { write(); return; }
            catch (IOException) when (attempt < 10) { Thread.Sleep(50); }
        }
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

    /// <summary>
    /// After a change was made: false when its entry is gone (an unlock ran meanwhile), true when it is there, and null when that cannot be
    /// told or written. With <paramref name="applied"/> the entry is marked applied. An entry is known by what it changes as well as by
    /// its number, because a new lockdown counts from 1 again.
    /// </summary>
    internal bool? Settle(long seq, string kind, string target, bool applied)
    {
        try
        {
            return WithLock<bool?>(() =>
            {
                var state = Read();
                if (state is null || !state.Entries.Any(e => Is(e, seq, kind, target))) return false;
                if (applied)
                    Write(state with { Entries = state.Entries.Select(e => Is(e, seq, kind, target) ? e with { Status = LockdownStatus.Applied } : e).ToArray() });
                return true;
            });
        }
        catch { return null; }
    }

    private static bool Is(LockdownEntry e, long seq, string kind, string target) => e.Seq == seq && e.Kind == kind && e.Target == target;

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
    public void Remove(long seq) => Remove(e => e.Seq == seq);

    /// <summary>Removes several restored entries with one write, or with a delete when nothing is left.</summary>
    internal void Remove(IReadOnlyCollection<long> seqs) => Remove(e => seqs.Contains(e.Seq));

    /// <summary>Removes the entry of a change that was not made, and never one of a later lockdown that has the same number.</summary>
    internal void Remove(long seq, string kind, string target) => Remove(e => Is(e, seq, kind, target));

    private void Remove(Func<LockdownEntry, bool> which) => WithLock(() =>
    {
        var state = Read();
        if (state is null) return;
        var left = state.Entries.Where(e => !which(e)).ToArray();
        if (left.Length == state.Entries.Length) return;
        if (left.Length == 0) DeleteState();
        else Write(state with { Entries = left });
    });

    /// <summary>
    /// Deletes an empty state file. Never deletes one that still lists a change. With no state file at all it puts the marker right
    /// (a record deleted by hand leaves no lockdown for it to speak of).
    /// </summary>
    public void DeleteIfEmpty() => WithLock(() =>
    {
        var state = Read();
        if (state is not null && state.Entries.Length == 0) DeleteState();
        else if (state is null) SyncMarker();
    });

    /// <summary>Deletes the record. The marker goes first, so a marker never outlives the record it speaks for.</summary>
    private void DeleteState()
    {
        RemoveMarker();
        Retry(() => SafePaths.DeleteFile(_paths.State));
    }

    // ------------------------------------------------------------------ the marker the installer reads

    /// <summary>
    /// Makes the marker say what the record says: present while a record exists, absent while none does. Called by the engine on
    /// its 30 s tick and by unlock, so a marker left behind or missing (an upgrade from a version that kept none, a record deleted by
    /// hand, a failed write) is put right. Does nothing, and takes no lock, when they already agree; leaves the marker alone when
    /// whether a record exists cannot be told (a process without the rights to see the private folder). Never throws.
    /// </summary>
    public void SyncMarker()
    {
        try
        {
            if (StateExists() is not { } exists) return;
            if (exists == File.Exists(_paths.LockdownMarker) && _markerProblem is null) return;
            WithLock(() =>
            {
                if (StateExists() is true) PublishMarker(StateSince());
                else if (StateExists() is false) RemoveMarker();
            });
        }
        catch (Exception ex) { _markerProblem = $"the lockdown marker could not be put right ({ex.GetType().Name}: {ex.Message})"; }
    }

    private void PublishMarker(DateTime sinceUtc)
    {
        try
        {
            if (_paths.PublicFolderProblem() is { } problem) { _markerProblem = problem; return; }
            SafePaths.ReplaceReadableFile(_paths.LockdownMarker, MarkerBytes(sinceUtc));
            _markerProblem = null;
        }
        catch (Exception ex) { _markerProblem = $"{_paths.LockdownMarker} could not be written ({ex.GetType().Name}: {ex.Message})"; }
    }

    private void RemoveMarker()
    {
        try
        {
            SafePaths.DeleteFile(_paths.LockdownMarker);
            _markerProblem = null;
        }
        catch (Exception ex) { _markerProblem = $"{_paths.LockdownMarker} could not be removed ({ex.GetType().Name}: {ex.Message})"; }
    }

    /// <summary>True when the record file exists, false when it does not, null when that cannot be told (a missing file is the only safe "no").</summary>
    private bool? StateExists()
    {
        try { _ = File.GetAttributes(_paths.State); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
        catch { return null; }
    }

    private DateTime StateSince()
    {
        var state = TryRead(out _);
        return state is not null && state.SinceUtc != default ? state.SinceUtc : DateTime.UtcNow;
    }

    /// <summary>What the marker says: that a lockdown is in force and since when, and how to lift it. Nothing else, so nothing in it is secret.</summary>
    internal static byte[] MarkerBytes(DateTime sinceUtc) => new UTF8Encoding(false).GetBytes(
        "A BruceEDR Scout lockdown has been in force since " + sinceUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture) + ".\r\n" +
        "This note holds nothing else, and the installer only looks for it. To lift the lockdown, run BruceEDR.Scout.exe --scout-unlock as an administrator.\r\n");

    internal static string StripReason(string detail)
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
