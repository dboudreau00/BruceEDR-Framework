using BruceEDR.Configuration;
using BruceEDR.Telemetry;

namespace BruceEDR.Scout;

/// <summary>
/// The reversible host-level steps (BlockImage, IsolateHost, NetworkCut, UsbLock, RequireUnlock), their drift check
/// and re-application, and unlock. Every change is recorded in the lockdown state BEFORE it is made (write-ahead);
/// if the record cannot be written the change is not made. Unlock restores in reverse order, each entry on its own,
/// and keeps the ones that failed.
/// </summary>
public sealed class ScoutLockdownManager
{
    public const int MaxReappliesPerHour = 5;
    private const long HourMillis = 60 * 60 * 1000;

    private readonly ScoutLockdownStore _store;
    private readonly IScoutActuators _act;
    private readonly Action<BruceEvent> _event;
    private readonly Func<DateTime> _now;
    private readonly object _gate = new();
    private readonly Dictionary<string, List<long>> _reapplied = new(StringComparer.Ordinal);
    private readonly HashSet<string> _stopped = new(StringComparer.Ordinal);
    private readonly HashSet<string> _reportedDrift = new(StringComparer.Ordinal);
    private readonly HashSet<string> _offAtRestart = new(StringComparer.OrdinalIgnoreCase);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, RunLockdown?> _runs = new(StringComparer.Ordinal);
    private string _countersOf = "";
    private IReadOnlyList<string> _drift = Array.Empty<string>();
    private bool _markerReported;

    public ScoutLockdownManager(ScoutLockdownStore store, IScoutActuators actuators, Action<BruceEvent> emit, Func<DateTime>? now = null)
    {
        _store = store;
        _act = actuators;
        _event = emit;
        _now = now ?? (() => DateTime.UtcNow);
    }

    public ScoutLockdownStore Store => _store;

    /// <summary>The drift lines found at the last check (what is no longer in force, and what Scout did about it).</summary>
    public IReadOnlyList<string> Drift { get { lock (_gate) return _drift; } }

    // ------------------------------------------------------------------ an unlock ends what a run still had planned

    /// <summary>The lockdown a run made changes in: when it began, and how many of its changes an unlock had already failed to undo.</summary>
    private sealed record RunLockdown(DateTime SinceUtc, int NotUndone);

    private static readonly RunLockdown CalledOff = new(DateTime.MinValue, 0);

    internal const string CalledOffMessage = "called off: the lockdown was unlocked";

    /// <summary>A run starts: from its first recorded change on, <see cref="UnlockedSince"/> tells whether the owner has unlocked.</summary>
    public void BeginRun(string runId) => _runs[runId] = null;

    public void EndRun(string runId) => _runs.TryRemove(runId, out _);

    /// <summary>Remembers the lockdown that is in force as the run's own, the first time only.</summary>
    public void NoteLockdown(string runId)
    {
        if (!_runs.TryGetValue(runId, out var known) || known is not null) return;
        if (_store.TryRead(out _) is { } state) _runs[runId] = new RunLockdown(state.SinceUtc, NotUndone(state));
    }

    /// <summary>
    /// True when the lockdown the run took part in was unlocked since. The unlock runs in another program and leaves its trace only in the
    /// record: it is gone, or another one, or it now lists a change the unlock could not undo. A record that cannot be read says nothing.
    /// </summary>
    public bool UnlockedSince(string runId)
    {
        if (!_runs.TryGetValue(runId, out var known) || known is null) return false;
        if (ReferenceEquals(known, CalledOff)) return true;
        var state = _store.TryRead(out var problem);
        if (problem is not null || (state is not null && state.SinceUtc == known.SinceUtc && NotUndone(state) <= known.NotUndone)) return false;
        _runs[runId] = CalledOff;
        return true;
    }

    private static int NotUndone(LockdownState state) => state.Entries.Count(e => e.Status == LockdownStatus.RestoreFailed);

    // ------------------------------------------------------------------ write-ahead

    private ScoutActResult Change(ScoutMatch m, string kind, string target, string previous, string detail, Func<ScoutActResult> apply)
    {
        long seq;
        try
        {
            seq = _store.WithLock(() => UnlockedSince(m.RunId) ? 0 : _store.AddIntent(m.RuleId, m.RunId, kind, target, previous, detail, _now()));
        }
        catch (Exception ex)
        {
            if (ex is ScoutLockSquattedException) _event(new BruceEvent { Level = "ERROR", Trigger = "Scout state lock squatted", Message = "Scout: " + ex.Message });
            return ScoutActResult.Failed($"not done: the change could not be recorded in the lockdown state first ({ex.GetType().Name}: {ex.Message}), " +
                                         "and Scout never makes a change it could not undo");
        }
        if (seq == 0) return ScoutActResult.Failed(CalledOffMessage);
        ReportMarkerProblem();
        var entry = new LockdownEntry { Seq = seq, Kind = kind, Target = target, Previous = previous, Status = LockdownStatus.Applied, Detail = detail };
        ScoutActResult r;
        try { r = apply(); }
        catch (Exception ex) { r = ScoutActResult.Failed($"{ex.GetType().Name}: {ex.Message}"); }
        bool made = r.Ok;
        if (!r.Ok)
        {
            // A step can report a failure although Windows made the change (a tool ended at its time limit). The record goes only when it did not.
            try { made = InForce(entry) == true; } catch { made = false; }
            if (!made && !r.MayStillRun)
            {
                try { _store.Remove(seq, kind, target); } catch { /* an intent entry left behind is undone by unlock; harmless */ }
                return r;
            }
            r = r with { Message = r.Message + (made ? " (reported as failed, but the change is in force; unlock undoes it)" : " (it stays recorded, so unlock undoes it if it was made)") };
        }
        bool? recorded;
        try
        {
            recorded = _store.WithLock(() =>
            {
                var there = _store.Settle(seq, kind, target, made);
                if (there != false) NoteLockdown(m.RunId);
                return there;
            });
        }
        catch { recorded = null; }
        if (recorded == false) return UndoAfterUnlock(m, entry);
        return recorded == true || !r.Ok ? r
            : r with { Message = r.Message + " (warning: the lockdown state still says 'intent' for it; unlock undoes it all the same)" };
    }

    /// <summary>
    /// The owner unlocked while a change was being made: the unlock undid what was recorded, and the change landed after it, with no
    /// record. It is undone at once, because the right password ends the lockdown. It is recorded again first, so that a change that
    /// cannot be undone now still shows as a lockdown that can be unlocked.
    /// </summary>
    private ScoutActResult UndoAfterUnlock(ScoutMatch m, LockdownEntry e)
    {
        if (_runs.ContainsKey(m.RunId)) _runs[m.RunId] = CalledOff;
        long again = 0;
        try { again = _store.AddIntent(m.RuleId, m.RunId, e.Kind, e.Target, e.Previous, e.Detail, _now()); } catch { /* it is undone all the same */ }
        ScoutActResult back;
        try { back = Restore(e); } catch (Exception ex) { back = ScoutActResult.Failed($"{ex.GetType().Name}: {ex.Message}"); }
        const string when = "the lockdown was unlocked while this change was being made";
        if (!back.Ok)
            return ScoutActResult.Failed($"{when}, and it could not be undone again: {back.Message}; " +
                                         (again > 0 ? "it is recorded, so unlock once more" : "it could not be recorded either, so undo it by hand as docs/SCOUT.md says"));
        if (again > 0) try { _store.Remove(again, e.Kind, e.Target); } catch { /* the entry stays; one more unlock clears it */ }
        return ScoutActResult.Failed($"called off: {when}, so it was undone again ({back.Message})");
    }

    /// <summary>
    /// The note the installer reads (<see cref="ScoutLockdownStore.MarkerProblem"/>) is a convenience: the record is the truth, so a note
    /// that cannot be written never stops a change. It is said once, as a warning, because the installer then shows only its
    /// general "ended prematurely" page when it refuses to remove Scout (the reason is in its log).
    /// </summary>
    private void ReportMarkerProblem()
    {
        if (_store.MarkerProblem is not { } problem || _markerReported) return;
        _markerReported = true;
        _event(new BruceEvent
        {
            Level = "WARN", Trigger = "Scout lockdown marker",
            Message = $"Scout: the lockdown is recorded, but the note the installer reads to say so could not be kept ({problem}). " +
                      "Removing Scout is still refused while the lockdown lasts; the installer then shows its reason only in its log."
        });
    }

    private static string Join(IEnumerable<ScoutActResult> parts, string none)
    {
        var list = parts.ToList();
        return list.Count == 0 ? none : string.Join("; ", list.Select(p => p.Message));
    }

    private static ScoutActResult Combine(IReadOnlyList<ScoutActResult> parts, string none)
        => parts.Count > 0 && parts.All(p => p.Ok) ? ScoutActResult.Done(Join(parts, none))
            : parts.Count == 0 ? ScoutActResult.Done(none)
            : ScoutActResult.Failed(Join(parts, none));

    // ------------------------------------------------------------------ the steps

    /// <summary>BlockImage: an IFEO Debugger value naming a file that does not exist, for each name, in both registry views.</summary>
    public ScoutActResult BlockImage(ScoutMatch m, IReadOnlyList<string> names, string blockedPath)
    {
        foreach (var name in names)
        foreach (bool wow64 in new[] { false, true })
        {
            string? existing = _act.ImageDebugger(name, wow64);
            if (existing is not null && !string.Equals(existing, blockedPath, StringComparison.OrdinalIgnoreCase))
                return ScoutActResult.Failed($"refused: {name} already has an Image File Execution Options Debugger value " +
                                             $"({(wow64 ? "32" : "64")}-bit view), and Scout never overwrites one");
        }
        var parts = new List<ScoutActResult>();
        foreach (var name in names)
        foreach (bool wow64 in new[] { false, true })
        {
            if (_act.ImageDebugger(name, wow64) is not null) continue;   // already Scout's
            string view = wow64 ? "32" : "64";
            parts.Add(Change(m, LockdownKinds.ImageBlock, view + "\\" + name, "absent",
                $"{name} blocked from starting ({view}-bit registry view) | value={blockedPath}",
                () => { _act.SetImageDebugger(name, wow64, blockedPath); return ScoutActResult.Done($"{name} blocked ({view}-bit view)"); }));
        }
        return Combine(parts, "every name was already blocked by Scout");
    }

    /// <summary>What the record already holds of one kind: a second match during a lockdown says so instead of failing or adding it again.</summary>
    private LockdownEntry[] Recorded(string kind)
        => _store.TryRead(out _)?.Entries.Where(e => e.Kind == kind).ToArray() ?? Array.Empty<LockdownEntry>();

    /// <summary>IsolateHost: the existing firewall isolation with the configured allowlist.</summary>
    public ScoutActResult Isolate(ScoutMatch m, IReadOnlyList<string> allowlist)
    {
        if (allowlist.Count == 0)
            return ScoutActResult.Failed("refused: response.isolationAllowlist is empty, and isolation never cuts every address");
        if (_act.IsIsolated() == true && Recorded(LockdownKinds.Isolation).Length > 0)
            return ScoutActResult.Done("the host is already isolated by this lockdown; unlock lifts it");
        if (_act.IsIsolated() == true)
            return ScoutActResult.Done("the host was already isolated; Scout did not record it, so unlock leaves that isolation in place");
        return Change(m, LockdownKinds.Isolation, "firewall", "not isolated",
            $"host isolated by the firewall ({allowlist.Count} allowed address(es)) | allow={string.Join(",", allowlist)}",
            () => _act.Isolate(allowlist));
    }

    /// <summary>NetworkCut: disables the chosen hardware adapters, each recorded by interface GUID first.</summary>
    public ScoutActResult NetworkCut(ScoutMatch m, IReadOnlyList<string>? names)
    {
        var chosen = ScoutChoices.AdaptersToCut(_act.Adapters(), names, out var unmatched);
        // Windows may leave a disabled adapter out of its list. A name it no longer knows is no mistake when this lockdown cut that adapter.
        if (unmatched.Count > 0)
        {
            var cut = Recorded(LockdownKinds.Adapter).Where(e => Guid.TryParse(e.Target, out var id) && _act.AdapterDisabled(id) == true).ToArray();
            unmatched = unmatched.Where(name => !cut.Any(e => string.Equals(Field(e.Detail, "alias"), name, StringComparison.OrdinalIgnoreCase) ||
                                                              (Guid.TryParse(name, out var named) && Guid.Parse(e.Target) == named))).ToArray();
        }
        if (unmatched.Count > 0)
            return ScoutActResult.Failed($"no adapter is named {string.Join(", ", unmatched.Select(u => $"'{u}'"))}; nothing was disabled");
        // Only adapters that are up are chosen, so after this lockdown's own cut there is none. It counts only while one it disabled still is.
        if (chosen.Count == 0 && Recorded(LockdownKinds.Adapter).Any(e => Guid.TryParse(e.Target, out var id) && _act.AdapterDisabled(id) == true))
            return ScoutActResult.Done("the network is already cut by this lockdown; unlock brings it back");
        if (chosen.Count == 0)
            return ScoutActResult.Failed("no enabled hardware network adapter was found to disable; the network was not cut");
        var parts = new List<ScoutActResult>();
        foreach (var a in chosen)
        {
            if (_act.AdapterDisabled(a.InterfaceGuid) == true) continue;
            parts.Add(Change(m, LockdownKinds.Adapter, a.InterfaceGuid.ToString("D"), "enabled",
                $"network adapter '{a.Alias}' disabled | alias={a.Alias};ifIndex={a.IfIndex};pnp={a.PnpInstanceId}",
                () => { var r = _act.DisableAdapter(a); return r with { Message = r.Ok ? $"adapter '{a.Alias}' disabled" : $"adapter '{a.Alias}': {r.Message}" }; }));
        }
        return Combine(parts, "every chosen adapter was already disabled");
    }

    /// <summary>UsbLock: storage drivers stop loading, connected storage optionally disabled, removable storage optionally denied.</summary>
    public ScoutActResult UsbLock(ScoutMatch m, bool denyRemovableStorage, bool includeConnected)
    {
        bool? onUsb = _act.SystemDiskOnUsb(out string disk);
        if (onUsb != false)
            return ScoutActResult.Failed(onUsb == true
                ? $"refused: Windows itself runs from a USB disk ({disk}); blocking USB storage would make this machine unbootable"
                : $"refused: whether Windows runs from a USB disk could not be checked ({disk}), so USB storage is left alone");
        var parts = new List<ScoutActResult>();
        var present = ScoutChoices.StorageDevices(_act.Devices()).Select(d => d.InstanceId).ToArray();
        foreach (var svc in ScoutChoices.StorageServices)
        {
            int? prev = _act.ServiceStart(svc);
            if (prev is null) { parts.Add(ScoutActResult.Done($"{svc} is not installed")); continue; }
            if (prev == 4) continue;
            parts.Add(Change(m, LockdownKinds.UsbService, svc, prev.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
                $"USB storage driver {svc} set not to load (Start was {prev}) | present={(includeConnected ? "" : string.Join(",", present))}",
                () => { _act.SetServiceStart(svc, 4); return ScoutActResult.Done($"{svc} will not load"); }));
        }
        if (includeConnected)
        {
            foreach (var id in present)
                parts.Add(DisableStorageDevice(m, id));
        }
        if (denyRemovableStorage)
        {
            foreach (var cls in ScoutChoices.RemovableStorageClasses)
            foreach (var value in new[] { "Deny_Read", "Deny_Write" })
            {
                int? prev = _act.StoragePolicy(cls, value);
                if (prev == 1) continue;
                string was = prev is null ? "absent" : prev.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
                parts.Add(Change(m, LockdownKinds.StoragePolicy, cls + "\\" + value, was,
                    $"removable storage policy {value} set for {cls}",
                    () => { _act.SetStoragePolicy(cls, value, 1); return ScoutActResult.Done($"{value} set for {cls}"); }));
            }
        }
        return Combine(parts, "USB storage was already blocked");
    }

    private ScoutActResult DisableStorageDevice(ScoutMatch m, string id)
    {
        if (_act.DeviceDisabled(id) == true) return ScoutActResult.Done($"{id} was already disabled");
        bool restart = false;
        var r = Change(m, LockdownKinds.UsbDevice, id, "enabled", $"USB storage device {id} disabled",
            () => { var d = _act.DisableDevice(id, out restart); return d; });
        OffAtRestart(id, r.Ok && restart);
        if (r.Ok && restart)
            return ScoutActResult.Failed($"{id}: Windows will disable it at the next restart (a volume on it is open)");
        return r;
    }

    /// <summary>
    /// Remembers that Windows switches a device off only at the next restart, because it was in use. Until then it works, and that is
    /// nobody's doing. The restart itself ends this program, and the note with it.
    /// </summary>
    private void OffAtRestart(string id, bool waits)
    {
        lock (_gate) { if (waits) _offAtRestart.Add(id); else _offAtRestart.Remove(id); }
    }

    /// <summary>RequireUnlock: a lockdown entry with no change, so the machine shows LOCKDOWN until it is unlocked.</summary>
    public ScoutActResult RequireUnlock(ScoutMatch m)
        => !UnlockedSince(m.RunId) && Recorded(LockdownKinds.Marker).Length > 0
            ? ScoutActResult.Done("the PC is already in a lockdown that stays until the unlock password is entered")
            : Change(m, LockdownKinds.Marker, "lockdown", "", $"lockdown required by rule '{m.RuleId}' (no change to the machine)",
            () => ScoutActResult.Done("lockdown recorded; it stays until the unlock password is entered"));

    /// <summary>True while the lockdown holds a UsbLock, so the disk arrival watcher must run.</summary>
    public bool HoldsUsbLock()
        => _store.TryRead(out _) is { } state && UsbLockOf(state).Length > 0;

    /// <summary>The entries that say USB storage is locked. One an unlock could not undo is no longer a reason to lock anything more.</summary>
    private static LockdownEntry[] UsbLockOf(LockdownState state)
        => state.Entries.Where(e => e.Kind == LockdownKinds.UsbService && e.Status != LockdownStatus.RestoreFailed).ToArray();

    /// <summary>
    /// A disk arrived while UsbLock holds: disables every USB storage device node that is not disabled, not recorded and
    /// was not already plugged in when the lock was made without includeConnected. One ACTION event each. Every device is checked
    /// against the record and disabled under the state lock, so an unlock in progress is waited for and not undone; the lock is let go
    /// between two devices, so an unlock never waits for all of them.
    /// </summary>
    public void OnDiskArrival()
    {
        if (!HoldsUsbLock()) return;
        foreach (var d in ScoutChoices.StorageDevices(_act.Devices()))
            _store.WithLock(() => DisableArrived(d));
    }

    private void DisableArrived(ScoutDevice d)
    {
        var state = _store.TryRead(out _);
        if (state is null) return;
        var usb = UsbLockOf(state);
        if (usb.Length == 0) return;
        var exempt = usb.SelectMany(e => Field(e.Detail, "present").Split(',', StringSplitOptions.RemoveEmptyEntries)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var recorded = state.Entries.Where(e => e.Kind == LockdownKinds.UsbDevice).Select(e => e.Target).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var m = new ScoutMatch { RuleId = state.RuleId, RunId = state.RunId };
        if (exempt.Contains(d.InstanceId) || recorded.Contains(d.InstanceId) || _act.DeviceDisabled(d.InstanceId) == true) return;
        var r = DisableStorageDevice(m, d.InstanceId);
        _event(new BruceEvent
        {
            Trigger = r.Ok ? "Scout step done" : "Scout step failed",
            Reasons = new[] { "rule: " + state.RuleId, "run: " + state.RunId, "device: " + d.InstanceId },
            Message = $"Scout UsbLock: a USB storage device was plugged in while the lockdown holds: {r.Message}"
        });
    }

    // ------------------------------------------------------------------ drift

    /// <summary>True when the change an entry records is still in force, false when it is not, null when that cannot be read.</summary>
    internal bool? InForce(LockdownEntry e) => e.Kind switch
    {
        LockdownKinds.ImageBlock => ImageTarget(e.Target) is var (name, wow64) && _act.ImageDebugger(name, wow64) is { } v
            ? string.Equals(v, Field(e.Detail, "value"), StringComparison.OrdinalIgnoreCase) : false,
        LockdownKinds.Isolation => _act.IsIsolated(),
        LockdownKinds.Adapter => Guid.TryParse(e.Target, out var g) ? _act.AdapterDisabled(g) : null,
        LockdownKinds.UsbService => _act.ServiceStart(e.Target) is { } s ? s == 4 : null,
        LockdownKinds.UsbDevice => _act.DeviceDisabled(e.Target),
        LockdownKinds.StoragePolicy => PolicyTarget(e.Target) is var (cls, value) ? _act.StoragePolicy(cls, value) == 1 : null,
        _ => true
    };

    private ScoutActResult Reapply(LockdownEntry e)
    {
        switch (e.Kind)
        {
            case LockdownKinds.ImageBlock:
            {
                var (name, wow64) = ImageTarget(e.Target);
                if (_act.ImageDebugger(name, wow64) is { } other)
                    return ScoutActResult.Failed($"someone set another Debugger value for {name} ('{other}'); Scout does not overwrite it");
                _act.SetImageDebugger(name, wow64, Field(e.Detail, "value"));
                return ScoutActResult.Done($"{name} blocked again");
            }
            case LockdownKinds.Isolation:
                return _act.Isolate(Field(e.Detail, "allow").Split(',', StringSplitOptions.RemoveEmptyEntries));
            case LockdownKinds.Adapter:
            {
                if (!Guid.TryParse(e.Target, out var g)) return ScoutActResult.Failed("the adapter's GUID in the state is not readable");
                var a = _act.Adapters().FirstOrDefault(x => x.InterfaceGuid == g)
                        ?? new ScoutAdapter { InterfaceGuid = g, Alias = Field(e.Detail, "alias") };
                return _act.DisableAdapter(a);
            }
            case LockdownKinds.UsbService:
                _act.SetServiceStart(e.Target, 4);
                return ScoutActResult.Done($"{e.Target} set not to load again");
            case LockdownKinds.UsbDevice:
            {
                var d = _act.DisableDevice(e.Target, out bool restart);
                OffAtRestart(e.Target, d.Ok && restart);
                return d;
            }
            case LockdownKinds.StoragePolicy:
            {
                var (cls, value) = PolicyTarget(e.Target);
                _act.SetStoragePolicy(cls, value, 1);
                return ScoutActResult.Done($"{value} set again for {cls}");
            }
            default:
                return ScoutActResult.Done("nothing to re-apply");
        }
    }

    /// <summary>
    /// Checks every applied entry and, when <paramref name="reapply"/>, puts back what was undone by hand: at most
    /// <see cref="MaxReappliesPerHour"/> times per item per hour, then Scout stops re-applying that item and says so.
    /// Holds the machine-wide state lock, so it never runs during an unlock. Never throws.
    /// </summary>
    public IReadOnlyList<string> CheckDrift(bool reapply)
    {
        try
        {
            return _store.WithLock(() =>
            {
                var state = _store.TryRead(out var problem);
                var lines = new List<string>();
                if (problem is not null) lines.Add(problem);
                else CountersFor(state);
                if (state is null) { SetDrift(lines); return lines; }
                foreach (var e in state.Entries.Where(x => x.Status == LockdownStatus.Applied))
                {
                    bool? inForce;
                    try { inForce = InForce(e); } catch { inForce = null; }
                    string item = LockdownStore_Describe(e);
                    string key = Key(e);
                    if (e.Kind == LockdownKinds.UsbDevice && inForce != true && WaitsForRestart(e.Target))
                    {
                        lines.Add($"USB storage device {e.Target} works until the next restart, which switches it off (it was in use)");
                        continue;
                    }
                    if (inForce != false)
                    {
                        lock (_gate) _reportedDrift.Remove(key);
                        // In force again, but the banner keeps saying it was undone and put back this hour, or that Scout gave up on it.
                        if (Earlier(key, item, e) is { } earlier) lines.Add(earlier);
                        continue;
                    }
                    bool first;
                    lock (_gate) first = _reportedDrift.Add(key);
                    if (first)
                        _event(new BruceEvent { Level = "WARN", Trigger = "Scout lockdown drift", Message = $"Scout lockdown: {item} is no longer in force (undone by hand?)" });
                    if (!reapply) { lines.Add(Undone(e)); continue; }
                    lines.Add(ReapplyWithLimit(e, item, key));
                }
                SetDrift(lines);
                return (IReadOnlyList<string>)lines;
            });
        }
        catch (Exception ex)
        {
            var lines = new[] { $"the lockdown could not be checked ({ex.GetType().Name}: {ex.Message})" };
            SetDrift(lines);
            return lines;
        }
    }

    private bool WaitsForRestart(string id) { lock (_gate) return _offAtRestart.Contains(id); }

    /// <summary>
    /// The counts of what was undone by hand belong to one lockdown. The unlock runs in another program, so the only sign of a new
    /// lockdown is a record that began at another time; it starts with a clean count.
    /// </summary>
    private void CountersFor(LockdownState? state)
    {
        string lockdown = state is null ? "" : state.SinceUtc.Ticks + "|" + state.RunId;
        lock (_gate)
        {
            if (_countersOf == lockdown) return;
            _countersOf = lockdown;
            _reapplied.Clear();
            _stopped.Clear();
            _reportedDrift.Clear();
        }
    }

    private string ReapplyWithLimit(LockdownEntry e, string item, string key)
    {
        long now = Environment.TickCount64;       // not the PC's clock: set back, it made five times in a week look like five in an hour
        int count;
        lock (_gate)
        {
            if (_stopped.Contains(key))
                return Stopped(item);
            var times = _reapplied.TryGetValue(key, out var t) ? t : _reapplied[key] = new List<long>();
            times.RemoveAll(x => now - x >= HourMillis);
            if (times.Count >= MaxReappliesPerHour)
            {
                _stopped.Add(key);
                _event(new BruceEvent
                {
                    Level = "ERROR", Trigger = "Scout lockdown drift",
                    Message = $"{Stopped(item)} after {MaxReappliesPerHour} times in an hour; " +
                              "it stays reported as drifted until the lockdown is unlocked"
                });
                return Stopped(item);
            }
            times.Add(now);
            count = times.Count;
        }
        ScoutActResult r;
        try { r = Reapply(e); } catch (Exception ex) { r = ScoutActResult.Failed($"{ex.GetType().Name}: {ex.Message}"); }
        _event(new BruceEvent
        {
            Level = r.Ok ? "ACTION" : "ERROR", Category = "response",
            Trigger = r.Ok ? "Scout lockdown re-applied" : "Scout lockdown re-apply failed",
            Reasons = new[] { "rule: " + e.Kind, "target: " + e.Target },
            Message = $"Scout lockdown: {item} had been undone; re-applied: {r.Message}"
        });
        return r.Ok ? Reapplied(e, count) : $"{Undone(e)}; Scout could not re-apply it: {r.Message}";
    }

    /// <summary>The line for a change that is in force again: re-applied this hour, or one Scout stopped re-applying. Null otherwise.</summary>
    private string? Earlier(string key, string item, LockdownEntry e)
    {
        long now = Environment.TickCount64;
        lock (_gate)
        {
            if (_stopped.Contains(key)) return Stopped(item);
            if (!_reapplied.TryGetValue(key, out var times)) return null;
            int count = times.Count(x => now - x < HourMillis);
            return count > 0 ? Reapplied(e, count) : null;
        }
    }

    private static string Stopped(string item)
        => string.Format(System.Globalization.CultureInfo.InvariantCulture, ScoutWarnings.LockdownStoppedReapplying, item);

    private static string Reapplied(LockdownEntry e, int count)
        => $"{Undone(e)}; Scout re-applied it {count} time{(count == 1 ? "" : "s")}";

    /// <summary>What undoing the change looks like, in plain words ("network adapter 'Ethernet0' was re-enabled by hand").</summary>
    internal static string Undone(LockdownEntry e)
    {
        switch (e.Kind)
        {
            case LockdownKinds.Adapter:
                string alias = Field(e.Detail, "alias");
                return $"network adapter '{(alias.Length > 0 ? alias : e.Target)}' was re-enabled by hand";
            case LockdownKinds.UsbService:
                return $"USB storage driver {e.Target} was allowed to load again by hand";
            case LockdownKinds.UsbDevice:
                return $"USB storage device {e.Target} was re-enabled by hand";
            case LockdownKinds.StoragePolicy:
            {
                var (cls, value) = PolicyTarget(e.Target);
                return $"removable storage policy {value} for {cls} was removed by hand or by a Group Policy refresh";
            }
            case LockdownKinds.ImageBlock:
            {
                var (name, wow64) = ImageTarget(e.Target);
                return $"the block on {name} ({(wow64 ? "32" : "64")}-bit registry view) was removed by hand";
            }
            case LockdownKinds.Isolation:
                return "firewall isolation was lifted by hand";
            default:
                return $"{LockdownStore_Describe(e)} is no longer in force";
        }
    }

    private void SetDrift(IReadOnlyList<string> lines) { lock (_gate) _drift = lines.ToArray(); }

    private static string Key(LockdownEntry e) => e.Kind + "|" + e.Target;
    private static string LockdownStore_Describe(LockdownEntry e) => ScoutLockdownStore.Describe(e);

    // ------------------------------------------------------------------ unlock

    private ScoutActResult Restore(LockdownEntry e)
    {
        switch (e.Kind)
        {
            case LockdownKinds.ImageBlock:
            {
                var (name, wow64) = ImageTarget(e.Target);
                string? v = _act.ImageDebugger(name, wow64);
                if (v is null) return ScoutActResult.Done($"{name} was already unblocked");
                if (!string.Equals(v, Field(e.Detail, "value"), StringComparison.OrdinalIgnoreCase))
                    return ScoutActResult.Done($"{name}: the Debugger value is no longer Scout's; it was left as it is");
                _act.DeleteImageDebugger(name, wow64);
                return ScoutActResult.Done($"{name} can start again");
            }
            case LockdownKinds.Isolation:
                return _act.ReleaseIsolation();
            case LockdownKinds.Adapter:
                return Guid.TryParse(e.Target, out var g) ? _act.EnableAdapter(g, Field(e.Detail, "alias"))
                    : ScoutActResult.Failed("the adapter's GUID in the state is not readable");
            case LockdownKinds.UsbService:
                if (!int.TryParse(e.Previous, out int start)) return ScoutActResult.Failed($"the previous Start value of {e.Target} is not readable");
                _act.SetServiceStart(e.Target, start);
                return ScoutActResult.Done($"{e.Target} Start restored to {start}");
            case LockdownKinds.UsbDevice:
                return _act.EnableDevice(e.Target);
            case LockdownKinds.StoragePolicy:
            {
                var (cls, value) = PolicyTarget(e.Target);
                _act.SetStoragePolicy(cls, value, int.TryParse(e.Previous, out int p) ? p : null);
                return ScoutActResult.Done($"{value} for {cls} restored to {(e.Previous == "absent" ? "absent" : e.Previous)}");
            }
            default:
                return ScoutActResult.Done("lockdown marker removed");
        }
    }

    /// <summary>
    /// Checks the secret and, when it is right, restores every entry in reverse order of application, each on its own; USB devices
    /// come last, because Windows does not start a device while its driver is still set not to load.
    /// Holds the machine-wide state lock for the whole unlock. Every attempt, right or wrong, is an ACTION event.
    /// </summary>
    public ScoutResult Unlock(IUnlockFactor factor, string secret, string via)
    {
        try
        {
            return _store.WithLock(() =>
            {
                var check = factor.Check(secret, _now());
                if (check.Verdict != UnlockVerdict.Accepted)
                {
                    _event(new BruceEvent
                    {
                        Trigger = "Scout unlock refused",
                        Message = $"Scout unlock refused ({via}): {check.Message}" + (check.Failures > 0 ? $" Wrong attempts in a row: {check.Failures}." : "")
                    });
                    return ScoutResult.Fail(check.Message);
                }
                var state = _store.TryRead(out var problem);
                if (problem is not null)
                    return ScoutResult.Fail(problem + ". Undo the changes by hand as docs/SCOUT.md says, then delete the file as an administrator.");
                if (state is null || state.Entries.Length == 0)
                {
                    _store.DeleteIfEmpty();
                    return ScoutResult.Success("Password accepted. There was no lockdown to undo.");
                }
                var failed = new List<string>();
                var stillListed = new List<long>();
                int restored = 0;
                foreach (var e in state.Entries.OrderBy(x => x.Kind == LockdownKinds.UsbDevice).ThenByDescending(x => x.Seq))
                {
                    ScoutActResult r;
                    try { r = Restore(e); } catch (Exception ex) { r = ScoutActResult.Failed($"{ex.GetType().Name}: {ex.Message}"); }
                    string item = ScoutLockdownStore.Describe(e with { Status = LockdownStatus.Applied });
                    _event(new BruceEvent
                    {
                        Trigger = r.Ok ? "Scout unlock restored" : "Scout unlock restore failed",
                        Reasons = new[] { "rule: " + state.RuleId, "run: " + state.RunId, "kind: " + e.Kind },
                        Message = r.Ok ? $"Scout unlock ({via}): undone: {item} ({r.Message})" : $"Scout unlock ({via}): could NOT undo {item}: {r.Message}"
                    });
                    if (r.Ok)
                    {
                        restored++;
                        // A record that cannot be written now must not keep the rest of the PC locked.
                        try { _store.Remove(e.Seq); } catch { stillListed.Add(e.Seq); }
                    }
                    else { _store.MarkRestoreFailed(e.Seq, r.Message); failed.Add($"{item}: {r.Message}"); }
                }
                lock (_gate) { _reapplied.Clear(); _stopped.Clear(); _reportedDrift.Clear(); _drift = Array.Empty<string>(); }
                string record = "";
                if (stillListed.Count > 0)
                {
                    // Once more, all at once: when nothing is left the record is deleted, which needs no free disk space.
                    try { _store.Remove(stillListed); }
                    catch (Exception ex)
                    {
                        record = $" The lockdown record could not be updated ({ex.GetType().Name}: {ex.Message}) and still lists {stillListed.Count} change(s) that " +
                                 "were undone, so Scout may make them again. Stop it first (Stop-Service BruceEDRScout, as an administrator), then unlock again.";
                    }
                }
                if (failed.Count == 0 && record.Length > 0) return ScoutResult.Fail($"{restored} change(s) undone.{record}");
                return failed.Count == 0
                    ? ScoutResult.Success($"Unlocked: {restored} change(s) undone.")
                    : ScoutResult.Fail($"Partly unlocked: {restored} change(s) undone, {failed.Count} could not be: " + string.Join("; ", failed) +
                                       ". Try again, or undo them by hand as docs/SCOUT.md says." + record);
            });
        }
        catch (Exception ex)
        {
            if (ex is ScoutLockSquattedException) _event(new BruceEvent { Level = "ERROR", Trigger = "Scout state lock squatted", Message = "Scout: " + ex.Message });
            return ScoutResult.Fail($"Unlock did not run: {ex.GetType().Name}: {ex.Message}");
        }
    }

    // ------------------------------------------------------------------ helpers

    internal static string Field(string detail, string name)
    {
        detail = ScoutLockdownStore.StripReason(detail);   // why an earlier unlock failed is not part of the last value
        int bar = detail.IndexOf(" | ", StringComparison.Ordinal);
        if (bar < 0) return "";
        foreach (var part in detail[(bar + 3)..].Split(';'))
        {
            int eq = part.IndexOf('=');
            if (eq > 0 && string.Equals(part[..eq].Trim(), name, StringComparison.Ordinal)) return part[(eq + 1)..];
        }
        return "";
    }

    private static (string Name, bool Wow64) ImageTarget(string target)
    {
        int slash = target.IndexOf('\\');
        return slash < 0 ? (target, false) : (target[(slash + 1)..], target[..slash] == "32");
    }

    private static (string Class, string Value) PolicyTarget(string target)
    {
        int slash = target.LastIndexOf('\\');
        return slash < 0 ? (target, "") : (target[..slash], target[(slash + 1)..]);
    }
}
