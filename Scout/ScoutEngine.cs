using System.Collections.Concurrent;
using System.Security.Cryptography;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Telemetry;

namespace BruceEDR.Scout;

/// <summary>Reads running processes for the reload scan and the truncated-name check. Off the owner thread only.</summary>
public interface IScoutProcessReader
{
    IReadOnlyList<ScoutRunningProcess> Running();
    /// <summary>The full image file name of <paramref name="pid"/>, when the process behind it started at <paramref name="expectedStart"/>.</summary>
    string? FullImageName(int pid, DateTime? expectedStart);
    /// <summary>The session <paramref name="pid"/> runs in, -1 when unknown.</summary>
    int SessionOf(int pid);
}

public sealed record ScoutRunningProcess(int Pid, string Name, string? ImagePath, DateTime? CreatedUtc, int ParentPid = 0);

/// <summary>Opens a RunCommand file so it cannot change until the command ends, and reports what was opened.</summary>
public interface IScoutCommandFiles
{
    /// <summary>Null with the reason when the file fails a check; otherwise a lease held until the command ends.</summary>
    ScoutCommandLease? Open(string fullPath, out string? problem);
}

public sealed record ScoutCommandLease(IDisposable Handle, string Sha256, string Owner, long Size, DateTime LastWriteUtc) : IDisposable
{
    public void Dispose() => Handle.Dispose();
}

/// <summary>Everything the engine needs from its host process. Tests fill it with fakes.</summary>
public sealed class ScoutEngineOptions
{
    public required IScoutActuators Actuators { get; init; }
    public required ScoutPaths Paths { get; init; }
    public required Action<BruceEvent> Emit { get; init; }
    public IScoutProcessReader? Processes { get; init; }
    public IScoutCommandFiles? CommandFiles { get; init; }
    public Func<DateTime> Now { get; init; } = () => DateTime.UtcNow;
    public string InstallDirectory { get; init; } = AppContext.BaseDirectory;
    /// <summary>Where this engine runs: one of <see cref="ScoutEngineHosts"/>. It also decides the account RunCommand names.</summary>
    public string EngineHost { get; init; } = ScoutEngineHosts.Service;
    public bool EngineInDesktopApp { get; init; }
    /// <summary>Why no rule can fire right now (no monitor alive), or null while the host watches.</summary>
    public Func<string?> NotWatchingReason { get; init; } = () => null;
    /// <summary>Re-checks a RunCommand file at run time; null when it is fine.</summary>
    public Func<string, string?> CommandFileProblem { get; init; } = ScoutCommandPath.MachineProblem;
    /// <summary>
    /// Allows <see cref="ScoutEngine.StartWatching"/> to start the 30 s drift timer, the arrival and adapter watchers and the
    /// status file. False in tests, so nothing is written to the machine's Scout folder.
    /// </summary>
    public bool Background { get; init; } = true;
    /// <summary>The unlock factor; null uses the password in <see cref="Paths"/>.</summary>
    public IUnlockFactor? Unlock { get; init; }
}

/// <summary>
/// Scout inside a running engine: the owner-thread matcher, the dispatcher that applies mode, cooldown and the hourly
/// cap, the runners (each run's steps one after another, at most <see cref="ScoutLimits.MaxConcurrentRuns"/> runs at
/// once, host-level actuators serialized by one lock), the lockdown drift check, and the status.
/// </summary>
public sealed class ScoutEngine : IDisposable
{
    public const int QueueCapacity = 16;

    private sealed record Compiled(ScoutConfig Scout, ResponseConfig Response, IReadOnlyDictionary<string, ScoutRuleConfig[]> ByName,
        IReadOnlyList<ScoutRuleConfig> Rules, IReadOnlyList<string> Invalid, IReadOnlyList<ScoutIssue> Issues, string[] AllNames)
    {
        public ScoutRuleConfig? Rule(string id) => Rules.FirstOrDefault(r => string.Equals(r.Id.Trim(), id, StringComparison.OrdinalIgnoreCase));
    }

    private sealed record Pending(Signal Signal, string ObservedName, bool Candidate, DateTime SeenUtc, bool FromScan);

    private sealed class ActiveRun
    {
        public required string RuleId { get; init; }
        public required string Mode { get; init; }
        public required CancellationTokenSource Cancel { get; init; }
        public string CancelReason = "";
    }

    private readonly ScoutEngineOptions _o;
    private readonly ScoutLockdownManager _lockdown;
    private readonly ScoutHistoryStore _history;
    private readonly ScoutAckStore _ack;
    private readonly ScoutPowerOffAckStore _powerAck;
    private readonly ScoutBootLoop _bootLoop;
    private readonly IUnlockFactor _unlock;
    private readonly BlockingCollection<Pending> _queue = new(QueueCapacity);
    private readonly SemaphoreSlim _slots = new(ScoutLimits.MaxConcurrentRuns, ScoutLimits.MaxConcurrentRuns);
    private readonly object _hostLock = new();
    private readonly object _gate = new();
    private readonly List<DateTime> _hostRuns = new();
    private readonly Dictionary<string, DateTime> _lastFullRun = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, ActiveRun> _active = new(StringComparer.Ordinal);
    private readonly Queue<string> _recentKeys = new();
    private readonly HashSet<string> _recent = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Thread> _runners = new();
    private readonly Thread _dispatcher;
    private volatile Compiled _set;
    private volatile bool _disposed;
    private long _dropped;
    private DateTime _lastDropReport = DateTime.MinValue;
    private Timer? _driftTimer;
    private IDisposable? _diskWatch;
    private IDisposable? _adapterWatch;
    private long _lastNotifiedCheck;
    private long _eventOffset;
    private ScoutEventFile? _events;

    public ScoutEngine(ScoutEngineOptions options, ScoutConfig scout, ResponseConfig response)
    {
        _o = options;
        _history = new ScoutHistoryStore(options.Paths);
        _ack = new ScoutAckStore(options.Paths);
        _powerAck = new ScoutPowerOffAckStore(options.Paths);
        _bootLoop = new ScoutBootLoop(options.Paths);
        _unlock = options.Unlock ?? new PasswordUnlockFactor(options.Paths);
        _lockdown = new ScoutLockdownManager(new ScoutLockdownStore(options.Paths), options.Actuators, options.Emit, options.Now);
        _set = Compile(scout, response, report: true);
        RebuildCap();
        _dispatcher = new Thread(DispatchLoop) { IsBackground = true, Name = "scout-dispatcher" };
        _dispatcher.Start();
    }

    public ScoutLockdownManager Lockdown => _lockdown;
    public ScoutHistoryStore HistoryStore => _history;
    public ScoutBootLoop BootLoop => _bootLoop;
    public IUnlockFactor UnlockFactor => _unlock;
    public ScoutAckStore Ack => _ack;
    public ScoutPowerOffAckStore PowerOffAck => _powerAck;
    public ScoutEngineOptions Options => _o;
    internal long Dropped => Interlocked.Read(ref _dropped);
    internal int ActiveRuns => _active.Count;

    // ------------------------------------------------------------------ config

    private Compiled Compile(ScoutConfig scout, ResponseConfig response, bool report)
    {
        var context = new ScoutValidationContext
        {
            IsolationAllowlistEmpty = (response.IsolationAllowlist ?? Array.Empty<string>()).Length == 0,
            InstallDirectory = _o.InstallDirectory, EngineInDesktopApp = _o.EngineInDesktopApp,
            PowerOffAcknowledged = _powerAck.IsAcknowledged
        };
        var rules = (scout.Rules ?? Array.Empty<ScoutRuleConfig>()).Where(r => r is not null).Take(ScoutLimits.MaxRules).ToList();
        if (scout.LoadStarterRules)
        {
            var starters = LoadStarterRules(out var problem);
            foreach (var starter in starters)
            {
                if (rules.Any(r => string.Equals(r.Id?.Trim(), starter.Id?.Trim(), StringComparison.OrdinalIgnoreCase)))
                {
                    if (report) _o.Emit(Warn($"scout: starter rule '{starter.Id}' was skipped: a rule in the config has the same id (the config wins)"));
                    continue;
                }
                rules.Add(starter);
            }
            if (problem is not null && report) _o.Emit(Warn("scout: starter rules not loaded: " + problem));
        }
        var all = new ScoutConfig
        {
            Mode = scout.Mode, AllowHostActions = scout.AllowHostActions, AllowCustomCommands = scout.AllowCustomCommands,
            CooldownSeconds = scout.CooldownSeconds, MaxHostActionRunsPerHour = scout.MaxHostActionRunsPerHour,
            LoadStarterRules = scout.LoadStarterRules, Rules = rules.ToArray()
        };
        var issues = ScoutValidation.Validate(all, context);
        var invalid = ScoutValidation.InvalidRuleIds(issues);
        var valid = all.Rules.Select((r, i) => (r, i))
            .Where(p => !invalid.Contains(ScoutValidation.RuleLabel(p.r, p.i)) && ScoutPlanner.EffectiveMode(all, p.r) != ScoutModes.Off)
            .Select(p => p.r).ToArray();
        var byName = new Dictionary<string, List<ScoutRuleConfig>>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in valid)
        foreach (var n in r.Names.Where(n => n is not null).Distinct(StringComparer.OrdinalIgnoreCase))
            (byName.TryGetValue(n, out var l) ? l : byName[n] = new List<ScoutRuleConfig>()).Add(r);
        return new Compiled(all, response, byName.ToDictionary(p => p.Key, p => p.Value.ToArray(), StringComparer.OrdinalIgnoreCase),
            valid, invalid.ToArray(), issues, byName.Keys.ToArray());
    }

    /// <summary>The shipped starter rules (scout\starter-rules.json beside the agent), every one a dry run.</summary>
    internal IReadOnlyList<ScoutRuleConfig> LoadStarterRules(out string? problem)
        => LoadStarterRules(Path.Combine(_o.InstallDirectory, "scout", "starter-rules.json"), out problem);

    public static IReadOnlyList<ScoutRuleConfig> LoadStarterRules(string path, out string? problem)
    {
        problem = null;
        try
        {
            if (!File.Exists(path)) { problem = $"{path} not found"; return Array.Empty<ScoutRuleConfig>(); }
            var cfg = System.Text.Json.JsonSerializer.Deserialize<ScoutConfig>(File.ReadAllText(path), new System.Text.Json.JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true, ReadCommentHandling = System.Text.Json.JsonCommentHandling.Skip, AllowTrailingCommas = true
            });
            var rules = (cfg?.Rules ?? Array.Empty<ScoutRuleConfig>()).Where(r => r is not null).ToArray();
            // Starter rules are examples: never armed, never with RunCommand or PowerOff, whatever the file says.
            foreach (var r in rules) if (!string.Equals(r.Mode, ScoutModes.Off, StringComparison.OrdinalIgnoreCase)) r.Mode = ScoutModes.DryRun;
            return rules.Where(r => !(r.Steps ?? Array.Empty<ScoutStepConfig>()).Any(s => s is not null &&
                       ScoutValidation.CanonicalAction(s.Action) is ScoutActions.RunCommand or ScoutActions.PowerOff)).ToArray();
        }
        catch (Exception ex) { problem = $"{path}: {ex.GetType().Name}: {ex.Message}"; return Array.Empty<ScoutRuleConfig>(); }
    }

    /// <summary>
    /// A hot reload. Swaps the frozen name set in one reference write, cancels pending steps of rules the reload turned
    /// off, removed or lowered, and scans running processes once for rules that gained names or were armed.
    /// </summary>
    public void Apply(ScoutConfig scout, ResponseConfig response)
    {
        var old = _set;
        var next = Compile(scout, response, report: true);
        _set = next;
        foreach (var run in _active.Values)
        {
            var now = next.Rule(run.RuleId);
            string mode = now is null ? ScoutModes.Off : ScoutPlanner.EffectiveMode(next.Scout, now);
            if (Rank(mode) < Rank(run.Mode))
            {
                run.CancelReason = now is null ? "the rule was removed or did not load after a config reload"
                    : mode == ScoutModes.Off ? "a config reload turned the rule or Scout off" : "a config reload lowered the rule to a dry run";
                try { run.Cancel.Cancel(); } catch (ObjectDisposedException) { }
            }
        }
        var scanFor = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in next.Rules)
        {
            var before = old.Rule(r.Id.Trim());
            string was = before is null ? ScoutModes.Off : ScoutPlanner.EffectiveMode(old.Scout, before);
            string isNow = ScoutPlanner.EffectiveMode(next.Scout, r);
            var added = before is null || Rank(isNow) > Rank(was)
                ? r.Names
                : r.Names.Except(before.Names, StringComparer.OrdinalIgnoreCase);
            foreach (var n in added) scanFor.Add(n);
        }
        if (scanFor.Count > 0 && _o.Processes is { } reader)
            ThreadPool.QueueUserWorkItem(_ => ScanRunning(reader, scanFor));
        WriteStatusFile();
    }

    private static int Rank(string mode) => mode switch { ScoutModes.Armed => 2, ScoutModes.DryRun => 1, _ => 0 };

    private void ScanRunning(IScoutProcessReader reader, HashSet<string> names)
    {
        try
        {
            foreach (var p in reader.Running())
            {
                string file = p.ImagePath is { Length: > 0 } path ? Path.GetFileName(path) : p.Name;
                if (!names.Contains(file)) continue;
                var s = new Signal
                {
                    Kind = SignalKind.ProcessStart, Pid = p.Pid, ParentPid = p.ParentPid, ProcessName = file, ImagePath = p.ImagePath ?? "",
                    ProcessCreatedUtc = p.CreatedUtc, Detail = ProcessRundown.Detail, TimestampUtc = _o.Now()
                };
                Offer(new Pending(s, file, false, _o.Now(), FromScan: true));
            }
        }
        catch (Exception ex) { _o.Emit(Error($"Scout could not list the running processes after a reload: {ex.GetType().Name}: {ex.Message}")); }
    }

    // ------------------------------------------------------------------ owner thread

    /// <summary>
    /// The per-signal hook, on the owner thread. One case-insensitive lookup of the image file name in a frozen set and,
    /// on a hit, one non-blocking write to a bounded queue. Opens no handle and reads nothing.
    /// </summary>
    public void Observe(Signal s)
    {
        if (s.Kind != SignalKind.ProcessStart || _disposed) return;
        var set = _set;
        if (set.ByName.Count == 0) return;
        string name = s.ProcessName.Length > 0 ? s.ProcessName : FileName(s.ImagePath);
        if (name.Length == 0) return;
        if (set.ByName.ContainsKey(name))
        {
            Offer(new Pending(s, name, false, DateTime.UtcNow, ProcessRundown.Is(s)));
            return;
        }
        // The ETW kernel provider can report the 15-character kernel short name. Only then is a prefix a candidate,
        // resolved by the dispatcher from the process's full image name.
        if ((name.Length is 14 or 15 || !name.Contains('.')) && set.AllNames.Any(n => n.Length > name.Length && n.StartsWith(name, StringComparison.OrdinalIgnoreCase)))
            Offer(new Pending(s, name, true, DateTime.UtcNow, ProcessRundown.Is(s)));
    }

    private static string FileName(string path)
    {
        int i = path.LastIndexOfAny(new[] { '\\', '/' });
        return i < 0 ? path : path[(i + 1)..];
    }

    private void Offer(Pending p)
    {
        bool added;
        try { added = _queue.TryAdd(p); }
        catch (InvalidOperationException) { return; }
        if (!added) Interlocked.Increment(ref _dropped);
    }

    // ------------------------------------------------------------------ dispatcher

    private void DispatchLoop()
    {
        while (!_disposed)
        {
            Pending? p = null;
            try { _queue.TryTake(out p, 1000); }
            catch (Exception) { break; }
            ReportDrops();
            if (p is null) continue;
            try { Dispatch(p); }
            catch (Exception ex) { _o.Emit(Error($"Scout could not handle a match: {ex.GetType().Name}: {ex.Message}")); }
        }
    }

    private void ReportDrops()
    {
        long dropped = Interlocked.Read(ref _dropped);
        if (dropped == 0 || _o.Now() - _lastDropReport < TimeSpan.FromMinutes(1)) return;
        Interlocked.Add(ref _dropped, -dropped);
        _lastDropReport = _o.Now();
        _o.Emit(Error($"Scout dropped {dropped} match(es): {QueueCapacity} runs were already waiting. Those processes were NOT acted on."));
    }

    private void Dispatch(Pending p)
    {
        var set = _set;
        var s = p.Signal;
        string name = p.ObservedName;
        if (p.Candidate)
        {
            string? full = _o.Processes?.FullImageName(s.Pid, s.ProcessCreatedUtc ?? s.TimestampUtc);
            if (full is null) return;
            name = FileName(full);
            if (!set.ByName.ContainsKey(name)) return;
        }
        if (!set.ByName.TryGetValue(name, out var rules)) return;
        // Identity: the start time from the signal. A rundown's timestamp is when the list was taken, not when the process
        // started, so only its ProcessCreatedUtc counts.
        DateTime? started = s.ProcessCreatedUtc ?? (p.FromScan ? null : s.TimestampUtc);
        int session = s.Pid > 0 && _o.Processes is { } reader ? reader.SessionOf(s.Pid) : -1;
        // A live process-start signal names the file but carries no full path. Read it from the process now, checked
        // against the start time, so QuarantineImage, BRUCE_SCOUT_IMAGE_PATH and the match event have the real file.
        string image = s.ImagePath;
        if ((image.Length == 0 || !Path.IsPathFullyQualified(image)) && s.Pid > 0
            && _o.Processes?.FullImageName(s.Pid, started) is { Length: > 0 } resolved)
            image = resolved;
        foreach (var rule in rules)
        {
            string mode = ScoutPlanner.EffectiveMode(set.Scout, rule);
            if (mode == ScoutModes.Off) continue;
            string key = $"{rule.Id}|{s.Pid}|{started?.Ticks}|{mode}";
            lock (_gate)
            {
                if (_recent.Contains(key)) continue;
                _recent.Add(key);
                _recentKeys.Enqueue(key);
                while (_recentKeys.Count > 2048) _recent.Remove(_recentKeys.Dequeue());
            }
            var match = new ScoutMatch
            {
                RunId = NewRunId(), RuleId = rule.Id.Trim(), ConfiguredName = rule.Names.First(n => string.Equals(n, name, StringComparison.OrdinalIgnoreCase)),
                Pid = s.Pid, ProcessName = name, ImagePath = image, ParentPid = s.ParentPid, ProcessStartUtc = started,
                SessionId = session, FromStartupScan = p.FromScan
            };
            var run = BuildRun(set, rule, match, mode);
            while (!_slots.Wait(250)) { if (_disposed) return; ReportDrops(); }
            if (_disposed) { _slots.Release(); return; }
            var cts = new CancellationTokenSource();
            var active = new ActiveRun { RuleId = match.RuleId, Mode = run.DryRun ? ScoutModes.DryRun : ScoutModes.Armed, Cancel = cts };
            _active[match.RunId] = active;
            var t = new Thread(() =>
            {
                try { Execute(run, match, p.SeenUtc, active); }
                catch (Exception ex) { _o.Emit(Error($"Scout run {match.RunId} stopped: {ex.GetType().Name}: {ex.Message}")); }
                finally
                {
                    _active.TryRemove(match.RunId, out _);
                    cts.Dispose();
                    _slots.Release();
                }
            }) { IsBackground = true, Name = "scout-run" };
            lock (_gate) { _runners.RemoveAll(r => !r.IsAlive); _runners.Add(t); }
            t.Start();
        }
    }

    private static string NewRunId() => "scout-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture) +
                                        "-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(3)).ToLowerInvariant();

    private ScoutGateContext GateContext(Compiled set, ScoutRuleConfig rule, bool inCooldown, bool capReached, bool fromScan) => new()
    {
        Scout = set.Scout, Rule = rule, PasswordSet = _unlock.IsConfigured, FolderProblem = _o.Paths.FolderProblem(),
        CustomCommandsAcknowledged = _ack.IsAcknowledged, PowerOffAcknowledged = _powerAck.IsAcknowledged,
        InCooldown = inCooldown, CapReached = capReached, FromStartupScan = fromScan, PowerOffHeld = _bootLoop.IsHeld(rule.Id.Trim()),
        Account = ScoutText.Account(_o.EngineHost)
    };

    private ScoutRun BuildRun(Compiled set, ScoutRuleConfig rule, ScoutMatch m, string mode)
    {
        DateTime now = _o.Now();
        bool inCooldown, capReached;
        lock (_gate)
        {
            inCooldown = set.Scout.CooldownSeconds > 0 && _lastFullRun.TryGetValue(m.RuleId, out var last) &&
                         now - last < TimeSpan.FromSeconds(set.Scout.CooldownSeconds);
            _hostRuns.RemoveAll(t => now - t >= TimeSpan.FromHours(1));
            capReached = _hostRuns.Count >= set.Scout.MaxHostActionRunsPerHour;
            if (!inCooldown) _lastFullRun[m.RuleId] = now;
        }
        var ctx = GateContext(set, rule, inCooldown, capReached, m.FromStartupScan);
        var gate = ScoutPlanner.RunGate(ctx);
        var steps = new List<ScoutStepResult>();
        bool capped = false;
        foreach (var step in ScoutValidation.ExecutionOrder(rule.Steps))
        {
            var g = ScoutPlanner.Gate(step, ctx, gate);
            if (g is not null && capReached && g.Outcome == ScoutStepOutcome.WouldRun && g.Message.StartsWith("the hourly cap", StringComparison.Ordinal)) capped = true;
            steps.Add(g ?? new ScoutStepResult
            {
                StepId = step.Id, Action = ScoutValidation.CanonicalAction(step.Action), AfterSeconds = step.AfterSeconds, Outcome = ScoutStepOutcome.Pending
            });
        }
        string downgraded = gate.DryRun && gate.DowngradedBecause.Length > 0 ? gate.DowngradedBecause
            : capped ? $"the hourly cap of {set.Scout.MaxHostActionRunsPerHour} run(s) with a machine-wide step was reached" : "";
        var run = new ScoutRun
        {
            RunId = m.RunId, RuleId = m.RuleId, Pid = m.Pid, ProcessName = m.ProcessName, ProcessStartUtc = m.ProcessStartUtc ?? default,
            TriggeredUtc = now, FromStartupScan = m.FromStartupScan, DryRun = gate.DryRun, DowngradedBecause = downgraded, Steps = steps
        };
        if (ScoutHistoryStore.CountsAgainstCap(run)) lock (_gate) _hostRuns.Add(now);
        foreach (var problem in gate.Problems) _o.Emit(Error("Scout: " + problem));
        if (capped) _o.Emit(Error($"Scout run {m.RunId} of rule '{m.RuleId}': {downgraded}; its machine-wide steps only show what they would do"));
        _o.Emit(ActionEvent(run, m, null, run.DryRun ? "Scout match (dry run)" : "Scout match",
            $"Scout rule '{m.RuleId}' matched {m.ProcessName} (pid {m.Pid})" + (m.FromStartupScan ? ", already running" : "") +
            (run.DryRun ? "; dry run, nothing is done" : "") + (downgraded.Length > 0 ? $" ({downgraded})" : "")));
        return run;
    }

    // ------------------------------------------------------------------ runner

    private void Execute(ScoutRun run, ScoutMatch m, DateTime t0, ActiveRun active)
    {
        var results = run.Steps.ToList();
        var cfgSteps = ScoutValidation.ExecutionOrder(_set.Rule(m.RuleId)?.Steps ?? Array.Empty<ScoutStepConfig>()).ToArray();
        RecordRun(run with { Steps = results.ToArray() });
        DateTime previousEnd = t0;
        bool stop = false;
        string stopReason = "";
        for (int i = 0; i < results.Count; i++)
        {
            var r = results[i];
            var step = cfgSteps.FirstOrDefault(s => string.Equals(s.Id, r.StepId, StringComparison.OrdinalIgnoreCase));
            if (r.Outcome != ScoutStepOutcome.Pending || step is null)
            {
                if (r.Outcome == ScoutStepOutcome.Pending) results[i] = r with { Outcome = ScoutStepOutcome.Cancelled, Message = "the step left the rule after a reload" };
                EmitStep(run, m, results[i]);
                continue;
            }
            if (stop)
            {
                results[i] = r with { Outcome = ScoutStepOutcome.Cancelled, Message = stopReason };
                EmitStep(run, m, results[i]);
                continue;
            }
            DateTime due = t0.AddSeconds(r.AfterSeconds);
            if (due < previousEnd) due = previousEnd;
            TimeSpan wait = due - _o.Now();
            if (wait > TimeSpan.Zero) active.Cancel.Token.WaitHandle.WaitOne(wait);
            if (active.Cancel.IsCancellationRequested || _disposed)
            {
                stop = true;
                stopReason = _disposed ? "the agent stopped before this step" : active.CancelReason.Length > 0 ? active.CancelReason : "cancelled";
                results[i] = r with { Outcome = ScoutStepOutcome.Cancelled, Message = stopReason };
                EmitStep(run, m, results[i]);
                continue;
            }
            // The config may have changed while this run waited.
            var set = _set;
            if (ScoutActions.IsHostLevel(r.Action) && !set.Scout.AllowHostActions)
                results[i] = r with { Outcome = ScoutStepOutcome.Skipped, Message = "'scout.allowHostActions' was turned off by a config reload" };
            else if (r.Action == ScoutActions.RunCommand && (!set.Scout.AllowCustomCommands || !_ack.IsAcknowledged))
                results[i] = r with { Outcome = ScoutStepOutcome.Skipped, Message = "custom commands were turned off, or are no longer acknowledged" };
            else
            {
                DateTime started = _o.Now();
                var running = r with { Outcome = ScoutStepOutcome.Running, StartedUtc = started };
                ScoutStepResult done;
                try
                {
                    done = ScoutActions.IsHostLevel(r.Action) || ScoutActions.IsNeedsUnlock(r.Action)
                        ? RunLocked(running, step, m, set, active.Cancel.Token, run)
                        : RunStep(running, step, m, set, active.Cancel.Token, run);
                }
                catch (Exception ex) { done = running with { Outcome = ScoutStepOutcome.Failed, Message = $"{ex.GetType().Name}: {ex.Message}" }; }
                double late = (started - t0.AddSeconds(r.AfterSeconds)).TotalSeconds;
                if (late >= 1) done = done with { Message = done.Message + $" (started {late:0} s after its earliest start, behind the step before it)" };
                results[i] = done;
                previousEnd = _o.Now();
                if (done.Outcome == ScoutStepOutcome.Failed && step.StopOnFailure)
                {
                    stop = true;
                    stopReason = "an earlier step failed";
                }
            }
            EmitStep(run, m, results[i]);
            RecordRun(run with { Steps = results.ToArray() });
        }
        var final = run with { Steps = results.ToArray() };
        RecordRun(final);
        _o.Emit(ActionEvent(final, m, null, "Scout run finished",
            $"Scout run {run.RunId} of rule '{m.RuleId}' finished: " + string.Join(", ", results.GroupBy(x => x.Outcome).Select(g => $"{g.Count()} {g.Key.ToString().ToLowerInvariant()}"))));
        WriteStatusFile();
    }

    private ScoutStepResult RunLocked(ScoutStepResult r, ScoutStepConfig step, ScoutMatch m, Compiled set, CancellationToken cancel, ScoutRun run)
    {
        lock (_hostLock) return RunStep(r, step, m, set, cancel, run);
    }

    private static ScoutStepResult Outcome(ScoutStepResult r, ScoutActResult a)
        => r with { Outcome = a.Ok ? ScoutStepOutcome.Done : ScoutStepOutcome.Failed, Message = a.Message };

    private IReadOnlyList<int> Sessions(ScoutStepConfig step, ScoutMatch m, string fallback, out string? problem)
    {
        problem = null;
        string which = step.Sessions is null ? fallback
            : string.Equals(step.Sessions.Trim(), ScoutSessions.All, StringComparison.OrdinalIgnoreCase) ? ScoutSessions.All : ScoutSessions.Owner;
        if (which == ScoutSessions.All)
            return _o.Actuators.ActiveSessions().Where(s => s > 0).ToArray();
        if (m.SessionId <= 0) { problem = m.SessionId == 0 ? "the matched process runs in session 0, which is never a target" : "the matched process's session could not be read"; return Array.Empty<int>(); }
        return new[] { m.SessionId };
    }

    private ScoutStepResult RunStep(ScoutStepResult r, ScoutStepConfig step, ScoutMatch m, Compiled set, CancellationToken cancel, ScoutRun run)
    {
        var act = _o.Actuators;
        var rule = set.Rule(m.RuleId);
        if (ScoutActions.IsProcessLevel(r.Action) && !m.IdentityCaptured)
            return r with { Outcome = ScoutStepOutcome.Failed, Message = "refused: the process's start time could not be captured, so BruceEDR cannot tell it is still the same process" };
        switch (r.Action)
        {
            case ScoutActions.Log:
                _o.Emit(ActionEvent(run, m, step.Id, "Scout log", string.IsNullOrEmpty(step.Message) ? $"Scout rule '{m.RuleId}' saw {m.ProcessName} (pid {m.Pid})" : step.Message));
                return r with { Outcome = ScoutStepOutcome.Done, Message = "event written" };
            case ScoutActions.Notify:
                _o.Emit(ActionEvent(run, m, step.Id, "Scout escalation", $"Scout escalation: rule '{m.RuleId}' matched {m.ProcessName} (pid {m.Pid}) on this machine"));
                return r with { Outcome = ScoutStepOutcome.Done, Message = "escalation event sent to every sink" };
            case ScoutActions.MessageUser:
            {
                var sessions = Sessions(step, m, ScoutSessions.All, out var problem);
                if (problem is not null) return r with { Outcome = ScoutStepOutcome.Failed, Message = problem };
                if (sessions.Count == 0) return r with { Outcome = ScoutStepOutcome.Done, Message = "nobody is signed in; no message shown" };
                string text = (string.IsNullOrEmpty(step.Message) ? "BruceEDR Scout acted on this computer." : step.Message) +
                              $"\n\nScout rule '{m.RuleId}' matched '{m.ConfiguredName}'.";
                var parts = sessions.Select(s => act.MessageUser(s, "BruceEDR Scout", text)).ToArray();
                return Outcome(r, parts.All(p => p.Ok) ? ScoutActResult.Done($"message shown in {parts.Length} session(s)") : ScoutActResult.Failed(string.Join("; ", parts.Where(p => !p.Ok).Select(p => p.Message))));
            }
            case ScoutActions.FlushDns:
            {
                var a = act.FlushDns(step.RecordCache, out var names);
                string recorded = step.RecordCache ? $"; {names.Count} cached name(s) recorded: " + string.Join(", ", names.Take(ScoutLimits.RecordedDnsNames)) : "";
                return Outcome(r, a with { Message = a.Message + recorded });
            }
            case ScoutActions.Suspend: return Outcome(r, act.Suspend(m));
            case ScoutActions.Kill: return Outcome(r, act.Kill(m));
            case ScoutActions.CollectTriage: return Outcome(r, act.CollectTriage(m));
            case ScoutActions.MemoryDump: return Outcome(r, act.MemoryDump(m, Math.Clamp(step.MaxMegabytes ?? ScoutLimits.DefaultMaxMegabytes, ScoutLimits.MaxMegabytes.Min, ScoutLimits.MaxMegabytes.Max)));
            case ScoutActions.FirewallBlock: return Outcome(r, act.FirewallBlock(m));
            case ScoutActions.QuarantineImage: return Outcome(r, act.QuarantineImage(m));
            case ScoutActions.LockSession:
            case ScoutActions.LogOffUser:
            {
                var sessions = Sessions(step, m, ScoutSessions.Owner, out var problem);
                if (problem is not null) return r with { Outcome = ScoutStepOutcome.Failed, Message = problem };
                if (sessions.Count == 0) return r with { Outcome = ScoutStepOutcome.Done, Message = "no session to act on" };
                var parts = sessions.Select(s => r.Action == ScoutActions.LockSession ? act.LockSession(s) : act.LogOffUser(s)).ToArray();
                return Outcome(r, parts.All(p => p.Ok) ? ScoutActResult.Done(string.Join("; ", parts.Select(p => p.Message))) : ScoutActResult.Failed(string.Join("; ", parts.Where(p => !p.Ok).Select(p => p.Message))));
            }
            case ScoutActions.BlockImage:
                return Outcome(r, _lockdown.BlockImage(m, (rule?.Names ?? new[] { m.ConfiguredName }).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
                    Path.Combine(_o.InstallDirectory, "scout", "blocked", "blocked-by-bruceedr.exe")));
            case ScoutActions.IsolateHost:
                return Outcome(r, _lockdown.Isolate(m, set.Response.IsolationAllowlist ?? Array.Empty<string>()));
            case ScoutActions.NetworkCut: return Outcome(r, _lockdown.NetworkCut(m, step.Adapters));
            case ScoutActions.UsbLock:
            {
                var a = _lockdown.UsbLock(m, step.DenyRemovableStorage, step.IncludeConnected);
                RefreshUsbWatcher();
                return Outcome(r, a);
            }
            case ScoutActions.RequireUnlock: return Outcome(r, _lockdown.RequireUnlock(m));
            case ScoutActions.PowerOff: return PowerOff(r, step, m, rule, run);
            case ScoutActions.RunCommand: return RunCommand(r, step, m, cancel);
            default: return r with { Outcome = ScoutStepOutcome.Skipped, Message = "not an action Scout runs" };
        }
    }

    private ScoutStepResult PowerOff(ScoutStepResult r, ScoutStepConfig step, ScoutMatch m, ScoutRuleConfig? rule, ScoutRun run)
    {
        var act = _o.Actuators;
        bool acknowledged = _powerAck.IsAcknowledged;
        bool overrideOn = rule?.PowerOffOnRunningMatch == true && acknowledged;
        TimeSpan uptime = act.Uptime();
        if (uptime < TimeSpan.FromMinutes(ScoutLimits.PowerOffMinUptimeMinutes) && !overrideOn)
            return r with { Outcome = ScoutStepOutcome.Skipped, Message = $"the machine has been up for only {uptime.TotalMinutes:0} minute(s); PowerOff waits until {ScoutLimits.PowerOffMinUptimeMinutes}, so a tripwire that fires at boot cannot become a shutdown loop" };
        if (!step.AllowOnPhysicalHost && !ScoutChoices.IsVirtualMachine(act.Hypervisor(), out string why))
            return r with { Outcome = ScoutStepOutcome.Failed, Message = $"refused: this machine is not known to be a virtual machine ({why}); set allowOnPhysicalHost on the step to allow it" };
        DateTime recorded = _o.Now();
        try { _bootLoop.RecordPowerOff(m.RuleId, recorded, uptime); }
        catch (Exception ex) { return r with { Outcome = ScoutStepOutcome.Failed, Message = $"not done: the power-off could not be recorded first ({ex.GetType().Name}), and the boot loop breaker needs that record" }; }
        bool immediate = step.Immediate && acknowledged;
        RecordRun(run with { Steps = run.Steps.Select(s => s.StepId == r.StepId ? r with { Message = "power-off requested" } : s).ToArray() });
        _o.Emit(ActionEvent(run, m, step.Id, "Scout power-off", $"Scout rule '{m.RuleId}' is powering this machine off" + (immediate ? " at once (no program is told)" : "") +
                                                                 (step.Immediate && !acknowledged ? "; 'immediate' is not acknowledged, so the forced shutdown request is used" : "")));
        var a = act.PowerOff($"BruceEDR Scout rule '{m.RuleId}' matched {m.ConfiguredName}.", immediate);
        if (!a.Ok) _bootLoop.WithdrawPowerOff(m.RuleId, recorded);
        return Outcome(r, a.Ok ? ScoutActResult.Done("Windows accepted the power-off request: " + a.Message) : a);
    }

    private ScoutStepResult RunCommand(ScoutStepResult r, ScoutStepConfig step, ScoutMatch m, CancellationToken cancel)
    {
        string workDir = Path.Combine(_o.Paths.Runs, m.RunId + "-" + Safe(step.Id));
        string account = ScoutText.Account(_o.EngineHost);
        BruceEvent Refused(string check) => ActionEvent(null, m, step.Id, "Scout command refused", $"Scout command refused for rule '{m.RuleId}' step '{step.Id}': {check}");
        var plan = ScoutCommands.BuildPlan(step, m, _o.InstallDirectory, workDir, _lockdown.Store.TryRead(out _) is not null, out string error);
        if (plan is null) { _o.Emit(Refused(error)); return r with { Outcome = ScoutStepOutcome.Failed, Message = "refused: " + error }; }
        if (_o.CommandFileProblem(plan.Script) is { } fileProblem)
        {
            _o.Emit(Refused($"{plan.Script}: {fileProblem}"));
            return r with { Outcome = ScoutStepOutcome.Failed, Message = $"refused: {plan.Script}: {fileProblem}" };
        }
        if (_o.CommandFiles is not { } files) { _o.Emit(Refused("no command file checker")); return r with { Outcome = ScoutStepOutcome.Failed, Message = "refused: the command file could not be opened safely" }; }
        using var lease = files.Open(plan.Script, out var openProblem);
        if (lease is null) { _o.Emit(Refused($"{plan.Script}: {openProblem}")); return r with { Outcome = ScoutStepOutcome.Failed, Message = $"refused: {plan.Script}: {openProblem}" }; }
        if (_o.Paths.SubFolderProblem(workDir) is { } folder) { _o.Emit(Refused("work folder: " + folder)); return r with { Outcome = ScoutStepOutcome.Failed, Message = "refused: the work folder cannot be trusted: " + folder }; }
        var args = step.Arguments ?? Array.Empty<string>();
        _o.Emit(ActionEvent(null, m, step.Id, "Scout command starting",
            $"Scout command starting for rule '{m.RuleId}' step '{step.Id}': {plan.Script}" +
            (string.Equals(plan.ApplicationName, plan.Script, StringComparison.OrdinalIgnoreCase) ? "" : $" through {plan.ApplicationName}") +
            $", arguments [{Assistant.IncidentDigest.Redact(string.Join(" ", args.Select(ScoutCommands.Quote)), redact: true)}], SHA-256 {lease.Sha256}, owner {lease.Owner}, " +
            $"{lease.Size} bytes, written {lease.LastWriteUtc:yyyy-MM-dd HH:mm:ss} UTC, as {account}, timeout {plan.TimeoutSeconds} s",
            lease.Sha256));
        ScoutLaunchResult result;
        try { result = _o.Actuators.Launcher.Run(plan, cancel); }
        finally { CleanWorkFolder(workDir); }
        string closing = !result.Started ? $"did not start: {result.Error}"
            : result.TimedOut ? $"timed out after {plan.TimeoutSeconds} s; the command and the {result.ProcessesInJob} process(es) it started were ended"
            : result.Cancelled ? $"cancelled; the command and the {result.ProcessesInJob} process(es) it started were ended"
            : $"exit code {result.ExitCode}, {result.Duration.TotalSeconds:0.0} s, {result.ProcessesInJob} process(es) in its job";
        _o.Emit(ActionEvent(null, m, step.Id, "Scout command finished",
            $"Scout command finished for rule '{m.RuleId}' step '{step.Id}': {closing}. Output: {result.Output}", lease.Sha256));
        var outcome = result.Cancelled ? ScoutStepOutcome.Cancelled
            : result.Started && !result.TimedOut && result.ExitCode == 0 ? ScoutStepOutcome.Done : ScoutStepOutcome.Failed;
        return r with { Outcome = outcome, Message = closing, ExitCode = result.TimedOut || result.Cancelled ? null : result.ExitCode, Output = result.Output };
    }

    private static string Safe(string? id) => new string((id ?? "").Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_').Take(40).ToArray());

    private static void CleanWorkFolder(string dir)
    {
        try
        {
            if (!Directory.Exists(dir) || Security.SafePaths.FindLink(dir) is not null) return;
            foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
                try { Security.SafePaths.DeleteFile(f); } catch { }
            foreach (var d in Directory.EnumerateDirectories(dir, "*", SearchOption.AllDirectories).OrderByDescending(x => x.Length))
                try { Directory.Delete(d); } catch { }
            Directory.Delete(dir);
        }
        catch { /* a leftover work folder is private to administrators */ }
    }

    // ------------------------------------------------------------------ events, history, cap

    private void EmitStep(ScoutRun run, ScoutMatch m, ScoutStepResult r)
    {
        string trigger = r.Outcome switch
        {
            ScoutStepOutcome.Done => "Scout step done",
            ScoutStepOutcome.Failed => "Scout step failed",
            ScoutStepOutcome.Skipped => "Scout step skipped",
            ScoutStepOutcome.WouldRun => "Scout step would run (dry run)",
            ScoutStepOutcome.Cancelled => "Scout step cancelled",
            _ => "Scout step"
        };
        _o.Emit(ActionEvent(run, m, r.StepId, trigger, $"Scout rule '{m.RuleId}' step '{r.StepId}' ({r.Action}, T+{r.AfterSeconds} s): {r.Message}"));
    }

    private static BruceEvent ActionEvent(ScoutRun? run, ScoutMatch m, string? stepId, string trigger, string message, string sha256 = "") => new()
    {
        Level = "ACTION", Category = "response", Pid = m.Pid, Process = m.ProcessName, Image = m.ImagePath, ParentPid = m.ParentPid,
        ProcessStartUtc = m.ProcessStartUtc, Trigger = trigger, RuleIds = new[] { m.RuleId }, Sha256 = sha256,
        Reasons = new[] { "run: " + m.RunId, "rule: " + m.RuleId, "step: " + (stepId ?? "") }.Where(x => !x.EndsWith(": ", StringComparison.Ordinal)).ToArray(),
        Message = message
    };

    private static BruceEvent Error(string message) => new() { Level = "ERROR", Category = "system", Message = message };
    private static BruceEvent Warn(string message) => new() { Level = "WARN", Category = "system", Message = message };

    private void RecordRun(ScoutRun run)
    {
        if (!_history.Append(run, out var problem) && problem is not null)
            _o.Emit(Warn($"Scout could not write its run history ({problem}); the hourly cap may not survive a restart"));
    }

    private void RebuildCap()
    {
        DateTime now = _o.Now();
        lock (_gate)
        {
            _hostRuns.Clear();
            foreach (var run in _history.Read())
                if (now - run.TriggeredUtc < TimeSpan.FromHours(1) && ScoutHistoryStore.CountsAgainstCap(run)) _hostRuns.Add(run.TriggeredUtc);
        }
    }

    public int HostActionRunsLastHour()
    {
        DateTime now = _o.Now();
        lock (_gate) return _hostRuns.Count(t => now - t < TimeSpan.FromHours(1));
    }

    // ------------------------------------------------------------------ dry run and status

    /// <summary>A dry run of one rule for one process name. Executes nothing and opens nothing.</summary>
    public ScoutPlan Test(ScoutRuleConfig rule, ScoutConfig scout, string processName)
    {
        var set = _set;
        var ctx = new ScoutGateContext
        {
            Scout = scout, Rule = rule, PasswordSet = _unlock.IsConfigured, FolderProblem = _o.Paths.ExistingFolderProblem(),
            CustomCommandsAcknowledged = _ack.IsAcknowledged, PowerOffAcknowledged = _powerAck.IsAcknowledged,
            PowerOffHeld = _bootLoop.IsHeld(rule.Id?.Trim() ?? ""), Account = ScoutText.Account(_o.EngineHost)
        };
        var issues = ScoutValidation.Validate(new ScoutConfig { Mode = scout.Mode, AllowHostActions = scout.AllowHostActions, AllowCustomCommands = scout.AllowCustomCommands, Rules = new[] { rule } },
            new ScoutValidationContext { IsolationAllowlistEmpty = (set.Response.IsolationAllowlist ?? Array.Empty<string>()).Length == 0, InstallDirectory = _o.InstallDirectory });
        return ScoutPlanner.Plan(ctx, processName, issues, s => DescribeCommand(s, rule, processName, ctx.Account));
    }

    internal string DescribeCommand(ScoutStepConfig s, ScoutRuleConfig rule, string processName, string account)
        => DescribeCommand(s, rule, processName, account, _o.InstallDirectory, _o.Paths, _o.CommandFileProblem);

    internal static string DescribeCommand(ScoutStepConfig s, ScoutRuleConfig rule, string processName, string account, string installDir,
        ScoutPaths paths, Func<string, string?> fileProblem)
    {
        var hypothetical = new ScoutMatch
        {
            RunId = "(dry run)", RuleId = rule.Id, ConfiguredName = processName, Pid = 0, ProcessName = processName,
            ImagePath = @"<the matched program's path>", ProcessStartUtc = null
        };
        var plan = ScoutCommands.BuildPlan(s, hypothetical, installDir, Path.Combine(paths.Runs, "<run id>"), false, out string error);
        if (plan is null) return "refuse to start the command: " + error;
        string? problem = fileProblem(plan.Script);
        string? sha = null;
        if (problem is null)
        {
            try { using var fs = File.Open(plan.Script, FileMode.Open, FileAccess.Read, FileShare.Read); sha = Convert.ToHexString(SHA256.HashData(fs)); }
            catch (Exception ex) { problem = $"it could not be read ({ex.GetType().Name})"; }
        }
        return ScoutCommands.Describe(plan, s.Arguments ?? Array.Empty<string>(), account, problem, sha);
    }

    public IReadOnlyList<ScoutIssue> Validate(ScoutConfig scout) => ScoutValidation.Validate(scout, new ScoutValidationContext
    {
        IsolationAllowlistEmpty = (_set.Response.IsolationAllowlist ?? Array.Empty<string>()).Length == 0,
        CommandFileProblem = _o.CommandFileProblem, InstallDirectory = _o.InstallDirectory, EngineInDesktopApp = _o.EngineInDesktopApp,
        PowerOffAcknowledged = _powerAck.IsAcknowledged
    });

    public ScoutStatus Status()
    {
        var set = _set;
        string? notWatching = _disposed ? "the engine stopped" : _o.NotWatchingReason();
        var problems = new List<string>();
        foreach (var r in set.Rules.Where(r => ScoutPlanner.EffectiveMode(set.Scout, r) == ScoutModes.Armed))
            problems.AddRange(ScoutPlanner.RunGate(GateContext(set, r, false, false, false) with { FolderProblem = _o.Paths.ExistingFolderProblem() }).Problems);
        if (_o.Paths.ExistingFolderProblem() is { } folder) problems.Add("the Scout folder cannot be trusted: " + folder);
        if (_o.Paths.LockProblem() is { } squatted) problems.Add(squatted);
        foreach (var id in set.Invalid)
            problems.Add($"rule '{id}' did not load: " + (set.Issues.FirstOrDefault(i => i.Severity == ScoutIssueSeverity.Error && i.RuleId == id)?.Message ?? "it has an error"));
        bool ackd = _ack.IsAcknowledged;
        if (set.Scout.AllowCustomCommands && !ackd)
            problems.Add("custom commands are switched on in the config but not acknowledged, so RunCommand steps are skipped");
        var held = _bootLoop.Held();
        return new ScoutStatus
        {
            Watching = notWatching is null, NotWatchingReason = notWatching, EngineHost = _o.EngineHost,
            Mode = ScoutValidation.CanonicalMode(set.Scout.Mode, ScoutModes.Off), AllowHostActions = set.Scout.AllowHostActions,
            ArmedRules = set.Rules.Count(r => ScoutPlanner.EffectiveMode(set.Scout, r) == ScoutModes.Armed),
            DryRunRules = set.Rules.Count(r => ScoutPlanner.EffectiveMode(set.Scout, r) == ScoutModes.DryRun),
            InvalidRules = set.Invalid.Count, Names = set.AllNames.Length,
            CustomCommandsSwitch = set.Scout.AllowCustomCommands, CustomCommandsAcknowledged = ackd,
            CustomCommandsActive = set.Scout.AllowCustomCommands && ackd && set.Scout.AllowHostActions,
            PowerOffAcknowledged = _powerAck.IsAcknowledged, PowerOffOverrideRules = ScoutValidation.OverrideRules(set.Scout),
            PowerOffHeldBack = held.Select(ScoutBootLoop.Banner).ToArray(),
            HostActionRunsLastHour = HostActionRunsLastHour(), MaxHostActionRunsPerHour = set.Scout.MaxHostActionRunsPerHour,
            Lockdown = LockdownOf(_lockdown.Store, _lockdown.Drift), LastRun = _history.Read(1).FirstOrDefault(),
            UnlockRetryAfterSeconds = _unlock.RetryAfterSeconds(_o.Now()), Problems = problems
        };
    }

    internal static ScoutLockdown? LockdownOf(ScoutLockdownStore store, IReadOnlyList<string> drift)
    {
        var state = store.TryRead(out var problem);
        if (problem is not null)
            return new ScoutLockdown { Changes = new[] { problem + "; follow the manual recovery in docs/SCOUT.md" }, Drift = drift };
        if (state is null) return null;
        return new ScoutLockdown
        {
            SinceUtc = state.SinceUtc, RuleId = state.RuleId, Changes = state.Entries.OrderBy(e => e.Seq).Select(ScoutLockdownStore.Describe).ToArray(), Drift = drift
        };
    }

    public IReadOnlyList<ScoutRun> History(int max) => _history.Read(max);

    // ------------------------------------------------------------------ start-up and background

    /// <summary>Called once when the engine starts: the boot loop breaker records this boot and decides its holds.</summary>
    public void OnAgentStart()
    {
        var set = _set;
        var limits = set.Rules.Where(r => r.Steps.Any(s => ScoutValidation.CanonicalAction(s.Action) == ScoutActions.PowerOff))
            .ToDictionary(r => r.Id.Trim(), r => r.BootLoopLimit, StringComparer.OrdinalIgnoreCase);
        // Every boot is recorded once a rule can power off, so a quiet boot ends a run of boot power-offs.
        if (limits.Count > 0 || _bootLoop.Held().Count > 0)
        foreach (var hold in _bootLoop.OnAgentStart(_o.Now(), _o.Actuators.Uptime(), limits))
            _o.Emit(Error(ScoutBootLoop.Banner(hold)));
        var overrides = ScoutValidation.OverrideRules(set.Scout);
        if (overrides.Count > 0) _o.Emit(Warn("scout: " + ScoutWarnings.PowerOffOverride + " " + string.Join(", ", overrides)));
    }

    private int _watching;

    /// <summary>
    /// Called once the host's real monitors run: the boot loop breaker records this boot, and the drift timer, the watchers
    /// and the status file start. Never called for a host without monitors (tests, replay, --selftest).
    /// </summary>
    public void StartWatching()
    {
        if (!_o.Background || Interlocked.Exchange(ref _watching, 1) == 1) return;
        OnAgentStart();
        StartBackground();
    }

    private void StartBackground()
    {
        _events = new ScoutEventFile(_o.Paths);
        _eventOffset = _events.Length();
        _driftTimer = new Timer(_ => BackgroundTick(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(30));
        try { _adapterWatch = _o.Actuators.WatchAdapterChanges(OnNotification); } catch { _adapterWatch = null; }
    }

    private void OnNotification()
    {
        // A burst of notifications is one check: at most one every 5 s, on the thread pool, never on Windows' callback thread.
        long now = Environment.TickCount64;
        long last = Interlocked.Read(ref _lastNotifiedCheck);
        if (now - last < 5000 || Interlocked.CompareExchange(ref _lastNotifiedCheck, now, last) != last) return;
        ThreadPool.QueueUserWorkItem(__ => { if (!_disposed && _lockdown.Store.TryRead(out _) is not null) _lockdown.CheckDrift(reapply: true); });
    }

    private void BackgroundTick()
    {
        if (_disposed) return;
        try
        {
            if (_lockdown.Store.TryRead(out _) is not null || _lockdown.Drift.Count > 0) _lockdown.CheckDrift(reapply: true);
            RefreshUsbWatcher();
            ForwardOfflineEvents();
            WriteStatusFile();
        }
        catch (Exception ex) { _o.Emit(Error($"Scout background check: {ex.GetType().Name}: {ex.Message}")); }
    }

    private void RefreshUsbWatcher()
    {
        if (Volatile.Read(ref _watching) == 0) return;
        bool want = _lockdown.HoldsUsbLock();
        lock (_gate)
        {
            if (want && _diskWatch is null)
            {
                try { _diskWatch = _o.Actuators.WatchDiskArrivals(() => ThreadPool.QueueUserWorkItem(_ => { lock (_hostLock) _lockdown.OnDiskArrival(); })); }
                catch { _diskWatch = null; }
                if (_diskWatch is null) _o.Emit(Error("Scout UsbLock: the USB disk arrival watch could not be set; a newly plugged stick may be usable until the 30 s check"));
            }
            else if (!want && _diskWatch is not null) { _diskWatch.Dispose(); _diskWatch = null; }
        }
        if (want) { lock (_hostLock) _lockdown.OnDiskArrival(); }
    }

    /// <summary>
    /// Events another BruceEDR process wrote with no engine of its own (an unlock from the console, a password set in the
    /// desktop app while the service runs) go to this engine's logger, so they reach the audit chain and every sink.
    /// </summary>
    private void ForwardOfflineEvents()
    {
        if (_events is null) return;
        foreach (var e in _events.ReadNew(ref _eventOffset))
            _o.Emit(e with { Message = e.Message + " (recorded by another BruceEDR process)" });
    }

    /// <summary>The engine's status for the desktop app while the service owns the engine. Best effort.</summary>
    internal void WriteStatusFile()
    {
        if (Volatile.Read(ref _watching) == 0) return;
        try
        {
            var status = Status();
            Security.SafePaths.ReplacePrivateFile(_o.Paths.Status, ScoutJson.Bytes(new ScoutStatusFile { WrittenUtc = _o.Now(), Status = status }));
        }
        catch { /* the offline view then says the engine has not reported */ }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (var run in _active.Values) { try { run.Cancel.Cancel(); } catch { } }
        try { _driftTimer?.Dispose(); } catch { }
        try { _diskWatch?.Dispose(); } catch { }
        try { _adapterWatch?.Dispose(); } catch { }
        _queue.CompleteAdding();
        _dispatcher.Join(TimeSpan.FromSeconds(3));
        Thread[] runners;
        lock (_gate) runners = _runners.ToArray();
        foreach (var t in runners) t.Join(TimeSpan.FromSeconds(5));
        // Leave a last status that says the engine stopped, so an open desktop app stops showing it as watching now
        // and not only when the file goes stale two minutes later.
        WriteStatusFile();
    }
}

/// <summary>What the engine leaves in <c>status.json</c> for the desktop app's offline view.</summary>
public sealed record ScoutStatusFile
{
    public DateTime WrittenUtc { get; init; }
    public ScoutStatus? Status { get; init; }
}
