using System.Collections.Concurrent;
using System.Text;
using BruceEDR.Analysis;
using BruceEDR.Api;
using BruceEDR.Detection;
using BruceEDR.Monitoring;
using BruceEDR.Response;
using BruceEDR.Telemetry;

namespace BruceEDR.Core;

/// <summary>
/// Everything the host needs beyond the four core collaborators. All optional, so a
/// minimal embedding (a test, the replay harness) can construct a host with the v1
/// signature and get exactly the v1 behaviour.
/// </summary>
public sealed class BruceHostOptions
{
    public bool AutoKill { get; init; }
    /// <summary>
    /// Record verdicts and log what the playbook would do, but run no automatic response.
    /// Analyst actions (Suspend/Resume/Kill requested by a person) still work.
    /// </summary>
    public bool MonitorOnly { get; init; }
    /// <summary>Start the registry / DNS / AMSI / process-access ETW sessions.</summary>
    public bool EnableExtendedMonitors { get; init; } = true;
    /// <summary>Shared with the engine; the host feeds it and reads lineage for alerts.</summary>
    public ProcessTree? Tree { get; init; }
    /// <summary>Shared with the engine; queried by the console, the GUI and the control API.</summary>
    public ApiSurfaceInventory? Surface { get; init; }
    /// <summary>Decides which response actions a verdict triggers. Null uses the built-in default.</summary>
    public Playbook? Playbook { get; init; }
    public BruceMetrics? Metrics { get; init; }
    /// <summary>
    /// Start the telemetry sources. False starts the owner and response threads but no
    /// monitors, so the pipeline can be driven by directly submitted signals.
    ///
    /// This exists because every monitor needs an ETW session and Administrator rights, and
    /// without a seam the entire host -- queue prioritisation, verdict dispatch, playbook
    /// ordering, containment-failure handling -- had no tests at all.
    /// </summary>
    public bool StartMonitors { get; init; } = true;

    /// <summary>Invoked on the response worker for playbook actions the host does not implement itself.</summary>
    public Action<PlaybookAction, ProfileSnapshot>? ExtendedAction { get; init; }

    /// <summary>Why a pid must not be suspended or killed, or null when it may be. Null uses <see cref="ContainmentGuard.Refusal(int)"/>.</summary>
    public Func<int, string?>? RefuseContainment { get; init; }

    /// <summary>
    /// Sees every signal, on the owner thread, just before the engine does. For read-only consumers
    /// such as the activity views: it must be quick, must not throw to the host (an exception is
    /// logged once and the observer carries on), and must not change what the engine sees.
    /// </summary>
    public Action<Signal>? SignalObserver { get; init; }

    /// <summary>
    /// What to say about Microsoft Defender's detections (integrations.defenderEvents). They are read by the antivirus bridge
    /// companion since 3.9, not by the core: this gives the text from the bridge's status file, read each time it is asked.
    /// Null reads as "off".
    /// </summary>
    public Func<string>? DefenderEventsText { get; init; }

    /// <summary>Test seam for the automatic, identity-checked suspend. Null uses <see cref="ResponseManager.SuspendProcess(int, ProcessIdentity)"/>.</summary>
    internal Func<int, ProcessIdentity, ActionResult>? SuspendProcess { get; init; }

    /// <summary>Test seam for Scout's identity-checked kill. Null uses <see cref="ResponseManager.KillProcess(int, ProcessIdentity, Func{int, string?})"/>.</summary>
    internal Func<int, ProcessIdentity, ActionResult>? KillProcess { get; init; }

    /// <summary>Test seam: takes back the outbound block of (pid, image path) at a release. Null asks the firewall.</summary>
    internal Func<int, string, ActionResult>? ReleaseBlock { get; init; }

    /// <summary>Test seam: how long one event may keep the detection thread before the engine counts as stuck. Null is 60 s.</summary>
    internal TimeSpan? StuckAfter { get; init; }
    /// <summary>Test seam: how long events are thrown away before the log says so for the first time. Null is 5 s.</summary>
    internal TimeSpan? DroppedReportAfter { get; init; }
    /// <summary>Test seam: how long <see cref="BruceHost.Stop"/> waits for the detection thread. Null is 5 s.</summary>
    internal TimeSpan? OwnerStopWait { get; init; }
    /// <summary>Test seam: how long <see cref="BruceHost.Stop"/> waits for the response worker. Null is 8 s.</summary>
    internal TimeSpan? ResponseStopWait { get; init; }
    /// <summary>Test seam: how long <see cref="BruceHost.Stop"/> waits for its last records to be written. Null is 3 s.</summary>
    internal TimeSpan? ShutdownWriteBudget { get; init; }
}

/// <summary>
/// Single-owner (actor) orchestrator. Exactly ONE thread reads and mutates
/// detection state; monitors and the console feed the same queue. Slow containment
/// runs on a separate response worker, and best-effort scans on a third thread.
/// Detection posture is hot-reloadable via a ConfigCommand routed through
/// the same owner thread.
/// </summary>
public sealed class BruceHost : IDisposable
{
    private abstract class Command { }

    private sealed class SignalCommand : Command
    {
        public required Signal Signal { get; init; }
    }

    private sealed class ListCommand : Command
    {
        public required bool OnlyContained { get; init; }
        /// <summary>Null result: the engine failed on the request (not "no profiles").</summary>
        public required TaskCompletionSource<IReadOnlyList<ProfileSnapshot>?> Result { get; init; }
    }

    private enum ActionKind { Resume, Suspend, Kill, Info }

    private sealed class ActionCommand : Command
    {
        public required ActionKind Kind { get; init; }
        public required int Pid { get; init; }
        /// <summary>The profile the caller saw (its row, listing or API answer); 0 when the caller named a bare pid.</summary>
        public long Generation { get; init; }
        public required TaskCompletionSource<ActionResult> Result { get; init; }
        /// <summary>What is already done and what still waits, for a caller that stops waiting before the rest is finished.</summary>
        public volatile Tuple<ActionResult>? Meanwhile;
    }

    /// <summary>A Scout step asks to suspend or end the process it matched, by the identity it captured at the match.</summary>
    private sealed class ScoutActionCommand : Command
    {
        public required BruceEDR.Scout.ScoutProcessAction Kind { get; init; }
        public required int Pid { get; init; }
        public required ProcessIdentity Expected { get; init; }
        public required string RunId { get; init; }
        public required TaskCompletionSource<ActionResult> Result { get; init; }
    }

    private sealed class ScoutKillDoneCommand : Command
    {
        public required int Pid { get; init; }
        public long Generation { get; init; }
        public required ProcessIdentity Expected { get; init; }
        public required string RunId { get; init; }
        public required ActionResult Outcome { get; init; }
        public required TaskCompletionSource<ActionResult> Result { get; init; }
    }

    /// <summary>Another security product reported a detection; the engine scores the processes it is about.</summary>
    private sealed class ExternalDetectionCommand : Command
    {
        public required ExternalDetection Detection { get; init; }
    }

    /// <summary>The hash of a large program file has arrived.</summary>
    private sealed class LateHashCommand : Command { }

    /// <summary>Enforcement was switched on: re-arm processes monitor mode only reported.</summary>
    private sealed class RearmSkippedCommand : Command { }

    private sealed class ConfigCommand : Command
    {
        public required int Warn { get; init; }
        public required int Quarantine { get; init; }
        public required int WindowSeconds { get; init; }
        public required int TrustDiscount { get; init; }
        public required bool AutoKill { get; init; }
    }

    // Follow-up commands posted BACK to the owner thread after off-thread work, so all
    // engine-state mutation stays single-threaded (no lock on the profile store).
    private sealed class KillDoneCommand : Command
    {
        public required int Pid { get; init; }
        public long Generation { get; init; }
        public required TaskCompletionSource<ActionResult> Result { get; init; }
        public required ActionResult Outcome { get; init; }
    }

    /// <summary>The firewall half of a release is done: the owner thread puts the two halves together and answers.</summary>
    private sealed class ReleaseDoneCommand : Command
    {
        public required ActionCommand Asked { get; init; }
        public required ActionResult Resumed { get; init; }
        public required ActionResult Unblocked { get; init; }
        public required ProfileSnapshot Subject { get; init; }
    }

    private sealed class MemScanResultCommand : Command
    {
        public required int Pid { get; init; }
        public required IReadOnlyList<string> Hits { get; init; }
        /// <summary>Profile generation the scan was claimed under; a mismatch on apply means pid reuse.</summary>
        public long Generation { get; init; }
    }

    /// <summary>The antivirus second opinion detected the image of this profile (integrations.scan).</summary>
    private sealed class AntivirusDetectionCommand : Command
    {
        public required int Pid { get; init; }
        public long Generation { get; init; }
        public required string Scanner { get; init; }
        public required string ThreatName { get; init; }
        public required int Points { get; init; }
    }

    private sealed class ImageAnalysisCommand : Command
    {
        public required int Pid { get; init; }
        public required FileAnalysis Analysis { get; init; }
        public long Generation { get; init; }
    }

    // Arbitrary read-only work that must run on the owner thread because it touches
    // engine-owned state (the profile store, the surface inventory, the process tree).
    // Keeping it a command is what lets the console, the GUI and the HTTP control plane
    // all read that state without a single lock.
    private sealed class QueryCommand : Command
    {
        public required Func<object?> Work { get; init; }
        public required TaskCompletionSource<object?> Result { get; init; }
    }

    private readonly DetectionEngine _engine;
    private readonly ResponseManager _response;
    private readonly IMemoryScanner _scanner;
    private readonly Logger _log;

    // Telemetry (high-volume) and analyst/config control commands use SEPARATE queues so
    // a telemetry flood can never starve or delay an operator action. The owner thread
    // drains the control queue with priority over signals.
    private readonly BlockingCollection<Command> _signalQueue = new(boundedCapacity: 32768);
    private readonly BlockingCollection<Command> _controlQueue = new(boundedCapacity: 1024);

    // ProcessStart/ProcessStop travel on their own queue, drained ahead of telemetry.
    // The kernel FileIO provider is unfiltered (every create on the box), so a build or
    // an indexer could fill the signal queue, deep as it is, and drop the one event that is the
    // PID-reuse barrier: the ProcessStart that tells the engine a pid has a new owner.
    // Lose that and the new process inherits the old profile -- Contained, Score, forced
    // verdict and all -- which is a fail-open. Lifecycle events are rare relative to file
    // IO, so this queue is never the one under pressure.
    private readonly BlockingCollection<Command> _lifecycleQueue = new(boundedCapacity: 4096);

    // Response work is split for the same reason, and it matters more here. Containment
    // (firewall, vaulting, kill, triage) MUST run; a memory scan or a look at a program's file
    // is best-effort and can take seconds, or for ever when the program holds a lock on it.
    // With one shared queue a burst of scans delayed real containment by minutes or discarded
    // it, and with one shared thread a single locked file stopped it for every program. Each
    // queue has a thread of its own, so a scan can only ever cost scans.
    private readonly BlockingCollection<ResponseWork> _responseQueue = new(boundedCapacity: 1024);
    private readonly BlockingCollection<ResponseWork> _scanQueue = new(boundedCapacity: 1024);

    /// <summary>One piece of work for the response worker, and what to tell the incident file if BruceEDR stops before it is done.</summary>
    private sealed class ResponseWork
    {
        public required Action Run { get; init; }
        /// <summary>Null for a best-effort scan: losing one costs enrichment, never containment.</summary>
        public PendingWork? Note { get; init; }
    }

    /// <summary>
    /// Containment, or an end an analyst or Scout asked for, on its way through the response worker. Work still waiting or
    /// still running when the engine stopped used to vanish with the process: nothing in the incident file said that a frozen
    /// process had never been blocked or ended. Now <see cref="Stop"/> writes one record for each (#90).
    /// </summary>
    private sealed class PendingWork
    {
        /// <summary>The process it is about: pid, name, image, score, incident and start time.</summary>
        public required BruceEvent Subject { get; init; }
        /// <summary>What the work is, in a few words: "the playbook steps FirewallBlock, Kill of 'default'".</summary>
        public required string What { get; init; }
        /// <summary>What it means for the process when the work never ran.</summary>
        public string IfNotRun { get; init; } = "";
        /// <summary>What it means for the process when the work was cut off while it ran.</summary>
        public string IfRunning { get; init; } = "";
        /// <summary>Answers whoever waits for the result, once it is certain the work will never run.</summary>
        public Action? Abandoned { get; init; }
        public long Order { get; init; }
        public DateTime QueuedUtc { get; } = DateTime.UtcNow;
        public volatile bool Started;
    }

    /// <summary>Work queued for the response worker and not finished yet. Keys compare by reference.</summary>
    private readonly ConcurrentDictionary<PendingWork, byte> _pending = new();
    private long _pendingOrder;
    /// <summary>Records about unfinished work that the composition knows of (the companion hub's), written by <see cref="Stop"/>.</summary>
    private readonly ConcurrentQueue<BruceEvent> _shutdownRecords = new();

    private Thread? _ownerThread;
    private Thread? _responseThread;
    private Thread? _scanThread;

    private EtwMonitor? _etw;
    private WmiProcessMonitor? _wmi;
    private FileActivityMonitor? _files;
    private RegistryMonitor? _registry;
    private DnsMonitor? _dns;
    private AmsiMonitor? _amsi;
    private ProcessAccessMonitor? _procAccess;

    private readonly BruceHostOptions _options;
    private volatile Playbook _playbook;
    private readonly Func<int, string?> _refuseContainment;

    private volatile bool _autoKill;
    private volatile bool _monitorOnly;

    /// <summary>
    /// How long one incident waits after a failed suspend before containment is tried again.
    /// The engine re-arms a process whose suspend failed, so without a pause every later signal
    /// re-ran suspend + firewall block (two netsh spawns) and printed a fresh QUARANTINE.
    /// </summary>
    internal const long ContainmentRetryMs = 60_000;
    private readonly Dictionary<string, long> _containmentRetryAt = new(StringComparer.Ordinal);  // owner thread only
    private long _verdictsInBackoff;
    private long _signalsProcessed;
    private long _signalsDropped;
    private long _responsesRun;
    private long _responseErrors;
    private long _responsesDropped;
    private long _scansDropped;
    private int _stopped;
    private volatile bool _ownerAlive;
    private readonly List<IMonitorHealth> _extraHealth = new();   // test seam; guarded by itself

    /// <summary>
    /// How long the detection thread may take over one event, with others waiting, before the engine counts as stuck. Its own slow
    /// steps (a signature that is read slowly) take seconds, so a busy PC stays far below it.
    /// </summary>
    private static readonly TimeSpan StuckAfter = TimeSpan.FromSeconds(60);
    private long _busySince;   // Environment.TickCount64 when the detection thread took the event it works on; 0 between events

    public string ActiveMonitors { get; private set; } = "none";

    /// <summary>
    /// False once the detection thread has ended (Stop, or a fault that killed it). Nothing that
    /// thread owns is being updated any more, so an empty answer from it is not "no threats".
    /// </summary>
    public bool EngineAlive => _ownerAlive;

    /// <summary>The health of every monitor this host started, read at call time.</summary>
    public IReadOnlyList<MonitorHealth> GetMonitorHealth()
    {
        var list = new List<MonitorHealth>();
        foreach (IMonitorHealth m in LiveMonitors())
            try { list.Add(m.Health); } catch { }
        return list;
    }

    private List<IMonitorHealth> LiveMonitors()
    {
        var list = new List<IMonitorHealth>();
        foreach (IMonitorHealth? m in new IMonitorHealth?[] { _etw, _wmi, _registry, _dns, _amsi, _procAccess })
            if (m is not null) list.Add(m);
        lock (_extraHealth) list.AddRange(_extraHealth);
        return list;
    }

    private static readonly TimeSpan LostEventsEvery = TimeSpan.FromSeconds(30);
    private Timer? _lostEvents;

    /// <summary>Has every monitor ask Windows how many of its events and buffers were thrown away: two counts read twice a minute, never for an event.</summary>
    internal void CheckLostEvents()
    {
        foreach (IMonitorHealth m in LiveMonitors())
            try { m.CheckLostEvents(); } catch { }
    }

    /// <summary>Events Windows threw away before the monitors could read them, over all sessions.</summary>
    internal long EventsLost() => GetMonitorHealth().Sum(h => h.EventsLost);

    /// <summary>Whole buffers of events Windows threw away because the monitors read too slowly, over all sessions.</summary>
    internal long BuffersLost() => GetMonitorHealth().Sum(h => h.BuffersLost);

    /// <summary>Test seam: a monitor whose health the host reports as if it had started it.</summary>
    internal void AddMonitorForHealth(IMonitorHealth monitor)
    {
        lock (_extraHealth) _extraHealth.Add(monitor);
    }

    /// <summary>
    /// Null while the engine is doing its job; otherwise why it is not. Only the detection thread
    /// and the process source count here, because without either nothing is seen at all; a lost
    /// extended monitor is a coverage gap, reported through <see cref="GetMonitorHealth"/>. The
    /// service writes its heartbeat only while this is null, so the watchdog restarts a service
    /// that is running but blind.
    /// </summary>
    public string? NotMonitoringReason()
    {
        if (!_ownerAlive && Volatile.Read(ref _stopped) == 0 && _ownerThread is not null)
            return "the detection engine thread has stopped";
        long since = Volatile.Read(ref _busySince);
        if (since != 0 && Environment.TickCount64 - since is var busy && busy > (_options.StuckAfter ?? StuckAfter).TotalMilliseconds && WorkWaits())
            return $"the detection engine has been stuck on one event for {busy / 1000} s while others wait";
        if (NoProcessSource is { } none) return none;
        var core = GetMonitorHealth().Where(h => h.Core).ToList();
        if (core.Count > 0 && core.All(h => h.State == MonitorState.Down))
            return core.First(h => h.State == MonitorState.Down).Problem;
        return null;
    }

    /// <summary>Set when a start found nothing that tells it of process starts: the file watcher alone does not make an agent that sees.</summary>
    internal string? NoProcessSource { get; set; }

    private bool WorkWaits()
    {
        try { return _signalQueue.Count + _lifecycleQueue.Count + _controlQueue.Count > 0; }
        catch (ObjectDisposedException) { return false; }
    }

    /// <summary>
    /// The machine-wide one-engine lock (see <see cref="Core.EngineGuard"/>). Starting monitors
    /// without it is refused: two engines on one PC blind each other. The composition that takes
    /// it owns and releases it; the host only checks that it is there.
    /// </summary>
    internal EngineGuard? EngineGuard { get; set; }

    /// <summary>Why <see cref="Start"/> returned false, in words a person can act on. Empty after a successful start.</summary>
    public string StartProblem { get; private set; } = "";

    /// <summary>
    /// What a successful start could NOT watch, one plain sentence per gap (the kernel session
    /// failed and only the WMI fallback runs, an extended monitor was unavailable). Empty when
    /// every configured source started.
    /// </summary>
    public IReadOnlyList<string> CoverageGaps
    {
        get
        {
            // A monitor can fall back to a weaker source at a restart, long after the start: it is asked each time.
            var weaker = LiveMonitors().Select(m => m.CoverageGap).OfType<string>().ToArray();
            var gaps = weaker.Length > 0 ? _coverageGaps.Concat(weaker).ToArray() : _coverageGaps;
            return MissingContent?.Invoke() is { Count: > 0 } missing ? gaps.Concat(missing).ToArray() : gaps;
        }
        private set => _coverageGaps = value;
    }
    private IReadOnlyList<string> _coverageGaps = Array.Empty<string>();

    /// <summary>What the composition could not read yet (a rule pack another program holds open), a sentence each. Joins the coverage gaps.</summary>
    internal Func<IReadOnlyList<string>>? MissingContent { get; set; }

    /// <summary>Puts the operator's playbook in place of the one that stood in for it while its file could not be read.</summary>
    internal void UsePlaybook(Playbook playbook) => _playbook = playbook;

    /// <summary>Counters and latency percentiles, safe to read from any thread.</summary>
    public BruceMetrics Metrics { get; }

    /// <summary>
    /// Handles playbook actions the host does not implement itself (host isolation, triage
    /// collection, escalation). Settable because the composition root that implements these
    /// is built around the host and cannot be passed into its constructor.
    /// </summary>
    public Action<PlaybookAction, ProfileSnapshot>? ExtendedAction { get; set; }

    /// <summary>
    /// Telemetry sinks that are failing, one line each, so the stats and status show lost
    /// evidence. Set by the composition root, which owns the sinks; null reports none.
    /// </summary>
    public Func<IReadOnlyList<string>>? SinkProblems { get; set; }

    private IReadOnlyList<string> CurrentSinkProblems()
    {
        try { return SinkProblems?.Invoke() ?? Array.Empty<string>(); }
        catch { return Array.Empty<string>(); }
    }

    /// <summary>
    /// Supplies the PE analyzer used by <see cref="ScheduleImageAnalysis"/>. Set by the
    /// composition root; null disables static image analysis entirely.
    /// </summary>
    public Func<string, FileAnalysis?>? ImageAnalyzer
    {
        get => _analyzeImage;
        set => _analyzeImage = value;
    }

    private volatile Func<string, FileAnalysis?>? _analyzeImage;

    public BruceHost(bool autoKill, DetectionEngine engine, ResponseManager response,
        IMemoryScanner scanner, Logger log)
        : this(engine, response, scanner, log, new BruceHostOptions { AutoKill = autoKill }) { }

    public BruceHost(DetectionEngine engine, ResponseManager response,
        IMemoryScanner scanner, Logger log, BruceHostOptions options)
    {
        _options = options;
        _autoKill = options.AutoKill;
        _monitorOnly = options.MonitorOnly;
        _engine = engine;
        _response = response;
        _scanner = scanner;
        _log = log;
        _playbook = options.Playbook ?? Playbook.Default();
        Metrics = options.Metrics ?? new BruceMetrics();
        ExtendedAction = options.ExtendedAction;
        _refuseContainment = options.RefuseContainment ?? ContainmentGuard.Refusal;
        _suspend = options.SuspendProcess ?? ResponseManager.SuspendProcess;
        _kill = options.KillProcess ?? ((pid, expected) => ResponseManager.KillProcess(pid, expected, _refuseContainment));
    }

    private readonly Func<int, ProcessIdentity, ActionResult> _kill;

    /// <summary>Scout's status for <see cref="HostStats.Scout"/>; set by the composition when Scout is wired.</summary>
    public Func<BruceEDR.Scout.ScoutStatus>? ScoutStatus { get; set; }

    private readonly Func<int, ProcessIdentity, ActionResult> _suspend;

    /// <summary>True while automatic response is off (response.mode = monitor).</summary>
    public bool MonitorOnly => _monitorOnly;

    /// <summary>Switches automatic response on or off. Read on the owner thread per verdict.</summary>
    public void SetMonitorOnly(bool monitorOnly)
    {
        if (_monitorOnly == monitorOnly) return;
        _monitorOnly = monitorOnly;
        _log.Info(monitorOnly
            ? "response mode: monitor (automatic response OFF)"
            : "response mode: ENFORCE (playbook actions now run automatically)");
        if (monitorOnly)
        {
            foreach (var waiting in _containments.Values) waiting.CalledOff ??= "automatic response was switched off";
            return;
        }
        // The operator chose to leave what monitor mode reported as reported: only new detections are contained.
        if (Environment.TickCount64 < Interlocked.Exchange(ref _keepReportedUntil, 0))
        {
            _log.Info("enforce mode: processes flagged in monitor mode stay reported; only new detections are contained");
            return;
        }
        // Processes monitor mode only reported are still marked Contained, which would turn
        // every later verdict into an incident update: re-arm them on the owner thread.
        TryPost(new RearmSkippedCommand());
    }

    // Until when (Environment.TickCount64) the next switch to enforce leaves the reported processes alone; 0 for not at all.
    private long _keepReportedUntil;

    /// <summary>
    /// The desktop app's "leave them as reported" when enforce mode is turned on: the next switch from monitor to enforce, within a
    /// minute, does not re-arm the processes monitor mode reported (<see cref="DetectionEngine.RearmSkippedContainment"/>), so enforce
    /// applies to new detections only. One switch only; it lapses after the minute, so a save that never happened cannot carry the
    /// choice to a later switch. <paramref name="keep"/> false withdraws it.
    /// </summary>
    public void KeepReportedOnNextEnforce(bool keep = true)
        => Interlocked.Exchange(ref _keepReportedUntil, keep ? Environment.TickCount64 + 60_000 : 0);

    /// <summary>Quarantine verdicts held back by the failed-containment pause, since start.</summary>
    public long VerdictsInBackoff => Interlocked.Read(ref _verdictsInBackoff);

    private static string IncidentKey(ProfileSnapshot s)
        => s.IncidentId.Length > 0 ? s.IncidentId : s.Pid + ":" + s.ProcessName;

    private bool InContainmentBackoff(ProfileSnapshot s)
    {
        string key = IncidentKey(s);
        if (!_containmentRetryAt.TryGetValue(key, out long retryAt)) return false;
        if (Environment.TickCount64 < retryAt) return true;
        _containmentRetryAt.Remove(key);
        return false;
    }

    private void StartContainmentBackoff(ProfileSnapshot s)
    {
        long now = Environment.TickCount64;
        if (_containmentRetryAt.Count > 4096)
            foreach (var stale in _containmentRetryAt.Where(kv => kv.Value <= now).Select(kv => kv.Key).ToList())
                _containmentRetryAt.Remove(stale);
        _containmentRetryAt[IncidentKey(s)] = now + ContainmentRetryMs;
    }

    // ---------------------------------------------------------------- lifecycle

    public bool Start()
    {
        // Fail closed: every monitor clears "leaked" sessions of its fixed name on start, which
        // is only safe when no other engine on this machine can own a session of that name.
        if (_options.StartMonitors && EngineGuard is null)
        {
            StartProblem = "BruceEDR did not start its monitors: the one-engine-per-PC lock was not taken first. " +
                           "This is a bug in how this mode starts the engine; please report it.";
            _log.Error("startup", new InvalidOperationException(StartProblem));
            return false;
        }

        _ownerThread = new Thread(OwnerLoop) { IsBackground = true, Name = "Bruce-Owner" };
        _ownerAlive = true;
        _ownerThread.Start();

        _responseThread = new Thread(() => WorkLoop(_responseQueue, RunResponse)) { IsBackground = true, Name = "Bruce-Response" };
        _responseThread.Start();
        _scanThread = new Thread(() => WorkLoop(_scanQueue, RunScan)) { IsBackground = true, Name = "Bruce-Scan" };
        _scanThread.Start();

        var active = new List<string>();
        var gaps = new List<string>();
        string? firstError = null;

        if (!_options.StartMonitors)
        {
            // Threads are up and the pipeline is live; there is simply no telemetry source.
            // Report success, because "no monitor could start" is a fatal condition the
            // console acts on and this is a deliberate configuration, not a failure.
            ActiveMonitors = "none (signals submitted directly)";
            return true;
        }

        try
        {
            _etw = new EtwMonitor(EnqueueSignal, _log);
            _etw.Start();
            active.Add("ETW(process,image,file,network)");
        }
        catch (Exception ex)
        {
            _log.Error("ETW start failed; trying WMI fallback", ex);
            firstError = ex.Message;
            SafeDispose(ref _etw);
            try
            {
                _wmi = new WmiProcessMonitor(EnqueueSignal, _log);
                _wmi.Start();
                active.Add("WMI(process)");
                gaps.Add($"the kernel event session could not start ({ex.Message}), so only process starts are seen " +
                         "(through WMI): file, image-load and network activity are NOT watched");
                // WMI is polled twice a second: a process that lives less than that is never seen, and the processes
                // that were already running are not listed, so their parents and command lines stay unknown.
                gaps.Add(WmiIdentityGap);
            }
            catch (Exception ex2)
            {
                _log.Error("WMI start failed", ex2);
                SafeDispose(ref _wmi);
                NoProcessSource = $"no process source could start (kernel session: {ex.Message}; WMI: {ex2.Message}), so " +
                                  "process starts, file, image-load and network activity are NOT watched";
                gaps.Add(NoProcessSource);
            }
        }

        try
        {
            _files = new FileActivityMonitor(EnqueueSignal, _log);
            _files.Start();
            active.Add("FileStaging");
        }
        catch (Exception ex)
        {
            _log.Error("file monitor start failed (continuing)", ex);
            firstError ??= ex.Message;
            gaps.Add($"the staged-archive file watcher could not start ({ex.Message})");
            SafeDispose(ref _files);
        }

        // Extended monitors are each independently optional. They need their own ETW
        // sessions (a kernel session cannot host user-mode providers) and any of them can
        // be unavailable on a given build or SKU, so each failure is logged and skipped
        // rather than degrading the agent as a whole.
        if (_options.EnableExtendedMonitors)
        {
            TryStartMonitor(active, gaps, "Registry", "registry persistence and defence-evasion writes",
                () => { _registry = new RegistryMonitor(EnqueueSignal, _log); _registry.Start(); },
                () => SafeDispose(ref _registry));
            TryStartMonitor(active, gaps, "DNS", "DNS lookups",
                () => { _dns = new DnsMonitor(EnqueueSignal, _log); _dns.Start(); },
                () => SafeDispose(ref _dns));
            TryStartMonitor(active, gaps, "AMSI", "script content (AMSI)",
                () => { _amsi = new AmsiMonitor(EnqueueSignal, _log); _amsi.Start(); },
                () => SafeDispose(ref _amsi));
            TryStartMonitor(active, gaps, "ProcessAccess", "one process opening another (credential theft, injection)",
                () => { _procAccess = new ProcessAccessMonitor(EnqueueSignal, _log); _procAccess.Start(); },
                () => SafeDispose(ref _procAccess));
        }

        ActiveMonitors = active.Count > 0 ? string.Join(", ", active) : "none";
        CoverageGaps = gaps;
        if (active.Count == 0)
        {
            StartProblem = "No telemetry source could start" + (firstError is null ? "" : $": {firstError}") +
                           ". The usual cause is running without administrator rights.";
            return false;
        }
        foreach (var gap in gaps) _log.Warn("limited monitoring: " + gap);
        _lostEvents = new Timer(_ => CheckLostEvents(), null, LostEventsEvery, LostEventsEvery);
        try { MonitorsStarted?.Invoke(); }
        catch (Exception ex) { _log.Error("after the monitors started", ex); }
        return true;
    }

    /// <summary>Called once real monitors are running (never for a host without monitors): Scout starts its background checks.</summary>
    public Action? MonitorsStarted { get; set; }

    /// <summary>
    /// What became of reading Microsoft Defender's detections: "off" (not configured), "reading", or "not available: ..." with the
    /// reason. The antivirus bridge companion reads the log; this is what its status file says (<see cref="BruceHostOptions.DefenderEventsText"/>).
    /// </summary>
    public string DefenderEvents
    {
        get
        {
            try { return _options.DefenderEventsText?.Invoke() ?? "off"; }
            catch { return "off"; }
        }
    }

    /// <summary>
    /// Queues a detection another security product reported, behind the signals already waiting, so the events of the
    /// process it is about are scored first. False when it was not queued: the queue stayed full for two seconds (it is counted as
    /// dropped), or the engine is stopping. The caller must not say that it was scored then.
    /// </summary>
    internal bool ReportExternalDetection(ExternalDetection detection)
    {
        try
        {
            if (_signalQueue.TryAdd(new ExternalDetectionCommand { Detection = detection }, ExternalDetectionWait)) return true;
            CountDropped();
        }
        catch (InvalidOperationException) { /* shutting down */ }
        return false;
    }

    /// <summary>How long a companion's detection waits for room: a burst of file events is over sooner, and only that companion waits.</summary>
    private static readonly TimeSpan ExternalDetectionWait = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Has the detection thread look again at the processes that wait for the hash of a large file. Called on the hasher's thread. When the
    /// queue is full the processes are looked at with their next event after half a minute.
    /// </summary>
    internal void LookAtLateHashes() => TryPost(new LateHashCommand());

    private int _dropReportDue;
    private long _dropsReported, _dropsReportedAt;

    /// <summary>
    /// Counts an event that found its queue full, and has the log say so, once a minute at most: detection had a gap, and in the service
    /// nothing but the last line of the run told. Called on a monitor's thread, which must not wait for a log, so a timer writes it.
    /// </summary>
    private void CountDropped()
    {
        Interlocked.Increment(ref _signalsDropped);
        Metrics.IncDropped();
        if (Interlocked.Exchange(ref _dropReportDue, 1) == 1) return;
        long last = Interlocked.Read(ref _dropsReportedAt);
        var due = _options.DroppedReportAfter ?? TimeSpan.FromSeconds(5);
        if (last != 0 && TimeSpan.FromMilliseconds(60_000 - (Environment.TickCount64 - last)) is var rest && rest > due) due = rest;
        var since = DateTime.Now;
        Task.Delay(due).ContinueWith(_ =>
        {
            Interlocked.Exchange(ref _dropsReportedAt, Environment.TickCount64);
            Interlocked.Exchange(ref _dropReportDue, 0);
            long total = Interlocked.Read(ref _signalsDropped);
            long lost = total - Interlocked.Exchange(ref _dropsReported, total);
            if (lost <= 0 || Volatile.Read(ref _stopped) == 1) return;   // the "shutdown complete" line has the number
            try { _log.Warn($"detection could not keep up: {lost} event(s) since {since:HH:mm:ss} were thrown away and not scored"); }
            catch { }
        }, TaskScheduler.Default);
    }

    private void TryStartMonitor(List<string> active, List<string> gaps, string name, string watches,
        Action start, Action cleanup)
    {
        try { start(); active.Add(name); }
        catch (Exception ex)
        {
            _log.Error($"{name} monitor unavailable (continuing without it)", ex);
            gaps.Add($"the {name} monitor could not start ({ex.Message}), so BruceEDR does not see {watches}");
            try { cleanup(); } catch { }
        }
    }

    /// <summary>Trigger of the record written for work, an event or an action that BruceEDR stopped before it finished or confirmed (#90).</summary>
    public const string UnconfirmedAtShutdownTrigger = "unconfirmed at shutdown";

    /// <summary>Most records about unfinished work written at one stop; the rest are counted in one more record.</summary>
    internal const int MaxShutdownRecords = 100;

    public void Stop()
    {
        if (Interlocked.Exchange(ref _stopped, 1) == 1) return;

        SafeDispose(ref _lostEvents);
        SafeDispose(ref _etw);
        SafeDispose(ref _wmi);
        SafeDispose(ref _files);
        SafeDispose(ref _registry);
        SafeDispose(ref _dns);
        SafeDispose(ref _amsi);
        SafeDispose(ref _procAccess);

        try { _signalQueue.CompleteAdding(); } catch { }
        try { _lifecycleQueue.CompleteAdding(); } catch { }
        try { _controlQueue.CompleteAdding(); } catch { }
        _ownerThread?.Join(_options.OwnerStopWait ?? TimeSpan.FromSeconds(5));

        // The detection thread drains its queues before it ends, so they are empty unless it was stuck or died. What is
        // left now will never run: it is taken out, whoever waits for it is answered, and the incident file is told.
        var records = new List<BruceEvent>();
        var lateReports = new List<Action>();
        while (_shutdownRecords.TryDequeue(out var noted)) records.Add(noted);
        int signalsNotScored = TakeLeftoverCommands(records, lateReports);

        // Both threads end once their queue is completed and empty. They share the one wait, containment first.
        try { _responseQueue.CompleteAdding(); } catch { }
        try { _scanQueue.CompleteAdding(); } catch { }
        var wait = _options.ResponseStopWait ?? TimeSpan.FromSeconds(8);
        var waiting = System.Diagnostics.Stopwatch.StartNew();
        _responseThread?.Join(wait);
        _scanThread?.Join(wait > waiting.Elapsed ? wait - waiting.Elapsed : TimeSpan.Zero);
        TakeLeftoverResponses(records);

        string line = $"shutdown complete. processed={Interlocked.Read(ref _signalsProcessed)} " +
                      $"dropped={Interlocked.Read(ref _signalsDropped)} " +
                      $"responses={Interlocked.Read(ref _responsesRun)} " +
                      $"responseErrors={Interlocked.Read(ref _responseErrors)} " +
                      $"responsesDropped={Interlocked.Read(ref _responsesDropped)} " +
                      $"scansDropped={Interlocked.Read(ref _scansDropped)} " +
                      $"unconfirmed={records.Count} signalsNotScored={signalsNotScored}";
        WriteLastRecords(lateReports, records, line);
    }

    /// <summary>
    /// A record about unfinished work that the composition found while it stopped (the companion hub's undelivered events),
    /// written by <see cref="Stop"/> with the host's own, counted in its "shutdown complete" line and bound by the same time limit.
    /// </summary>
    internal void AddShutdownRecord(BruceEvent record)
    {
        if (Volatile.Read(ref _stopped) == 1) { _log.Warn(record); return; }
        _shutdownRecords.Enqueue(record);
    }

    /// <summary>
    /// Writes the records about unfinished work and then the "shutdown complete" line, and waits for them a few seconds at
    /// most. A sink that fails is isolated by the sinks themselves; one that hangs (a file on a share that stopped answering)
    /// must not hang the stop, so the stop goes on without it. The sinks only ever append: nothing already written is touched.
    /// </summary>
    private void WriteLastRecords(List<Action> lateReports, List<BruceEvent> records, string shutdownLine)
    {
        // A thread of its own: at a stop the pool can be busy with what is being stopped, and the last lines would miss their time.
        var writing = Task.Factory.StartNew(() =>
        {
            foreach (var report in lateReports) { try { report(); } catch { } }
            foreach (var record in records.Take(MaxShutdownRecords)) _log.Warn(record);
            if (records.Count > MaxShutdownRecords)
                _log.Warn(new BruceEvent
                {
                    Category = "system", Trigger = UnconfirmedAtShutdownTrigger,
                    Message = $"{records.Count - MaxShutdownRecords} more piece(s) of work were unfinished when BruceEDR stopped; " +
                              $"only the first {MaxShutdownRecords} are listed one by one."
                });
            _log.Info(shutdownLine);
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        var budget = _options.ShutdownWriteBudget ?? TimeSpan.FromSeconds(3);
        bool written;
        try { written = writing.Wait(budget); }
        catch { written = true; }
        if (!written)
        {
            try
            {
                Console.Error.WriteLine($"BruceEDR: the last records of this run were not written within {budget.TotalSeconds:0.#} s " +
                                        "(an event log is not answering); the stop went on without them.");
            }
            catch { }
        }
    }

    /// <summary>The words a record uses for a process: "pid 4242 (tool.exe)", or the pid alone when its name is not known.</summary>
    private static string Who(BruceEvent subject)
        => subject.Process.Length > 0 ? $"pid {subject.Pid} ({subject.Process})" : $"pid {subject.Pid}";

    private static BruceEvent SubjectOf(ProfileSnapshot s) => new()
    {
        Pid = s.Pid, Process = s.ProcessName, Image = s.ImagePath, Score = s.Score, IncidentId = s.IncidentId,
        ProcessStartUtc = s.StartSeen ? s.StartedUtc : null
    };

    /// <summary>One record about unfinished work: WARN, the trigger <see cref="UnconfirmedAtShutdownTrigger"/>, the time of the stop.</summary>
    private static BruceEvent UnconfirmedRecord(BruceEvent subject, string category, string message, params string[] reasons)
        => subject with
        {
            Level = "WARN", Category = category, TimeUtc = DateTime.UtcNow, Trigger = UnconfirmedAtShutdownTrigger,
            Message = message, Reasons = subject.Reasons.Concat(reasons).ToArray()
        };

    private const string StoppedBeforeIt = "BruceEDR stopped before it could do this; nothing was done.";

    private static bool TryTakeLeftover<T>(BlockingCollection<T> queue, out T item)
    {
        try { return queue.TryTake(out item!); }
        catch { item = default!; return false; }
    }

    /// <summary>
    /// Empties the detection thread's queues once it has ended or given up: nothing taken here will ever run. An analyst's
    /// or Scout's action still waiting is answered and recorded, an end whose result came back but was never reported is
    /// reported, and a detection that arrived too late to be scored is recorded. The engine is not touched: its thread may
    /// still be running. Returns how many signals were never looked at.
    /// </summary>
    private int TakeLeftoverCommands(List<BruceEvent> records, List<Action> lateReports)
    {
        int signals = 0;
        foreach (var queue in new[] { _controlQueue, _lifecycleQueue, _signalQueue })
        {
            while (TryTakeLeftover(queue, out var cmd))
            {
                switch (cmd)
                {
                    case SignalCommand:
                        signals++;
                        break;
                    case ActionCommand ac when ac.Kind == ActionKind.Info:
                        ac.Result.TrySetResult(ActionResult.Fail(StoppedBeforeIt));
                        break;
                    case ActionCommand ac:
                    {
                        string verb = ac.Kind switch { ActionKind.Resume => "release", ActionKind.Suspend => "suspend", _ => "end" };
                        ac.Result.TrySetResult(ActionResult.Fail(StoppedBeforeIt));
                        records.Add(UnconfirmedRecord(new BruceEvent { Pid = ac.Pid }, "response",
                            $"pid {ac.Pid}: the {verb} an analyst asked for had not started when BruceEDR stopped and was not done. " +
                            "Nothing was done to the process."));
                        break;
                    }
                    case ScoutActionCommand sa:
                    {
                        string verb = sa.Kind == BruceEDR.Scout.ScoutProcessAction.Suspend ? "suspend" : "end";
                        var subject = new BruceEvent { Pid = sa.Pid, Process = sa.Expected.Name ?? "", ProcessStartUtc = sa.Expected.StartedUtc };
                        sa.Result.TrySetResult(ActionResult.Fail(StoppedBeforeIt));
                        records.Add(UnconfirmedRecord(subject, "response",
                            $"{Who(subject)}: the {verb} Scout asked for had not started when BruceEDR stopped and was not done. " +
                            "Nothing was done to the process.", "run: " + sa.RunId));
                        break;
                    }
                    case KillDoneCommand kd:
                    {
                        // The end ran and its result came back; only the report was still waiting.
                        var r = kd.Outcome;
                        lateReports.Add(() => _log.Action(new BruceEvent
                        {
                            Pid = kd.Pid,
                            Trigger = !r.Ok ? AnalystActionFailedTrigger : r.Incomplete ? AnalystActionIncompleteTrigger : AnalystActionTrigger,
                            Message = !r.Ok ? $"analyst end of pid {kd.Pid} FAILED: {r.Message}" : $"analyst end of pid {kd.Pid}: {r.Message}"
                        }));
                        kd.Result.TrySetResult(r);
                        break;
                    }
                    case ReleaseDoneCommand rd:
                    {
                        var r = ReleaseAnswer(rd.Resumed, rd.Unblocked);
                        lateReports.Add(() => WriteAnalystAction(ActionKind.Resume, rd.Asked.Pid, r, rd.Subject));
                        rd.Asked.Result.TrySetResult(r);
                        break;
                    }
                    case ScoutKillDoneCommand sk:
                        lateReports.Add(() => ReportScoutAction(BruceEDR.Scout.ScoutProcessAction.Kill, sk.Pid, sk.Expected, sk.RunId, sk.Outcome));
                        sk.Result.TrySetResult(sk.Outcome);
                        break;
                    case AntivirusDetectionCommand av:
                        records.Add(UnconfirmedRecord(new BruceEvent { Pid = av.Pid }, "detection",
                            $"pid {av.Pid}: {av.Scanner} detected {Named(av.ThreatName)} in its program file, but BruceEDR stopped " +
                            $"before the {av.Points} points were added to its score."));
                        break;
                    case ExternalDetectionCommand ed:
                    {
                        var d = ed.Detection;
                        var first = d.Processes.Count > 0 ? d.Processes[0] : default;
                        records.Add(UnconfirmedRecord(new BruceEvent { Pid = first.Pid, ProcessStartUtc = first.StartedUtc, Image = d.ActingImage },
                            "detection",
                            $"{d.Source} reported {Named(d.Threat)}" +
                            (d.Processes.Count > 0 ? " for pid " + string.Join(", ", d.Processes.Select(p => p.Pid)) : "") +
                            ", but BruceEDR stopped before it was added to the score.",
                            d.Files.Take(5).Select(f => "file: " + f).ToArray()));
                        break;
                    }
                    case MemScanResultCommand mr:
                        records.Add(UnconfirmedRecord(new BruceEvent { Pid = mr.Pid }, "detection",
                            $"pid {mr.Pid}: the memory scan found {string.Join(", ", mr.Hits.Take(5))}, but BruceEDR stopped before " +
                            "it was added to the score."));
                        break;
                    case ListCommand lc:
                        lc.Result.TrySetResult(null);
                        break;
                    case QueryCommand qc:
                        qc.Result.TrySetResult(null);
                        break;
                    // A config change, a re-arm or an image analysis changes nothing an analyst has to follow up: the next start
                    // reads the config again and looks at every process afresh.
                }
            }
        }
        return signals;
    }

    private static string Named(string threat) => string.IsNullOrWhiteSpace(threat) ? "a threat" : $"'{threat}'";

    /// <summary>
    /// After the response worker has ended or given up: whatever is still queued will never run now, so it is taken out
    /// (nothing starts after the record says it did not) and whoever waits for it is answered. Every piece of containment
    /// still waiting or still running gets one record.
    /// </summary>
    private void TakeLeftoverResponses(List<BruceEvent> records)
    {
        while (TryTakeLeftover(_responseQueue, out var work))
        {
            try { work.Note?.Abandoned?.Invoke(); } catch { }
        }
        while (TryTakeLeftover(_scanQueue, out _)) { }
        foreach (var note in _pending.Keys.OrderBy(n => n.Order))
        {
            string message = note.Started
                ? $"{Who(note.Subject)}: {note.What} was still running when BruceEDR stopped, so its result was not seen. {note.IfRunning}"
                : $"{Who(note.Subject)}: {note.What} had not started when BruceEDR stopped and was not done. {note.IfNotRun}";
            records.Add(UnconfirmedRecord(note.Subject, "response", message.TrimEnd(),
                $"queued at {note.QueuedUtc:yyyy-MM-dd HH:mm:ss} UTC"));
        }
    }

    public void Dispose()
    {
        Stop();
        try { _signalQueue.Dispose(); } catch { }
        try { _lifecycleQueue.Dispose(); } catch { }
        try { _controlQueue.Dispose(); } catch { }
        try { _responseQueue.Dispose(); } catch { }
        try { _scanQueue.Dispose(); } catch { }
    }

    // --------------------------------------------------------------- producers

    /// <summary>
    /// Feeds one signal into the pipeline exactly as a monitor would. Used by tests and by
    /// callers that supply their own telemetry instead of an ETW session.
    /// </summary>
    internal void Submit(Signal s) => EnqueueSignal(s);

    /// <summary>Signals accepted since start, for tests that need to wait for drain.</summary>
    internal long SignalsProcessed => Interlocked.Read(ref _signalsProcessed);

    /// <summary>Containment tasks completed, for tests that need to wait for the worker.</summary>
    internal long ResponsesRun => Interlocked.Read(ref _responsesRun);

    /// <summary>Analyst, Scout and config commands waiting for the detection thread, for tests.</summary>
    internal int ControlQueued => _controlQueue.Count;

    private void EnqueueSignal(Signal s)
    {
        try
        {
            var queue = s.Kind is SignalKind.ProcessStart or SignalKind.ProcessStop
                ? _lifecycleQueue
                : _signalQueue;
            if (!queue.TryAdd(new SignalCommand { Signal = s })) CountDropped();
        }
        catch (InvalidOperationException) { /* shutting down */ }
    }

    // ----------------------------------------------------- console-facing API

    /// <summary>
    /// The engine's profiles, or an empty list when the engine did not answer. Callers that
    /// show a status must use <see cref="TryListProfiles"/>: "no profiles" and "no answer"
    /// look the same here, and an engine that stalled was shown as "All clear".
    /// </summary>
    public IReadOnlyList<ProfileSnapshot> ListProfiles(bool onlyContained)
        => TryListProfiles(onlyContained, out var profiles) ? profiles : Array.Empty<ProfileSnapshot>();

    /// <summary>
    /// The engine's profiles. False when the request could not be queued, the detection thread
    /// did not answer within 10 s, or it failed on the request: then <paramref name="profiles"/>
    /// is empty and means nothing, and the caller must say the engine is not answering.
    /// </summary>
    public bool TryListProfiles(bool onlyContained, out IReadOnlyList<ProfileSnapshot> profiles)
    {
        profiles = Array.Empty<ProfileSnapshot>();
        var tcs = new TaskCompletionSource<IReadOnlyList<ProfileSnapshot>?>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        if (!TryPost(new ListCommand { OnlyContained = onlyContained, Result = tcs })) return false;
        var answer = Wait<IReadOnlyList<ProfileSnapshot>?>(tcs.Task, null);
        if (answer is null) return false;
        profiles = answer;
        return true;
    }

    // An analyst action names the process the person saw: its pid and the generation of the profile they
    // were shown (ProfileSnapshot.Generation, carried by a dashboard row, a console listing or the control
    // API's ?generation=). A pid alone is not enough: Windows gives it to the next process soon after the
    // first one exits, and a row on screen can outlive its process. When the pid has a new owner the action
    // is refused. Generation 0 means the caller only has a bare pid (the console's pid:N, the API without
    // ?generation=): then the action goes to the process BruceEDR follows under that pid now, or, for a pid
    // it does not follow, to whatever runs under it.
    public ActionResult Resume(int pid, long generation = 0) => PostAction(ActionKind.Resume, pid, generation);
    public ActionResult Suspend(int pid, long generation = 0) => PostAction(ActionKind.Suspend, pid, generation);
    public ActionResult Kill(int pid, long generation = 0) => PostAction(ActionKind.Kill, pid, generation);
    public ActionResult Info(int pid, long generation = 0) => PostAction(ActionKind.Info, pid, generation);

    /// <summary>Apply a hot-reloaded detection posture on the owner thread. False when it could not be handed over (said as an error).</summary>
    public bool ApplyDetectionConfig(int warn, int quarantine, int windowSeconds, int trustDiscount, bool autoKill)
    {
        bool posted = TryPost(new ConfigCommand
        {
            Warn = warn,
            Quarantine = quarantine,
            WindowSeconds = windowSeconds,
            TrustDiscount = trustDiscount,
            AutoKill = autoKill
        });
        // Posting is bounded now (see TryPost), so a saturated control queue or a shutdown
        // in flight means the new posture was NOT applied. Say so rather than letting the
        // operator believe a reload that never happened took effect.
        if (!posted)
            _log.Error("detection config reload not applied",
                new InvalidOperationException("control queue full or agent shutting down"));
        return posted;
    }

    /// <summary>
    /// Structured counterpart of <see cref="Stats"/> for programmatic consumers (the GUI
    /// status bar). Reading is lock-free; the numbers are the same ones Stats() formats.
    /// </summary>
    public HostStats StatsSnapshot()
    {
        var m = Metrics.Snapshot();
        return new HostStats
        {
            SignalsProcessed = Interlocked.Read(ref _signalsProcessed),
            SignalsDropped = Interlocked.Read(ref _signalsDropped),
            EventsLost = EventsLost(),
            BuffersLost = BuffersLost(),
            SignalsQueued = _signalQueue.Count + _lifecycleQueue.Count,
            ResponsesRun = Interlocked.Read(ref _responsesRun),
            ResponseErrors = Interlocked.Read(ref _responseErrors),
            Warns = m.Warns,
            Quarantines = m.Quarantines,
            LatencyP95Ms = m.LatencyP95Ms,
            AutoKill = _autoKill,
            Monitors = ActiveMonitors,
            MonitorHealth = GetMonitorHealth(),
            EngineAlive = _ownerAlive,
            NotMonitoringReason = NotMonitoringReason(),
            SinkProblems = CurrentSinkProblems(),
            Scout = TryScoutStatus(),
            SecurityProducts = TrySecurityProducts(),
            DefenderEvents = DefenderEvents,
        };
    }

    /// <summary>
    /// The installed security products as last looked up, for <see cref="HostStats.SecurityProducts"/>; set by the
    /// composition. It must answer from memory: the status is read on a timer.
    /// </summary>
    public Func<BruceEDR.Security.SecurityProductReport>? SecurityProducts { get; set; }

    private BruceEDR.Security.SecurityProductReport? TrySecurityProducts()
    {
        try { return SecurityProducts?.Invoke(); }
        catch { return null; }
    }

    private BruceEDR.Scout.ScoutStatus? TryScoutStatus()
    {
        try { return ScoutStatus?.Invoke(); }
        catch { return null; }
    }

    // ------------------------------------------------------------------ Scout

    /// <summary>Trigger of the ACTION event for a Scout process action that did what was asked.</summary>
    public const string ScoutActionTrigger = "Scout action";
    /// <summary>Trigger of the ACTION event for a Scout process action that was refused or failed.</summary>
    public const string ScoutActionFailedTrigger = "Scout action failed";

    /// <summary>
    /// Scout's way to suspend or end the process a rule matched. On the owner thread it finds the engine's profile of that
    /// pid only when its start matches the identity Scout captured (the start was ingested by then: the observer ran
    /// inside that signal's dispatch), applies the containment guard, runs the identity-pinned response call (a kill on
    /// the response worker), keeps SuspendedByAnalyst and Terminated right for that generation, and reports an ACTION
    /// event. Like an analyst action it ignores monitor mode: Scout has its own switch. It never uses the generation-0
    /// path, which acts on whatever holds the pid now.
    /// </summary>
    public ActionResult ScoutAct(BruceEDR.Scout.ScoutProcessAction kind, int pid, ProcessIdentity expected, string runId)
    {
        if (expected.StartedUtc is null)
            return ActionResult.Fail($"refused: the start time of pid {pid} was not captured, so BruceEDR cannot tell it is the same process");
        var tcs = new TaskCompletionSource<ActionResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!TryPost(new ScoutActionCommand { Kind = kind, Pid = pid, Expected = expected, RunId = runId, Result = tcs }))
            return ActionResult.Fail("agent is busy or shutting down; command not queued");
        return Wait(tcs.Task, ActionResult.Fail("The engine did not answer within 10 s; the action may still finish."));
    }

    /// <summary>
    /// The generation of the profile the engine follows under <paramref name="pid"/> when that process started at <paramref name="startedUtc"/>
    /// (within the usual tolerance), else null: the engine does not follow the pid, or it belongs to another process now. A companion's
    /// resume names the process this way, because a listing leaves out a process whose score is low.
    /// </summary>
    internal long? FollowedGeneration(int pid, DateTime startedUtc)
        => Query<long?>(() =>
        {
            var snap = _engine.SnapshotOne(pid);
            return snap is { StartSeen: true } && (snap.StartedUtc - startedUtc.ToUniversalTime()).Duration() <= ResponseManager.StartTolerance
                ? snap.Generation : (long?)null;
        }, null);

    /// <summary>
    /// What the engine follows under <paramref name="pid"/> and its lineage, asked in one go: the process that holds the pid now whatever
    /// its score, else the last one BruceEDR flagged under it, marked as exited; null when there is neither. False when the engine did not
    /// answer. Costs one lookup, where the listing copies every flagged profile.
    /// </summary>
    internal bool TryProfileOf(int pid, out ProfileSnapshot? profile, out string lineage)
    {
        bool answered = TryQuery(() => _engine.SnapshotByPid(pid) is { } p
            ? (p, p.Generation == _engine.SnapshotOne(pid)?.Generation ? _options.Tree?.Lineage(pid) ?? "" : "") : ((ProfileSnapshot?)null, ""), out (ProfileSnapshot? Profile, string Lineage) found);
        (profile, lineage) = (found.Profile, found.Lineage ?? "");
        return answered;
    }

    /// <summary>The engine's profile of <paramref name="pid"/> when it is the process <paramref name="expected"/> names, else null.</summary>
    private ProfileSnapshot? ScoutSubject(int pid, ProcessIdentity expected)
    {
        var snap = _engine.SnapshotOne(pid);
        if (snap is null || !snap.StartSeen || expected.StartedUtc is not { } started) return null;
        return (snap.StartedUtc - started.ToUniversalTime()).Duration() <= ResponseManager.StartTolerance ? snap : null;
    }

    private void DispatchScout(ScoutActionCommand sc)
    {
        int pid = sc.Pid;
        var subject = ScoutSubject(pid, sc.Expected);
        ActionResult Done(ActionResult r) { ReportScoutAction(sc.Kind, pid, sc.Expected, sc.RunId, r); sc.Result.TrySetResult(r); return r; }
        if (pid == Environment.ProcessId) { Done(ActionResult.Fail("refused: that is this agent")); return; }
        if (subject is { Exited: true }) { Done(ActionResult.Fail($"pid {pid} has already exited; nothing was done")); return; }
        if (_refuseContainment(pid) is { } refusal) { Done(ActionResult.Fail($"refused: {refusal}")); return; }
        if (sc.Kind == BruceEDR.Scout.ScoutProcessAction.Suspend)
        {
            if (subject is not null && StillHeld(subject)) { Done(ActionResult.Success($"pid {pid} already suspended")); return; }
            var r = Freeze(pid, sc.Expected);
            if (r.Ok && subject is not null) _engine.SetSuspendedByAnalyst(pid, true);
            Done(r);
            return;
        }
        long generation = subject?.Generation ?? 0;
        var expected = sc.Expected;
        var tcs = sc.Result;
        var who = subject is not null ? SubjectOf(subject)
            : new BruceEvent { Pid = pid, Process = expected.Name ?? "", ProcessStartUtc = expected.StartedUtc };
        bool scheduled = EnqueueResponse(() =>
        {
            var r = _kill(pid, expected);
            if (!TryPost(new ScoutKillDoneCommand { Pid = pid, Generation = generation, Expected = expected, RunId = sc.RunId, Outcome = r, Result = tcs }))
            {
                ReportScoutAction(BruceEDR.Scout.ScoutProcessAction.Kill, pid, expected, sc.RunId, r);
                tcs.TrySetResult(r);
            }
        }, Note(who with { Reasons = new[] { "run: " + sc.RunId } }, "the end Scout asked for",
            ifNotRun: "Nothing was done to the process.", ifRunning: "Whether the process ended was not seen.",
            abandoned: () => tcs.TrySetResult(ActionResult.Fail(StoppedBeforeIt))));
        if (!scheduled) Done(ActionResult.Fail("response queue full; kill not scheduled"));
    }

    private void ReportScoutAction(BruceEDR.Scout.ScoutProcessAction kind, int pid, ProcessIdentity expected, string runId, ActionResult r)
    {
        try
        {
            string verb = kind == BruceEDR.Scout.ScoutProcessAction.Suspend ? "suspend" : "end";
            string who = $"pid {pid} ({expected.Name})";
            _log.Action(new BruceEvent
            {
                Pid = pid, Process = expected.Name ?? "", ProcessStartUtc = expected.StartedUtc,
                Trigger = r.Ok && !r.Incomplete ? ScoutActionTrigger : ScoutActionFailedTrigger,
                Reasons = new[] { "run: " + runId },
                Message = r.Ok ? $"Scout {verb} of {who}: {r.Message}" : $"Scout {verb} of {who} FAILED: {r.Message}"
            });
        }
        catch (Exception ex) { _log.Error("report Scout action", ex); }
    }

    public string Stats()
    {
        var m = Metrics.Snapshot();
        return $"processed={Interlocked.Read(ref _signalsProcessed)} " +
               $"dropped={Interlocked.Read(ref _signalsDropped)} " +
               $"eventsLost={EventsLost()} " +
               $"buffersLost={BuffersLost()} " +
               $"queued={_signalQueue.Count} " +
               $"responsesRun={Interlocked.Read(ref _responsesRun)} " +
               $"responseErrors={Interlocked.Read(ref _responseErrors)} " +
               $"responsesDropped={Interlocked.Read(ref _responsesDropped)} " +
               $"responseQueued={_responseQueue.Count} " +
               $"scansDropped={Interlocked.Read(ref _scansDropped)} " +
               $"warns={m.Warns} quarantines={m.Quarantines} " +
               $"p95={m.LatencyP95Ms:F2}ms " +
               $"autoKill={_autoKill} monitors=[{ActiveMonitors}]" +
               string.Concat(GetMonitorHealth().Where(h => !h.Alive).Select(h => $"\n  MONITOR {h.State.ToString().ToUpperInvariant()}: {h.Problem}")) +
               string.Concat(CoverageGaps.Select(g => "\n  limited monitoring: " + g)) +
               string.Concat(CurrentSinkProblems().Select(p => "\n  TELEMETRY: " + p));
    }

    // ------------------------------------------------- owner-thread read queries

    /// <summary>
    /// Runs <paramref name="work"/> on the owner thread and returns its result. This is the
    /// only safe way for another thread to read engine-owned state; everything the console,
    /// the GUI and the control API expose goes through here.
    /// </summary>
    private T Query<T>(Func<T> work, T fallback) => TryQuery(work, out var answer) ? answer! : fallback;

    /// <summary>As <see cref="Query"/>; false when the engine did not answer, for a caller that must not show "none" for "no answer".</summary>
    private bool TryQuery<T>(Func<T> work, out T? answer)
    {
        answer = default;
        var tcs = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!TryPost(new QueryCommand { Work = () => work(), Result = tcs })) return false;
        if (Wait<object?>(tcs.Task, null) is not T typed) return false;
        answer = typed;
        return true;
    }

    /// <summary>The two counts a status shows, asked for in one go. False when the engine did not answer.</summary>
    public bool TryCounts(out int trackedProcesses, out int surfaceEndpoints)
    {
        var surface = _options.Surface;
        bool answered = TryQuery(() => (_engine.TrackedProcesses, surface?.All().Count ?? 0), out (int, int) counts);
        (trackedProcesses, surfaceEndpoints) = counts;
        return answered;
    }

    /// <summary>As <see cref="SurfaceEndpoints"/>; false when the engine did not answer.</summary>
    public bool TrySurfaceEndpoints(out IReadOnlyList<SurfaceEndpoint> endpoints)
    {
        endpoints = Array.Empty<SurfaceEndpoint>();
        if (_options.Surface is not { } surface) return true;
        if (!TryQuery<IReadOnlyList<SurfaceEndpoint>>(() => surface.All(), out var all)) return false;
        endpoints = all!;
        return true;
    }

    /// <summary>As <see cref="ObservedTechniques"/>; false when the engine did not answer.</summary>
    public bool TryObservedTechniques(out IReadOnlyDictionary<string, int> techniques)
    {
        bool answered = TryQuery<IReadOnlyDictionary<string, int>>(() => _engine.ObservedTechniques(), out var all);
        techniques = all ?? new Dictionary<string, int>();
        return answered;
    }

    /// <summary>The observed network/API surface, newest activity first.</summary>
    public IReadOnlyList<SurfaceEndpoint> SurfaceEndpoints(int pid = 0)
    {
        var surface = _options.Surface;
        if (surface is null) return Array.Empty<SurfaceEndpoint>();
        return Query<IReadOnlyList<SurfaceEndpoint>>(
            () => pid > 0 ? surface.ForPid(pid) : surface.All(),
            Array.Empty<SurfaceEndpoint>());
    }

    /// <summary>Distinct ATT&amp;CK techniques observed, mapped to the number of processes citing each.</summary>
    public IReadOnlyDictionary<string, int> ObservedTechniques()
        => Query<IReadOnlyDictionary<string, int>>(
            () => _engine.ObservedTechniques(),
            new Dictionary<string, int>());

    /// <summary>Rendered process ancestry for an alert, e.g. "winword.exe (900) -&gt; powershell.exe (4242)".</summary>
    public string Lineage(int pid)
    {
        var tree = _options.Tree;
        if (tree is null) return "";
        return Query(() => tree.Lineage(pid), "");
    }

    /// <summary>Number of process profiles the engine is currently tracking.</summary>
    public int TrackedProcesses() => Query(() => _engine.TrackedProcesses, 0);

    /// <summary>The coverage gap stated while process starts and stops come from the WMI fallback.</summary>
    internal const string WmiIdentityGap =
        "processes are seen through WMI, checked twice a second: a program that runs for less than half a second " +
        "is missed, and the parent and command line of programs already running when monitoring began are unknown";

    private ActionResult PostAction(ActionKind kind, int pid, long generation)
    {
        var tcs = new TaskCompletionSource<ActionResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var asked = new ActionCommand { Kind = kind, Pid = pid, Generation = generation, Result = tcs };
        if (!TryPost(asked))
            return ActionResult.Fail("agent is busy or shutting down; command not queued");
        var late = ActionResult.Fail("The engine did not answer within 10 s (it may be busy containing something). The action may still " +
                                     "finish: refresh in a few seconds to see the result.");
        var answer = Wait(tcs.Task, late);
        return tcs.Task.IsCompletedSuccessfully ? tcs.Task.Result : asked.Meanwhile?.Item1 ?? answer;
    }

    /// <summary>
    /// How long a producer will wait for room in the control queue before giving up. The
    /// control plane and the console are single-threaded, so an unbounded wait on a full
    /// queue hangs them outright; the callers all have a failure path, and every caller
    /// that waits on a result already allows 10s, so this stays well inside their budget.
    /// </summary>
    private static readonly TimeSpan ControlPostTimeout = TimeSpan.FromSeconds(2);

    private bool TryPost(Command cmd)
    {
        // ObjectDisposedException derives from InvalidOperationException, so the more
        // derived type has to come first or the compiler rejects it as unreachable.
        try { return _controlQueue.TryAdd(cmd, ControlPostTimeout); }
        catch (ObjectDisposedException) { return false; /* disposed during shutdown */ }
        catch (InvalidOperationException) { return false; /* CompleteAdding called */ }
    }

    private static T Wait<T>(Task<T> task, T fallback)
    {
        try { return task.Wait(TimeSpan.FromSeconds(10)) ? task.Result : fallback; }
        catch { return fallback; }
    }

    // ------------------------------------------------------------ owner thread

    private void OwnerLoop()
    {
        var queues = new[] { _controlQueue, _lifecycleQueue, _signalQueue };
        try
        {
            while (true)
            {
                // Drain ALL pending control commands before touching a signal, so analyst
                // actions and config reloads are never delayed behind queued telemetry.
                while (_controlQueue.TryTake(out var ctrl))
                    DispatchSafe(ctrl);
                // Then every pending start/stop, so a pid's ownership is settled before any
                // of its telemetry is scored.
                while (_lifecycleQueue.TryTake(out var life))
                    DispatchSafe(life);

                Command? cmd;
                int idx;
                try { idx = BlockingCollection<Command>.TakeFromAny(queues, out cmd); }
                catch (Exception) { break; }   // a queue was completed/disposed during shutdown
                if (idx < 0 || cmd is null) break;   // both queues completed and empty
                DispatchSafe(cmd);
            }
        }
        catch (Exception ex) { _log.Error("owner loop terminated", ex); }
        finally { _ownerAlive = false; }
    }

    private bool _observerFailed;

    private void Observe(Signal s)
    {
        var observer = _options.SignalObserver;
        if (observer is null) return;
        try { observer(s); }
        catch (Exception ex)
        {
            // One line, not one per signal: a broken observer would otherwise drown the log.
            if (_observerFailed) return;
            _observerFailed = true;
            _log.Error("signal observer failed; it keeps being called, and further failures are not logged", ex);
        }
    }

    private const int MaxExclusionsNoted = 256;
    private readonly HashSet<string> _exclusionsNoted = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Says in the log that something was excluded from Microsoft Defender, once for each entry. Defender's engine makes that write
    /// for whoever asked, and as a protected process it is never scored, so without this line an exclusion asked for by a program
    /// of its own (no PowerShell, no WMIC) would leave no trace. It adds no points: the write does not say who asked.
    /// Owner thread only.
    /// </summary>
    private void NoteDefenderExclusion(Signal s)
    {
        if (s.Kind != SignalKind.RegistryWrite || s.Detail != "set-value" || string.IsNullOrEmpty(s.RegistryValue)) return;
        if (s.RegistryKey?.Contains(@"\Windows Defender\Exclusions\", StringComparison.OrdinalIgnoreCase) != true) return;
        if (_exclusionsNoted.Count >= MaxExclusionsNoted || !_exclusionsNoted.Add(s.RegistryKey)) return;
        string entry = new(s.RegistryValue.Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        _log.Warn($"an exclusion was added to Microsoft Defender: {entry}. Defender does not scan what it excludes. If you did not add it, remove it in Windows Security.");
    }

    private void DispatchSafe(Command cmd)
    {
        Volatile.Write(ref _busySince, Environment.TickCount64);
        try { Dispatch(cmd); }
        catch (Exception ex) { _log.Error("owner dispatch", ex); FailCommand(cmd); }
        finally { Volatile.Write(ref _busySince, 0); }
    }

    private void Dispatch(Command cmd)
    {
        switch (cmd)
        {
            case SignalCommand sc:
            {
                Interlocked.Increment(ref _signalsProcessed);
                Metrics.IncSignals();
                Observe(sc.Signal);
                NoteDefenderExclusion(sc.Signal);
                long startTicks = System.Diagnostics.Stopwatch.GetTimestamp();
                foreach (var verdict in _engine.Ingest(sc.Signal))
                    OnVerdict(verdict);
                LookAtHeld(sc.Signal);
                Metrics.ObserveDetectionLatency(System.Diagnostics.Stopwatch.GetElapsedTime(startTicks));
                // Offload the (up to ~2s) memory scan to the best-effort scan thread so it
                // never stalls the detection loop and never delays or displaces containment;
                // hits fold back in via MemScanResultCommand.
                if (sc.Signal.Pid > 0 && _engine.TryClaimMemoryScan(sc.Signal.Pid, out long scanGen))
                    if (!ScheduleMemoryScan(sc.Signal.Pid, scanGen)) _engine.ReturnMemoryScan(sc.Signal.Pid, scanGen);
                // Same treatment for the PE parse: it reads the image off disk, so it goes
                // on the droppable scan queue rather than the detection thread.
                if (sc.Signal.Pid > 0 && _engine.TryClaimImageAnalysis(sc.Signal.Pid, out string imagePath, out long imageGen))
                    ScheduleImageAnalysis(sc.Signal.Pid, imagePath, imageGen);
                break;
            }

            case QueryCommand qc:
                try { qc.Result.TrySetResult(qc.Work()); }
                catch (Exception ex) { _log.Error("owner query", ex); qc.Result.TrySetResult(null); }
                break;

            case ListCommand lc:
                lc.Result.TrySetResult(_engine.Snapshot(lc.OnlyContained));
                break;

            case ActionCommand ac:
                DispatchAction(ac);
                break;

            case ScoutActionCommand sa:
                DispatchScout(sa);
                break;

            case ScoutKillDoneCommand sk:
                // Only the generation Scout matched: the pid may have passed on while the kill ran.
                if (sk.Outcome.Ok && sk.Generation != 0 && _engine.SnapshotOne(sk.Pid)?.Generation == sk.Generation)
                    _engine.SetTerminated(sk.Pid);
                ReportScoutAction(BruceEDR.Scout.ScoutProcessAction.Kill, sk.Pid, sk.Expected, sk.RunId, sk.Outcome);
                sk.Result.TrySetResult(sk.Outcome);
                break;

            case KillDoneCommand kd:
                // Only the profile that was ended: its pid can have passed on while the kill ran.
                if (kd.Outcome.Ok && (kd.Generation == 0 || _engine.SnapshotOne(kd.Pid)?.Generation == kd.Generation))
                    _engine.SetTerminated(kd.Pid);
                ReportAnalystAction(ActionKind.Kill, kd.Pid, kd.Generation, kd.Outcome);
                kd.Result.TrySetResult(kd.Outcome);
                break;

            case ReleaseDoneCommand rd:
                FinishRelease(rd);
                break;

            case ImageAnalysisCommand ia:
                foreach (var verdict in _engine.ApplyImageAnalysis(ia.Pid, ia.Analysis, ia.Generation))
                    OnVerdict(verdict);
                break;

            case MemScanResultCommand mr:
                foreach (var verdict in _engine.ApplyMemoryHits(mr.Pid, mr.Hits, mr.Generation))
                    OnVerdict(verdict);
                break;

            case ExternalDetectionCommand ed:
                foreach (var verdict in _engine.ApplyExternalDetection(ed.Detection))
                    OnVerdict(verdict);
                break;

            case AntivirusDetectionCommand av:
                foreach (var verdict in _engine.ApplyAntivirusDetection(av.Pid, av.Generation, av.Scanner, av.ThreatName, av.Points))
                    OnVerdict(verdict);
                break;

            case LateHashCommand:
                foreach (var verdict in _engine.ApplyLateHashes())
                    OnVerdict(verdict);
                break;

            case RearmSkippedCommand:
            {
                int rearmed = _engine.RearmSkippedContainment();
                if (rearmed > 0)
                    _log.Info($"enforce mode: {rearmed} process(es) flagged in monitor mode will be contained if they act again");
                break;
            }

            case ConfigCommand cc:
                _engine.UpdateThresholds(cc.Warn, cc.Quarantine, cc.WindowSeconds, cc.TrustDiscount);
                _autoKill = cc.AutoKill;
                _playbook = _playbook.At(cc.Quarantine);
                _log.Info($"config applied: warn>={cc.Warn} quarantine>={cc.Quarantine} autoKill={cc.AutoKill}");
                break;
        }
    }

    // The blocking analyst kill (WaitForExit up to 3s) must not run on the detection
    // thread. Offload it to the response worker and complete the caller's result on the
    // owner thread via a KillDoneCommand, keeping all engine mutation single-threaded.
    private void DispatchAction(ActionCommand ac)
    {
        if (ac.Kind == ActionKind.Resume) { DispatchRelease(ac); return; }
        if (ac.Kind != ActionKind.Kill)
        {
            var result = ExecuteAction(ac.Kind, ac.Pid, ac.Generation);
            if (ac.Kind != ActionKind.Info) ReportAnalystAction(ac.Kind, ac.Pid, ac.Generation, result);
            ac.Result.TrySetResult(result);
            return;
        }

        var tcs = ac.Result;
        int pid = ac.Pid;
        long generation = ac.Generation;
        // A row can outlive its process: the pid may already belong to something else.
        if (ResolveTarget(pid, generation, "end", out var snap) is { } stale)
        {
            ReportAnalystAction(ActionKind.Kill, pid, generation, stale);
            tcs.TrySetResult(stale);
            return;
        }
        if (_refuseContainment(pid) is { } refusal)
        {
            var refused = ActionResult.Fail($"refused: {refusal}");
            ReportAnalystAction(ActionKind.Kill, pid, generation, refused);
            tcs.TrySetResult(refused);
            return;
        }
        var expected = ProcessIdentity.Of(snap);
        long target = snap?.Generation ?? 0;
        bool scheduled = EnqueueResponse(() =>
        {
            var r = ResponseManager.KillProcess(pid, expected, _refuseContainment);
            // If the follow-up cannot be queued the engine's Terminated flag stays unset,
            // but the analyst still gets the real outcome instead of a 10s timeout.
            if (!TryPost(new KillDoneCommand { Pid = pid, Generation = target, Result = tcs, Outcome = r }))
            {
                ReportAnalystAction(ActionKind.Kill, pid, generation, r, snap);
                tcs.TrySetResult(r);
            }
        }, Note(snap is not null ? SubjectOf(snap) : new BruceEvent { Pid = pid }, "the end an analyst asked for",
            ifNotRun: "Nothing was done to the process.", ifRunning: "Whether the process ended was not seen.",
            abandoned: () => tcs.TrySetResult(ActionResult.Fail(StoppedBeforeIt))));
        if (!scheduled)
        {
            var dropped = ActionResult.Fail("response queue full; kill not scheduled");
            ReportAnalystAction(ActionKind.Kill, pid, generation, dropped);
            tcs.TrySetResult(dropped);
        }
    }

    // Processes whose release waits for the firewall, by profile generation: true once one was contained again. Owner thread only.
    private readonly Dictionary<long, bool> _releasing = new();

    /// <summary>
    /// "Release a false positive" undoes BOTH halves of containment. Un-suspending alone left the binary permanently blocked by the
    /// outbound firewall rule with no route to remove it: the analyst got a running process that silently could not reach the network,
    /// which looks exactly like the app being broken. The process is let go here, at once. The firewall is asked on the response worker,
    /// because listing every rule can take seconds and detection stood still for every program meanwhile. The worker does one thing after
    /// the other, so this runs after a containment that was queued before the release and before one that comes after it, and never takes
    /// away the block of a later one. The caller's answer waits for both halves.
    /// </summary>
    private void DispatchRelease(ActionCommand ac)
    {
        int pid = ac.Pid;
        long generation = ac.Generation;
        void Answer(ActionResult result)
        {
            ReportAnalystAction(ActionKind.Resume, pid, generation, result);
            ac.Result.TrySetResult(result);
        }

        var stale = ResolveTarget(pid, generation, "resume", out var snap);
        // A process that exited while frozen has nothing left to resume, but its firewall block
        // stays on its program until it is removed here.
        bool ended = stale is not null && snap is { Exited: true } && (generation == 0 || snap.Generation == generation);
        // The row of a contained process can outlive it, and its pid may be another's by now. Its block is on the program all the same.
        bool displaced = false;
        if (stale is not null && !ended && generation != 0 &&
            _engine.SnapshotOf(pid, generation) is { Contained: true, ContainmentSkipped: false } gone)
        {
            snap = gone;
            ended = displaced = true;
        }
        if (stale is { } refused && !ended) { Answer(refused); return; }
        // First, so that nothing still queued for it acts after the process is let go.
        if (snap is not null && _containments.TryGetValue(snap.Generation, out var waiting)) waiting.CalledOff = "it was released";
        var r = ended
            ? ActionResult.Success($"pid {pid} ({snap!.ProcessName}) had already exited; nothing to resume")
            : ResponseManager.ResumeProcess(pid, ProcessIdentity.Of(snap));
        if (r.Ok && !displaced) _engine.SetSuspendedByAnalyst(pid, false);
        if (r.Ok && !ended) _engine.MarkReleased(pid);

        string program = !string.IsNullOrEmpty(snap?.ImagePath) ? snap.ImagePath
            : snap is not null && !ended ? ContainmentGuard.RunningImage(pid)?.ImagePath ?? "" : "";
        if (program.Length == 0 || snap is null)
        {
            // Nothing of it is held now: also said for a process that has ended, and in enforce mode for a verdict only logged.
            if (r.Ok && snap is not null) _engine.MarkReleased(pid, !_monitorOnly, snap.Generation);
            Answer(r);
            return;
        }

        const string Open = "an outbound firewall block on the program may still be there";
        ActionResult Unfinished(string why)
        {
            string text = $"{r.Message}; {why}, so {Open} and it may have no network access";
            return r.Ok ? ActionResult.Partial(text) : ActionResult.Fail(text);
        }
        _releasing[snap.Generation] = false;
        ac.Meanwhile = Tuple.Create(Unfinished("the firewall was not dealt with yet (it is slow, or other response work is ahead)"));
        bool scheduled = EnqueueResponse(() =>
        {
            ActionResult unblock;
            try { unblock = (_options.ReleaseBlock ?? ((p, file) => ResponseManager.ReleaseOutboundBlock(p, file)))(pid, program); }
            catch (Exception ex) { unblock = ActionResult.Fail(ex.Message); }
            _log.Action(unblock.Ok
                ? $"pid {pid}: {unblock.Message}"
                : $"pid {pid}: firewall block NOT removed -- {unblock.Message}");
            if (!TryPost(new ReleaseDoneCommand { Asked = ac, Resumed = r, Unblocked = unblock, Subject = snap }))
            {
                WriteAnalystAction(ActionKind.Resume, pid, ReleaseAnswer(r, unblock), snap);
                ac.Result.TrySetResult(ReleaseAnswer(r, unblock));
            }
        }, Note(SubjectOf(snap), "the removal of the firewall block of a released process",
            ifNotRun: $"The release itself was done, and {Open} (BruceEDR.exe --cleanup removes it).",
            ifRunning: $"The release itself was done. Whether the block was removed was not seen (BruceEDR.exe --cleanup removes it).",
            abandoned: () => ac.Result.TrySetResult(Unfinished("BruceEDR stopped before it could ask the firewall"))));
        if (scheduled) return;
        _releasing.Remove(snap.Generation);
        Answer(Unfinished("too much response work is waiting (or BruceEDR is stopping) and the firewall was not asked: release it again"));
    }

    /// <summary>What the analyst hears of the two halves of a release together.</summary>
    private static ActionResult ReleaseAnswer(ActionResult resumed, ActionResult unblocked)
    {
        if (!resumed.Ok) return resumed;
        if (!unblocked.Ok)
            return ActionResult.Partial(
                resumed.Message + "; WARNING: the outbound firewall block could not be " +
                "removed, so this binary still has no network access");
        return unblocked.Incomplete ? ActionResult.Partial($"{resumed.Message}; {unblocked.Message}") : resumed;
    }

    private void FinishRelease(ReleaseDoneCommand done)
    {
        int pid = done.Asked.Pid;
        var answer = ReleaseAnswer(done.Resumed, done.Unblocked);
        var now = _engine.SnapshotOf(pid, done.Subject.Generation);
        _releasing.Remove(done.Subject.Generation, out bool containedAgain);
        // Suspended or contained again while the firewall was asked: that is the later word, and the row must not say "released".
        if (answer.Ok && (containedAgain || now is { SuspendedByAnalyst: true, Exited: false }))
            answer = ActionResult.Partial($"{answer.Message}; it was {(now?.SuspendedByAnalyst == true ? "suspended" : "contained")} again since");
        // Nothing of it is held now: also said for a process that has ended, and in enforce mode for a verdict only logged.
        else if (answer.Ok && done.Unblocked.Ok) _engine.MarkReleased(pid, !_monitorOnly, done.Subject.Generation);
        ReportAnalystAction(ActionKind.Resume, pid, done.Asked.Generation, answer, now ?? done.Subject);
        done.Asked.Result.TrySetResult(answer);
    }

    /// <summary>Trigger of the ACTION event for an analyst action that did what was asked.</summary>
    public const string AnalystActionTrigger = "Analyst action";
    /// <summary>Trigger of the ACTION event for an analyst action that did part of what was asked: show it as a warning.</summary>
    public const string AnalystActionIncompleteTrigger = "Analyst action incomplete";
    /// <summary>Trigger of the ACTION event for an analyst action that was refused or failed: show it as an error.</summary>
    public const string AnalystActionFailedTrigger = "Analyst action failed";

    /// <summary>
    /// One ACTION event for every Suspend, Release and End a person asked for, whatever came of it, so the Live
    /// events feed, the event log and the SIEM say who did what to which process and when. Before this the result
    /// was only a few-second toast in the desktop app. The subject is the process the person meant (the profile
    /// of the generation they acted on), not whatever holds the pid now.
    /// </summary>
    private void ReportAnalystAction(ActionKind kind, int pid, long generation, ActionResult r, ProfileSnapshot? subject = null)
    {
        try
        {
            WriteAnalystAction(kind, pid, r, subject ?? (generation != 0 ? _engine.SnapshotOf(pid, generation) : _engine.SnapshotOne(pid)));
        }
        catch (Exception ex) { _log.Error("report analyst action", ex); }
    }

    /// <summary>The event itself, for a thread that may not read the engine.</summary>
    private void WriteAnalystAction(ActionKind kind, int pid, ActionResult r, ProfileSnapshot? subject)
    {
        try
        {
            string verb = kind switch { ActionKind.Resume => "release", ActionKind.Suspend => "suspend", _ => "end" };
            string who = subject is null || subject.ProcessName.Length == 0 ? $"pid {pid}" : $"pid {pid} ({subject.ProcessName})";
            _log.Action(new BruceEvent
            {
                Pid = pid,
                Process = subject?.ProcessName ?? "",
                Image = subject?.ImagePath ?? "",
                Score = subject?.Score ?? 0,
                IncidentId = subject?.IncidentId ?? "",
                Trigger = !r.Ok ? AnalystActionFailedTrigger : r.Incomplete ? AnalystActionIncompleteTrigger : AnalystActionTrigger,
                Message = !r.Ok ? $"analyst {verb} of {who} FAILED: {r.Message}"
                        : r.Incomplete ? $"analyst {verb} of {who} only partly done: {r.Message}"
                        : $"analyst {verb} of {who}: {r.Message}"
            });
        }
        catch (Exception ex) { _log.Error("report analyst action", ex); }
    }

    /// <summary>
    /// Null when an analyst action may go ahead, with <paramref name="snap"/> the profile it is about (null
    /// for a bare pid BruceEDR does not follow); otherwise the refusal. With a generation, the pid must still
    /// belong to that very profile: a row, a listing or an API answer the person acted on can be minutes old,
    /// and the pid may have passed to another process since. A process BruceEDR saw exit is refused too:
    /// there is nothing left to act on, and its pid may already be someone else's.
    /// </summary>
    private ActionResult? ResolveTarget(int pid, long generation, string verb, out ProfileSnapshot? snap)
    {
        snap = _engine.SnapshotOne(pid);
        if (generation != 0 && snap?.Generation != generation)
        {
            var seen = _engine.SnapshotOf(pid, generation);
            string who = seen is null || seen.ProcessName.Length == 0 ? "" : $" ({seen.ProcessName})";
            return snap is null
                ? ActionResult.Fail($"BruceEDR no longer follows pid {pid}{who}: the process has exited, or it was quiet " +
                                    "long enough to be dropped from the list. Nothing was done. Refresh the list and try again.")
                : ActionResult.Fail($"pid {pid} now belongs to another process ({Describe(snap)}); the process you " +
                                    $"selected{who} has exited. Nothing was done.");
        }
        if (snap is { Exited: true })
            return ActionResult.Fail($"pid {pid} ({snap.ProcessName}) has already exited, so there is nothing to {verb}. " +
                                     "Its pid may already belong to another process. Nothing was done.");
        return null;
    }

    private static string Describe(ProfileSnapshot s)
        => (s.ProcessName.Length > 0 ? s.ProcessName : "a process BruceEDR has not named") +
           (s.StartSeen ? $", started {s.StartedUtc.ToLocalTime():HH:mm:ss}" : "");

    /// <summary>
    /// Runs the PE parse on the best-effort scan queue. The analyzer itself is supplied by
    /// the composition root (cached, size-capped); a null result just means "nothing useful
    /// to say about this image", which is the normal outcome for a script host or a path
    /// that no longer exists.
    /// </summary>
    private void ScheduleImageAnalysis(int pid, string imagePath, long generation)
    {
        var analyze = _analyzeImage;
        if (analyze is null) return;

        EnqueueScan(() =>
        {
            FileAnalysis? analysis;
            try { analysis = analyze(imagePath); }
            catch { return; }
            if (analysis is null) return;
            if (!TryPost(new ImageAnalysisCommand { Pid = pid, Analysis = analysis, Generation = generation }))
                _log.Info($"pid {pid}: image analysis discarded; control queue full");
        });
    }

    private bool ScheduleMemoryScan(int pid, long generation)
    {
        return EnqueueScan(() =>
        {
            IReadOnlyList<string> hits;
            string? cutShort;
            try { hits = _scanner.Scan(pid, out cutShort); }
            catch { return; }
            // A process is scanned once, so this is one line for each process at most.
            if (cutShort is not null) _log.Info($"pid {pid}: the memory scan was cut short: {cutShort}");
            if (hits.Count > 0 && !TryPost(new MemScanResultCommand { Pid = pid, Hits = hits, Generation = generation }))
                _log.Info($"pid {pid}: memory scan hits discarded; control queue full");
        });
    }

    private const string EngineFailedOnRequest =
        "The detection engine failed on this request; the ERROR line in the event feed says why.";

    private static void FailCommand(Command cmd)
    {
        switch (cmd)
        {
            case ListCommand lc: lc.Result.TrySetResult(null); break;
            case ActionCommand ac: ac.Result.TrySetResult(ActionResult.Fail(EngineFailedOnRequest)); break;
            case ScoutActionCommand sa: sa.Result.TrySetResult(ActionResult.Fail(EngineFailedOnRequest)); break;
            case ScoutKillDoneCommand sk: sk.Result.TrySetResult(sk.Outcome); break;
            case KillDoneCommand kd: kd.Result.TrySetResult(ActionResult.Fail(EngineFailedOnRequest)); break;
            case ReleaseDoneCommand rd: rd.Asked.Result.TrySetResult(ReleaseAnswer(rd.Resumed, rd.Unblocked)); break;
            case QueryCommand qc: qc.Result.TrySetResult(null); break;
        }
    }

    /// <summary>
    /// Asked once per verdict (warn and above), on the detection thread, with the profile the verdict is about. Set by
    /// the composition to the antivirus second opinion (integrations.scan), which only queues a scan for its own thread:
    /// whatever is set here must return at once, and containment never waits for it.
    /// </summary>
    public Action<ProfileSnapshot>? VerdictObserver { get; set; }

    /// <summary>
    /// The installed antivirus detected the program file of the process <paramref name="pid"/> named when the scan was
    /// asked for. Safe from any thread: the points are added on the detection thread, once per process, and only when
    /// the pid still belongs to the profile of <paramref name="generation"/>. False when the engine is stopping.
    /// </summary>
    public bool ReportAntivirusDetection(int pid, long generation, string scanner, string threatName, int points)
        => TryPost(new AntivirusDetectionCommand { Pid = pid, Generation = generation, Scanner = scanner, ThreatName = threatName, Points = points });

    private bool _verdictObserverFailed;

    private void ObserveVerdict(ProfileSnapshot snap)
    {
        var observer = VerdictObserver;
        if (observer is null) return;
        try { observer(snap); }
        catch (Exception ex)
        {
            if (_verdictObserverFailed) return;
            _verdictObserverFailed = true;
            _log.Error("verdict observer failed; it keeps being called, and further failures are not logged", ex);
        }
    }

    /// <summary>Writes a verdict to the log. A record that cannot be written never costs the response that comes after it.</summary>
    private void Record(DetectionResult verdict)
    {
        try
        {
            if (verdict.Verdict == Verdict.Warn) _log.Warn(verdict);
            else _log.Quarantine(verdict);
        }
        catch (Exception ex)
        {
            _log.Error($"pid {verdict.Snapshot.Pid} {verdict.Snapshot.ProcessName}: the verdict (score {verdict.Snapshot.Score}) could not be written to the log", ex);
        }
    }

    private void OnVerdict(DetectionResult verdict)
    {
        ObserveVerdict(verdict.Snapshot);
        if (verdict.Verdict == Verdict.Warn)
        {
            Metrics.IncDetections("WARN");
            Record(verdict);
            return;
        }

        var snap = verdict.Snapshot;

        // Telemetry that was still queued behind the process's stop. The verdict stands, but
        // nothing is left to contain, and every step below acts on a pid that may belong to
        // another process by now.
        if (snap.Exited)
        {
            Metrics.IncDetections("QUARANTINE");
            Record(verdict);
            _log.Action($"pid {snap.Pid}: {snap.ProcessName} had already exited; verdict recorded, nothing to contain");
            return;
        }

        // A process whose suspend just failed is re-armed by the engine and re-escalates on
        // every signal. Retrying a futile suspend (protected process, access denied) on each
        // one floods the log and spawns netsh per event, so the incident gets one attempt per
        // ContainmentRetryMs. Re-arm again so it is still contained once the pause is over.
        if (!_monitorOnly && InContainmentBackoff(snap))
        {
            Interlocked.Increment(ref _verdictsInBackoff);
            _engine.MarkContainmentFailed(snap.Pid);
            return;
        }

        Metrics.IncDetections("QUARANTINE");
        Record(verdict);

        var decision = _playbook.Decide(snap);
        var actions = new List<PlaybookAction>(decision.Actions);
        string matched = decision.MatchedRule;

        // The seam this used to fall through. A watchlist conviction reaches here as a
        // Quarantine verdict at score 0 with ContainmentRequired set. The playbook only
        // sees score and trust, so no rule matched, the action list was empty, and the
        // process the operator had named by hand was never frozen -- while its profile
        // sat marked Contained. Operator policy is not subject to the playbook's filters:
        // it gets the containment primitives unconditionally, and the playbook may still
        // ADD triage, isolation or notification on top.
        if (snap.ContainmentRequired)
        {
            if (!actions.Contains(PlaybookAction.Suspend)) actions.Insert(0, PlaybookAction.Suspend);
            if (!actions.Contains(PlaybookAction.FirewallBlock)) actions.Add(PlaybookAction.FirewallBlock);
            matched = matched.Length == 0 ? "watchlist:" + snap.ForcedBy : matched + " + watchlist:" + snap.ForcedBy;
        }

        // Some processes keep Windows itself running, and a verdict on one is reported but never
        // answered: the lab VMs froze within minutes when enforce mode suspended csrss and svchost.
        string? refusal = actions.Any(a => !IsReportOnly(a)) ? _refuseContainment(snap.Pid) : null;

        if (_monitorOnly)
        {
            // Monitor mode: the verdict and incident are recorded exactly as in enforce mode,
            // but nothing touches the process. Naming what enforce mode would have run lets an
            // operator judge the playbook against their own machine before arming it.
            // Enforce mode contains only by suspending (Kill and auto-kill act on a frozen process, see Contain). A verdict it
            // would refuse, or answer with no action or none that suspends, is marked so no screen says "would contain" for it.
            string wouldNotContain = actions.Count == 0 ? "the playbook selects no action for it"
                : refusal is not null ? "the containment guard would refuse: " + refusal
                : !actions.Contains(PlaybookAction.Suspend) ? "the playbook would only run " + string.Join(", ", actions) + ", which does not suspend it"
                : "";
            _engine.MarkContainmentSkipped(snap.Pid, wouldNotContain);
            var would = new List<PlaybookAction>(actions);
            // Auto-kill only acts inside a containment, so it is only named when one would run.
            if (_autoKill && would.Count > 0 && !would.Contains(PlaybookAction.Kill)) would.Add(PlaybookAction.Kill);
            _log.Action(would.Count == 0
                ? $"pid {snap.Pid}: monitor mode, no action (playbook '{matched}' selected none)"
                : refusal is not null
                ? $"pid {snap.Pid}: monitor mode, nothing done; enforce would refuse '{matched}' because {refusal}"
                : $"pid {snap.Pid}: monitor mode, nothing done; enforce would run '{matched}' -> " +
                  string.Join(", ", would));
            return;
        }

        if (actions.Count == 0)
        {
            // The playbook chose not to contain a behavioural verdict. Say so plainly:
            // Contained stays set (it gates the incident-update path) but nothing froze, so the
            // snapshot says containment was skipped and no surface shows it as contained.
            _engine.MarkContainmentSkipped(snap.Pid);
            _log.Action($"pid {snap.Pid}: playbook '{matched}' selected no containment action; " +
                        "the process is NOT frozen (verdict recorded, incident updates continue)");
            return;
        }

        if (refusal is not null)
        {
            // Skipped, not failed: a failed containment re-arms and retries, and this one would
            // be refused again on every signal. Triage and the webhook only read, so they run.
            _engine.MarkContainmentSkipped(snap.Pid);
            var reportOnly = actions.Where(IsReportOnly).Where(a => a != PlaybookAction.Log).ToList();
            _log.Action($"pid {snap.Pid}: playbook '{matched}' refused because {refusal}; " +
                        "nothing was suspended, blocked or killed (verdict recorded)" +
                        (reportOnly.Count > 0 ? "; still running " + string.Join(", ", reportOnly) : ""));
            var handler = ExtendedAction;
            if (reportOnly.Count > 0 && !EnqueueResponse(() => RunExtendedActions(reportOnly, snap, handler),
                    Note(SubjectOf(snap), $"the playbook steps {string.Join(", ", reportOnly)} of '{matched}'",
                        ifNotRun: "Nothing was suspended, blocked or ended: containment had been refused.")))
                _log.Action($"pid {snap.Pid}: {string.Join(", ", reportOnly)} DROPPED (response queue full)");
            return;
        }
        bool freezes = actions.Contains(PlaybookAction.Suspend);
        _log.Action($"pid {snap.Pid}: playbook '{matched}' -> " + string.Join(", ", actions) +
                    (freezes ? "" : " (no Suspend: the process is NOT frozen)"));
        // Auto-kill and Kill only act on a frozen process (see Contain), so without Suspend this
        // response cannot contain anything: a Log-only or firewall-only rule must not leave the
        // profile reading "Contained" while the process keeps running.
        if (!freezes) _engine.MarkContainmentSkipped(snap.Pid);

        // Suspend runs inline on the owner thread, exactly as it did in v1: freezing the
        // target first is what makes every later step safe against PID reuse. Everything
        // slower is handed to the response worker.
        bool alreadySuspended = false;
        if (freezes && _engine.SnapshotOne(snap.Pid) is { Terminated: false } held && StillHeld(held))
        {
            // Already frozen by an earlier verdict on the same process (one watchlist hit used to
            // produce two). A second suspend would need a second resume to thaw it, and "resume"
            // then left it frozen while saying it had resumed.
            alreadySuspended = true;
            _log.Action($"pid {snap.Pid} is already suspended by BruceEDR; not suspended again");
        }
        else if (freezes)
        {
            // Identity-checked: the pid must still belong to the process the verdict was
            // about. Between the verdict and this call the pid can be recycled, and a
            // suspend by number alone would freeze whatever now runs under it.
            var suspend = Freeze(snap.Pid, ProcessIdentity.Of(snap));
            alreadySuspended = suspend.Ok;
            _engine.SetSuspendedByAnalyst(snap.Pid, suspend.Ok);
            _log.Action(suspend.Ok
                ? $"pid {snap.Pid} suspended"
                : $"pid {snap.Pid} suspend failed: {suspend.Message} (next attempt for this incident in {ContainmentRetryMs / 1000} s at the earliest)");
            if (!suspend.Ok) StartContainmentBackoff(snap);
            // Contained is set the moment the Quarantine verdict is emitted, i.e. before
            // containment is attempted. If the freeze failed (access denied, a protected
            // process) the process is NOT contained, and leaving the flag set would
            // downgrade every later Quarantine for this pid to log-only -- it could never
            // be contained again. Clear it so fresh evidence can re-escalate.
            if (!suspend.Ok) _engine.MarkContainmentFailed(snap.Pid);
        }

        bool firewall = actions.Contains(PlaybookAction.FirewallBlock);
        bool quarantineFiles = actions.Contains(PlaybookAction.QuarantineFiles);
        bool kill = _autoKill || actions.Contains(PlaybookAction.Kill);

        // The playbook's action list is ORDERED, and that order carries a real guarantee:
        // triage (and host isolation) are collected before anything destructive runs. The
        // host implements firewall/quarantine/kill as one Contain() call, so the actions it
        // delegates are split at the ordered Kill: everything the playbook placed before it
        // runs BEFORE Contain, everything after it runs after. Running them all afterwards
        // meant CollectTriage packaged a process that had already been killed. When no Kill
        // is ordered but auto-kill is on, Contain still kills, so every delegated action
        // runs first.
        int destructiveAt = actions.Count;
        for (int i = 0; i < actions.Count; i++)
        {
            if (actions[i] != PlaybookAction.Kill) continue;
            destructiveAt = i;
            break;
        }

        var beforeContain = new List<PlaybookAction>();
        var afterContain = new List<PlaybookAction>();
        for (int i = 0; i < actions.Count; i++)
        {
            var a = actions[i];
            if (a is not (PlaybookAction.IsolateHost or PlaybookAction.CollectTriage or PlaybookAction.NotifyWebhook
                or PlaybookAction.ScanWithAntivirus))
                continue;
            (i < destructiveAt ? beforeContain : afterContain).Add(a);
        }
        var extendedAction = ExtendedAction;

        // What the record says if BruceEDR stops before this has run: the steps the playbook ordered after the suspend.
        var steps = beforeContain.Select(a => a.ToString()).ToList();
        if (firewall) steps.Add(nameof(PlaybookAction.FirewallBlock));
        if (quarantineFiles) steps.Add(nameof(PlaybookAction.QuarantineFiles));
        if (kill) steps.Add(actions.Contains(PlaybookAction.Kill) ? nameof(PlaybookAction.Kill) : "Kill (auto-kill)");
        steps.AddRange(afterContain.Select(a => a.ToString()));
        var note = Note(SubjectOf(snap),
            steps.Count == 0 ? $"the end of the containment by '{matched}'" : $"the playbook steps {string.Join(", ", steps)} of '{matched}'",
            ifNotRun: alreadySuspended
                ? "The process was left suspended: look at it, then release or end it (BruceEDR.exe --cleanup resumes what BruceEDR suspended)."
                : "The process was not suspended and may still be running.",
            ifRunning: "Some of the steps may have been done: check the process, and any firewall rule BruceEDR added for it, before acting on it again.");

        if (_releasing.ContainsKey(snap.Generation)) _releasing[snap.Generation] = true;
        var ticket = new QueuedContainment();
        _containments[snap.Generation] = ticket;
        bool queued = EnqueueResponse(() =>
        {
            try
            {
                RunExtendedActions(beforeContain, snap, extendedAction, ticket);
                var outcome = _response.Contain(snap, alreadySuspended, kill, firewall, quarantineFiles, () => ticket.CalledOff, _refuseContainment);
                // A step the playbook ordered that did not happen is a response error, not a success.
                if (outcome.FailedSteps > 0) _responseStepFailed = true;
                RunExtendedActions(afterContain, snap, extendedAction, ticket);
            }
            finally { _containments.TryRemove(KeyValuePair.Create(snap.Generation, ticket)); }
        }, note);
        if (!queued)
        {
            _containments.TryRemove(KeyValuePair.Create(snap.Generation, ticket));
            // The response queue was full, so firewall/quarantine/kill never ran -- and the
            // suspend, if it happened, is the only containment this process got. Do not
            // leave it marked Contained on the strength of a task that was discarded: clear
            // the flag so fresh evidence re-escalates and the containment is retried.
            _engine.MarkContainmentFailed(snap.Pid);
            _log.Action($"pid {snap.Pid}: containment task DROPPED (response queue full); " +
                        (alreadySuspended ? "process is suspended but not firewalled/quarantined; " : "process is NOT contained; ") +
                        "it will be re-evaluated on its next signal");
        }
    }

    /// <summary>
    /// How long BruceEDR takes its own suspend at its word: Windows needs a moment to stop every thread, and events the process made
    /// just before it was frozen are still on their way.
    /// </summary>
    private static readonly TimeSpan SuspendSettles = TimeSpan.FromSeconds(2);

    // When each held process was last looked at, and last reported as running (Environment.TickCount64). Owner thread only.
    private readonly Dictionary<int, (long Looked, long Said)> _heldLookedAt = new();

    /// <summary>Suspends the process. One that BruceEDR suspended before and another program resumed is brought back to a single suspend.</summary>
    private ActionResult Freeze(int pid, ProcessIdentity expected)
        => ResponseManager.SuspendsHeld(pid) > 0 ? ResponseManager.SuspendAgain(pid, expected) : _suspend(pid, expected);

    /// <summary>True while a process BruceEDR suspended still stands still, as far as can be told.</summary>
    private static bool StillHeld(ProfileSnapshot snap)
        => snap.SuspendedByAnalyst &&
           (ResponseManager.SuspendedSince(snap.Pid) is not { } since || DateTime.UtcNow - since < SuspendSettles ||
            ResponseManager.IsFrozen(snap.Pid) != false);

    /// <summary>
    /// Any program of the same user can resume a process BruceEDR suspended, and the second process of a malware does. A process that
    /// stands still makes no events, so one from a held process is the moment to look, at most once a second. If it runs, it is
    /// suspended again when it is a containment enforce mode made, and otherwise reported and no longer shown as suspended. What the
    /// owner released is not held any more, so it is never looked at here.
    /// </summary>
    private void LookAtHeld(Signal s)
    {
        if (ResponseManager.SuspendedSince(s.Pid) is not { } since || s.TimestampUtc <= since + SuspendSettles) return;
        long now = Environment.TickCount64;
        _heldLookedAt.TryGetValue(s.Pid, out var last);
        if (last.Looked != 0 && now - last.Looked < 1000) return;
        if (_heldLookedAt.Count >= 1024) _heldLookedAt.Clear();
        _heldLookedAt[s.Pid] = last with { Looked = now };
        if (_engine.SnapshotOne(s.Pid) is not { SuspendedByAnalyst: true, Exited: false, Terminated: false } snap ||
            ResponseManager.IsFrozen(s.Pid) != false) return;

        string what = $"pid {snap.Pid} {snap.ProcessName}: BruceEDR had suspended it and another program resumed it; ";
        bool contained = snap is { Contained: true, ContainmentSkipped: false };
        if (contained && !_monitorOnly)
        {
            var again = ResponseManager.SuspendAgain(snap.Pid, ProcessIdentity.Of(snap));
            if (again.Ok)
            {
                // The other program may do this again and again. It is suspended every time and reported once a minute.
                if (last.Said != 0 && now - last.Said < 60_000) return;
                _heldLookedAt[s.Pid] = (now, now);
                what += "it was suspended again. Release is what lets it run.";
            }
            else
            {
                _engine.SetSuspendedByAnalyst(snap.Pid, false);
                _engine.MarkContainmentFailed(snap.Pid);
                what += $"suspending it again failed: {again.Message}. It is still running.";
            }
        }
        else
        {
            _engine.SetSuspendedByAnalyst(snap.Pid, false);
            if (contained) _engine.MarkContainmentSkipped(snap.Pid);
            what += "it is running now. Suspend or end it if it should not.";
        }
        _log.Action(new BruceEvent
        {
            Pid = snap.Pid, Process = snap.ProcessName, Image = snap.ImagePath, Score = snap.Score, IncidentId = snap.IncidentId,
            Trigger = NotHeldTrigger, Message = what
        });
    }

    /// <summary>Trigger of the ACTION event about a process BruceEDR had suspended and found running.</summary>
    public const string NotHeldTrigger = "Suspended process resumed by another program";

    /// <summary>Actions that only record or read, so the containment guard never withholds them.</summary>
    private static bool IsReportOnly(PlaybookAction a)
        => a is PlaybookAction.Log or PlaybookAction.CollectTriage or PlaybookAction.NotifyWebhook
            or PlaybookAction.ScanWithAntivirus;

    /// <summary>
    /// A containment whose slower steps wait for the response worker or run on it. The freeze comes first and at once, so the owner can
    /// release the program, or switch automatic response off, while they wait; it used to be blocked, or ended, after that.
    /// </summary>
    private sealed class QueuedContainment
    {
        /// <summary>Why the rest must not run any more, or null.</summary>
        public volatile string? CalledOff;
    }

    // By profile generation, so a pid that is reused meanwhile is never confused with the process the containment is for.
    private readonly ConcurrentDictionary<long, QueuedContainment> _containments = new();

    /// <summary>
    /// Runs delegated playbook actions in order on the response worker. A handler that
    /// throws is logged and skipped so one bad sink cannot abort the rest of the response.
    /// </summary>
    private void RunExtendedActions(IReadOnlyList<PlaybookAction> actions, ProfileSnapshot snap,
        Action<PlaybookAction, ProfileSnapshot>? handler, QueuedContainment? ticket = null)
    {
        if (handler is null || actions.Count == 0) return;
        foreach (var a in actions)
        {
            // What only reads or reports still runs. Cutting this PC off the network for a program that was let go does not.
            if (a == PlaybookAction.IsolateHost && ticket?.CalledOff is { } why)
            {
                _log.Action($"pid {snap.Pid}: {why}, so the network of this PC was not isolated for it");
                continue;
            }
            try { handler(a, snap); }
            catch (Exception ex) { _log.Error($"playbook action {a}", ex); _responseStepFailed = true; }
        }
    }

    private ActionResult ExecuteAction(ActionKind kind, int pid, long generation)
    {
        switch (kind)
        {
            case ActionKind.Info:
            {
                var snap = generation != 0 ? _engine.SnapshotOf(pid, generation) : _engine.SnapshotOne(pid);
                return snap is null
                    ? ActionResult.Fail($"no tracked process with pid {pid}")
                    : ActionResult.Success(RenderInfo(snap));
            }
            case ActionKind.Suspend:
            {
                if (ResolveTarget(pid, generation, "suspend", out var snap) is { } stale) return stale;
                // NtSuspendProcess is COUNTED, but we model suspension as a boolean and a
                // single Resume issues one NtResumeProcess. A redundant suspend would then
                // need two resumes to thaw. Skip if this profile is already suspended so
                // "SuspendedByAnalyst==true" stays 1:1 with one outstanding OS suspend.
                if (snap is not null && StillHeld(snap))
                    return ActionResult.Success($"pid {pid} already suspended");
                if (_refuseContainment(pid) is { } refusal)
                    return ActionResult.Fail($"refused: {refusal}");
                var r = Freeze(pid, ProcessIdentity.Of(snap));
                if (r.Ok) _engine.SetSuspendedByAnalyst(pid, true);
                return r;
            }
            // ActionKind.Kill and ActionKind.Resume are handled in DispatchAction (their slow part
            // goes to the response worker), so they never reach here.
            default:
                return ActionResult.Fail("unknown action");
        }
    }

    private static string RenderInfo(ProfileSnapshot s)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"pid {s.Pid}  {s.ProcessName}  score={s.Score}");
        sb.AppendLine($"  trusted={s.Trusted} contained={(s.ContainmentSkipped ? "no (skipped: monitor mode, refused, the playbook did not freeze it, or already exited)" : s.Contained.ToString())} " +
                      $"suspended={s.SuspendedByAnalyst} terminated={s.Terminated}");
        sb.AppendLine($"  image: {s.ImagePath}");
        if (s.StagedArchives.Count > 0)
            sb.AppendLine("  staged: " + string.Join(", ", s.StagedArchives));
        sb.AppendLine("  reasons:");
        foreach (var r in s.Reasons) sb.AppendLine("    " + r);
        return sb.ToString().TrimEnd();
    }

    // --------------------------------------------------------- response thread

    /// <summary>
    /// Queues containment work on the priority response queue. A drop here means real
    /// containment was discarded, so it is counted in Metrics as a failed response (and in
    /// a dropped gauge) as well as in the local counter -- reporting zero failures while
    /// throwing containment away is worse than the backlog itself.
    /// </summary>
    private bool EnqueueResponse(Action work, PendingWork note)
    {
        _pending[note] = 0;
        try
        {
            if (_responseQueue.TryAdd(new ResponseWork { Run = work, Note = note })) return true;
            _pending.TryRemove(note, out _);
            Interlocked.Increment(ref _responseErrors);
            long dropped = Interlocked.Increment(ref _responsesDropped);
            Metrics.IncResponses(false);
            Metrics.SetGauge("response_containment_dropped", dropped);
            _log.Error("response backlog", new InvalidOperationException(
                $"queue full; dropped {note.What} (pid {note.Subject.Pid})"));
            return false;
        }
        catch (InvalidOperationException)
        {
            // Shutting down: the caller says the work was not scheduled.
            _pending.TryRemove(note, out _);
            return false;
        }
    }

    /// <summary>
    /// Queues a best-effort memory scan. This queue is the droppable one: losing a scan
    /// costs enrichment, never containment. Drops are counted and exposed rather than
    /// silently swallowed, so an operator can see the scanner falling behind.
    /// </summary>
    private bool EnqueueScan(Action work)
    {
        try
        {
            if (_scanQueue.TryAdd(new ResponseWork { Run = work })) return true;
            long dropped = Interlocked.Increment(ref _scansDropped);
            Metrics.SetGauge("response_scans_dropped", dropped);
            return false;
        }
        catch (InvalidOperationException) { return false; /* shutting down */ }
    }

    // One thread for each queue, so containment steps still execute one at a time in the
    // order they were ordered. The loop ends when its queue is completed and empty
    // (shutdown still drains what is already queued).
    private void WorkLoop(BlockingCollection<ResponseWork> queue, Action<ResponseWork> run)
    {
        try
        {
            while (true)
            {
                ResponseWork work;
                try { work = queue.Take(); }
                catch (Exception) { break; }   // the queue was completed/disposed during shutdown
                run(work);
            }
        }
        catch (Exception ex) { _log.Error("response loop terminated", ex); }
    }

    /// <summary>One best-effort scan, on the scan thread. Counted with the responses, as before it had a thread of its own.</summary>
    private void RunScan(ResponseWork work)
    {
        bool ok = true;
        try { work.Run(); }
        catch (Exception ex) { ok = false; _log.Error("scan task", ex); }
        if (ok) Interlocked.Increment(ref _responsesRun);
        else Interlocked.Increment(ref _responseErrors);
        Metrics.IncResponses(ok);
    }

    // Set by a response task whose ordered step failed without throwing. Response worker only.
    private bool _responseStepFailed;

    private void RunResponse(ResponseWork work)
    {
        _responseStepFailed = false;
        if (work.Note is { } started) started.Started = true;
        try
        {
            work.Run();
            Interlocked.Increment(ref _responsesRun);
            if (_responseStepFailed) { Interlocked.Increment(ref _responseErrors); Metrics.IncResponses(false); }
            else Metrics.IncResponses(true);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _responseErrors);
            Metrics.IncResponses(false);
            _log.Error("response task", ex);
        }
        finally
        {
            if (work.Note is { } done) _pending.TryRemove(done, out _);
        }
    }

    /// <summary>The note a piece of response work carries, numbered so the records keep the order the work was queued in.</summary>
    private PendingWork Note(BruceEvent subject, string what, string ifNotRun = "", string ifRunning = "", Action? abandoned = null)
        => new()
        {
            Subject = subject, What = what, IfNotRun = ifNotRun, IfRunning = ifRunning, Abandoned = abandoned,
            Order = Interlocked.Increment(ref _pendingOrder)
        };

    private static void SafeDispose<T>(ref T? disposable) where T : class, IDisposable
    {
        try { disposable?.Dispose(); } catch { }
        disposable = null;
    }
}

/// <summary>
/// Lock-free counter snapshot for programmatic consumers. String-free so a UI can
/// format (and localise) the numbers itself instead of parsing <see cref="BruceHost.Stats"/>.
/// </summary>
public sealed record HostStats
{
    public long SignalsProcessed { get; init; }
    public long SignalsDropped { get; init; }
    /// <summary>Events Windows threw away before BruceEDR could read them (<see cref="Monitoring.MonitorHealth.EventsLost"/>), not part of <see cref="SignalsDropped"/>.</summary>
    public long EventsLost { get; init; }
    /// <summary>Whole buffers of such events (<see cref="Monitoring.MonitorHealth.BuffersLost"/>). How many events were in them is not known.</summary>
    public long BuffersLost { get; init; }
    public int SignalsQueued { get; init; }
    public long ResponsesRun { get; init; }
    public long ResponseErrors { get; init; }
    public long Warns { get; init; }
    public long Quarantines { get; init; }
    public double LatencyP95Ms { get; init; }
    public bool AutoKill { get; init; }
    public string Monitors { get; init; } = "";
    /// <summary>Every started monitor's health at the time of the snapshot.</summary>
    public IReadOnlyList<MonitorHealth> MonitorHealth { get; init; } = Array.Empty<MonitorHealth>();
    /// <summary>False once the detection thread has ended.</summary>
    public bool EngineAlive { get; init; }
    /// <summary>Non-null when the agent sees nothing at all (see <see cref="BruceHost.NotMonitoringReason"/>).</summary>
    public string? NotMonitoringReason { get; init; }
    /// <summary>One line per telemetry sink that is failing; events are being lost there.</summary>
    public IReadOnlyList<string> SinkProblems { get; init; } = Array.Empty<string>();
    /// <summary>Scout's state, or null when this host has no Scout.</summary>
    public BruceEDR.Scout.ScoutStatus? Scout { get; init; }
    /// <summary>The antivirus products on this PC as last looked up, or null when this host does not look (integrations.securityProducts.detect).</summary>
    public BruceEDR.Security.SecurityProductReport? SecurityProducts { get; init; }
    /// <summary>"off", "reading", or "not available: ..." (see <see cref="BruceHost.DefenderEvents"/>).</summary>
    public string DefenderEvents { get; init; } = "off";
}
