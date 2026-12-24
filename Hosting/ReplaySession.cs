using BruceEDR.Activity;
using BruceEDR.Api;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Intel;
using BruceEDR.Memory;
using BruceEDR.Replay;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

/// <summary>
/// Plays a recorded trace through a real <see cref="BruceHost"/> in real time, so the desktop
/// app can show detections without watching this machine. The host starts no monitor, runs
/// in monitor mode with auto-kill off, scans no memory, hashes and parses no image, and
/// resolves process names from the trace only. Its pids are fiction and must stay that way.
/// Only the waiting between events is squeezed: the engine runs on the recording's own clock, so its windows, beacon
/// rhythm and rates are the recording's and the verdicts are the ones the same file gets in the Lab.
/// </summary>
public sealed class ReplaySession : IDisposable
{
    /// <summary>Playback aims at roughly this long, so a five-minute beacon trace stays watchable.</summary>
    public const double TargetSeconds = 20;

    /// <summary>Compression cap, so that the order of events can still be watched as it happens.</summary>
    public const double MaxSpeed = 15;

    /// <summary>With more than this waiting, feeding pauses: the host drops what its 8,192-entry queues cannot hold.</summary>
    private const int QueueRoom = 4000;

    private readonly CancellationTokenSource _cts = new();
    private readonly ManualClock _time;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private int _fed;
    private int _disposed;

    public BruceHost Host { get; }
    /// <summary>What the replay did, for the process map, the file map and Insights: they fill in as the trace plays.</summary>
    public ActivityModel Activity { get; }
    /// <summary>The config the engine runs with: the scores in it are the ones in <see cref="Scoring"/>.</summary>
    public BruceConfig Config { get; }
    /// <summary>Whose scores judge this replay (the lessons', or this PC's), for the banner.</summary>
    public ReplayScoring Scoring { get; }
    public TraceScenario Scenario { get; }
    public RuleSet Rules { get; }
    public IocFeed Intel { get; }
    public double Speed { get; }
    public int Total => Scenario.Events.Count;
    public int Fed => Volatile.Read(ref _fed);
    public Task Completion { get; }

    public static double SpeedFor(TimeSpan duration)
        => Math.Clamp(duration.TotalSeconds / TargetSeconds, 1, MaxSpeed);

    private ReplaySession(BruceHost host, ActivityModel activity, BruceConfig cfg, ReplayScoring scoring, TraceScenario scenario, RuleSet rules,
        IocFeed intel, ManualClock time, Func<TimeSpan, CancellationToken, Task> delay)
    {
        Host = host;
        Activity = activity;
        Config = cfg;
        Scoring = scoring;
        Scenario = scenario;
        Rules = rules;
        Intel = intel;
        _time = time;
        _delay = delay;
        Speed = SpeedFor(scenario.Duration);
        Completion = Task.Run(PlayAsync);
    }

    /// <summary>
    /// Loads the operator's config and plays <paramref name="scenarioPath"/> through it: a <c>.jsonl</c> scenario or a Windows
    /// event recording (see <see cref="ReplayLoader"/>). A scenario file in the app's own scenario folder is judged at the lesson
    /// scores (warn 40, contain 70), as <c>--selftest</c> judges it, so it ends at the verdict it teaches; any other file, and a
    /// Windows event recording, is judged by this PC's scores, as monitoring is (<see cref="ReplayScoring"/>, issue 107).
    /// <see cref="Scoring"/> says which.
    /// </summary>
    /// <param name="clock">Says when the replay starts, and times the metrics; tests pass a manual one.</param>
    /// <param name="delay">Waits out a compressed gap; tests advance their clock instead of sleeping.</param>
    public static ReplaySession Start(string configPath, string scenarioPath, IEventSink sink,
        IClock? clock = null, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        var cfg = ConfigLoader.Load(configPath);
        var scoring = ReplayScoring.ForScenario(cfg, scenarioPath);
        scoring.ApplyTo(cfg);   // this config was loaded for this replay alone: nothing else reads it
        return StartWith(cfg, ReplayLoader.LoadScenario(scenarioPath), sink, scoring, clock, delay);
    }

    /// <param name="clock">Says when the replay starts, and times the metrics; tests pass a manual one.</param>
    /// <param name="delay">Waits out a compressed gap; tests advance their clock instead of sleeping.</param>
    public static ReplaySession Start(BruceConfig cfg, TraceScenario scenario, IEventSink sink,
        IClock? clock = null, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        return StartWith(cfg, scenario, sink, ReplayScoring.ThisPc(cfg), clock, delay);
    }

    private static ReplaySession StartWith(BruceConfig cfg, TraceScenario scenario, IEventSink sink, ReplayScoring scoring,
        IClock? clock, Func<TimeSpan, CancellationToken, Task>? delay)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        ArgumentNullException.ThrowIfNull(scenario);
        var c = clock ?? SystemClock.Instance;
        var log = new Logger(sink);

        var rules = Composition.LoadRules(cfg.Detection, log);
        var intel = Composition.LoadIntel(cfg.Intel, log);
        var watchlist = Composition.LoadWatchlist(cfg.Watchlist, log);
        var playbook = Composition.LoadPlaybook(cfg.Response, log).At(cfg.Detection.QuarantineThreshold);
        var ruleEngine = new RuleEngine(rules);

        // A recording judged by this PC's scores is judged as monitoring here would judge it: with its exceptions and its monitoring
        // profile. A lesson teaches the plain verdict, so it takes neither. An exception that names a signer cannot match in a replay.
        var exceptions = scoring.Lesson ? null : Composition.LoadExceptions(cfg.Detection, log);
        bool ownStores = !scoring.Lesson && MonitoringProfiles.ExemptsOwnStores(cfg.Detection.Profile);

        var names = new Dictionary<int, string>();
        foreach (var step in scenario.Events)
            if (step?.Signal is { Pid: > 0 } s && !string.IsNullOrEmpty(s.ProcessName))
                names[s.Pid] = s.ProcessName;

        // The recording's clock, ending now: nothing is stamped in the future, and two events keep the time between them.
        var time = new ManualClock(c.UtcNow - scenario.Duration);
        var tree = new ProcessTree(time);
        var surface = cfg.Api.EnableSurfaceInventory ? new ApiSurfaceInventory(time) : null;
        var deps = new EngineDependencies
        {
            Clock = time,
            Tree = tree,
            Beacons = cfg.Detection.EnableBeaconDetection
                ? new BeaconAnalyzer(time, cfg.Detection.BeaconMinConnections)
                : null,
            RulesProvider = () => ruleEngine,
            IntelProvider = () => intel,
            WatchlistProvider = () => watchlist,
            ExceptionsProvider = exceptions is null ? null : () => exceptions,
            OwnStoreExemption = ownStores ? () => true : null,
            Surface = surface,
            ResolveProcessName = pid => names.TryGetValue(pid, out var n) ? n : null,
            ImageHash = null,
            AnalyzeImage = null,
        };
        var engine = new DetectionEngine(Composition.BuildEngineOptions(cfg, autoKill: false), _ => false, deps);
        var response = new ResponseManager(log, new AuthenticodeVerifier(cfg.Allowlist));
        // Names come from the trace, like the engine's: the pids are fiction, so nothing on this machine is looked up.
        var activity = new ActivityModel(new ActivityModelOptions { Name = scenario.Name, ResolveName = pid => names.TryGetValue(pid, out var n) ? n : null });
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            SignalObserver = activity.Observe,
            AutoKill = false,
            MonitorOnly = true,
            StartMonitors = false,
            EnableExtendedMonitors = false,
            Tree = tree,
            Surface = surface,
            Playbook = playbook,
            Metrics = new BruceMetrics(c),
        });
        host.Start();

        log.Info($"replay: '{scenario.Name}', {scenario.Events.Count} signals over " +
                 $"{scenario.Duration.TotalSeconds:F0} s at {SpeedFor(scenario.Duration):F1}x. " +
                 "Nothing on this machine is monitored or touched.");
        return new ReplaySession(host, activity, cfg, scoring, scenario, rules, intel, time,
            delay ?? ((t, ct) => Task.Delay(t, ct)));
    }

    private async Task PlayAsync()
    {
        var ct = _cts.Token;
        var cursor = TimeSpan.Zero;
        var start = _time.UtcNow;
        try
        {
            foreach (var step in Scenario.Events)
            {
                if (step?.Signal is null) continue;
                if (step.At > cursor)
                {
                    await _delay(TimeSpan.FromTicks((long)((step.At - cursor).Ticks / Speed)), ct).ConfigureAwait(false);
                    cursor = step.At;
                }
                ct.ThrowIfCancellationRequested();
                _time.Set(start + step.At);
                Host.Submit(step.Signal with { TimestampUtc = _time.UtcNow });
                if (Interlocked.Increment(ref _fed) % 1000 == 0)
                    while (Host.StatsSnapshot().SignalsQueued > QueueRoom)
                        await Task.Delay(5, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        _cts.Cancel();
        try { Completion.Wait(TimeSpan.FromSeconds(5)); } catch { }
        Host.Dispose();
        _cts.Dispose();
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }
}
