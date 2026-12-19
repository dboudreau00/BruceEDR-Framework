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
/// </summary>
public sealed class ReplaySession : IDisposable
{
    /// <summary>Playback aims at roughly this long, so a five-minute beacon trace stays watchable.</summary>
    public const double TargetSeconds = 20;

    /// <summary>
    /// Compression cap. Beacon detection ignores gaps under one second, and the shipped beacon
    /// trace calls every 30 s, so anything faster would hide the beacon it exists to show.
    /// </summary>
    public const double MaxSpeed = 15;

    private readonly CancellationTokenSource _cts = new();
    private readonly IClock _clock;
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
        IocFeed intel, IClock clock, Func<TimeSpan, CancellationToken, Task> delay)
    {
        Host = host;
        Activity = activity;
        Config = cfg;
        Scoring = scoring;
        Scenario = scenario;
        Rules = rules;
        Intel = intel;
        _clock = clock;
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
    /// <param name="clock">Engine clock; tests pass a manual one.</param>
    /// <param name="delay">Waits out a compressed gap; tests advance their clock instead of sleeping.</param>
    public static ReplaySession Start(string configPath, string scenarioPath, IEventSink sink,
        IClock? clock = null, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        var cfg = ConfigLoader.Load(configPath);
        var scoring = ReplayScoring.ForScenario(cfg, scenarioPath);
        scoring.ApplyTo(cfg);   // this config was loaded for this replay alone: nothing else reads it
        return StartWith(cfg, ReplayLoader.LoadScenario(scenarioPath), sink, scoring, clock, delay);
    }

    /// <param name="clock">Engine clock; tests pass a manual one.</param>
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
        var playbook = Composition.LoadPlaybook(cfg.Response, log);
        var ruleEngine = new RuleEngine(rules);

        var names = new Dictionary<int, string>();
        foreach (var step in scenario.Events)
            if (step?.Signal is { Pid: > 0 } s && !string.IsNullOrEmpty(s.ProcessName))
                names[s.Pid] = s.ProcessName;

        var tree = new ProcessTree(c);
        var surface = cfg.Api.EnableSurfaceInventory ? new ApiSurfaceInventory(c) : null;
        var deps = new EngineDependencies
        {
            Clock = c,
            Tree = tree,
            Beacons = cfg.Detection.EnableBeaconDetection
                ? new BeaconAnalyzer(c, cfg.Detection.BeaconMinConnections)
                : null,
            RulesProvider = () => ruleEngine,
            IntelProvider = () => intel,
            WatchlistProvider = () => watchlist,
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
        return new ReplaySession(host, activity, cfg, scoring, scenario, rules, intel, c,
            delay ?? ((t, ct) => Task.Delay(t, ct)));
    }

    private async Task PlayAsync()
    {
        var ct = _cts.Token;
        var cursor = TimeSpan.Zero;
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
                Host.Submit(step.Signal with { TimestampUtc = _clock.UtcNow });
                Interlocked.Increment(ref _fed);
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
