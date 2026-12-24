using BruceEDR.Scout;
using System.Security.Principal;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;

namespace BruceEDR.ScoutExe;

/// <summary>
/// The pieces a test replaces so that the companion's whole path (config, engine, process source, events, hub) runs without
/// touching the machine. The defaults are the real ones.
/// </summary>
public sealed class ScoutCompanionParts
{
    /// <summary>Scout's private folder (<c>%ProgramData%\BruceEDR\scout</c>).</summary>
    public ScoutPaths Paths { get; init; } = ScoutPaths.Machine;
    /// <summary>The real actuators from the hub's actions and the engine host; null builds <see cref="WindowsScoutActuators"/>.</summary>
    public Func<IScoutCoreActions, string, IScoutActuators>? Actuators { get; init; }
    /// <summary>The process source; null starts the kernel session <c>BruceEDR-Scout</c> with the WMI fallback.</summary>
    public Func<Action<Signal>, Logger, IScoutProcessSource>? ProcessSource { get; init; }
    public IScoutProcessReader? Processes { get; init; }
    public IScoutCommandFiles? CommandFiles { get; init; }
    /// <summary>The config the companion runs on; null loads the file the way the core does and refuses one a standard user can change.</summary>
    public Func<CompanionContext, (BruceConfig? Config, string? Problem)>? LoadConfig { get; init; }
    /// <summary>Why a config file may not be applied on a reload; null is the real check (administrators only).</summary>
    public Func<string, string?>? ConfigTrust { get; init; }
    /// <summary>The machine-wide name that lets one Scout run at a time.</summary>
    public string GuardName { get; init; } = @"Global\BruceEDR-Scout";
    /// <summary>How long to wait before asking for <see cref="GuardName"/> again while another Scout holds it.</summary>
    public TimeSpan GuardRetry { get; init; } = TimeSpan.FromSeconds(30);
    public bool WatchConfig { get; init; } = true;
    /// <summary>False keeps the engine from starting its timers and writing the machine's status file (tests).</summary>
    public bool Background { get; init; } = true;
    public string? InstallDirectory { get; init; }
    public string? EngineHost { get; init; }
    public Func<bool>? CoreReachable { get; init; }
}

/// <summary>
/// BruceEDR Scout as a companion program: the exact-name tripwires of <c>docs/SCOUT.md</c>, running by themselves (their own process-start
/// watcher, their own timers, their own files) and asking the core engine only for what has to stay consistent with its records.
/// Nothing about what Scout does, its switches, its defaults or its refusals changed by moving here.
/// </summary>
public sealed class ScoutCompanion : ICompanion
{
    private readonly ScoutCompanionParts _parts;
    private CompanionContext? _ctx;
    private ScoutEngine? _engine;
    private volatile IScoutProcessSource? _source;
    private volatile bool _off;
    private EngineGuard? _guard;
    private FileSystemWatcher? _watcher;
    private Timer? _health;
    private Timer? _guardRetry;
    private Logger? _logger;
    private string _installDirectory = "";
    private readonly object _gate = new();
    private volatile string _problem = "";
    private bool _disposed;

    public ScoutCompanion() : this(new ScoutCompanionParts()) { }

    public ScoutCompanion(ScoutCompanionParts parts) => _parts = parts;

    public CompanionDescriptor Descriptor { get; } = new(
        Name: CompanionNames.Scout,
        ServiceName: "BruceEDRScout",
        DisplayName: "BruceEDR Scout",
        Description: "Scout tripwires: exact-name rules that react to a program starting, kept apart from the core.",
        ExeName: "BruceEDR.Scout.exe")
    {
        Subscribes = false,
        Feature = "Scout"
    };

    /// <summary>The engine, once the config was read and the guard taken. Null while Scout does nothing (and why is in the status).</summary>
    internal ScoutEngine? Engine => _engine;

    // ------------------------------------------------------------------ start and stop

    public Task StartAsync(CompanionContext context)
    {
        _ctx = context;
        _installDirectory = _parts.InstallDirectory ?? ScoutShared.InstallDirectory();
        _logger = new Logger(new CompanionLogSink(context));

        if (!TakeGuard())
        {
            _problem = "another BruceEDR Scout is already running on this PC (the BruceEDRScout service, or BruceEDR.Scout.exe --console). Only one can run at a time: two would act twice on the same program. Stop the other one first.";
            context.Degrade(_problem);
            // The other one may end (a --console run does), and then nothing would start the service's Scout until the next restart.
            lock (_gate)
                if (!_disposed) _guardRetry = new Timer(_ => RetryGuard(), null, _parts.GuardRetry, Timeout.InfiniteTimeSpan);
            return Task.CompletedTask;
        }
        Begin();
        return Task.CompletedTask;
    }

    /// <summary>One Scout at a time: two would act twice on the same match, and a --console run would stop the service's kernel session.</summary>
    private bool TakeGuard()
    {
        lock (_gate)
        {
            if (_disposed) return false;
            return (_guard = EngineGuard.TryAcquire(IsSystem() ? EngineHolder.Service : EngineHolder.Console, out _, _parts.GuardName)) is not null;
        }
    }

    private void RetryGuard()
    {
        try
        {
            if (TakeGuard())
            {
                _problem = "";
                _ctx!.Log("the other Scout has ended; this one starts now");
                _ctx.Recover();
                Begin();
                return;
            }
        }
        catch (Exception ex) { _ctx?.Warn($"Scout could not start after the other one ended: {ex.GetType().Name}: {ex.Message}"); }
        lock (_gate)
            if (!_disposed && _guard is null) _guardRetry?.Change(_parts.GuardRetry, Timeout.InfiniteTimeSpan);
    }

    /// <summary>Reads the config, builds the engine and keeps both under watch. Called once, when the guard was taken.</summary>
    private void Begin()
    {
        var context = _ctx!;
        var loaded = (_parts.LoadConfig ?? (c => (c.LoadConfig(out string? p), p)))(context);
        if (loaded.Config is null)
        {
            _problem = $"Scout cannot read its config, so it does nothing: {loaded.Problem}";
            context.Degrade(_problem);
        }
        else Build(loaded.Config);

        lock (_gate)
        {
            if (_disposed) return;
            if (_parts.WatchConfig) _watcher = ConfigLoader.Watch(context.ConfigPath, OnConfigChanged, m => context.Log("config: " + m));
            _health = new Timer(_ => CheckHealth(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10));
        }
    }

    /// <summary>Builds the engine and starts watching. Called once, with the first config that can be read.</summary>
    private void Build(BruceConfig cfg)
    {
        var ctx = _ctx!;
        lock (_gate)
        {
            if (_engine is not null || _disposed) return;
            string host = _parts.EngineHost ?? (IsSystem() ? ScoutEngineHosts.Service : ScoutEngineHosts.Console);
            var core = new HubScoutCoreActions(ctx.Hub);
            var actuators = (_parts.Actuators ?? ((c, h) => new WindowsScoutActuators(c, h)))(core, host);
            _engine = new ScoutEngine(new ScoutEngineOptions
            {
                Actuators = actuators,
                Paths = _parts.Paths,
                Emit = Emit,
                Processes = _parts.Processes ?? new WindowsProcessReader(),
                CommandFiles = _parts.CommandFiles ?? new WindowsCommandFiles(),
                EngineHost = host,
                EngineInDesktopApp = false,
                InstallDirectory = _installDirectory,
                Background = _parts.Background,
                NotWatchingReason = NotWatching
            }, cfg.Scout, cfg.Response);
            // Lockdown recovery and status must remain available even with process rules off. This comes before the watcher: the boot loop
            // breaker decides here, and the watcher's first report (what runs already) can power the PC off.
            try { _engine.StartWatching(); }
            finally { UpdateWatcher(cfg.Scout); }
        }
    }

    // Called under _gate, including reloads. A disabled Scout must not hold a system logger slot.
    private void UpdateWatcher(ScoutConfig scout)
    {
        var ctx = _ctx!;
        _off = ScoutValidation.CanonicalMode(scout.Mode, ScoutModes.Off) == ScoutModes.Off;
        if (!_off && _source is { Alive: true }) return;
        var previous = _source;
        _source = null;
        previous?.Dispose();
        _problem = "";
        if (!_off)
        {
            try
            {
                _source = (_parts.ProcessSource ?? ((observe, log) => new ScoutProcessWatcher(observe, log)))(Observe, _logger!);
                ctx.Log($"Scout watches through {_source.Description}");
            }
            catch (Exception ex)
            {
                _problem = $"Scout cannot see programs start: {ex.Message}";
                ctx.Degrade(_problem);
                return;
            }
        }
        if (ctx.DegradedReason?.StartsWith("Scout ", StringComparison.Ordinal) == true) ctx.Recover();
    }

    private void Observe(Signal s)
    {
        try { _engine?.Observe(s); }
        catch (Exception ex) { _ctx?.Warn($"Scout could not look at a process start: {ex.GetType().Name}"); }
    }

    private string? NotWatching()
    {
        var source = _source;
        return _disposed ? "the Scout companion is stopping"
             : _off ? ScoutStatus.OffReason
             : source is null ? (_problem.Length > 0 ? _problem : "the process-start watcher did not start")
             : !source.Alive ? "the process-start watcher stopped: " + (source.Problem ?? "no reason was given")
             : null;
    }

    private void CheckHealth()
    {
        try
        {
            if (_disposed || _ctx is null || _engine is null) return;
            if (!_off && NotWatching() is { } why)
            {
                string reason = "Scout is NOT watching: " + why;
                if (_ctx.DegradedReason != reason && _ctx.DegradedReason?.StartsWith("Scout cannot", StringComparison.Ordinal) != true) _ctx.Degrade(reason);
            }
            else if (_ctx.DegradedReason?.StartsWith("Scout is NOT watching", StringComparison.Ordinal) == true) _ctx.Recover();
            _engine.WriteStatusFile();
        }
        catch { /* a health check never ends the companion */ }
    }

    // ------------------------------------------------------------------ config reload

    private void OnConfigChanged(BruceConfig next)
    {
        try
        {
            if ((_parts.ConfigTrust ?? (p => ConfigLoader.TrustProblem(p)))(_ctx!.ConfigPath) is { } problem)
            {
                _ctx.Log($"config: reload refused, {problem}; keeping the current config");
                return;
            }
            if (_engine is null)
            {
                // Scout could not read its config when it started; a fixed file starts it.
                _ctx.Recover();
                Build(next);
                return;
            }
            // The same rule as ever: a reload that turns a rule or Scout off, removes it, or lowers it cancels its waiting steps.
            lock (_gate)
            {
                if (_disposed) return;
                _engine.Apply(next.Scout, next.Response);
                UpdateWatcher(next.Scout);
                _engine.WriteStatusFile();
            }
            _ctx.Log("config: reloaded");
        }
        catch (Exception ex) { _ctx?.Warn($"Scout could not apply the reloaded config: {ex.GetType().Name}: {ex.Message}"); }
    }

    internal void ApplyConfigForTest(BruceConfig next) => OnConfigChanged(next);

    // ------------------------------------------------------------------ events

    /// <summary>
    /// Every Scout event goes to the core as an <c>ingest-event</c> (source <c>scout</c>, stamped by the core), which logs it through all
    /// its sinks. While the core is away they wait in the client's bounded queue. The run history (<c>history.jsonl</c>) is written by the
    /// engine itself, and one line of each event goes to this program's own log, so a PC with no core still has the record.
    /// </summary>
    private void Emit(BruceEvent e)
    {
        var ctx = _ctx;
        if (ctx is null) return;
        try
        {
            ctx.Count("events");
            if (e.Trigger is "Scout match" or "Scout match (dry run)") ctx.Count("matches");
            else if (e.Trigger == "Scout step failed") ctx.Count("stepsFailed");
            if (e.Message.Contains("needs the core engine", StringComparison.Ordinal)) ctx.Count("needsCore");
            string line = $"{e.Level} {e.Trigger}: {e.Message}";
            ctx.Log(line.Length > 600 ? line[..600] + "..." : line);
            if (!ctx.Hub.SendEvent(e)) ctx.Count("eventsNotSent");
        }
        catch { /* an event that cannot be reported never stops a run */ }
    }

    // ------------------------------------------------------------------ the rest of ICompanion

    public Task StopAsync()
    {
        lock (_gate)
        {
            _disposed = true;
            try { _guardRetry?.Dispose(); } catch { }
            try { _health?.Dispose(); } catch { }
            try { _watcher?.Dispose(); } catch { }
            try { _source?.Dispose(); } catch { }
            try { _engine?.Dispose(); } catch { }
            try { _guard?.Dispose(); } catch { }
            _watcher = null; _source = null; _engine = null; _guard = null;
        }
        return Task.CompletedTask;
    }

    public string? StatusDetail()
    {
        var engine = _engine;
        if (engine is null) return _problem.Length > 0 ? _problem : "starting";
        var s = engine.Status();
        string watching = _off ? ScoutStatus.OffReason : s.Watching ? $"watching through {_source?.Description}" : "NOT WATCHING: " + s.NotWatchingReason;
        return $"{watching}; mode {s.Mode}, {s.ArmedRules} armed and {s.DryRunRules} dry-run rule(s), {s.Names} name(s)" +
               (s.Lockdown is not null ? "; LOCKDOWN in force" : "");
    }

    public Task<int> DoctorAsync(TextWriter output, CompanionContext context)
        => Task.FromResult(ScoutDoctor.Run(output, context.ConfigPath, _parts.Paths, _parts.CoreReachable));

    public Task<int?> RunCommandAsync(string[] args, TextWriter output, TextReader input, CompanionContext context)
    {
        if (args.Contains("--lockdown-active", StringComparer.OrdinalIgnoreCase))
            return Task.FromResult<int?>(CheckRemoval(ScoutPaths.Machine, output));
        return Task.FromResult(ScoutCommandDispatch.Run(args, output, input, context.ConfigPath));
    }

    /// <summary>
    /// The installer's last check before it removes Scout (<c>--lockdown-active</c>, run as SYSTEM): 0 when no lockdown record exists, 1 when
    /// one does, 2 when that cannot be told. The line goes to the installer's log, so it names the unlock command with its real path.
    /// </summary>
    internal static int CheckRemoval(ScoutPaths paths, TextWriter output, string? program = null)
    {
        string unlock = $"\"{program ?? Environment.ProcessPath ?? "BruceEDR.Scout.exe"}\" --scout-unlock";
        try
        {
            if (paths.FolderProblem() is { } problem) throw new IOException(problem);
            var store = new ScoutLockdownStore(paths);
            return store.WithLock(() =>
            {
                // File.Exists also returns false for access errors. Only a missing file is safe.
                try { _ = File.GetAttributes(paths.State); }
                catch (FileNotFoundException) { return 0; }
                output.WriteLine($"Scout has unfinished lockdown state ({paths.State}), so Scout is not removed and nothing was changed. " +
                                 $"As administrator, run {unlock}, then remove Scout again.");
                return 1;
            });
        }
        catch (Exception ex)
        {
            output.WriteLine($"Cannot verify Scout lockdown state ({ex.Message}), so Scout is not removed. Resolve the error before removing Scout; " +
                             $"if a lockdown is in force, run {unlock} first.");
            return 2;
        }
    }

    public string CommandHelp() => ScoutCommandDispatch.Help;

    private static bool IsSystem()
    {
        try { using var id = WindowsIdentity.GetCurrent(); return id.IsSystem; }
        catch { return false; }
    }
}

/// <summary>The companion's own log line sink for the core's monitors (their errors and warnings land in <c>companions\logs\scout.log</c>).</summary>
internal sealed class CompanionLogSink : IEventSink
{
    private readonly CompanionContext _ctx;
    public CompanionLogSink(CompanionContext ctx) => _ctx = ctx;
    public void Emit(BruceEvent e)
    {
        if (e.Level is "ERROR" or "WARN") _ctx.Warn($"{e.Level}: {e.Message}");
        else _ctx.Log($"{e.Level}: {e.Message}");
    }
    public void Dispose() { }
}
