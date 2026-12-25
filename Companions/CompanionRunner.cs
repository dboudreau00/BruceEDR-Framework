using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Principal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using BruceEDR.Configuration;
using BruceEDR.Security;
using BruceEDR.Telemetry;

namespace BruceEDR.Companions;

/// <summary>
/// What one companion program is. The runner (<see cref="CompanionRunner"/>) does everything the three companions share (the
/// command line, the service, the hub connection, the log, the status file); an implementation does only its own work.
/// </summary>
public interface ICompanion
{
    CompanionDescriptor Descriptor { get; }

    /// <summary>
    /// Starts the companion's work and returns once it is running (its own threads carry on). Set the callbacks of
    /// <see cref="CompanionContext.Hub"/> here: the connection is made right after this returns. Throw, or call
    /// <see cref="CompanionContext.Degrade"/>, to say it cannot do its job.
    /// </summary>
    Task StartAsync(CompanionContext context);

    Task StopAsync();

    /// <summary>The companion's own checks for <c>--doctor</c>: print findings and return 0 ready, 1 warnings, 2 problems. Starts and changes nothing.</summary>
    Task<int> DoctorAsync(TextWriter output, CompanionContext context);

    /// <summary>One line about what the companion is doing, for the status file; null for nothing to add.</summary>
    string? StatusDetail();

    /// <summary>The companion's own commands (the old <c>--scan</c>, <c>--test-outputs</c>, <c>--scout-test</c>, ...). Null when <paramref name="args"/> is not one of them.</summary>
    Task<int?> RunCommandAsync(string[] args, TextWriter output, TextReader input, CompanionContext context);

    /// <summary>The lines <c>--help</c> adds for the companion's own commands.</summary>
    string CommandHelp();
}

/// <summary>What a running companion can see and do: its hub connection, its log, its counters, the config.</summary>
public sealed class CompanionContext
{
    private readonly ConcurrentDictionary<string, long> _counters = new();
    private volatile string? _degraded;

    public CompanionContext(CompanionDescriptor descriptor, CompanionClient hub, CompanionPaths paths, string configPath,
        Action<string> log, Action<string> warn, CancellationToken stopping, string version)
    {
        Descriptor = descriptor; Hub = hub; Paths = paths; ConfigPath = configPath; Version = version;
        _log = log; _warn = warn; Stopping = stopping;
    }

    private readonly Action<string> _log;
    private readonly Action<string> _warn;

    public CompanionDescriptor Descriptor { get; }
    /// <summary>The connection to the core. Works (it keeps trying) while the core is down.</summary>
    public CompanionClient Hub { get; }
    public CompanionPaths Paths { get; }
    /// <summary>The bruce.config.json this companion reads its own sections from.</summary>
    public string ConfigPath { get; }
    public string Version { get; }
    /// <summary>Cancelled when the companion is asked to stop.</summary>
    public CancellationToken Stopping { get; }

    /// <summary>A line in the companion's log (companions\logs\&lt;name&gt;.log). Never put a secret in it.</summary>
    public void Log(string message) => _log(message);
    public void Warn(string message) => _warn(message);

    /// <summary>Adds to a counter the status file shows.</summary>
    public void Count(string counter, long by = 1) => _counters.AddOrUpdate(counter, by, (_, old) => old + by);
    public void Set(string counter, long value) => _counters[counter] = value;
    internal Dictionary<string, long> Counters() => _counters.ToDictionary(kv => kv.Key, kv => kv.Value);

    /// <summary>Says the companion runs but cannot do something it should. The state becomes "degraded" with this reason, until <see cref="Recover"/>.</summary>
    public void Degrade(string reason) => Degrade(reason, log: true);

    /// <summary>
    /// As <see cref="Degrade(string)"/>; with <paramref name="log"/> false only the status changes. For a reason whose words change while
    /// it lasts (a count, a time) and that the caller logs at its own pace (<see cref="LogBackoff"/>), so the log does not get a line each time.
    /// </summary>
    public void Degrade(string reason, bool log) { _degraded = reason; if (log) _warn(reason); }
    public void Recover() => _degraded = null;
    public string? DegradedReason => _degraded;

    /// <summary>
    /// The config, loaded the way the core loads it, or null with the reason. A companion refuses to run on a config a standard user
    /// can change: it runs as SYSTEM and the file decides what it does. With <paramref name="reload"/> (settings are in use already) a file
    /// that is missing or holds a value nobody can use is refused, as the core refuses it, instead of being filled in with the defaults:
    /// those would switch an output off, or send in the clear what was meant to be encrypted.
    /// </summary>
    /// <param name="writeRisk">Test seam for the check that only administrators can change the file; null is the real one.</param>
    public BruceConfig? LoadConfig(out string? problem, bool reload = false, Func<string, string?>? writeRisk = null)
    {
        problem = null;
        try
        {
            if ((writeRisk is null ? ConfigLoader.TrustProblem(ConfigPath) : ConfigLoader.TrustProblem(ConfigPath, writeRisk)) is { } trust) { problem = trust; return null; }
            if (reload)
            {
                var said = new List<string>();
                if (!ConfigLoader.TryLoad(ConfigPath, out var next, said.Add)) { problem = string.Join("; ", said); return null; }
                foreach (var m in said) _log("config: " + m);
                return next;
            }
            return ConfigLoader.Load(ConfigPath, m => _log("config: " + m));
        }
        catch (Exception ex) { problem = $"{ex.GetType().Name}: {ex.Message}"; return null; }
    }
}

/// <summary>Everything the runner reaches outside the program, so a test can run it with its own console, folder and pipe.</summary>
public sealed class CompanionRunnerEnvironment
{
    public TextWriter Out { get; init; } = Console.Out;
    public TextWriter Error { get; init; } = Console.Error;
    public TextReader In { get; init; } = Console.In;
    public CompanionPaths Paths { get; init; } = CompanionPaths.Machine;
    public string PipeName { get; init; } = CompanionProtocol.PipeName;
    /// <summary>Null is the real check of the pipe's server (<see cref="CompanionServerCheck.Verify"/>).</summary>
    public Func<System.IO.Pipes.NamedPipeClientStream, string?>? VerifyServer { get; init; }
    public Func<bool> IsElevated { get; init; } = DefaultIsElevated;
    public Func<bool> RunningAsService { get; init; } = () => WindowsServiceHelpers.IsWindowsService();
    public CompanionServiceInstaller.ToolRunner? ServiceTool { get; init; }
    /// <summary>Where a repair or an upgrade remembers whether the service ran. Null is the registry (<see cref="RegistryServiceMemory"/>).</summary>
    public ICompanionServiceMemory? ServiceMemory { get; init; }
    /// <summary>What is read of a service's registration. Null is this PC, or nothing when <see cref="ServiceTool"/> is a stand-in.</summary>
    internal BruceEDR.Hosting.ServiceMachine? ServiceRegistration { get; init; }
    /// <summary>The path of this program, for <c>--install</c>.</summary>
    public string ExePath { get; init; } = Environment.ProcessPath ?? "";
    /// <summary>The folder a default config path is looked for in.</summary>
    public string BaseDirectory { get; init; } = AppContext.BaseDirectory;
    /// <summary>Cancelled to end <c>--console</c>; null waits for Ctrl+C.</summary>
    public CancellationToken? ConsoleStop { get; init; }
    public TimeSpan StatusInterval { get; init; } = TimeSpan.FromSeconds(5);
    public string? Version { get; init; }

    private static bool DefaultIsElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

}

/// <summary>
/// The shared skeleton of every companion exe. A companion's <c>Program.cs</c> is one line:
/// <c>return await CompanionRunner.Run(args, new XxxCompanion());</c>. Commands: <c>--install</c>, <c>--uninstall</c>, <c>--status</c>,
/// <c>--doctor</c>, <c>--version</c>, <c>--console</c> (run here instead of as a service), <c>--help</c>, and the companion's own.
/// Started by the service manager with no mode, it runs as the service.
/// </summary>
public static class CompanionRunner
{
    public static Task<int> Run(string[] args, ICompanion companion) => Run(args, companion, new CompanionRunnerEnvironment());

    public static async Task<int> Run(string[] args, ICompanion companion, CompanionRunnerEnvironment env)
    {
        var d = companion.Descriptor;
        string version = env.Version ?? CompanionProtocol.ProductVersion();
        bool Has(string flag) => args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));
        string configPath = ResolveConfigPath(args, env.BaseDirectory);

        if (Has("--help") || Has("-h")) { Help(d, companion, env.Out); return 0; }
        if (Has("--version")) { env.Out.WriteLine($"{d.ExeName[..^4]} {version}"); return 0; }

        // The companion's own commands come before the shared ones, so a command it adds can never be shadowed.
        CompanionContext Context(CancellationToken stop, CompanionClient hub) =>
            new(d, hub, env.Paths, configPath, m => { }, m => { }, stop, version);
        using (var probeHub = new CompanionClient(new CompanionClientOptions { Name = d.Name, Version = version, Subscribe = false, Command = true }))
        {
            int? own = await companion.RunCommandAsync(args, env.Out, env.In, Context(CancellationToken.None, probeHub)).ConfigureAwait(false);
            if (own is { } code) return code;
        }

        if (Has("--status")) return Status(d, env);
        if (Has("--doctor"))
        {
            using var hub = new CompanionClient(new CompanionClientOptions { Name = d.Name, Version = version, Subscribe = false, Command = true });
            return await companion.DoctorAsync(env.Out, Context(CancellationToken.None, hub)).ConfigureAwait(false);
        }
        // The installer's own words: --pause-for-repair and --resume-after-repair around a repair, --stop-for-rollback when a cancelled repair
        // is undone, --remember-for-upgrade with the --uninstall of the version an upgrade replaces and --after-upgrade with the new
        // version's --install, --take-over with an --install of the package, and --no-undo when that cannot be undone, --remember-for-undo with the
        // --uninstall of a removal and --undo with the --uninstall that undoes an install (CompanionServiceInstaller).
        CompanionServiceInstaller Installer() => env.ServiceRegistration is { } machine
            ? new(env.Out, env.Error, env.ServiceTool, memory: env.ServiceMemory) { Machine = machine }
            : new(env.Out, env.Error, env.ServiceTool, memory: env.ServiceMemory);
        if (Has("--pause-for-repair") || Has("--resume-after-repair"))
        {
            if (!env.IsElevated()) return 1;
            return Installer().Repair(d, Has("--resume-after-repair"));
        }
        if (Has("--stop-for-rollback"))
        {
            if (!env.IsElevated()) return 1;
            return Installer().StopForRollback(d);
        }
        if (Has("--install"))
        {
            if (!env.IsElevated()) { env.Error.WriteLine("Run as Administrator (creating a service needs it)."); return 1; }
            var installer = Installer();
            if (Has("--after-upgrade") && !Has("--take-over") && installer.PutBack(d) is { } back) return back;
            string config = Has("--config") ? configPath : installer.ConfigToKeep(d, configPath, Has("--after-upgrade")) ?? configPath;
            return installer.Install(d, env.ExePath, config, afterUpgrade: Has("--after-upgrade"),
                firstInstall: () => new CompanionCursorStore(env.Paths.CursorFile(d.Name), env.Paths.FolderProblem).MarkEarlierInstall(),
                takeOver: Has("--take-over"), noUndo: Has("--no-undo"));
        }
        if (Has("--uninstall"))
        {
            if (!env.IsElevated()) { env.Error.WriteLine("Run as Administrator (removing a service needs it)."); return 1; }
            return Installer().Uninstall(d, rememberForUpgrade: Has("--remember-for-upgrade"), beside: configPath,
                rememberForUndo: Has("--remember-for-undo"), undo: Has("--undo"));
        }

        bool asService = env.RunningAsService();
        if (Has("--console"))
        {
            if (!env.IsElevated()) { env.Error.WriteLine($"Run as Administrator: {d.DisplayName} writes under ProgramData\\BruceEDR, which only administrators can use."); return 1; }
            return await RunConsole(companion, env, configPath, version).ConfigureAwait(false);
        }
        if (asService) return RunService(args, companion, env, configPath, version);

        // Anything left must be an option the runner knows; otherwise say so rather than quietly do nothing.
        var unknown = LeftOver(args);
        if (unknown is not null)
        {
            env.Error.WriteLine($"{d.ExeName[..^4]}: '{unknown}' is not an option it has. Run {d.ExeName} --help for the options.");
            return 2;
        }
        Help(d, companion, env.Out);
        return 0;
    }

    /// <summary>The first argument that is neither a runner option nor a value of one, or null.</summary>
    private static string? LeftOver(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (string.Equals(a, "--config", StringComparison.OrdinalIgnoreCase)) { i++; continue; }
            if (string.Equals(a, "--no-pause", StringComparison.OrdinalIgnoreCase)) continue;
            return a;
        }
        return null;
    }

    private static void Help(CompanionDescriptor d, ICompanion companion, TextWriter o)
    {
        string exe = d.ExeName;
        o.WriteLine($"{d.DisplayName}: {d.Description}");
        o.WriteLine("Usage:");
        o.WriteLine($"  {exe} --install        install and start the Windows service {d.ServiceName} (administrator)");
        o.WriteLine($"  {exe} --uninstall      stop and remove the service (administrator)");
        o.WriteLine($"  {exe} --status         say whether it is running, from its status file; exit code 0 running, 1 running with a problem, 2 not running");
        o.WriteLine($"  {exe} --doctor         check whether this PC is ready for it; starts and changes nothing (exit code 0 ready, 1 warnings, 2 problems)");
        o.WriteLine($"  {exe} --console        run it in this window instead of as a service (administrator); Ctrl+C stops it");
        o.WriteLine($"  {exe} --version        print the version");
        o.WriteLine($"  {exe} --config <path>  use a specific bruce.config.json");
        string own = companion.CommandHelp();
        if (!string.IsNullOrWhiteSpace(own)) o.WriteLine(own.TrimEnd());
    }

    internal static string ResolveConfigPath(string[] args, string baseDirectory)
    {
        for (int i = 0; i + 1 < args.Length; i++)
            if (string.Equals(args[i], "--config", StringComparison.OrdinalIgnoreCase)) return args[i + 1];
        // The companions sit in a folder beside the core's, so its config is one level up; a zip layout may put them side by side.
        foreach (var dir in new[] { baseDirectory, Path.GetFullPath(Path.Combine(baseDirectory, "..")) })
        {
            string candidate = Path.Combine(dir, "bruce.config.json");
            if (File.Exists(candidate)) return candidate;
        }
        return Path.Combine(baseDirectory, "bruce.config.json");
    }

    // ------------------------------------------------------------------ --status

    /// <summary>0 running, 1 running with a problem or without the core, 2 not running.</summary>
    private static int Status(CompanionDescriptor d, CompanionRunnerEnvironment env)
    {
        var reading = CompanionStatusFile.Read(env.Paths, d.Name);
        env.Out.WriteLine(CompanionStatusFile.Describe(d.Name, reading));
        if (!reading.Running) return 2;
        var s = reading.Status!;
        if (s.Counters.Count > 0)
            env.Out.WriteLine("  " + string.Join(", ", s.Counters.OrderBy(kv => kv.Key).Select(kv => $"{kv.Key} {kv.Value}")));
        if (!string.IsNullOrWhiteSpace(s.Detail)) env.Out.WriteLine("  " + s.Detail);
        return s.State == CompanionStates.Running && s.Hub == "connected" && string.IsNullOrWhiteSpace(s.LastProblem) ? 0 : 1;
    }

    // ------------------------------------------------------------------ --console and the service

    private static async Task<int> RunConsole(ICompanion companion, CompanionRunnerEnvironment env, string configPath, string version)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(env.ConsoleStop ?? CancellationToken.None);
        ConsoleCancelEventHandler? handler = null;
        if (env.ConsoleStop is null)
        {
            handler = (_, e) => { e.Cancel = true; env.Out.WriteLine("Stopping..."); try { stop.Cancel(); } catch { } };
            Console.CancelKeyPress += handler;
        }
        try
        {
            await using var host = new CompanionHost(companion, env, configPath, version, echoToConsole: true);
            if (!await host.StartAsync(stop.Token).ConfigureAwait(false)) return 2;
            env.Out.WriteLine($"{companion.Descriptor.DisplayName} is running. Press Ctrl+C to stop.");
            try { await Task.Delay(Timeout.Infinite, stop.Token).ConfigureAwait(false); } catch (OperationCanceledException) { }
            await host.StopAsync().ConfigureAwait(false);
            return 0;
        }
        finally { if (handler is not null) Console.CancelKeyPress -= handler; }
    }

    private static int RunService(string[] args, ICompanion companion, CompanionRunnerEnvironment env, string configPath, string version)
    {
        Host.CreateDefaultBuilder(args)
            .UseWindowsService(o => o.ServiceName = companion.Descriptor.ServiceName)
            .ConfigureServices(services =>
            {
                services.AddSingleton(new CompanionWorkerOptions(companion, env, configPath, version));
                services.AddHostedService<CompanionWorker>();
            })
            .Build()
            .Run();
        // For whoever started the program by hand. The service manager reads the service's own code, which the worker sets.
        return Environment.ExitCode;
    }
}

internal sealed record CompanionWorkerOptions(ICompanion Companion, CompanionRunnerEnvironment Env, string ConfigPath, string Version);

internal sealed class CompanionWorker : BackgroundService
{
    private readonly CompanionWorkerOptions _o;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly Microsoft.Extensions.Logging.ILogger<CompanionWorker> _logger;
    private readonly IHostLifetime _service;
    private CompanionHost? _host;

    public CompanionWorker(CompanionWorkerOptions options, IHostApplicationLifetime lifetime, IHostLifetime service, Microsoft.Extensions.Logging.ILogger<CompanionWorker> logger)
    {
        _o = options; _lifetime = lifetime; _service = service; _logger = logger;
    }

    /// <summary>
    /// A companion that could not start ends the service with an error code. Windows runs the recovery actions (again after 5 s, 30 s, then
    /// every 5 minutes) for a service that stops with one, because the installer sets the failure flag; one that stops with code 0, which a
    /// host that ends itself reports whatever <see cref="Environment.ExitCode"/> says, stayed stopped until the next boot.
    /// </summary>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _host = new CompanionHost(_o.Companion, _o.Env, _o.ConfigPath, _o.Version, echoToConsole: false);
        bool started;
        string reason;
        try { started = await _host.StartAsync(stoppingToken).ConfigureAwait(false); reason = _host.StartProblem; }
        catch (Exception ex) { started = false; reason = $"{ex.GetType().Name}: {ex.Message}"; }
        if (!started)
        {
            if (stoppingToken.IsCancellationRequested) return;     // asked to stop while it started: that is no failure
            Microsoft.Extensions.Logging.LoggerExtensions.LogCritical(_logger, "{Name} did not start: {Reason}", _o.Companion.Descriptor.DisplayName, reason);
            Environment.ExitCode = 1;
            if (_service is System.ServiceProcess.ServiceBase service) service.ExitCode = 1;
            _lifetime.StopApplication();
            return;
        }
        try { await Task.Delay(Timeout.Infinite, stoppingToken).ConfigureAwait(false); } catch (OperationCanceledException) { }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        if (_host is not null) { try { await _host.DisposeAsync().ConfigureAwait(false); } catch { } }
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>
/// One running companion: its folder, log, hub connection and status file around an <see cref="ICompanion"/>. Used by both
/// <c>--console</c> and the service, so they behave the same.
/// </summary>
internal sealed class CompanionHost : IAsyncDisposable
{
    private readonly ICompanion _companion;
    private readonly CompanionRunnerEnvironment _env;
    private readonly string _configPath;
    private readonly string _version;
    private readonly bool _echo;
    private CompanionLog? _log;
    private CompanionClient? _client;
    private CompanionContext? _context;
    private CancellationTokenSource? _statusStop;
    private Task? _statusLoop;
    private readonly DateTime _started = DateTime.UtcNow;
    private volatile string _state = CompanionStates.Starting;
    private string? _lastProblem;
    private int _stopped;

    public CompanionHost(ICompanion companion, CompanionRunnerEnvironment env, string configPath, string version, bool echoToConsole)
    {
        _companion = companion; _env = env; _configPath = configPath; _version = version; _echo = echoToConsole;
    }

    public string StartProblem { get; private set; } = "";

    public async Task<bool> StartAsync(CancellationToken ct)
    {
        var d = _companion.Descriptor;
        // Fail closed: a folder a standard user made first, or that cannot be locked down, is not a place to keep state.
        if (_env.Paths.FolderProblem() is { } folder)
        {
            StartProblem = "the companions folder cannot be trusted: " + folder;
            _env.Error.WriteLine(StartProblem);
            return false;
        }
        // Two copies would write the same status, cursor and log and take turns at the core's pipe. One that is stopping is no obstacle: it is
        // the service manager's restart. A file left by a program that is gone is stale and does not count.
        if (CompanionStatusFile.Read(_env.Paths, d.Name) is { Running: true, Status: { } other } && other.Pid != Environment.ProcessId &&
            other.State != CompanionStates.Stopping)
        {
            StartProblem = $"{d.DisplayName} is already running (pid {other.Pid}), so this copy was not started. To run this one instead, stop the other " +
                           $"first: sc stop {d.ServiceName} (administrator), or end the --console window it runs in.";
            _env.Error.WriteLine(StartProblem);
            _stopped = 1;            // nothing to stop, and the status file is the other one's
            return false;
        }
        _log = new CompanionLog(_env.Paths.LogFile(d.Name), _echo ? _env.Out : null);
        _log.Info($"{d.DisplayName} {_version} starting (pid {Environment.ProcessId})");

        var cursor = new CompanionCursorStore(_env.Paths.CursorFile(d.Name), _env.Paths.FolderProblem);
        _client = new CompanionClient(new CompanionClientOptions
        {
            Name = d.Name, Version = _version, PipeName = _env.PipeName, Subscribe = d.Subscribes, Cursor = cursor,
            VerifyServer = _env.VerifyServer, Log = _log.Info, Warn = _log.Warn
        });
        _client.OnConnectionChanged = up => _log.Info(up
            ? $"connected to the core (version {_client.ServerVersion})"
            : "not connected to the core" + (_client.LastProblem is { } why ? ": " + why : ""));
        _context = new CompanionContext(d, _client, _env.Paths, _configPath, _log.Info, _log.Warn, ct, _version);

        try { await _companion.StartAsync(_context).ConfigureAwait(false); }
        catch (Exception ex)
        {
            StartProblem = $"{ex.GetType().Name}: {ex.Message}";
            _log.Error("start failed: " + StartProblem);
            await StopAsync().ConfigureAwait(false);
            return false;
        }

        _client.Start();
        _state = CompanionStates.Running;
        WriteStatus();
        _statusStop = new CancellationTokenSource();
        var token = _statusStop.Token;
        _statusLoop = Task.Run(async () =>
        {
            using var timer = new PeriodicTimer(_env.StatusInterval);
            try { while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false)) WriteStatus(); }
            catch (OperationCanceledException) { }
        });
        return true;
    }

    private void WriteStatus()
    {
        var d = _companion.Descriptor;
        var client = _client;
        string? degraded = _context?.DegradedReason;
        string state = _state == CompanionStates.Running && degraded is not null ? CompanionStates.Degraded : _state;
        string? detail = null;
        try { detail = _companion.StatusDetail(); } catch { }
        var counters = _context?.Counters() ?? new Dictionary<string, long>();
        if (client is not null)
        {
            counters["hubReconnects"] = client.Reconnects;
            counters["hubEvents"] = client.EventsReceived;
            counters["hubGaps"] = client.GapsReceived;
            counters["hubOutboxDropped"] = client.OutboxDropped;
        }
        var status = new CompanionStatus
        {
            Name = d.Name, Version = _version, Pid = Environment.ProcessId, StartedUtc = _started, WrittenUtc = DateTime.UtcNow,
            State = state, Hub = client?.Connected == true ? "connected" : "retrying", HubVersion = client?.ServerVersion,
            LastEventSeq = client?.LastSeq ?? 0, Counters = counters,
            LastProblem = degraded ?? (client?.Connected == true ? null : client?.LastProblem), Detail = detail
        };
        if (!CompanionStatusFile.TryWrite(_env.Paths, status, out var problem) && problem != _lastProblem)
        {
            _lastProblem = problem;
            _log?.Warn("the status file could not be written: " + problem);
        }
    }

    public async Task StopAsync()
    {
        if (Interlocked.Exchange(ref _stopped, 1) == 1) return;
        _state = CompanionStates.Stopping;
        try { _statusStop?.Cancel(); } catch { }
        if (_statusLoop is not null) { try { await _statusLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { } }
        WriteStatus();
        // First, so an event that arrives while the companion lets go of its outputs is asked for again after the restart.
        _client?.StopTaking();
        try { await _companion.StopAsync().ConfigureAwait(false); }
        catch (Exception ex) { _log?.Warn("stopping failed: " + ex.GetType().Name + ": " + ex.Message); }
        if (_client is not null) { try { await _client.DisposeAsync().ConfigureAwait(false); } catch { } }
        _log?.Info("stopped");
        _log?.Dispose();
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);
}

/// <summary>
/// When a problem that goes on goes into a log again, so a log says it without a line every few seconds: the first time at once, then
/// after <c>first</c>, and after each line the wait doubles, up to <c>max</c> (first equal to max is "once every max"). <see cref="Reset"/>
/// when the problem is over, so the next one is said at once. It counts what it held back, so the next line can say how many.
/// </summary>
public sealed class LogBackoff
{
    private readonly TimeSpan _first;
    private readonly TimeSpan _max;
    private readonly Func<long> _millis;
    private readonly object _gate = new();
    private long? _next;
    private TimeSpan _wait;
    private long _held;

    public LogBackoff(TimeSpan first, TimeSpan max, Func<long>? millis = null)
    {
        _first = first;
        _max = max < first ? first : max;
        _millis = millis ?? (() => Environment.TickCount64);
    }

    /// <summary>True when this occurrence goes into the log; <paramref name="held"/> is how many did not since the last one that did.</summary>
    public bool ShouldLog(out long held)
    {
        lock (_gate)
        {
            long now = _millis();
            if (_next is { } next && now < next) { _held++; held = 0; return false; }
            held = _held;
            _held = 0;
            _wait = _next is null ? _first : TimeSpan.FromTicks(Math.Min(_wait.Ticks * 2, _max.Ticks));
            _next = now + (long)_wait.TotalMilliseconds;
            return true;
        }
    }

    /// <summary>The wait before the next line, as set by the last <see cref="ShouldLog"/> that said yes.</summary>
    public TimeSpan NextWait { get { lock (_gate) return _wait; } }

    public void Reset()
    {
        lock (_gate) { _next = null; _held = 0; _wait = TimeSpan.Zero; }
    }

    /// <summary>"40 s", "2 min", "1 h": how long a wait is, for a log line.</summary>
    public static string Describe(TimeSpan wait)
    {
        if (wait.TotalMinutes >= 60) return FormattableString.Invariant($"{wait.TotalHours:0.#} h");
        if (wait.TotalSeconds >= 60) return FormattableString.Invariant($"{wait.TotalMinutes:0.#} min");
        return FormattableString.Invariant($"{Math.Max(1, wait.TotalSeconds):0} s");
    }
}

/// <summary>
/// The companion's log: <c>companions\logs\&lt;name&gt;.log</c>, one line each, rolled to <c>.1</c>, <c>.2</c>, <c>.3</c> when it reaches
/// 1 MiB so it never grows without bound. The folder is SYSTEM and Administrators only. Never write a secret into a line.
/// </summary>
internal sealed class CompanionLog : IDisposable
{
    internal const long MaxBytes = 1024 * 1024;
    private const int Kept = 3;
    private readonly string _path;
    private readonly TextWriter? _echo;
    private readonly object _gate = new();
    private readonly LogBacklog<string> _waiting;
    private bool _closed;
    private long _size;

    public CompanionLog(string path, TextWriter? echo)
    {
        _path = path;
        _echo = echo;
        _waiting = new LogBacklog<string>(() => { lock (_gate) if (!_closed) WriteWaiting(); });
        try { _size = File.Exists(path) ? new FileInfo(path).Length : 0; } catch { _size = 0; }
    }

    public void Info(string message) => Write("INFO", message);
    public void Warn(string message) => Write("WARN", message);
    public void Error(string message) => Write("ERROR", message);

    private void Write(string level, string message)
    {
        string line = $"{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}Z {level} {message.ReplaceLineEndings(" ")}";
        lock (_gate)
        {
            try { _echo?.WriteLine(line); } catch { }
            _waiting.Add(line, line.Length);
            WriteWaiting();
        }
    }

    /// <summary>Writes what waits, oldest first. A program that reads the log at that moment used to cost the line. Caller holds <c>_gate</c>.</summary>
    private void WriteWaiting()
    {
        try
        {
            while (_waiting.TryPeek(out string line))
            {
                if (_size + line.Length + 2 > MaxBytes) Roll();
                File.AppendAllText(_path, line + Environment.NewLine);
                _size += line.Length + Environment.NewLine.Length;
                _waiting.Remove();
            }
        }
        catch { if (!_closed) _waiting.RetryLater(); /* a log that cannot be written must not stop the companion; the status file says so if nothing else works */ }
    }

    private void Roll()
    {
        try
        {
            for (int i = Kept; i >= 1; i--)
            {
                string from = i == 1 ? _path : $"{_path}.{i - 1}";
                string to = $"{_path}.{i}";
                if (File.Exists(from)) File.Move(from, to, overwrite: true);
            }
            _size = 0;
        }
        catch { _size = 0; }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_closed) return;
            _closed = true;
            WriteWaiting();
            _waiting.Dispose();
        }
    }
}
