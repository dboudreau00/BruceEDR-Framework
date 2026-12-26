using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.Extensions.Hosting;
using BruceEDR.Activity;
using BruceEDR.Analysis;
using BruceEDR.Api;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Driver;
using BruceEDR.Intel;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Scout;
using BruceEDR.Security;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

public sealed record WorkerOptions(string ConfigPath);

/// <summary>
/// The engine was not started, for a reason the operator can act on (another engine holds the
/// machine, or the config is one a standard user could change). The message is written for the
/// person reading it, so callers show it as it is.
/// </summary>
public sealed class EngineStartRefusedException : InvalidOperationException
{
    public EngineStartRefusedException(string message, EngineHolder? holder = null) : base(message) => Holder = holder;

    /// <summary>The engine that runs already, or null when that is not the reason or it cannot be told which one it is.</summary>
    public EngineHolder? Holder { get; }
}

/// <summary>
/// Composition root: builds every component from a BruceConfig and wires hot
/// reload. Used by both the interactive console mode and the Windows Service.
/// </summary>
public sealed partial class Composition : IDisposable
{
    public BruceHost Host { get; }
    public Logger Log { get; }
    public BruceConfig Config { get; private set; }

    /// <summary>Declarative rules currently loaded. Replaced wholesale on hot reload.</summary>
    public RuleSet Rules { get; private set; } = new(Array.Empty<DetectionRule>(), Array.Empty<RuleValidationError>());
    /// <summary>Indicator feeds currently loaded.</summary>
    public IocFeed Intel { get; private set; } = new();
    /// <summary>Operator watchlist currently armed. Replaced wholesale on hot reload.</summary>
    public Watchlist Watchlist { get; private set; } = Watchlist.Empty;

    /// <summary>The tamper-evident audit sink, when one is running (null if it failed to open).</summary>
    public AuditLogSink? Audit => _sink.Find<AuditLogSink>();
    /// <summary>Observed network/API surface, shared with the engine.</summary>
    public ApiSurfaceInventory Surface { get; }
    /// <summary>The process tree and file histories the activity views draw. Fed by the host, read-only to detection.</summary>
    public ActivityModel Activity { get; }
    /// <summary>
    /// Where <see cref="Dispose"/> saves this run's session. Null, the default, saves nothing, so a test or
    /// a replay that builds a composition leaves no files behind. The agent and the console set it to
    /// <see cref="ConfiguredSessionDirectory"/>; the desktop app points it at its own folder.
    /// </summary>
    public string? SessionDirectory
    {
        get => _sessionDirectory;
        set
        {
            _sessionDirectory = value;
            // Only a run that will be saved: the model learns a verdict while the engine still holds it. The engine forgets an ended
            // process after ten minutes, so a save that asked only at the end had lost every verdict older than that.
            if (!string.IsNullOrWhiteSpace(value) && _scoreTimer is null)
                _scoreTimer = new System.Threading.Timer(_ => LayVerdictsOnActivity(), null, ScoreInterval, ScoreInterval);
        }
    }

    private static readonly TimeSpan ScoreInterval = TimeSpan.FromSeconds(30);
    private string? _sessionDirectory;
    private System.Threading.Timer? _scoreTimer;
    private int _laying;

    private void LayVerdictsOnActivity()
    {
        if (_closing || Interlocked.Exchange(ref _laying, 1) != 0) return;
        try
        {
            if (!string.IsNullOrWhiteSpace(_sessionDirectory)) ApplyVerdicts();
        }
        catch (Exception ex) { Log.Error("verdicts not added to the run's history", ex); }
        finally { Interlocked.Exchange(ref _laying, 0); }
    }

    private void ApplyVerdicts()
        => Activity.ApplyProfiles(Host.ListProfiles(onlyContained: false), Config.Detection.QuarantineThreshold, Host.MonitorOnly);

    /// <summary>The folder <c>telemetry.sessionsPath</c> names, or the default under ProgramData; null when <c>telemetry.saveSessions</c> is off.</summary>
    public string? ConfiguredSessionDirectory => !Config.Telemetry.SaveSessions ? null
        : string.IsNullOrWhiteSpace(Config.Telemetry.SessionsPath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BruceEDR", "sessions")
            : ResolvePath(Config.Telemetry.SessionsPath);
    /// <summary>Encrypted quarantine store, or null when the operator disabled it.</summary>
    public QuarantineVault? Vault { get; }
    /// <summary>Most recent events, for the GUI feed and the control API.</summary>
    public RingBufferSink Events { get; }
    public NetworkIsolation Isolation { get; }
    /// <summary>Safety policy governing every outbound API Studio request.</summary>
    public ApiSafetyPolicy ApiPolicy { get; private set; }

    /// <summary>
    /// Scout (docs/SCOUT.md), as the core sees it: what the desktop app, the console and the control API ask. The tripwire engine is not
    /// in this process: it runs in the Scout companion (<c>BruceEDR.Scout.exe</c>), and this reads the files it leaves (its status, its
    /// run history, the lockdown) and the config. The core builds no Scout engine and acts on nothing for Scout except what the
    /// companion asks through the hub.
    /// </summary>
    public IScoutService Scout { get; private set; } = null!;

    /// <summary>
    /// The antivirus products on this PC as this engine last saw them (<c>Latest</c>), refreshed in the background
    /// while it monitors. Null when <c>integrations.securityProducts.detect</c> is off.
    /// </summary>
    public SecurityProductWatch? SecurityProducts { get; private set; }

    private readonly string _configPath;
    private readonly AuthenticodeVerifier _verifier;
    private readonly CompositeSink _sink;
    private readonly IMemoryScanner _scanner;
    private readonly RuleEngineHolder _ruleHolder;
    private readonly IocFeedHolder _intelHolder;
    private readonly WatchlistHolder _watchHolder;
    private readonly ProfileHolder _profileHolder;
    /// <summary>detection.exceptions as the engine reads them; a reload swaps the list.</summary>
    private ExceptionsHolder _exceptionsHolder = new();
    private FileSystemWatcher? _configWatcher;
    private volatile KernelSupervisor<MinifilterClient>? _kernel;   // a reload can set it after the start
    /// <summary>Serialises the kernel part of a reload with a reconnect, so neither pushes a stale policy over the other.</summary>
    private readonly object _kernelGate = new();
    /// <summary>The config the driver is to match: set by the build and by every reload, read by a reconnect.</summary>
    private volatile BruceConfig? _kernelConfig;
    /// <summary>The stores in the driver's live policy, in its order, to name the store a refusal hit.</summary>
    private volatile IReadOnlyList<KernelGuard> _kernelStores = Array.Empty<KernelGuard>();
    private DosDeviceMap _dosDevices = DosDeviceMap.Empty;
    private readonly KernelDenialThrottle _kernelDenials = new(TimeSpan.FromMinutes(1), 60);
    private readonly KernelRefusalFeed _kernelRefusals;
    private ControlServer? _control;

    /// <summary>
    /// Gate for playbook IsolateHost. Held apart from <see cref="Config"/>, which a reload only
    /// replaces at the very end, so turning isolation off takes effect even if a later reload
    /// step throws.
    /// </summary>
    private volatile bool _allowPlaybookIsolation;

    /// <summary>The driver only blocks in enforce mode: monitor mode promises nothing is blocked.</summary>
    private static bool EffectiveKernelBlocking(BruceConfig c) => c.Detection.KernelBlocking && c.Response.IsEnforcing;

    private Composition(string configPath, BruceConfig config, Logger log,
        AuthenticodeVerifier verifier, CompositeSink sink, IMemoryScanner scanner, BruceHost host,
        ApiSurfaceInventory surface, QuarantineVault? vault, RingBufferSink events,
        NetworkIsolation isolation, RuleEngineHolder ruleHolder, IocFeedHolder intelHolder,
        WatchlistHolder watchHolder, ApiSafetyPolicy apiPolicy, ActivityModel activity, ProfileHolder profileHolder)
    {
        _profileHolder = profileHolder;
        _configPath = configPath;
        Activity = activity;
        Config = config;
        _allowPlaybookIsolation = config.Response.AllowPlaybookIsolation;
        _auditPath = ResolvePath(config.Telemetry.AuditPath);
        Log = log;
        _verifier = verifier;
        _sink = sink;
        _scanner = scanner;
        Host = host;
        _kernelRefusals = new KernelRefusalFeed(host.Submit);
        Surface = surface;
        Vault = vault;
        Events = events;
        Isolation = isolation;
        _ruleHolder = ruleHolder;
        _intelHolder = intelHolder;
        _watchHolder = watchHolder;
        ApiPolicy = apiPolicy;
    }

    /// <summary>The one-engine lock this composition holds; released last in <see cref="Dispose"/>.</summary>
    private EngineGuard? _engineGuard;

    /// <summary>
    /// Builds a composition whose host may start monitors: the service, the console agent and the
    /// desktop app's Start all come through here, so they refuse the same things the same way.
    /// The machine-wide engine guard is taken FIRST, before the audit log or any other sink is
    /// opened, because a second engine writing to the same audit chain breaks it for good. Then a
    /// config a standard user could change is refused, in every mode, with advice that works.
    /// Throws <see cref="EngineStartRefusedException"/> for both.
    /// </summary>
    public static Composition BuildForMonitoring(string configPath, EngineHolder holder, IEventSink? extraSink = null)
    {
        var comp = BuildForMonitoring(configPath, holder, extraSink, EngineGuard.MachineWideName, p => ConfigLoader.TrustProblem(p),
            packWriteRisk: KernelPolicy.WriteRisk);
        // From here on every suspend is written to disk, so --cleanup can resume exactly what this engine froze
        // after it has stopped or crashed. Only the real engine does this; the test seam below records nothing.
        SuspendLedger.UseMachineFile();
        SuspendLedger.DropEnded(ResponseManager.CreatedFileTime);
        var log = comp.Log;
        SuspendLedger.ProblemReported = note => log.Warn("suspended processes: " + note);
        // Only a real engine opens the pipe the companion programs use; the test seam below never does.
        comp.StartCompanionHub();
        // A crash leaves the processes it froze suspended, and Windows restarts the service within seconds: say so where
        // the operator and the SIEM look, because nothing else on screen points at them.
        if (SuspendLedger.Health is { } h && (h.Records > 0 || h.Problem is not null))
            comp.Log.Warn(h.Problem is { } p
                ? "suspended processes: the record of what BruceEDR suspended could not be read: " + p
                : $"suspended processes: {h.Records} process(es) are on the record of what BruceEDR suspended, from an " +
                  "earlier run (a crash or a stop that left them frozen)" +
                  (h.PendingReview > 0 ? $", {h.PendingReview} of them after an interrupted release" : "") +
                  ". They stay suspended until released: stop BruceEDR (schtasks /End /TN BruceEDRWatchdog, then " +
                  "sc stop BruceEDR) and run BruceEDR.exe --cleanup as administrator, which checks each one's start time first.");
        ReportInterruptedReleases(comp.Log);
        return comp;
    }

    /// <summary>Test seam: a guard name of the test's own and a stand-in for the ACL check.</summary>
    internal static Composition BuildForMonitoring(string configPath, EngineHolder holder, IEventSink? extraSink,
        string guardName, Func<string, string?> trustProblem, Func<string, string?>? packWriteRisk = null)
    {
        var guard = EngineGuard.TryAcquire(holder, out string refusal, guardName)
                    ?? throw new EngineStartRefusedException(refusal, EngineGuard.CurrentHolder(guardName));
        try
        {
            if (trustProblem(configPath) is { } trust)
                throw new EngineStartRefusedException(ConfigTrustRefusal(configPath, trust));
            var comp = Build(configPath, extraSink, packWriteRisk);
            // The antivirus second opinion, Microsoft Defender's events and VirusTotal are the AvBridge companion's since 3.9: it
            // follows the hub's event stream. The core only says what it reads about it from its status file.
            comp.LogAvBridgeNotice();
            comp._engineGuard = guard;
            comp.Host.EngineGuard = guard;
            comp.ConfigTrustCheck = trustProblem;
            if (guard.Notice is { } notice) comp.Log.Warn("engine lock: " + notice);
            return comp;
        }
        catch
        {
            guard.Dispose();
            throw;
        }
    }

    /// <summary>
    /// The refusal for a config a standard user can change. It used to say "move the config under
    /// Program Files and reinstall", which did nothing for a file already there (the installer
    /// never rewrites the config's permissions). When the file itself is the problem, the fix is to
    /// take the write permission away. When a folder above it is (a zip copy in Downloads) or a link
    /// is on the way, the doctor's fix comes first, copy the folder to Program Files or use the MSI,
    /// and the icacls line after it (U22): the desktop app cannot take a --config.
    /// </summary>
    internal static string ConfigTrustRefusal(string configPath, string problem)
    {
        string full;
        try { full = Path.GetFullPath(configPath); } catch { full = configPath; }
        string icacls = $"icacls \"{full}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *S-1-5-32-545:R";
        // The check names what a standard user can change: the file itself, a folder above it, or a link on the way.
        if (problem.Contains($"is not admin-only: {full} ", StringComparison.OrdinalIgnoreCase))
            return $"BruceEDR did not start: {problem}. Whoever can change that file can switch this agent off or " +
                   "drive it, so it only runs on a config that only administrators can change. To fix it, from an " +
                   $"administrator prompt run:  {icacls}  (SYSTEM and Administrators keep full control, users can only read it).";
        return $"BruceEDR did not start: {problem}. A standard user can change the folder BruceEDR runs from, and with it the config, " +
               "which would let them switch this agent off or drive it. " +
               @"Copy the whole BruceEDR folder to C:\Program Files\BruceEDR from an administrator prompt (copy, not move) and run it from there, " +
               "or install BruceEDR with the MSI, which puts it there. To keep it where it is instead, take the write permission away from " +
               "that folder for everyone but SYSTEM and Administrators, and from the config file, from an administrator prompt:  " + icacls;
    }

    public static Composition Build(string configPath, IEventSink? extraSink = null) => Build(configPath, extraSink, packWriteRisk: null);

    /// <param name="packWriteRisk">
    /// The check that keeps a rule pack a standard user can change from running, for a composition that will monitor. Null, as for a
    /// replay, a test or the self-test, loads whatever the rules folder holds.
    /// </param>
    internal static Composition Build(string configPath, IEventSink? extraSink, Func<string, string?>? packWriteRisk)
    {
        var log = new Logger();
        // Nothing can be logged to a sink before the sinks exist, and the sinks need the config.
        // These lines used to reach the console only, so a service started on defaults because
        // its config was missing left no trace anywhere: they are held and replayed below.
        var early = new List<string>();
        // Every mode that starts monitors refuses such a file first (BuildForMonitoring); a
        // composition built without monitors should still say so.
        if (ConfigLoader.TrustProblem(configPath) is { } trust)
            early.Add($"config: {trust}; anyone who can change it can change this agent's policy");
        // The loader's findings are logged once the sinks exist (LogConfigIssues), so they reach the event feed and
        // the audit chain as well as the console. Logged before that, they only ever reached a console nobody watches
        // under the service. Only the lines that have no config to hang on to are held in `early`.
        var cfg = ConfigLoader.Load(configPath, patience: ConfigLoader.StartPatience);
        var clock = SystemClock.Instance;

        var events = new RingBufferSink(512);
        // What the sinks say while they are being built (a log file that cannot be opened, an audit chain that
        // failed its check) goes to the event feed rather than only to a console nobody is watching.
        log.SetSink(extraSink is null ? events : new CompositeSink(new IEventSink[] { events, extraSink }));
        // The door to the companion programs joins the sinks, so every event is numbered and streamed to them. It opens its pipe
        // only when the engine starts (StartCompanionHub), so a replay or a test that builds a composition opens nothing.
        var companionHub = cfg.Companions.Hub.Enabled
            ? new CompanionHub(new CompanionHubOptions
            {
                ServerVersion = CompanionProtocol.ProductVersion(typeof(Composition).Assembly), EventBuffer = cfg.Companions.EventBuffer,
                Log = log.Info, Warn = log.Warn
            })
            : null;
        var sink = BuildSink(cfg.Telemetry, log, extraSink, events, companionHub, early, out var unopened);
        log.SetSink(sink);
        WatchSinks(sink, log);
        LogConfigIssues(log, cfg);
        foreach (var line in early) log.Warn(line);
        foreach (var (text, why) in unopened) log.Error(text, why);
        // allowlist.checkRevocation is a choice made once, so --doctor reports it (ConfigCheck), not every start (U14).
        var verifier = new AuthenticodeVerifier(cfg.Allowlist);
        log.Info(cfg.Response.IsEnforcing
            ? "response mode: ENFORCE (playbook actions run automatically)"
            : "response mode: monitor (detections are logged; nothing is suspended, blocked, quarantined or killed automatically)");
        var scanner = BuildScanner(cfg.Detection, log);

        // --- optional analytics -------------------------------------------------
        var ruleHolder = new RuleEngineHolder();
        var patience = new HeldFiles.Patience(HeldAtStart);
        var heldRules = new HeldFiles(patience);
        var ruleSet = LoadRules(cfg.Detection, log, out var packs, packWriteRisk: packWriteRisk, held: heldRules);
        ruleHolder.BudgetExhaustedAlert = msg => log.Info("WARNING: " + msg);
        ruleHolder.Set(ruleSet);

        var intelHolder = new IocFeedHolder();
        var heldIntel = new HeldFiles(patience);
        var feed = LoadIntel(cfg.Intel, log, packWriteRisk, heldIntel);
        intelHolder.Set(feed);

        var watchHolder = new WatchlistHolder();
        var watchlist = LoadWatchlist(cfg.Watchlist, log);
        watchHolder.Set(watchlist);
        var exceptionsHolder = new ExceptionsHolder();
        exceptionsHolder.Set(LoadExceptions(cfg.Detection, log));
        var profileHolder = new ProfileHolder { OwnStores = MonitoringProfiles.ExemptsOwnStores(cfg.Detection.Profile) };

        var tree = new ProcessTree(clock);
        var beacons = cfg.Detection.EnableBeaconDetection
            ? new BeaconAnalyzer(clock, cfg.Detection.BeaconMinConnections)
            : null;
        var surface = new ApiSurfaceInventory(clock);
        var hashes = new ImageHashCache
        {
            LargeWanted = () => watchHolder.List.NeedsHash || exceptionsHolder.List.NamesHash || intelHolder.Feed is { HasHashes: true }
        };
        var images = new ImageAnalysisCache();

        var options = BuildEngineOptions(cfg, cfg.Detection.AutoKill);

        var deps = new EngineDependencies
        {
            Clock = clock,
            Tree = tree,
            Beacons = beacons,
            // Providers, NOT direct references: a reload builds a NEW RuleEngine / IocFeed /
            // Watchlist, so an engine that captured the object at startup would keep using
            // the one it was born with and the reload would be a silent no-op.
            RulesProvider = () => ruleHolder.Engine,
            // LoadIntel already returns an empty feed when intel.enabled is false, so the
            // holder alone carries the on/off state across a reload.
            IntelProvider = () => intelHolder.Feed,
            WatchlistProvider = () => watchHolder.List,
            ExceptionsProvider = () => exceptionsHolder.List,
            OwnStoreExemption = () => profileHolder.OwnStores,
            Surface = cfg.Api.EnableSurfaceInventory ? surface : null,
            // Wired unconditionally. This hasher serves BOTH indicator feeds and watchlist
            // hash entries; gating it on intel.enabled made every watchlist SHA-256 entry
            // silently inert while the log still reported it as armed. It is lazy and cached,
            // and MatchIndicators returns early on an empty feed, so an always-on hasher costs
            // nothing when intel is off.
            ImageHash = hashes.Sha256,
            FreshImageHash = hashes.Sha256Now,
            ImageMd5 = hashes.Md5,
            AnalyzeImage = cfg.Detection.EnablePeAnalysis ? images.Analyze : null,
            IdentifyPlatform = PlatformImages.Identify,
            IdentifyPlatformImage = PlatformImages.IdentifyUserSessionImage,
            IdentifyInstallerService = PlatformImages.IsInstallerService,
            IsInstalledScanner = path => IsInstalledBridge(path, AppContext.BaseDirectory),
            Standing = ImageStanding.Of,
            ProcessCreated = ContainmentGuard.CreatedUtc,
            RunningImage = ContainmentGuard.RunningImage,
            // The verifier's list is the one a config reload replaces, so the engine reads it live.
            TrustedPublisher = verifier.IsAllowlistedPublisher,
            // Says when a process cannot be read (exited, access denied), so its file is judged by path instead.
            ProcessTrust = verifier.TrustOfProcess,
            // An allow entry that names a signer reads the file's signature itself, never from the standing cache.
            FileSignature = path =>
            {
                if (!BoundedRead.IsLocal(path)) return (false, "");
                var image = RunningImageFile.Of(BoundedRead.SubjectPid);
                if (!BoundedRead.Try($"signer|{path}|{BoundedRead.Subject}", () => AuthenticodeVerifier.Inspect(path, image), out var answer))
                    throw new TimeoutException($"{path} could not be read in time");
                var (state, publisher) = answer;
                return (state == SignatureState.Signed, publisher ?? "");
            },
            // A reload that changes who is trusted is applied to the processes already scored.
            TrustVersion = () => verifier.AllowlistVersion,
            SelfPid = Environment.ProcessId
        };

        // --- response ------------------------------------------------------------
        QuarantineVault? vault = null;
        if (cfg.Response.UseEncryptedVault)
        {
            try { vault = new QuarantineVault(ResolvePath(cfg.Response.QuarantineVaultPath), clock); }
            catch (Exception ex) { log.Error("quarantine vault unavailable; falling back to plain moves", ex); }
            // A torn or hand-edited manifest row hides a vaulted item (or brings back a purged
            // one); the count used to be kept and never shown.
            if (vault is { MalformedManifestLines: > 0 } v)
                log.Warn($"quarantine vault: {v.MalformedManifestLines} manifest line(s) could not be read and were " +
                         "skipped, so the vault list may be missing an item or show one that was purged");
        }

        var isolation = new NetworkIsolation(log, clock);
        var response = new ResponseManager(log, verifier, vault);
        var engine = new DetectionEngine(options, response.IsTrusted, deps);
        HeldFiles heldPlaybook = new(patience), heldSafe = new(patience), heldVendors = new(patience);
        var playbook = LoadPlaybook(cfg.Response, log, packWriteRisk, heldPlaybook).At(cfg.Detection.QuarantineThreshold);
        // Replaced once, when a list that was held at the start can be read (NoteHeld below).
        var safeProcesses = LoadSafeProcesses(cfg.Response, log, heldSafe);
        var securityVendors = LoadSecurityVendors(cfg.Integrations.SecurityProducts, cfg.Response, log, heldVendors);

        var activity = new ActivityModel(new ActivityModelOptions
        {
            NormalizePath = new DevicePaths().ToDos,
            ResolveName = EngineDependencies.DefaultResolveProcessName,
            ProcessCreated = ContainmentGuard.CreatedUtc
        });

        // Scout's engine is the Scout companion (docs/COMPANIONS.md). What stays here are the steps it asks the hub for that must
        // keep the engine's own records: the memory dump, the firewall block and the vault.
        Composition? compRef = null;
        var scoutPaths = ScoutPaths.Machine;
        var scoutActions = new ScoutProcessActions(new ScoutHostBridge
        {
            RefuseContainment = pid => ContainmentGuard.Refusal(pid, safeProcesses, securityVendors),
            Vault = vault, Verifier = verifier, Paths = scoutPaths
        });
        var scoutService = ScoutService.Offline(configPath, "the core engine");

        var hostOptions = new BruceHostOptions
        {
            AutoKill = cfg.Detection.AutoKill,
            MonitorOnly = !cfg.Response.IsEnforcing,
            EnableExtendedMonitors = cfg.Detection.EnableExtendedMonitors,
            Tree = tree,
            Surface = cfg.Api.EnableSurfaceInventory ? surface : null,
            Playbook = playbook,
            Metrics = new BruceMetrics(clock),
            RefuseContainment = pid => ContainmentGuard.Refusal(pid, safeProcesses, securityVendors),
            SignalObserver = ObserverChain(log, activity.Observe),
            // Read through the composition so a config reload changes the score; whether the log is read at all is
            // decided at start, like every other monitor.
            DefenderEventsText = () => AvBridgeNotice.DefenderEvents((compRef?.Config ?? cfg).Integrations.DefenderEvents.Enabled)
        };
        var host = new BruceHost(engine, response, scanner, log, hostOptions);
        hashes.Large.Arrived = host.LookAtLateHashes;
        host.ScoutStatus = CachedScoutStatus(scoutService.Status, TimeSpan.FromSeconds(5));
        // The look at the installed antivirus runs with the monitors, in the background: a composition built for a
        // test or a replay never asks Windows anything.
        var securityProducts = cfg.Integrations.SecurityProducts.Detect
            ? new SecurityProductWatch(SecurityProductProbe.ForMachine(), log.Info, log.Warn)
            : null;
        if (securityProducts is not null) host.SecurityProducts = () => securityProducts.Latest;
        host.MonitorsStarted = () => securityProducts?.Start();

        var apiPolicy = BuildApiPolicy(cfg.Api.Studio);

        var comp = new Composition(configPath, cfg, log, verifier, sink, scanner, host,
            surface, vault, events, isolation, ruleHolder, intelHolder, watchHolder, apiPolicy, activity, profileHolder)
        {
            Rules = ruleSet,
            Intel = feed,
            Watchlist = watchlist
        };

        compRef = comp;
        comp.LogForwarderNotice();
        comp._exceptionsHolder = exceptionsHolder;
        comp.CompanionHub = companionHub;
        comp.HostActuators = scoutActions;
        comp.SecurityProducts = securityProducts;
        comp.Scout = scoutService;
        host.ExtendedAction = comp.RunExtendedAction;
        host.ImageAnalyzer = deps.AnalyzeImage;
        host.SinkProblems = comp.SinkProblems;
        host.MissingContent = comp.MissingContent;
        comp.PackWriteRisk = packWriteRisk;
        comp.NoteHeldRules(heldRules, atStart: true);
        comp.NoteHeldIntel(heldIntel);
        comp.NoteHeld("the playbook", "until it can be read, a verdict is only logged", heldPlaybook,
            f => { var read = LoadPlaybook(comp.Config.Response, log, packWriteRisk, f); host.UsePlaybook(read.At(comp.Config.Detection.QuarantineThreshold)); });
        comp.NoteHeld("a safe-process list", "until it can be read, enforce mode can suspend a Windows helper that is on it", heldSafe,
            f => { var read = LoadSafeProcesses(comp.Config.Response, log, f); if (f.Held.Count == 0) safeProcesses = read; });
        comp.NoteHeld("the security vendor list", "until it can be read, enforce mode can suspend a part of another security product that does not run protected", heldVendors,
            f => { var read = LoadSecurityVendors(comp.Config.Integrations.SecurityProducts, comp.Config.Response, log, f); if (f.Held.Count == 0) securityVendors = read; });
        comp._configWatcher = ConfigLoader.Watch(configPath, comp.ApplyIfTrusted, m => log.Warn("config: " + m));
        comp.ConnectMinifilter(cfg);
        comp.StartControlServer(cfg);

        string ruleLine = $"detection rules: {DescribeRules(packs)}";
        if (cfg.Detection.EnableRuleEngine && (packs.Rules.Count == 0 || packs.Errors.Any(e => e.IsBlocking)))
            log.Warn(ruleLine);
        else
            log.Info(ruleLine);
        if (feed.Count > 0) log.Info($"indicator feeds: {feed.Count} indicator(s) loaded");
        return comp;
    }

    // ------------------------------------------------------------------- Scout

    /// <summary>
    /// The per-signal observers, each behind its own try/catch: the host logs only the first failure of its whole
    /// observer, so one failing consumer would otherwise silence the next one for good.
    /// </summary>
    internal static Action<Signal> ObserverChain(Logger log, params Action<Signal>[] observers)
    {
        var failed = new bool[observers.Length];
        return s =>
        {
            for (int i = 0; i < observers.Length; i++)
            {
                try { observers[i](s); }
                catch (Exception ex)
                {
                    if (failed[i]) continue;
                    failed[i] = true;
                    log.Error($"signal observer {i + 1} failed; it keeps being called, and further failures are not logged", ex);
                }
            }
        };
    }

    /// <summary>
    /// The host's stats are read on a timer and must answer quickly, and Scout's state now comes from files (its status file, the run
    /// history, the lockdown record and the config) instead of from an engine in this process. So the answer is kept for
    /// <paramref name="ttl"/>; a failure is not kept.
    /// </summary>
    internal static Func<ScoutStatus> CachedScoutStatus(Func<ScoutStatus> read, TimeSpan ttl, Func<long>? millis = null)
    {
        millis ??= () => Environment.TickCount64;
        var gate = new object();
        ScoutStatus? last = null;
        long at = 0;
        return () =>
        {
            lock (gate)
            {
                if (last is not null && millis() - at < ttl.TotalMilliseconds) return last;
                last = read();
                at = millis();
                return last;
            }
        };
    }

    /// <summary>Scout's CollectTriage step: the forensic package of the matched process, exactly as the playbook action writes it.</summary>
    internal ActionResult ScoutTriage(ScoutMatch m)
    {
        var dir = ResolvePath(Config.Response.TriageOutputPath);
        var snapshot = Host.ListProfiles(onlyContained: false).FirstOrDefault(p => p.Pid == m.Pid && p.StartSeen && m.ProcessStartUtc is { } s &&
                                                                               (p.StartedUtc - s).Duration() <= TimeSpan.FromSeconds(2));
        var result = new TriageCollector().Collect(m.Pid, dir, snapshot);
        return result.Ok
            ? ActionResult.Success($"triage package written: {result.ZipPath} ({result.Bytes} bytes, {result.Skipped.Count} item(s) skipped)")
            : ActionResult.Fail("triage collection failed: " + result.Error);
    }

    // ------------------------------------------------------------------- loading

    /// <summary>
    /// Tells the operator everything the loader changed or ignored in their config: one WARN line per
    /// finding, or an ERROR line when a value was unusable and something else is running in its place.
    /// </summary>
    internal static void LogConfigIssues(Logger log, BruceConfig cfg)
    {
        foreach (var issue in cfg.Issues)
        {
            // A missing config is the one finding that changes everything at once: say what then runs.
            string tail = issue.Message.Contains("not found", StringComparison.OrdinalIgnoreCase)
                ? ". The watchlist, playbook, response mode and kernel settings are the built-in defaults (monitor mode)"
                : "";
            if (issue.IsError) log.Error("config: " + issue.Message + tail);
            else log.Warn("config: " + issue.Message + tail);
        }
    }

    internal static EngineOptions BuildEngineOptions(BruceConfig cfg, bool autoKill) => new()
    {
        WarnThreshold = cfg.Detection.WarnThreshold,
        QuarantineThreshold = cfg.Detection.QuarantineThreshold,
        CorrelationWindow = TimeSpan.FromSeconds(cfg.Detection.CorrelationWindowSeconds),
        AutoKillOnQuarantine = autoKill,
        TrustDiscount = cfg.Detection.TrustDiscount,
        EnableScoreDecay = cfg.Detection.EnableScoreDecay,
        ScoreDecayPoints = cfg.Detection.ScoreDecayPoints,
        ScoreDecayInterval = TimeSpan.FromSeconds(cfg.Detection.ScoreDecayIntervalSeconds),
        BeaconScore = cfg.Detection.BeaconScore,
        DgaScore = cfg.Detection.DgaScore,
        EnableDomainAnalysis = cfg.Detection.EnableDomainAnalysis,
        IntelHitScore = cfg.Intel.HitScore,
        MaxTrackedProcesses = cfg.Detection.MaxTrackedProcesses,
        OwnFolders = OwnFolders(cfg),
        MassRenameMinFiles = cfg.Detection.MassRenameMinFiles,
        MassRenameWindow = TimeSpan.FromSeconds(cfg.Detection.MassRenameWindowSeconds),
        RansomNoteMinFolders = cfg.Detection.RansomNoteMinFolders,
        RecoveryInhibitedWindow = TimeSpan.FromSeconds(cfg.Detection.RecoveryInhibitedWindowSeconds)
    };

    /// <summary>
    /// True for the antivirus bridge installed with this core: exactly <c>companions\BruceEDR.AvBridge.exe</c> under its folder, in a
    /// place where only administrators can write (what a SYSTEM service has to meet too). A copy anywhere else, or an install in a
    /// folder a standard user can change, is not it. Read each time it is asked, so permissions loosened later count at once.
    /// </summary>
    internal static bool IsInstalledBridge(string path, string baseDirectory, Func<string, string?>? writeRisk = null)
        => string.Equals(path, Path.Combine(baseDirectory, "companions", "BruceEDR.AvBridge.exe"), StringComparison.OrdinalIgnoreCase) &&
           ServiceControl.IsProtectedInstallLocation(path, out _, writeRisk);

    /// <summary>Where BruceEDR writes its own files: archives there are never scored as staging (see EngineOptions.OwnFolders).</summary>
    internal static IReadOnlyList<string> OwnFolders(BruceConfig cfg)
    {
        var list = new List<string>
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BruceEDR")
        };
        void Add(string configured)
        {
            if (string.IsNullOrWhiteSpace(configured)) return;
            try { list.Add(Path.GetFullPath(ResolvePath(configured))); } catch { }
        }
        Add(cfg.Response.QuarantineVaultPath);
        Add(cfg.Response.TriageOutputPath);
        Add(cfg.Telemetry.SessionsPath);
        return list;
    }

    /// <summary>The JSON packs and the Sigma rules (see <see cref="LoadSigma"/>), as the one set the engine runs.</summary>
    internal static RuleSet LoadRules(DetectionConfig d, Logger log) => LoadRules(d, log, out _);

    /// <param name="packs">The JSON packs alone: the "detection rules:" line describes them, the Sigma line the rest.</param>
    /// <param name="writeRisk">The Sigma folder trust check; null is the real one (tests pass their own).</param>
    /// <param name="packWriteRisk">
    /// The check for the JSON packs, passed only by an engine that will monitor (see <see cref="Build(string, IEventSink?, Func{string, string?})"/>):
    /// a pack file a standard user can change is not loaded when it is outside the install folder. Null asks nothing.
    /// </param>
    internal static RuleSet LoadRules(DetectionConfig d, Logger log, out RuleSet packs, Func<string, string?>? writeRisk = null,
                                      Func<string, string?>? packWriteRisk = null, HeldFiles? held = null)
    {
        packs = LoadPacks(d, log, packWriteRisk, held);
        if (!d.EnableRuleEngine) return packs;
        return BruceEDR.Detection.Sigma.SigmaLoader.Merge(packs, LoadSigma(d, log, writeRisk, held));
    }

    /// <summary>
    /// The Sigma rules in detection.sigmaRulesPath (rules/sigma beside the agent by default), found the way the JSON
    /// packs are (a relative path that leaves the agent folder is refused). A file a standard user can change is not
    /// loaded. One line says how many loaded and how many were left out; --sigma-report says why for each.
    /// </summary>
    internal static BruceEDR.Detection.Sigma.SigmaLoadResult LoadSigma(DetectionConfig d, Logger log, Func<string, string?>? writeRisk = null, HeldFiles? held = null)
    {
        var none = BruceEDR.Detection.Sigma.SigmaLoadResult.Empty;
        if (!d.EnableRuleEngine || string.IsNullOrWhiteSpace(d.SigmaRulesPath)) return none;
        var dir = ResolveContentDir(d.SigmaRulesPath, "sigma rules", log, problemsAreWarnings: true);
        if (dir is null) return none;

        var sigma = BruceEDR.Detection.Sigma.SigmaLoader.LoadDirectory(dir, writeRisk ?? KernelPolicy.WriteRisk, held);
        // A file that was refused or could not be read is a rule the operator thinks is running: a warning. A rule left
        // out because it does not translate exactly is expected of a community set, so it is an Info line.
        foreach (var p in sigma.Untrusted.Take(20))
            log.Warn($"sigma rules: {p.File} not loaded: a standard user can change it ({p.Reason}); only files administrators alone can change are loaded");
        foreach (var p in sigma.Unreadable.Take(20))
            log.Warn($"sigma rules: {p.File} not loaded: {p.Reason}");
        foreach (var o in sigma.Outcomes.Where(o => !o.Loaded).Take(20))
            log.Info($"sigma rules: left out {o.File} '{o.Title}': {o.Reason}");
        string line = $"sigma rules: {sigma.Describe()}" +
                      (sigma.LeftOutCount > 0 ? $". BruceEDR.exe --sigma-report \"{dir}\" lists every rule and why" : "");
        if (sigma.Untrusted.Count > 0 || sigma.Unreadable.Count > 0) log.Warn(line);
        else log.Info(line);
        return sigma;
    }

    private static RuleSet LoadPacks(DetectionConfig d, Logger log, Func<string, string?>? packWriteRisk = null, HeldFiles? held = null)
    {
        if (!d.EnableRuleEngine) return new RuleSet(Array.Empty<DetectionRule>(), Array.Empty<RuleValidationError>());
        var dir = ResolveContentDir(d.RulesPath, "rules", log, problemsAreWarnings: true);
        if (dir is null)
        {
            log.Warn("rules: running with builtin detections only; none of the JSON rule packs are loaded");
            return new RuleSet(Array.Empty<DetectionRule>(), Array.Empty<RuleValidationError>());
        }
        // A rule that was rejected is a detection the operator thinks they have, so it is a warning (it
        // reaches the event feed and the GUI), with the file, the rule id and the reason. Notes are advice.
        // A pack is policy: it can add detections and, with a negative score, switch them off for a program. The install folder is
        // refused for monitoring unless only administrators can write it, so a pack under it is as trustworthy as the program; a
        // folder anywhere else that detection.rulesPath names is asked, file by file, as the Sigma rules are (#116).
        var askWhoCanChange = packWriteRisk is not null && !IsUnder(Path.GetFullPath(AppContext.BaseDirectory), dir) ? packWriteRisk : null;
        var set = RuleEngine.LoadDirectory(dir, null, askWhoCanChange, held);
        foreach (var note in set.Errors.Where(e => !e.IsBlocking).Take(20))
            log.Info("rules: " + note);
        var blocking = set.BlockingErrors.ToList();
        foreach (var e in blocking.Take(20))
            log.Warn("rules: rejected " + e);
        if (blocking.Count > 20)
            log.Warn($"rules: {blocking.Count - 20} more problem(s) are not listed here; BruceEDR.exe --selftest lists them all");
        return set;
    }

    /// <summary>The rules in force whose pattern ran out of time, with how often (<see cref="RuleEngine.SlowRules"/>).</summary>
    internal IReadOnlyList<(string RuleId, long Times)> SlowRules() => _ruleHolder.Engine.SlowRules();

    /// <summary>The line that says how many rules are running, and how many were refused.</summary>
    internal static string DescribeRules(RuleSet rules)
        => $"{rules.Rules.Count} loaded" + (rules.RejectedRules > 0 ? $", {rules.RejectedRules} rejected and not running" : "");

    /// <summary>
    /// Compiles the operator watchlist. Rejected entries are logged individually -- an
    /// operator who mistypes one rule must be told which one, not silently given a shorter
    /// list than they wrote.
    /// </summary>
    internal static Watchlist LoadWatchlist(WatchlistConfig w, Logger log)
    {
        if (!w.Enabled) return Watchlist.Empty;
        // A WARN, not an Info line: an entry that was not armed is a protection the operator thinks they have.
        var list = Watchlist.Compile(w.Entries, m => log.Warn("watchlist: " + m), w.AlertOnEveryHit);
        if (list.Count > 0)
        {
            int contain = list.Entries.Count(e => e.Action == WatchAction.Quarantine);
            log.Info($"watchlist: {list.Count} entr{(list.Count == 1 ? "y" : "ies")} armed" +
                     (contain > 0 ? $", {contain} set to contain on sight" : ""));
        }
        return list;
    }

    /// <summary>
    /// Compiles detection.exceptions. Each entry that names too little is skipped and named in a warning, as a refused
    /// watchlist entry is: an exception that did not load is a false positive the operator believes is gone.
    /// </summary>
    internal static DetectionExceptionList LoadExceptions(DetectionConfig d, Logger log)
    {
        var list = DetectionExceptionList.Compile(d.Exceptions, DetectionExceptionList.AdminOnly, m => log.Warn("exceptions: " + m));
        if (list.Count > 0)
            log.Info($"exceptions: {list.Count} in force, each stopping one rule for one program, or the credential rules for one program below one folder");
        return list;
    }

    /// <summary>
    /// The programs containment never touches (safe-processes\*.json). A list file a standard user
    /// could edit is skipped: an entry there would put a program beyond containment.
    /// </summary>
    internal static SafeProcesses LoadSafeProcesses(ResponseConfig r, Logger log, HeldFiles? held = null)
    {
        // Containment spares exactly the programs on these lists, so a list that did not load, or that loaded
        // in part, is said at the same level as any other protection that is not what the operator expects.
        // The documented way to turn the lists off is a blank path, which says nothing.
        string consequence = r.IsEnforcing
            ? "; enforce mode is on, so a Windows helper missing from the lists (WMI, Search, VMware Tools) can be suspended or firewalled"
            : "; if enforce mode is turned on, a Windows helper missing from the lists can be suspended or firewalled";
        var dir = ResolveContentDir(r.SafeProcessesPath, "safe processes", log, problemsAreWarnings: true);
        if (dir is null)
        {
            if (!string.IsNullOrWhiteSpace(r.SafeProcessesPath))
                log.Warn("safe processes: no list was loaded, so no program is exempt from containment" + consequence);
            return SafeProcesses.Empty;
        }
        int problems = 0;
        var safe = SafeProcesses.Load(dir, KernelPolicy.WriteRisk, m => { problems++; log.Warn("safe processes: " + m); }, held);
        log.Info($"safe processes: {safe.Count} program(s) that containment leaves alone when Windows started them");
        if (problems > 0 || safe.Count == 0)
            log.Warn($"safe processes: {(problems > 0 ? problems + " problem(s) above, and " : "")}only {safe.Count} program(s) are exempt from containment" +
                     consequence + ". The lists are read at start-up, so restart the agent after fixing them");
        return safe;
    }

    /// <summary>
    /// The publishers of other security products, whose programs containment never touches
    /// (integrations/security-vendors.json). A list file a standard user could edit is skipped, as for the
    /// safe-process lists: an entry there would put a program beyond containment.
    /// </summary>
    internal static SecurityVendors LoadSecurityVendors(SecurityProductsConfig s, ResponseConfig r, Logger log, HeldFiles? held = null)
    {
        if (!s.ProtectFromContainment)
        {
            log.Info("security vendors: integrations.securityProducts.protectFromContainment is false, so the vendor list is not " +
                     "used; protected processes (most antivirus engines) and the safe-process lists are still left alone");
            return SecurityVendors.Empty;
        }
        if (string.IsNullOrWhiteSpace(s.VendorsPath)) return SecurityVendors.Empty;   // said by the config check

        string consequence = r.IsEnforcing
            ? "; enforce mode is on, so a part of another security product that does not run protected can be suspended or firewalled"
            : "; if enforce mode is turned on, a part of another security product that does not run protected can be suspended or firewalled";
        int problems = 0;
        SecurityVendors vendors;
        try
        {
            vendors = SecurityVendors.Load(ResolvePath(s.VendorsPath), KernelPolicy.WriteRisk,
                m => { problems++; log.Warn("security vendors: " + m); }, held);
        }
        catch (Exception ex)
        {
            log.Warn($"security vendors: the list could not be read ({ex.GetType().Name}: {ex.Message})" + consequence);
            return SecurityVendors.Empty;
        }
        log.Info($"security vendors: {vendors.Count} publisher(s) whose signed, installed programs containment leaves alone");
        if (problems > 0 || vendors.Count == 0)
            log.Warn($"security vendors: {(problems > 0 ? problems + " problem(s) above, and " : "")}only {vendors.Count} publisher(s) are on the list" +
                     consequence + ". The list is read at start-up, so restart the agent after fixing it");
        return vendors;
    }

    internal static IocFeed LoadIntel(IntelConfig i, Logger log, Func<string, string?>? writeRisk = null, HeldFiles? held = null)
    {
        if (!i.Enabled) return new IocFeed();
        var dir = ResolveContentDir(i.FeedPath, "intel", log);
        if (dir is null) return new IocFeed();
        // The feed is policy, so it is trusted as the rule packs are: the install folder is as trustworthy as the program, and a
        // folder anywhere else that intel.feedPath names must not be a link nor be changeable by a standard user, nor any file in
        // it that IocFeed.LoadDirectory will read (#116).
        Func<string, string?>? askWhoCanChange = null;
        if (writeRisk is not null && !IsUnder(Path.GetFullPath(AppContext.BaseDirectory), dir))
        {
            if (Security.SafePaths.FindLink(dir) is { } link)
            {
                log.Warn($"intel: '{dir}' refused because '{link}' is a link");
                return new IocFeed();
            }
            string? dirRisk;
            try { dirRisk = writeRisk(dir); }
            catch (Exception ex) { dirRisk = $"its permissions could not be read ({ex.GetType().Name})"; }
            if (dirRisk is not null)
            {
                log.Warn($"intel: '{dir}' refused because a standard user can change it ({dirRisk})");
                return new IocFeed();
            }
            askWhoCanChange = file => Security.SafePaths.FindLink(file) is { } fileLink ? $"{fileLink} is a link" : writeRisk(file);
        }
        // Each file lists its first few bad lines and counts the rest (IocFeed.WarningsPerFile). Many files each
        // in the wrong format are held to a total as well, since every line reaches every sink.
        const int Shown = 100;
        int problems = 0;
        var feed = IocFeed.LoadDirectory(dir, m =>
        {
            if (m.StartsWith(IocFeed.RefusedPrefix, StringComparison.Ordinal)) { log.Warn($"intel: '{dir}' " + m.Replace("ioc feed ", "")); return; }
            if (++problems <= Shown) log.Info("intel: " + m);
        }, askWhoCanChange, held);
        if (problems > Shown)
            log.Warn($"intel: {problems - Shown} more problem(s) in the indicator feeds were not shown");
        return feed;
    }

    /// <summary>
    /// Resolves a content directory (rule packs, indicator feeds) for the RUNNING agent, and
    /// logs which directory was chosen so an operator can see what is actually armed.
    ///
    /// Unlike <see cref="SelfTest.Resolve"/> this never ascends to parent directories. From
    /// an installed location such as C:\Program Files\BruceEDR\ an upward walk reaches
    /// the drive root and other user-writable places, so a standard user could plant a
    /// rules\detection folder that the SYSTEM-level agent would then load and enforce as
    /// detection policy. SelfTest keeps the walk deliberately: it is an explicit, offline,
    /// unprivileged developer tool, not the agent. Dropping it here costs little, because the
    /// project file copies rules/, Replay/scenarios/ and intel/feeds/ into the output
    /// directory; a layout that genuinely lives elsewhere needs an absolute path in the
    /// config, which is the honest way to say so.
    ///
    /// An absolute configured path is honoured as written: the config file is trusted input
    /// that only an administrator can edit. A relative path that escapes the agent directory
    /// via ".." is refused, because that is the same privilege boundary in disguise.
    /// </summary>
    private static string? ResolveContentDir(string configured, string what, Logger log, bool problemsAreWarnings = false)
    {
        if (string.IsNullOrWhiteSpace(configured)) return null;

        // A folder that is missing or refused is a warning when what it holds is protection the operator expects.
        void Problem(string message) { if (problemsAreWarnings) log.Warn(message); else log.Info(message); }

        string dir;
        if (Path.IsPathRooted(configured))
        {
            dir = Path.GetFullPath(configured);
        }
        else
        {
            var baseDir = Path.GetFullPath(AppContext.BaseDirectory);
            dir = Path.GetFullPath(Path.Combine(baseDir, configured));
            if (!IsUnder(baseDir, dir))
            {
                Problem($"{what}: '{configured}' resolves outside the agent directory; refused");
                return null;
            }
        }

        if (!Directory.Exists(dir))
        {
            Problem($"{what}: '{dir}' not found");
            return null;
        }
        log.Info($"{what}: loading from '{dir}'");
        return dir;
    }

    /// <summary>True when <paramref name="candidate"/> is the base directory or sits below it.</summary>
    private static bool IsUnder(string baseDir, string candidate)
    {
        var b = baseDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var c = candidate.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.Equals(b, c, StringComparison.OrdinalIgnoreCase)) return true;
        return c.StartsWith(b + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    internal static Playbook LoadPlaybook(ResponseConfig r, Logger log, Func<string, string?>? writeRisk = null, HeldFiles? held = null)
    {
        if (string.IsNullOrWhiteSpace(r.PlaybookPath)) return Playbook.Default();
        try
        {
            var path = ResolvePath(r.PlaybookPath);
            // The default playbook is the most aggressive one (suspend, firewall block, vault, kill for credential theft),
            // so falling back to it from a playbook the operator wrote is said as a warning, not an Info line.
            if (!File.Exists(path))
            {
                log.Warn($"playbook '{path}' not found; using the default playbook");
                return Playbook.Default();
            }
            if (writeRisk is not null)
            {
                if (Security.SafePaths.FindLink(path) is { } link)
                {
                    log.Warn($"playbook '{path}' refused because '{link}' is a link; using the default playbook");
                    return Playbook.Default();
                }
                string? risk;
                try { risk = writeRisk(path); }
                catch (Exception ex) { risk = $"its permissions could not be read ({ex.GetType().Name})"; }
                if (risk is not null)
                {
                    log.Warn($"playbook '{path}' refused because a standard user can change it ({risk}); using the default playbook");
                    return Playbook.Default();
                }
            }
            string json;
            try { json = (held ??= new HeldFiles(TimeSpan.Zero)).ReadAllText(path); }
            // The operator's own playbook may well be milder than the built-in one, so nothing is done until it can be read.
            catch (IOException) when (held is { Held.Count: > 0 })
            {
                log.Warn($"playbook '{path}' is held open by another program; until it can be read, verdicts are only logged");
                return new Playbook(new[] { new PlaybookRule { Name = "playbook-not-read-yet", Actions = new[] { PlaybookAction.Log } } });
            }
            var pb = Playbook.FromJson(json, out var errors);
            foreach (var e in errors) log.Warn("playbook: " + e);
            return pb;
        }
        catch (Exception ex)
        {
            log.Error("playbook load failed; using the default playbook", ex);
            return Playbook.Default();
        }
    }

    private static ApiSafetyPolicy BuildApiPolicy(ApiStudioConfig s) => new()
    {
        AllowedHosts = s.AllowedHosts ?? Array.Empty<string>(),
        AllowMutatingMethods = s.AllowMutatingMethods,
        AllowInsecureHttp = s.AllowInsecureHttp,
        MaxRequestsPerSecond = s.MaxRequestsPerSecond,
        MaxResponseBytes = s.MaxResponseBytes,
        FileBodyRoot = string.IsNullOrWhiteSpace(s.FileBodyRoot)
            ? ""
            : (Path.IsPathRooted(s.FileBodyRoot) ? s.FileBodyRoot : Path.Combine(AppContext.BaseDirectory, s.FileBodyRoot))
    };

    /// <summary>Resolves a config-relative path against the executable directory.</summary>
    internal static string ResolvePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return AppContext.BaseDirectory;
        return Path.IsPathRooted(path) ? path : Path.Combine(AppContext.BaseDirectory, path);
    }

    private static string BracketIfIpv6(string address)
    {
        string a = (address ?? "").Trim();
        return a.Contains(':') && !a.StartsWith('[') ? "[" + a + "]" : a;
    }

    /// <summary>
    /// The control plane reloads live: enabled/token/allowActions/address/port. An
    /// incident responder turning off "kill a process over HTTP" must not have to wait
    /// for a service restart for it to take effect.
    /// </summary>
    private void RestartControlServer(BruceConfig next)
    {
        try { _control?.Dispose(); } catch { }
        _control = null;
        StartControlServer(next);
        if (!next.Api.Control.Enabled) Log.Info("control server stopped (api.control.enabled is off)");
    }

    private static bool ControlChanged(ControlApiConfig a, ControlApiConfig b)
        => a.Enabled != b.Enabled || a.AllowActions != b.AllowActions || a.Port != b.Port ||
           !string.Equals(a.Address, b.Address, StringComparison.OrdinalIgnoreCase) ||
           !string.Equals(a.Token, b.Token, StringComparison.Ordinal);

    private void StartControlServer(BruceConfig cfg)
    {
        var c = cfg.Api.Control;
        if (!c.Enabled) return;
        if (ControlServer.InlineTokenProblem(c.Token) is { } inline)
        {
            Log.Error("control server not started: " + inline);
            return;
        }
        try
        {
            var backend = new ControlBackend(this);
            var server = new ControlServer(
                new ControlServerOptions
                {
                    // An IPv6 literal must be bracketed in a listener prefix; "::1" written
                    // bare produced a prefix the parser rightly refused, and the operator got
                    // "enabled but not listening".
                    Prefix = $"http://{BracketIfIpv6(c.Address)}:{c.Port}/",
                    Token = c.Token,
                    Enabled = true,
                    AllowActions = c.AllowActions
                },
                backend, Log);
            if (server.Start()) _control = server;
            else server.Dispose();
        }
        catch (Exception ex) { Log.Error("control server", ex); }
    }

    // Best-effort kernel enforcement. If the BruceFilter driver isn't installed, is too old, or
    // refuses this process (its port admits the LocalSystem service only), the connect fails
    // with the reason logged and user-mode detection continues on its own. Once connected, the
    // supervisor holds the link for the process lifetime: a reload re-pushes the policy and the
    // block toggle through it, and if the driver is unloaded or its port closes it warns and
    // reconnects, arming the new connection from the current config. With detection.kernelBlocking
    // on, a driver that is not loaded yet is waited for in the same way.
    private void ConnectMinifilter(BruceConfig cfg)
    {
        try
        {
            _kernelConfig = cfg;
            bool first = true;
            var kernel = new KernelSupervisor<MinifilterClient>(
                () =>
                {
                    var client = new MinifilterClient(Log, quietWhenNotLoaded: !first);
                    first = false;
                    return client;
                },
                ArmMinifilter, Log.Warn, Log.Info);
            _kernel = kernel;
            if (!kernel.Start(keepLooking: cfg.Detection.KernelBlocking)) { _kernel = null; kernel.Dispose(); }
        }
        catch (Exception ex) { Log.Error("minifilter setup", ex); }
    }

    /// <summary>
    /// Brings a freshly connected driver to the config's state: the reader first, so no refusal
    /// goes unreported once blocking can start, then the policy, then blocking. False if any
    /// part was refused, so a reconnect tries again instead of leaving a driver guarding nothing.
    /// </summary>
    private bool ArmMinifilter(MinifilterClient client, Action<string> onStopped)
    {
        lock (_kernelGate)
        {
            var cfg = _kernelConfig ?? Config;
            _dosDevices = DosDeviceMap.Current();
            if (!client.StartNotifications(OnKernelDenial, onStopped)) return false;
            bool pushed = PushKernelPolicy(client, cfg);
            bool blocking = EffectiveKernelBlocking(cfg);
            bool set = client.SetBlocking(blocking);
            if (!pushed || !set)
            {
                Log.Info("kernel enforcement: the driver refused part of its setup (" +
                         (pushed ? "blocking state" : "policy") + ")");
                return false;
            }
            Log.Info(blocking
                ? "kernel enforcement ENABLED: guarded stores are refused to every program not trusted for them, and each refusal is logged"
                : cfg.Detection.KernelBlocking
                    ? "minifilter connected, enforcement OFF: detection.kernelBlocking is on, but response.mode is monitor, which never blocks"
                    : "minifilter connected, enforcement OFF (detection.kernelBlocking is off)");
            return true;
        }
    }

    /// <summary>
    /// Builds the kernel policy from the config and swaps it into the driver in one step. Nothing
    /// is committed unless every store went in, so a refusal leaves the previous policy in force
    /// rather than a partial one whose store numbers no longer line up.
    /// </summary>
    private bool PushKernelPolicy(MinifilterClient client, BruceConfig cfg)
    {
        var plan = KernelPolicy.Build(cfg.Detection, KernelPolicyEnvironment.Machine);
        foreach (var note in plan.Notes) Log.Info("kernel policy: " + note);

        if (!client.ClearPolicy() || !plan.Stores.All(s => client.AddSensitivePath(s.Fragment)))
        {
            Log.Info("kernel policy NOT updated: the driver refused part of it; the previous policy stays in force");
            return false;
        }
        var accepted = new List<string>();
        foreach (var image in plan.Trusted)
        {
            string scope = image.StoreIndex < 0 ? "every store" : plan.Stores[image.StoreIndex].Name;
            if (client.AddTrustedImage(image.NtPath, image.StoreIndex)) accepted.Add($"{image.Path} for {scope}");
            else Log.Info($"kernel policy: the driver refused {image.Path} as trusted; it stays untrusted");
        }
        if (!client.CommitPolicy())
        {
            Log.Info("kernel policy NOT updated: the commit was refused; the previous policy stays in force");
            return false;
        }
        SetKernelStores(plan.Stores);
        Log.Info($"kernel policy: {plan.Stores.Count} store(s) guarded ({string.Join(", ", plan.Stores.Select(s => s.Name))}); " +
                 (accepted.Count == 0 ? "no trusted programs" : $"trusted: {string.Join("; ", accepted)}"));
        return true;
    }

    internal void SetKernelStores(IReadOnlyList<KernelGuard> stores) => _kernelStores = stores;

    /// <summary>True while the BruceFilter driver is connected, so kernel blocking can take effect at all.</summary>
    public bool KernelConnected => _kernel?.Current is { Connected: true };

    /// <summary>
    /// One driver refusal, twice over: a signal for the detection engine (see
    /// <see cref="KernelRefusalFeed"/>), and an ACTION event, once a minute at most per process,
    /// operation and path. The signal comes first so the event throttle cannot hide a refusal
    /// from the engine.
    /// </summary>
    internal void OnKernelDenial(KernelDenial denial)
    {
        string path = _dosDevices.ToDos(denial.Path);
        string image = _dosDevices.ToDos(denial.Image);
        var stores = _kernelStores;
        string? storeName = denial.StoreIndex >= 0 && denial.StoreIndex < stores.Count
            ? stores[denial.StoreIndex].Name
            : null;
        _kernelRefusals.Offer(denial, storeName, path, image, DateTime.UtcNow);
        if (!_kernelDenials.Admit($"{denial.ProcessId}|{image}|{(int)denial.Operation}|{path}", DateTime.UtcNow, out int held)) return;

        string store = storeName ?? "a name it could not resolve";
        string operation = denial.Operation switch
        {
            KernelOperation.Rename => "rename",
            KernelOperation.Link => "hard link",
            KernelOperation.ProcessHandle => "process handle",
            KernelOperation.ThreadHandle => "thread handle",
            _ => "open"
        };
        bool handle = denial.Operation is KernelOperation.ProcessHandle or KernelOperation.ThreadHandle;
        string process = image.Length > 0 ? Path.GetFileName(image) : "";
        string who = $"pid {denial.ProcessId} " + (process.Length > 0 ? process : "(image unknown)");
        string more = held > 0 ? $"; {held} other refusal(s) in the last minute were not logged one by one" : "";
        Log.Action(new BruceEvent
        {
            Pid = denial.ProcessId,
            Process = process,
            Image = image,
            Trigger = handle ? "Kernel restricted a " + operation : "Kernel refused " + operation,
            Reasons = handle
                ? new[] { "trusted for store: " + store, "target: " + path }
                : new[] { "guarded store: " + store, "path: " + path },
            Message = handle
                ? $"kernel removed memory-write, thread, handle-duplication and suspend access from a {operation} to {path} " +
                  $"({store}) requested by {who}{more}"
                : $"kernel refused {operation} of {path} ({store}) to {who}" +
                  (denial.Operation == KernelOperation.Reopen ? ", after the file system had opened it" : "") + more
        });
    }

    private static bool KernelPolicyChanged(DetectionConfig a, DetectionConfig b) =>
        !a.KernelExemptStores.SequenceEqual(b.KernelExemptStores, StringComparer.OrdinalIgnoreCase) ||
        a.KernelTrustedImages.Length != b.KernelTrustedImages.Length ||
        a.KernelTrustedImages.Zip(b.KernelTrustedImages).Any(p =>
            !string.Equals(p.First.Image, p.Second.Image, StringComparison.OrdinalIgnoreCase) ||
            !p.First.Stores.SequenceEqual(p.Second.Stores, StringComparer.OrdinalIgnoreCase));

    private static CompositeSink BuildSink(TelemetryConfig t, Logger log, IEventSink? extra,
        RingBufferSink events, IEventSink? companions, List<string> early, out List<(string Text, Exception Why)> unopened)
    {
        // What goes wrong here is logged by the caller once the sinks are in place: said now, it would reach the event feed in memory only.
        var notOpen = unopened = new();
        // The wire format applies to the file/syslog/webhook sinks so BruceEDR can be
        // a drop-in producer for an existing SIEM. The audit chain deliberately keeps the
        // native shape: its HMACs are computed over that canonical form, and switching the
        // schema would silently invalidate every previously written chain.
        var formatter = EventFormatters.Resolve(t.Format);
        bool native = string.Equals(formatter.Name, "native", StringComparison.OrdinalIgnoreCase);

        // Both paths ship relative ("incidents.jsonl", "audit.log"). The console runs from
        // the install directory, but the Windows Service starts with a working directory of
        // C:\Windows\System32 -- so an unresolved relative path would drop evidence there and
        // start a SECOND audit chain unrelated to the console's. Resolve against the binary's
        // own directory, the way the vault, triage and heartbeat paths already are.
        var jsonlPath = ResolvePath(t.JsonlPath);
        var auditPath = ResolvePath(t.AuditPath);
        // Both files roll over at telemetry.maxFileMegabytes, keeping telemetry.keepFiles older ones (U21).
        var rotation = LogRotation.From(t);

        bool built = false;
        var sinks = new List<IEventSink>
        {
            Open("event log " + jsonlPath, jsonlPath, "incident log unavailable; incidents are NOT being written to a file (check telemetry.jsonlPath)", () =>
            {
                // A path that cannot be written is found now, not after the first incident has been lost to it.
                JsonlSink.CheckWritable(jsonlPath);
                return native ? new JsonlSink(jsonlPath, rotation) : new FormattingSink(jsonlPath, formatter, rotation);
            }),
            // Open the audit log defensively: if its file is genuinely unreadable (permissions, a damaged key), go on without
            // it LOUDLY and keep the agent running rather than crashing startup or silently resetting the tamper-evident chain.
            Open("audit log " + auditPath, auditPath, "audit log unavailable; nothing is written to the audit log", () =>
            {
                var audit = new AuditLogSink(auditPath, m => Warn("AUDIT WARNING: " + m), rotation);
                if (audit.RecoveryNote is { } note) Warn(note);
                return audit;
            }),
        };

        void Warn(string text) { if (built) log.Warn(text); else early.Add(text); }

        IEventSink Open(string name, string path, string unavailable, Func<IEventSink> open)
        {
            IEventSink OpenPrivate()
            {
                var opened = open();
                foreach (var problem in PrivateLog.Protect(path)) Warn("log permissions: " + problem);
                return opened;
            }
            try { return OpenPrivate(); }
            catch (Exception ex)
            {
                notOpen.Add((unavailable, ex));
                return new LogNotOpen(name, ex, OpenPrivate);
            }
        }

        // The syslog and webhook outputs are the Forwarder companion's: it follows the hub's event stream and sends what
        // BuildSink's file sink writes, in the same format. The core builds no network sink (ForwarderNotice says so when one is on).

        sinks.Add(events);
        if (companions is not null)
            sinks.Add(companions);
        if (extra is not null)
            sinks.Add(extra);

        if (!native) log.Info($"telemetry format: {formatter.Name}");
        built = true;
        return new CompositeSink(sinks);
    }

    private static IMemoryScanner BuildScanner(DetectionConfig d, Logger log)
    {
        if (string.Equals(d.MemoryScanEngine, "yara", StringComparison.OrdinalIgnoreCase))
        {
            // Beside the agent, as every other path: a service starts in System32 and found no rules there.
            var yara = new YaraMemoryScanner(ResolvePath(d.YaraRulesPath), log.Warn);
            if (yara.Available) return yara;
            yara.Dispose();
            log.Warn("yara unavailable; using builtin scanner");
        }
        return new MemoryScanner(IocDatabase.MemoryStringIocs);
    }

    /// <summary>
    /// Checked before every reload (manual or file-watch) when set. The service sets it to
    /// <see cref="ConfigLoader.TrustProblem"/>: it refused to start on a config a standard user
    /// could write, and must not accept one later either (an ACL loosened, or a missing file
    /// created where users may create files). Non-null means refuse and keep the current config.
    /// </summary>
    public Func<string, string?>? ConfigTrustCheck { get; set; }

    /// <summary>
    /// The pack check this composition was built with (see <see cref="Build(string, IEventSink?, Func{string, string?})"/>), asked again at
    /// every reload: an ACL that is loosened while the agent runs must not let a pack in. Null for a composition that does not monitor.
    /// </summary>
    internal Func<string, string?>? PackWriteRisk { get; set; }

    /// <summary>Manual reload trigger (console 'reload'). Keeps the current config on a
    /// parse/read failure instead of failing open to defaults.</summary>
    public void ReloadConfig()
    {
        if (ConfigTrustCheck?.Invoke(_configPath) is { } problem)
        {
            Log.Info($"config: reload refused, {problem}; keeping current config");
            return;
        }
        if (ConfigLoader.TryLoad(_configPath, out var next, m => Log.Warn("config: " + m)))
            Apply(next);
        else
            Log.Warn("config: reload skipped; keeping current config");
    }

    /// <summary>The file-watch reload: the same trust check as <see cref="ReloadConfig"/>, then <see cref="Apply"/>.</summary>
    internal void ApplyIfTrusted(BruceConfig next)
    {
        if (ConfigTrustCheck?.Invoke(_configPath) is { } problem)
        {
            Log.Info($"config: reload refused, {problem}; keeping current config");
            return;
        }
        Apply(next);
    }

    // Held for a whole reload, and taken by Dispose before anything is torn down.
    private readonly object _applyGate = new();
    private volatile bool _closing;

    /// <summary>How long a close waits for a reload that is under way: it compiles the rule packs, a few seconds on a slow PC.</summary>
    private static readonly TimeSpan ReloadWait = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Applies a config, one at a time, and none once this composition is closing. A save followed by a restart of the service (what
    /// the desktop app and the installer do) used to leave a reload running on an engine that had been stopped: it started a new
    /// control server after "shutdown complete".
    /// </summary>
    private void Apply(BruceConfig next)
    {
        lock (_applyGate)
        {
            if (!_closing) ApplyNow(next);
        }
    }

    /// <summary>Apply the hot-reloadable subset (posture + allowlist + rules + intel).</summary>
    private void ApplyNow(BruceConfig next)
    {
        try
        {
            // Switching a safety off comes first. Config is only replaced at the end, so if a later step
            // throws, the agent must not be left enforcing, isolating or kernel-blocking on a
            // setting the file no longer has.
            if (!next.Response.IsEnforcing) Host.SetMonitorOnly(true);
            if (next.Response.AllowPlaybookIsolation != _allowPlaybookIsolation)
                Log.Info(next.Response.AllowPlaybookIsolation
                    ? "response.allowPlaybookIsolation ENABLED live: playbook IsolateHost actions will now run"
                    : "response.allowPlaybookIsolation disabled live: playbook IsolateHost actions are skipped");
            _allowPlaybookIsolation = next.Response.AllowPlaybookIsolation;
            // The minifilter settings reload live through the supervisor's current client: a
            // changed exemption or trusted image rebuilds the policy and swaps it in whole,
            // then the block toggle is a single message. _kernelConfig is replaced under the
            // same gate, so a reconnect arms the driver from this config, not the one before.
            lock (_kernelGate)
            {
                if (KernelPolicyChanged(Config.Detection, next.Detection) && _kernel?.Current is { Connected: true } kernel)
                    PushKernelPolicy(kernel, next);
                if (EffectiveKernelBlocking(next) != EffectiveKernelBlocking(Config))
                    ApplyKernelBlocking(EffectiveKernelBlocking(next));
                _kernelConfig = next;
            }
            // Nobody has looked for the driver since the start, which gave up without the setting.
            if (next.Detection.KernelBlocking && !Config.Detection.KernelBlocking && _kernel is null) ConnectMinifilter(next);

            _verifier.UpdateAllowlist(next.Allowlist);
            _profileHolder.OwnStores = MonitoringProfiles.ExemptsOwnStores(next.Detection.Profile);
            ApplyDetectionPosture(next);

            // The loaders' Info lines are kept for the one line this reload ends with; their warnings go out at once (U14).
            var reloadLog = new ReloadLog(Log);

            // Rules and indicator feeds reload live. The holders are what the engine holds
            // a reference to, so swapping their contents takes effect on the next signal
            // without the engine ever seeing a half-built rule set.
            // The swap is unconditional: setting enableRuleEngine:false must actually DISARM
            // the loaded packs. Keeping the previous set when the new one is empty would make
            // "turn the rule engine off" a silent no-op with the old rules still firing.
            // A pack that could not be READ, because another program holds the file, is not that: the running rules stay (PutRulesInForce).
            int rulesBefore = Rules.Rules.Count;
            var heldRules = new HeldFiles(HeldAtReload);
            PutRulesInForce(next.Detection, reloadLog.Logger, heldRules, out var packs);
            var heldIntel = new HeldFiles(HeldAtReload);
            PutIntelInForce(next.Intel, reloadLog.Logger, heldIntel);

            // Same unconditional swap as the rule packs: disabling the watchlist, or
            // deleting an entry, has to actually disarm it.
            var watch = LoadWatchlist(next.Watchlist, reloadLog.Logger);
            _watchHolder.Set(watch);
            Watchlist = watch;
            // The same for the exceptions: the engine applies a new list to the processes it follows. Refused entries are
            // warnings at once; the count joins the one line this reload ends with.
            _exceptionsHolder.Set(LoadExceptions(next.Detection, reloadLog.Logger));

            // Switching automatic response on comes last, once what this same save allows, excepts and trusts is in force. Loading
            // the rules takes seconds on a slow PC, and until then the agent contained by the old lists.
            if (next.Response.IsEnforcing) Host.SetMonitorOnly(false);

            ApiPolicy = BuildApiPolicy(next.Api.Studio);

            if (!_closing && ControlChanged(Config.Api.Control, next.Api.Control))
                RestartControlServer(next);

            // Everything else is consumed once, while the composition is built: sinks, the
            // control server, the scanner, the vault, the playbook, monitor selection and the
            // immutable half of EngineOptions. Warning about only a few of those taught
            // operators to trust a reload that had quietly ignored their edit, so name every
            // changed restart-only setting, in the one line that says what the reload changed.
            var pending = RestartRequiredChanges(Config, next);
            Log.Info(ConfigReloadSummary.Describe(ConfigReloadSummary.Changed(Config, next), pending, next, packs, rulesBefore,
                Rules.Rules.Count, watch, Intel));
            Config = next;
            // The syslog and webhook outputs are the Forwarder's; say so again if the new config wants one and none runs.
            LogForwarderNotice();
            NoteHeldRules(heldRules, atStart: false);
            NoteHeldIntel(heldIntel);
        }
        catch (Exception ex) { Log.Error("apply config", ex); }
    }

    /// <summary>
    /// Pushes a changed detection.kernelBlocking value to the already-connected minifilter.
    /// If the driver was never connected the log says the setting was not applied, rather
    /// than implying kernel enforcement changed when no driver exists to enforce it.
    /// Enabling it takes effect at once: every guarded store is refused to every program not
    /// trusted for it, and a store with nothing trusted is refused to its own owner too.
    /// </summary>
    private void ApplyKernelBlocking(bool enabled)
    {
        var mf = _kernel?.Current;
        if (mf is null || !mf.Connected)
        {
            // A setting the operator believes is protecting something: a warning, not INFO.
            Log.Warn($"detection.kernelBlocking={(enabled ? "true" : "false")} not applied: minifilter not connected" +
                     (_kernel is null
                         ? " (the BruceFilter driver is not loaded, or it refused this process: it only admits the BruceEDR service)"
                         : "; the agent applies it when it reconnects"));
            return;
        }
        try
        {
            if (!mf.SetBlocking(enabled))
            {
                Log.Info($"detection.kernelBlocking={(enabled ? "true" : "false")} not applied: the driver refused the change");
                return;
            }
            Log.Info(enabled
                ? "kernel enforcement ENABLED live: guarded stores are now refused to every program not trusted for them"
                : "kernel enforcement switched off live");
        }
        catch (Exception ex) { Log.Error("kernel blocking reload", ex); }
    }

    /// <summary>
    /// Names every setting that changed between two configs but is only read while the
    /// composition is built, so <see cref="Apply"/> can say plainly what a reload did not do.
    /// The list is maintained by hand against <see cref="Build"/>; anything genuinely
    /// hot-reloaded (thresholds, autoKill, allowlist, rules, indicator feeds, API Studio
    /// safety policy, detection.kernelBlocking, detection.kernelExemptStores,
    /// detection.kernelTrustedImages, telemetry.enableMetrics, the isolation
    /// allowlist, response.mode, response.allowPlaybookIsolation and triage output path) is
    /// deliberately absent.
    /// </summary>
    internal static List<string> RestartRequiredChanges(BruceConfig old, BruceConfig next)
    {
        var changed = new List<string>();

        void Text(string name, string? a, string? b)
        {
            if (!string.Equals(a ?? "", b ?? "", StringComparison.OrdinalIgnoreCase)) changed.Add(name);
        }
        void Flag(string name, bool a, bool b) { if (a != b) changed.Add(name); }
        void Number(string name, long a, long b) { if (a != b) changed.Add(name); }

        var od = old.Detection; var nd = next.Detection;
        Text("detection.memoryScanEngine", od.MemoryScanEngine, nd.MemoryScanEngine);
        Text("detection.yaraRulesPath", od.YaraRulesPath, nd.YaraRulesPath);
        // detection.kernelBlocking, kernelExemptStores and kernelTrustedImages are deliberately
        // NOT listed: Apply pushes them to the connected minifilter, so they take effect on reload.
        Flag("detection.enableExtendedMonitors", od.EnableExtendedMonitors, nd.EnableExtendedMonitors);
        Flag("detection.enableBeaconDetection", od.EnableBeaconDetection, nd.EnableBeaconDetection);
        Number("detection.beaconMinConnections", od.BeaconMinConnections, nd.BeaconMinConnections);
        Number("detection.beaconScore", od.BeaconScore, nd.BeaconScore);
        Number("detection.dgaScore", od.DgaScore, nd.DgaScore);
        Flag("detection.enableScoreDecay", od.EnableScoreDecay, nd.EnableScoreDecay);
        // Both are consumed once while EngineOptions/EngineDependencies are built, so a
        // reload cannot change them. Naming them here is the whole contract of this method:
        // an operator must never be left believing a reload applied an edit it ignored.
        Flag("detection.enablePeAnalysis", od.EnablePeAnalysis, nd.EnablePeAnalysis);
        Flag("detection.enableDomainAnalysis", od.EnableDomainAnalysis, nd.EnableDomainAnalysis);
        Number("detection.scoreDecayPoints", od.ScoreDecayPoints, nd.ScoreDecayPoints);
        Number("detection.scoreDecayIntervalSeconds", od.ScoreDecayIntervalSeconds, nd.ScoreDecayIntervalSeconds);
        Number("detection.maxTrackedProcesses", od.MaxTrackedProcesses, nd.MaxTrackedProcesses);
        Number("detection.massRenameMinFiles", od.MassRenameMinFiles, nd.MassRenameMinFiles);
        Number("detection.massRenameWindowSeconds", od.MassRenameWindowSeconds, nd.MassRenameWindowSeconds);
        Number("detection.ransomNoteMinFolders", od.RansomNoteMinFolders, nd.RansomNoteMinFolders);
        Number("detection.recoveryInhibitedWindowSeconds", od.RecoveryInhibitedWindowSeconds, nd.RecoveryInhibitedWindowSeconds);

        // Who containment leaves alone, and the look at the installed antivirus: both are read once, while the composition is built.
        var os = old.Integrations.SecurityProducts; var ns = next.Integrations.SecurityProducts;
        Flag("integrations.securityProducts.detect", os.Detect, ns.Detect);
        Flag("integrations.securityProducts.protectFromContainment", os.ProtectFromContainment, ns.ProtectFromContainment);
        Text("integrations.securityProducts.vendorsPath", os.VendorsPath, ns.VendorsPath);

        var ot = old.Telemetry; var nt = next.Telemetry;
        Text("telemetry.format", ot.Format, nt.Format);
        Text("telemetry.jsonlPath", ot.JsonlPath, nt.JsonlPath);
        Text("telemetry.auditPath", ot.AuditPath, nt.AuditPath);
        Number("telemetry.maxFileMegabytes", ot.MaxFileMegabytes, nt.MaxFileMegabytes);
        Number("telemetry.keepFiles", ot.KeepFiles, nt.KeepFiles);
        // Switching sessions off is honoured at once (SaveSession asks again); the folder to save into is set at the start.
        if (!ot.SaveSessions && nt.SaveSessions) changed.Add("telemetry.saveSessions");
        Text("telemetry.sessionsPath", ot.SessionsPath, nt.SessionsPath);
        // telemetry.syslog and telemetry.webhook are the Forwarder's: it reads them itself and applies a change without a restart.

        var oi = old.Intel; var ni = next.Intel;
        // intel.enabled counts at once in both directions: the engine asks for the feed in force at each signal, and a reload puts
        // the loaded feed or an empty one there. The points a match gives are fixed at the start.
        Number("intel.hitScore", oi.HitScore, ni.HitScore);

        var orr = old.Response; var nr = next.Response;
        Flag("response.useEncryptedVault", orr.UseEncryptedVault, nr.UseEncryptedVault);
        Text("response.quarantineVaultPath", orr.QuarantineVaultPath, nr.QuarantineVaultPath);
        Text("response.playbookPath", orr.PlaybookPath, nr.PlaybookPath);
        Text("response.safeProcessesPath", orr.SafeProcessesPath, nr.SafeProcessesPath);
        Flag("companions.hub.enabled", old.Companions.Hub.Enabled, next.Companions.Hub.Enabled);
        Number("companions.eventBuffer", old.Companions.EventBuffer, next.Companions.EventBuffer);

        Flag("api.enableSurfaceInventory", old.Api.EnableSurfaceInventory, next.Api.EnableSurfaceInventory);

        Text("service.heartbeatPath", old.Service.HeartbeatPath, next.Service.HeartbeatPath);
        Text("service.serviceName", old.Service.ServiceName, next.Service.ServiceName);
        Number("service.heartbeatIntervalSeconds",
            old.Service.HeartbeatIntervalSeconds, next.Service.HeartbeatIntervalSeconds);
        Number("service.watchdogStaleSeconds", old.Service.WatchdogStaleSeconds, next.Service.WatchdogStaleSeconds);

        return changed;
    }

    /// <summary>The audit log this run writes, or tried to open. A reload does not move it: a new telemetry.auditPath counts from the next start.</summary>
    private readonly string _auditPath;

    /// <summary>
    /// Checks the chain this run writes to. A log that could not be read is said to be that: it is neither intact nor tampered with, and
    /// a monitor that alerts on tampering must be able to tell the two apart.
    /// </summary>
    public (AuditState State, string Message) CheckAudit()
    {
        var state = AuditLogSink.Check(_auditPath, out var note);
        return (state, state switch
        {
            AuditState.Intact => "audit chain intact (local integrity only; an equal-privilege attacker with the key could re-forge it, so off-box sinks are the true anchor)" +
                                 (note.Length > 0 ? ". Note: " + note : "") +
                                 (Audit is null ? ". Note: this run could not open the log, so nothing is being added to it" : ""),
            AuditState.NotChecked => "AUDIT LOG COULD NOT BE CHECKED: " + note,
            _ => "AUDIT LOG TAMPERED/BROKEN: " + note
        });
    }

    /// <summary>The message of <see cref="CheckAudit"/>, for the console.</summary>
    public string VerifyAudit() => CheckAudit().Message;

    /// <summary>
    /// One line per output that is failing: the event log and the audit log, which the core writes, and syslog and the webhook, as the
    /// Forwarder's status file says. Empty while all deliver.
    /// </summary>
    public IReadOnlyList<string> SinkProblems()
        => _sink.Health.Select(h => h.Problem).Append(ForwarderNotice.Problem(Config.Telemetry)).OfType<string>().ToArray();

    /// <summary>
    /// Says, once per change, when a sink starts failing and when it works again: as an ERROR
    /// event to every sink still working (the desktop app's feed, the ring buffer, the off-box
    /// sinks) and in the host's stats. Reported from the thread pool, so a sink that fails while
    /// it writes is never re-entered by its own report.
    /// </summary>
    private static void WatchSinks(CompositeSink sink, Logger log)
    {
        foreach (var health in sink.Health)
            health.Changed = (h, error) => ThreadPool.QueueUserWorkItem(_ =>
            {
                if (error is null) log.Info($"{h.Name} is working again");
                else log.Error($"{h.Name} is failing, so events are NOT reaching it: {error}");
            });
    }

    public IReadOnlyList<string> ForwardingWarnings => _sink.ShutdownWarnings;

    /// <summary>Runs playbook actions the host does not implement itself. Response worker thread.</summary>
    internal void RunExtendedAction(PlaybookAction action, ProfileSnapshot snapshot)
    {
        switch (action)
        {
            case PlaybookAction.ScanWithAntivirus:
            {
                // Handed to the antivirus bridge, which scans on its own thread: the rest of the response is not held up.
                SendScanRequest(snapshot);
                break;
            }
            case PlaybookAction.IsolateHost:
            {
                if (!_allowPlaybookIsolation)
                {
                    Log.Action(
                        "host isolation refused: playbook ordered IsolateHost but " +
                        "response.allowPlaybookIsolation is false (default). Set it to true " +
                        "only after response.isolationAllowlist includes every management path " +
                        "you need to recover the box. Console 'isolate' still works with confirmation.");
                    break;
                }

                var allow = Config.Response.IsolationAllowlist ?? Array.Empty<string>();
                // Never pass confirmTotalBlackout from a playbook — a total blackout is an
                // interactive / lab decision, not something a JSON rule should unlock.
                var r = Isolation.Isolate(allow);
                Log.Action(r.Ok ? $"host isolated (allowlist: {allow.Length} entr(y/ies))"
                                : "host isolation failed: " + r.Message);
                break;
            }
            case PlaybookAction.CollectTriage:
            {
                var dir = ResolvePath(Config.Response.TriageOutputPath);
                var result = new TriageCollector().Collect(snapshot.Pid, dir, snapshot);
                Log.Action(result.Ok
                    ? $"triage package written: {result.ZipPath} ({result.Bytes} bytes, {result.Skipped.Count} item(s) skipped)"
                    : "triage collection failed: " + result.Error);
                break;
            }
            case PlaybookAction.NotifyWebhook:
                // The webhook sink already receives every event; a playbook NotifyWebhook is
                // only meaningful as an explicit, separate escalation. Emitting through the
                // logger routes it to every configured sink including that webhook.
                Log.Action($"escalation: incident {snapshot.IncidentId} pid {snapshot.Pid} " +
                           $"({snapshot.ProcessName}) score {snapshot.Score}");
                break;
        }
    }

    /// <summary>
    /// Saves this run's process tree and file history to <see cref="SessionDirectory"/>, with the engine's
    /// scores laid over it. Returns the file, or null when there is nothing to save or nowhere to put it.
    /// Never throws: a session that cannot be written is a log line, not a failed shutdown.
    /// </summary>
    public string? SaveSession()
    {
        var dir = SessionDirectory;
        // Asked again here: a run whose command lines and paths the operator has since asked not to keep is not saved at its stop.
        if (string.IsNullOrWhiteSpace(dir) || !Config.Telemetry.SaveSessions) return null;
        try
        {
            ApplyVerdicts();
            var snapshot = Activity.Snapshot();
            if (snapshot.Processes.Count == 0) return null;
            // The agent's own folder (ProgramData by default) is written as SYSTEM, so a folder a
            // standard user created there first is refused, not used. The elevated desktop app's
            // folder sits under the analyst's profile, where the analyst's own non-elevated
            // processes can create it first: when this process is privileged that folder must
            // be owned by SYSTEM or Administrators too.
            bool agentFolder = string.Equals(dir, ConfiguredSessionDirectory, StringComparison.OrdinalIgnoreCase);
            var path = SessionStore.Save(dir, snapshot, Math.Max(1, Config.Telemetry.SessionsKept),
                requireAdministrativeOwner: agentFolder || BruceEDR.Security.SafePaths.ProcessIsAdministrative,
                allowCurrentUserOwner: !agentFolder);
            Log.Info($"session saved: {path} ({snapshot.Processes.Count} processes, {snapshot.Files.Count} files)");
            return path;
        }
        catch (Exception ex)
        {
            Log.Error("session not saved", ex);
            LastSessionSaveError = ex.Message;
            return null;
        }
    }

    /// <summary>Why the last <see cref="SaveSession"/> failed, or null. The desktop app says it after Stop.</summary>
    public string? LastSessionSaveError { get; private set; }

    public void Dispose()
    {
        // No reload from here on, and one that is under way is finished first (within a limit: a stop must not hang on it).
        _closing = true;
        try { _configWatcher?.Dispose(); } catch { }
        lock (_heldGate) _heldTimer?.Dispose();
        if (Monitor.TryEnter(_applyGate, ReloadWait)) Monitor.Exit(_applyGate);
        try { _avBridgeNotice?.Dispose(); } catch { }
        try { _forwarderNotice?.Dispose(); } catch { }
        try { _scoreTimer?.Dispose(); } catch { }
        SaveSession();
        try { _control?.Dispose(); } catch { }
        // Before the engine and the sinks go: a companion in the middle of an action gets its answer or a goodbye, not a broken pipe.
        StopCompanionHub();
        try { _kernel?.Dispose(); } catch { }
        try
        {
            // The reader has stopped, so this count is final.
            int held = _kernelDenials.TakeHeld();
            if (held > 0) Log.Info($"kernel: {held} refusal(s) after the last one logged were not logged one by one");
        }
        catch { }
        try { SecurityProducts?.Dispose(); } catch { }
        try { Host.Dispose(); } catch { }
        try { _sink.Dispose(); } catch { }
        try { Vault?.Dispose(); } catch { }
        if (_scanner is IDisposable d) { try { d.Dispose(); } catch { } }
        // Last: the sessions are stopped and the audit log is closed, so the next engine may start.
        try { _engineGuard?.Dispose(); } catch { }
        _engineGuard = null;
    }
}

/// <summary>
/// Indirection so a hot reload can swap the whole rule set atomically while the engine
/// keeps one stable reference. The engine reads rules on the owner thread; the swap
/// happens on the config-watcher thread, so the field is volatile and the replacement is
/// a fully-built object, never mutated in place.
/// </summary>
internal sealed class RuleEngineHolder
{
    private volatile RuleEngine _engine = new(new RuleSet(Array.Empty<DetectionRule>(), Array.Empty<RuleValidationError>()));

    /// <summary>The stable façade handed to the detection engine.</summary>
    public RuleEngine Engine => _engine;

    /// <summary>Applied to every engine this holder compiles, so a reload keeps the alert.</summary>
    public Action<string>? BudgetExhaustedAlert { get; set; }

    public void Set(RuleSet set) => _engine = new RuleEngine(set) { BudgetExhaustedAlert = BudgetExhaustedAlert };
}

/// <summary>Same atomic-swap treatment for indicator feeds.</summary>
internal sealed class IocFeedHolder
{
    private volatile IocFeed _feed = new();
    public IocFeed Feed => _feed;
    public void Set(IocFeed feed) => _feed = feed;
}

/// <summary>The monitoring profile's switches, atomic-swapped like the rules so a profile change applies on the next signal.</summary>
internal sealed class ProfileHolder
{
    private volatile bool _ownStores;
    /// <summary>The monitoring profile's own-store exemption, swapped in whole by a config reload.</summary>
    public bool OwnStores { get => _ownStores; set => _ownStores = value; }
}

/// <summary>
/// Same atomic-swap treatment for the operator watchlist, so adding "quarantine this
/// binary on sight" to the config takes effect on the next signal without a restart.
/// A compiled Watchlist is immutable, so the owner thread reads it without a lock.
/// </summary>
internal sealed class WatchlistHolder
{
    private volatile Watchlist _list = Watchlist.Empty;
    public Watchlist List => _list;
    public void Set(Watchlist list) => _list = list;
}

/// <summary>
/// Same atomic-swap treatment for detection.exceptions. The engine reads the list on its own thread and applies a new
/// one to the processes it follows (it takes back what an excepted rule already gave them).
/// </summary>
internal sealed class ExceptionsHolder
{
    private volatile DetectionExceptionList _list = DetectionExceptionList.Empty;
    public DetectionExceptionList List => _list;
    public void Set(DetectionExceptionList list) => _list = list;
}

/// <summary>
/// Caches image-path to SHA-256 so hash indicators can be matched without re-reading a
/// binary on every process start. Bounded, and a hash failure is cached as "unknown" so a
/// permanently unreadable path is not re-attempted on every signal.
/// </summary>
/// <summary>
/// Caches PE analysis per file (path, size and write time) so a machine launching the same binary hundreds of
/// times parses it once. Bounded in number and in size: only what the engine scores is kept, because a small file can
/// list thousands of long import names and any user can start hundreds of such files. A file that could not be read is
/// looked at again at the next start.
/// </summary>
internal sealed class ImageAnalysisCache
{
    private const int MaxEntries = 2048;
    private const long MaxFileBytes = 64L * 1024 * 1024;

    private readonly Dictionary<string, FileAnalysis> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    public FileAnalysis? Analyze(string path)
    {
        if (string.IsNullOrEmpty(path) || !BoundedRead.IsLocal(path)) return null;
        string key;
        try
        {
            var info = new FileInfo(SafePaths.Literal(path));
            if (!info.Exists || info.Length > MaxFileBytes) return null;
            key = ImageHashCache.KeyOf(info, path);
        }
        catch { return null; }
        lock (_gate)
        {
            if (_cache.TryGetValue(key, out var cached)) return cached;
        }

        if (!BoundedRead.Try("image|" + key, () => FileAnalyzer.Analyze(SafePaths.Literal(path), MaxFileBytes), out var result) || result is null) return null;
        if (result.Sha256.Length == 0) return null;   // it was never read
        result = result with
        {
            Sections = Array.Empty<PeSection>(), ImportedDlls = Array.Empty<string>(), ImportedFunctions = Array.Empty<string>()
        };

        lock (_gate)
        {
            if (_cache.Count >= MaxEntries) _cache.Clear();
            _cache[key] = result;
        }
        return result;
    }
}

internal sealed class ImageHashCache
{
    private const int MaxEntries = 4096;
    /// <summary>A file up to this size is waited for (<see cref="BoundedRead"/>); a larger one is <see cref="Large"/>'s.</summary>
    internal const long WaitedForBytes = 64L * 1024 * 1024;

    /// <summary>The files over <see cref="WaitedForBytes"/>.</summary>
    internal LargeFileHashes Large { get; init; } = new();

    /// <summary>Whether some entry, exception or indicator names a hash. Without one a large file is not read: nothing could match it.</summary>
    internal Func<bool>? LargeWanted { get; init; }

    // Keyed on path + length + last-write so an overwrite at the same path (a dropper
    // that replaces its own binary) is re-hashed instead of answered from the cache
    // until the next 4096-entry wipe. Only SUCCESSFUL hashes are cached: a sharing
    // violation or a transient access denied used to be stored as "no hash, forever",
    // which made every hash watchlist entry and hash IOC inert for that image.
    private readonly Dictionary<string, string> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    internal static string KeyOf(FileInfo info, string path)
        => path + "|" + info.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + "|" + info.LastWriteTimeUtc.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public string? Sha256(string path) => Hash(path, SHA256.HashData, "", fresh: false);

    /// <summary>For the MD5 lines of an indicator feed.</summary>
    public string? Md5(string path) => Hash(path, MD5.HashData, "md5|", fresh: false);

    /// <summary>Read from the file whatever the cache holds: a standard user can set the size and the write time the cache goes by.</summary>
    public string? Sha256Now(string path) => Hash(path, SHA256.HashData, "", fresh: true);

    private string? Hash(string path, Func<Stream, byte[]> compute, string kind, bool fresh)
    {
        if (string.IsNullOrEmpty(path) || !BoundedRead.IsLocal(path)) return null;

        FileInfo info;
        try
        {
            info = new FileInfo(SafePaths.Literal(path));
            if (!info.Exists || info.Length > Detection.DetectionExceptionList.MaxHashedBytes) return null;
            if (info.Length > WaitedForBytes) return LargeWanted?.Invoke() == true ? Large.Get(path, info, exact: fresh, md5: kind.Length > 0) : null;
        }
        catch { return null; }

        string key = kind + KeyOf(info, path);
        if (!fresh)
            lock (_gate)
            {
                if (_cache.TryGetValue(key, out var cached)) return cached;
            }
        return BoundedRead.Try(fresh ? $"hash-now|{KeyOf(info, path)}|{BoundedRead.Subject}" : (kind.Length > 0 ? kind : "hash|") + KeyOf(info, path), () => Read(path, key, compute), out string? hash) ? hash : null;
    }

    private string? Read(string path, string key, Func<Stream, byte[]> compute)
    {
        string hash;
        try
        {
            // FileShare.ReadWrite | Delete: an EDR must be able to hash an image that the
            // running process still holds open, and must not block a delete while doing
            // so. File.OpenRead (FileShare.Read) fails against a live image with a
            // sharing violation -- the common case, since the interesting binary is the
            // one that is running.
            using var fs = new FileStream(SafePaths.Literal(path), FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
            hash = Convert.ToHexString(compute(fs));
        }
        catch { return null; }   // transient; try again next time rather than remembering failure

        lock (_gate)
        {
            if (_cache.Count >= MaxEntries) _cache.Clear();   // simple, bounded, and rare
            _cache[key] = hash;
        }
        return hash;
    }
}

/// <summary>Windows Service worker: runs the agent and writes a heartbeat the watchdog reads.</summary>
public sealed class BruceWorker : BackgroundService
{
    private readonly WorkerOptions _options;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly IHostLifetime _service;
    private readonly Microsoft.Extensions.Logging.ILogger<BruceWorker> _logger;
    private Composition? _composition;

    /// <summary>Builds the engine from the config's path. Tests pass one that fails.</summary>
    internal Func<string, Composition> Build { get; init; } = path => Composition.BuildForMonitoring(path, EngineHolder.Service);

    public BruceWorker(WorkerOptions options, IHostApplicationLifetime lifetime, IHostLifetime service,
                       Microsoft.Extensions.Logging.ILogger<BruceWorker> logger)
    {
        _options = options;
        _lifetime = lifetime;
        _service = service;
        _logger = logger;
    }

    /// <summary>
    /// Ends a service that could not start, with an error code of its own. Windows runs the recovery actions (again after 5 s, 30 s, then
    /// every 5 minutes, see <see cref="ServiceControl"/>) for a service that stops with one; with
    /// code 0, which a host that ends itself reports whatever <see cref="Environment.ExitCode"/> says, nobody but the watchdog tried again.
    /// Two ends are no failure of the service: a stop that was asked for while it started, and another engine of this PC that monitors
    /// already. That one the watchdog waits for (<see cref="Watchdog.Decide"/>); Windows would only be refused every 5 minutes.
    /// </summary>
    private void EndUnstarted(CancellationToken stopping, EngineHolder? otherEngine)
    {
        if (stopping.IsCancellationRequested) return;
        Environment.ExitCode = 1;
        if (otherEngine is null or EngineHolder.Service && _service is System.ServiceProcess.ServiceBase service) service.ExitCode = 1;
        _lifetime.StopApplication();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // The service runs as SYSTEM on whatever this file says. One a standard user can write
        // (or create) would let them disarm it or arm its control plane with their own token,
        // so BuildForMonitoring refuses it, as it refuses a second engine on this PC. The Windows
        // Service logger writes the reason to the event log.
        try
        {
            _composition = Build(_options.ConfigPath);
        }
        catch (Exception ex)
        {
            Microsoft.Extensions.Logging.LoggerExtensions.LogCritical(_logger,
                ex is EngineStartRefusedException ? "{Reason}" : "BruceEDR could not start: {Reason}", ex.Message);
            EndUnstarted(stoppingToken, (ex as EngineStartRefusedException)?.Holder);
            return;
        }
        _composition.SessionDirectory = _composition.ConfiguredSessionDirectory;
        if (!_composition.Host.Start())
        {
            string problem = _composition.Host.StartProblem;
            _composition.Log.Error("startup", new InvalidOperationException(problem));
            Microsoft.Extensions.Logging.LoggerExtensions.LogCritical(_logger, "BruceEDR did not start: {Reason}", problem);
            EndUnstarted(stoppingToken, otherEngine: null);
            return;
        }

        _composition.Log.Info($"service running. monitors: {_composition.Host.ActiveMonitors}");
        var svc = _composition.Config.Service;
        var interval = TimeSpan.FromSeconds(svc.HeartbeatIntervalSeconds);
        var log = _composition.Log;
        string? heartbeat = Watchdog.ResolveHeartbeatPath(svc.HeartbeatPath, m => log.Info("heartbeat: " + m));

        try
        {
            bool paused = false;
            while (!stoppingToken.IsCancellationRequested)
            {
                // The heartbeat says "this agent is monitoring", not "this process is alive". A
                // service whose detection thread died, or whose kernel session was stopped for
                // good, used to keep it fresh, so the watchdog never noticed a blind agent.
                string? blind = _composition.Host.NotMonitoringReason();
                if (blind is null)
                {
                    if (paused) { log.Info("monitoring again; heartbeat resumed"); paused = false; }
                    if (heartbeat is not null) WriteHeartbeat(heartbeat, _composition.Log);
                }
                else if (!paused)
                {
                    paused = true;
                    log.Error($"heartbeat paused: {blind}. Nothing is being monitored; the watchdog restarts the " +
                              "service once the heartbeat is stale.");
                }
                await Task.Delay(interval, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { /* normal stop */ }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        try { _composition?.Dispose(); } catch { }
        if (_composition is { } stopped)
            foreach (var warning in stopped.ForwardingWarnings)
                Microsoft.Extensions.Logging.LoggerExtensions.LogWarning(_logger, "{ForwardingWarning}", warning);
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Rewrites the heartbeat in place. The folder was vetted by
    /// <see cref="Watchdog.ResolveHeartbeatPath"/>; the file itself is reused only when it is
    /// SYSTEM's own single-link file (see <see cref="SafePaths.WritePrivateFile"/>), so a link
    /// planted under the heartbeat's name is removed instead of written through every 5 s.
    /// </summary>
    private static void WriteHeartbeat(string path, Logger log)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                SafePaths.WritePrivateFile(path,
                    System.Text.Encoding.ASCII.GetBytes(DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()));
                return;
            }
            // Something is reading the file at this moment (a backup, a scanner): that passes, and it is no error.
            catch (IOException) when (attempt < 4) { Thread.Sleep(50); }
            catch (Exception ex) { log.Error("heartbeat", ex); return; }
        }
    }
}

/// <summary>
/// Standalone watchdog (run with --watchdog, typically as a SYSTEM scheduled task).
/// Restarts the service if its heartbeat goes stale. NOTE: an attacker with admin
/// can still kill both the service and this watchdog; true kill-resistance requires
/// PPL/ELAM, which is gated behind Microsoft's anti-malware vendor program.
/// </summary>
public static class Watchdog
{
    public static int Run(string configPath)
    {
        // The watchdog runs as SYSTEM too, and its config names the service it restarts and the
        // heartbeat it trusts. The service refuses an untrusted config, so restarting it on one
        // would only loop.
        if (ConfigLoader.TrustProblem(configPath) is { } trust)
        {
            Console.Error.WriteLine($"[watchdog] {trust}; not supervising");
            return 2;
        }
        // Not strict: the watchdog's job is to keep the service alive, and a malformed
        // config must not take the watchdog down with it.
        var cfg = ConfigLoader.Load(configPath, strict: false);
        var svc = cfg.Service.ServiceName;
        // The same resolution the service makes, so both agree on one vetted file. With no
        // trustworthy folder the service writes no heartbeat, and watching for one would only
        // restart it forever.
        var hbPath = ResolveHeartbeatPath(cfg.Service.HeartbeatPath, m => Console.Error.WriteLine("[watchdog] " + m));
        if (hbPath is null)
        {
            Console.Error.WriteLine("[watchdog] no trustworthy heartbeat folder; not supervising");
            return 2;
        }
        var watch = new Supervision(Beat.Of(cfg.Service, hbPath), ConfigChanges(configPath, m => Console.Error.WriteLine("[watchdog] " + m)));

        Console.WriteLine($"[watchdog] monitoring service '{svc}' via {hbPath} (stale>{watch.Current.Stale.TotalSeconds}s)");

        using var stop = new ManualResetEventSlim(false);
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Set(); };

        EngineHolder? standingDownFor = null;
        // Since the service was last started, as far as this watchdog can tell: its own start (both start with Windows), or a restart it ordered.
        var sinceStart = Stopwatch.StartNew();
        while (!stop.IsSet)
        {
            try
            {
                var step = watch.Pass(HeartbeatAge, EngineGuard.CurrentHolder(), sinceStart.Elapsed);
                if (step == WatchdogStep.Restart)
                {
                    if (standingDownFor is not null)
                        Console.WriteLine("[watchdog] the other BruceEDR engine has stopped; supervising the service again");
                    standingDownFor = null;
                    Console.WriteLine($"[watchdog] heartbeat stale; restarting '{svc}'");
                    ServiceControl.Restart(svc);
                    sinceStart.Restart();
                }
                else if (step == WatchdogStep.StandDown)
                {
                    // Said once per holder, not every interval: this line used to be a restart and a critical
                    // event in the Application log every few seconds for as long as the app was monitoring.
                    var holder = EngineGuard.CurrentHolder();
                    if (holder is not null && holder != standingDownFor)
                        Console.WriteLine("[watchdog] " + StandDownMessage(svc, holder.Value));
                    standingDownFor = holder ?? standingDownFor;
                }
                else standingDownFor = null;
            }
            catch (Exception ex) { Console.Error.WriteLine($"[watchdog] {ex.Message}"); }

            stop.Wait(watch.Current.Interval);
        }
        return 0;
    }

    /// <summary>What the watchdog does on one pass.</summary>
    internal enum WatchdogStep
    {
        /// <summary>The heartbeat is fresh: the service is monitoring.</summary>
        Healthy,
        /// <summary>
        /// The heartbeat is stale, but the service may only just have been started and writes its first one when the rules are
        /// loaded and the monitors run. Restarting it now would start that over, for ever on a PC that needs longer than one pass.
        /// </summary>
        Starting,
        /// <summary>The heartbeat is stale or missing and nothing else holds the engine: restart the service.</summary>
        Restart,
        /// <summary>
        /// Stale or missing, but not yet for <see cref="StalePassesBeforeRestart"/> passes in a row. After a wake from sleep, or when the
        /// clock is set forward, the last heartbeat looks old for a pass although nothing is wrong.
        /// </summary>
        Doubtful,
        /// <summary>
        /// The heartbeat is stale because the desktop app or a console agent holds the one-engine lock. The service
        /// would be refused again, so it is left alone until that engine stops.
        /// </summary>
        StandDown
    }

    /// <summary>
    /// One pass of the watchdog, from what it can read. A service the engine lock refused exits with a failure, its
    /// heartbeat stays stale, and the watchdog used to start it again every interval for as long as the desktop app
    /// was monitoring, each start refused and logged as a critical event. Only a holder that is known to be another
    /// engine stands the watchdog down: with the service itself as holder (a hung service) or no holder that can be
    /// told, it restarts as before.
    /// </summary>
    internal static WatchdogStep Decide(TimeSpan? heartbeatAge, TimeSpan stale, EngineHolder? engineHolder, TimeSpan? sinceStart = null)
    {
        if (heartbeatAge is { } age && age <= stale) return WatchdogStep.Healthy;
        if (engineHolder is EngineHolder.DesktopApp or EngineHolder.Console or EngineHolder.Cleanup) return WatchdogStep.StandDown;
        // A service gets as long to write its first heartbeat as it gets between two.
        return sinceStart is { } since && since < stale ? WatchdogStep.Starting : WatchdogStep.Restart;
    }

    /// <summary>How many passes in a row must find the heartbeat stale before the service is restarted.</summary>
    internal const int StalePassesBeforeRestart = 3;

    /// <summary>The heartbeat to read and how old it may be, as one config says.</summary>
    internal sealed record Beat(string Path, TimeSpan Stale, TimeSpan Interval)
    {
        internal static Beat Of(ServiceConfig s, string path)
            => new(path, TimeSpan.FromSeconds(s.WatchdogStaleSeconds), TimeSpan.FromSeconds(s.HeartbeatIntervalSeconds));
    }

    /// <summary>
    /// What the watchdog remembers between passes. The service takes a changed heartbeat path or interval when it is next started, and
    /// the watchdog runs since boot, so both the values it last saw the service started with and the ones in the file now count:
    /// a heartbeat fresh by either is fresh. Else a longer interval had a healthy service restarted over and over.
    /// </summary>
    internal sealed class Supervision
    {
        private readonly Func<Beat?> _changed;
        private Beat _started;
        private int _stale;

        /// <param name="changed">The values of a config that has changed and can be used, or null.</param>
        internal Supervision(Beat first, Func<Beat?> changed)
        {
            _started = Current = first;
            _changed = changed;
        }

        internal Beat Current { get; private set; }

        /// <summary>One pass. <see cref="WatchdogStep.Restart"/> is returned once it is due; the caller restarts the service.</summary>
        internal WatchdogStep Pass(Func<string, TimeSpan?> heartbeatAge, EngineHolder? holder, TimeSpan sinceStart)
        {
            Current = _changed() ?? Current;
            var step = Decide(heartbeatAge(Current.Path), Current.Stale, holder, sinceStart);
            if (step != WatchdogStep.Healthy && _started != Current && Decide(heartbeatAge(_started.Path), _started.Stale, holder) == WatchdogStep.Healthy)
                step = WatchdogStep.Healthy;
            if (step != WatchdogStep.Restart) { _stale = 0; return step; }
            if (++_stale < StalePassesBeforeRestart) return WatchdogStep.Doubtful;
            _stale = 0;
            _started = Current;          // the service is started again, so it takes what the file says now
            return step;
        }
    }

    /// <summary>
    /// Answers with the config's values when the file has been written since it was last read. A file that is not there, that a
    /// standard user can change or that does not load changes nothing, as at the start. The service's name is not read again: it is
    /// the one that was installed, and --install starts this watchdog afresh.
    /// </summary>
    internal static Func<Beat?> ConfigChanges(string configPath, Action<string> warn, Func<string, string?>? trustProblem = null,
        Func<string, string?>? resolvePath = null)
    {
        var seen = File.GetLastWriteTimeUtc(configPath);
        return () =>
        {
            try
            {
                if (!File.Exists(configPath)) return null;
                var written = File.GetLastWriteTimeUtc(configPath);
                if (written == seen) return null;
                if ((trustProblem ?? (p => ConfigLoader.TrustProblem(p)))(configPath) is { } trust)
                {
                    seen = written;
                    warn(trust + "; the values read before stay in force");
                    return null;
                }
                var next = ConfigLoader.Load(configPath);
                var path = (resolvePath ?? (p => ResolveHeartbeatPath(p, warn)))(next.Service.HeartbeatPath);
                seen = written;
                return path is null ? null : Beat.Of(next.Service, path);
            }
            catch (Exception ex)
            {
                // Perhaps met half way through a save: read again at the next pass.
                warn($"the changed config could not be read ({ex.Message}); the values read before stay in force");
                return null;
            }
        };
    }

    internal static string StandDownMessage(string service, EngineHolder holder)
        => holder == EngineHolder.Cleanup ? $"Waiting for BruceEDR cleanup to finish before restarting {service}." :
           (holder == EngineHolder.DesktopApp
               ? "the BruceEDR desktop app is monitoring this PC"
               : "a BruceEDR console agent (--console) is monitoring this PC") +
           $", and only one engine can run at a time. The service '{service}' is not restarted while it does; " +
           "it is started again when that engine stops.";

    /// <summary>
    /// The heartbeat file both the service and the watchdog use. Its folder (ProgramData\BruceEDR
    /// by default) is created SYSTEM + Administrators only, and refused when a standard user
    /// created or owns it first (see <see cref="SafePaths.EnsurePrivateDirectory"/>): SYSTEM
    /// writing every few seconds into a folder a user controls is an arbitrary file overwrite.
    /// A refused folder falls back to a "state" folder beside the agent, which only
    /// administrators can write, so the watchdog and the service still agree on one file and a
    /// pre-created folder cannot leave the service in a restart loop. Null when neither folder
    /// can be trusted.
    /// </summary>
    public static string? ResolveHeartbeatPath(string configured, Action<string>? warn = null)
    {
        string full;
        try { full = Path.GetFullPath(configured); }
        catch (Exception ex) { warn?.Invoke($"'{configured}' is not a usable path ({ex.Message})"); return null; }

        string? dir = Path.GetDirectoryName(full);
        if (string.IsNullOrEmpty(dir)) return null;
        string? problem = SafePaths.EnsurePrivateDirectory(dir, requireAdministrativeOwner: true);
        if (problem is null) return full;

        string fallback = Path.Combine(AppContext.BaseDirectory, "state");
        string? fallbackProblem = SafePaths.EnsurePrivateDirectory(fallback, requireAdministrativeOwner: true);
        if (fallbackProblem is null)
        {
            warn?.Invoke($"{dir} cannot be trusted ({problem}); using {fallback} instead");
            return Path.Combine(fallback, Path.GetFileName(full));
        }
        warn?.Invoke($"{dir} cannot be trusted ({problem}), nor can {fallback} ({fallbackProblem}); no heartbeat is written");
        return null;
    }

    /// <summary>
    /// How old the heartbeat is, or null when there is none or it cannot be read. The service rewrites the file in place every few
    /// seconds, so a read can meet a write: it shares the file with the writer (it used to be refused then, and refused the writer in
    /// turn), and a file caught empty or half written is as old as its last write. Either one used to read as "no heartbeat", and the
    /// watchdog restarted a service that was monitoring.
    /// </summary>
    internal static TimeSpan? HeartbeatAge(string path)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                if (!File.Exists(path)) return null;
                string text;
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var reader = new StreamReader(stream))
                    text = reader.ReadToEnd().Trim();
                var written = long.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long unix)
                    ? DateTimeOffset.FromUnixTimeSeconds(unix)
                    : new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero);
                return DateTimeOffset.UtcNow - written;
            }
            catch (IOException) when (attempt < 4) { Thread.Sleep(50); }
            catch { return null; }
        }
    }
}

/// <summary>Install/uninstall/start the Windows Service and its watchdog task via sc.exe / schtasks.</summary>
public static class ServiceControl
{
    private const string WatchdogTask = "BruceEDRWatchdog";

    /// <summary>
    /// The config for an <c>--install</c> that names none, or null for the one beside the program (<paramref name="beside"/>): a service that
    /// is there, or was until the installer's upgrade or repair took it away, keeps its own (<see cref="ServiceConfigRecord"/>).
    /// </summary>
    public static string? ConfigToKeep(string beside, bool afterUpgrade)
    {
        var pc = ServiceMachine.Current;
        string svc = InstalledName(pc, ConfigLoader.Load(beside, strict: false).Service.ServiceName);
        return ServiceConfigRecord.Choose(pc.Memory, svc, ServiceUndo.WithConfig(pc.CommandLine(svc), pc.ProgramFolder), afterUpgrade, beside, DateTime.UtcNow,
            p => ConfigLoader.TrustProblem(p), Console.Out);
    }

    /// <summary>
    /// The name of the service the installer deals with: <paramref name="configured"/>, unless a service of another folder is installed under
    /// a name of its own, which only its own config and the note of its install know (<see cref="ServiceConfigRecord.NoteInstalled"/>).
    /// </summary>
    /// <param name="own">Also when that service runs this folder's program: the take-over that is undone had moved it here.</param>
    private static string InstalledName(ServiceMachine pc, string configured, bool own = false)
    {
        try
        {
            if (pc.Memory.Read(ServiceConfigRecord.OtherNameValue) is string { Length: > 0 } other && pc.CommandLine(other) is { } commandLine &&
                (own || ServiceUndo.Elsewhere(commandLine, pc.ProgramFolder))) return other;
        }
        catch { /* a note that cannot be read or trusted names nothing */ }
        return configured;
    }

    /// <summary>How a service that is there is registered, for a note.</summary>
    private static ServiceBefore Before(ServiceMachine pc, string svc, string commandLine)
        => new(svc, commandLine, pc.StartType(svc), IsNotStopped(svc), pc.TaskState(WatchdogTask), AppMonitored: pc.Engine() == EngineHolder.DesktopApp);

    /// <summary>
    /// The installer's <c>--install --after-upgrade</c> when it undoes an installation, an upgrade or an uninstall. Puts the service back as
    /// it was noted (<see cref="ServiceUndo"/>), and leaves one that runs from another folder alone. Null when there is neither, or when the noted
    /// one may not come back: the caller then sets up the service of this folder, as ever.
    /// </summary>
    public static int? PutBack(string beside)
    {
        var pc = ServiceMachine.Current;
        if (ServiceUndo.Take(pc.Memory, ServiceUndo.CoreNote, DateTime.UtcNow, Console.Out) is { } before)
        {
            if (PutBack(pc, before, ServiceUndo.OwnServiceNext) is { } rc) return rc;
            ServiceConfigRecord.Remember(pc.Memory, before.Service, before.CommandLine, beside, DateTime.UtcNow, Console.Out);
            return null;
        }
        string svc = InstalledName(pc, ConfigLoader.Load(beside, strict: false).Service.ServiceName);
        if (!ServiceUndo.Elsewhere(pc.CommandLine(svc), pc.ProgramFolder)) return null;
        Console.WriteLine($"Service '{svc}' runs from {ServiceUndo.ProgramOf(pc.CommandLine(svc))} and is left as it is.");
        return 0;
    }

    /// <summary>
    /// Registers a service as it was noted, with its watchdog task, and starts what ran. One that was stopped because the desktop app
    /// monitored is started too when the app is gone: an uninstall ends it, and nothing would monitor this PC. Null when its program may not
    /// run as SYSTEM.
    /// </summary>
    /// <param name="next">For the message in that case: what comes after it (<see cref="ServiceUndo.RefusedMessage"/>).</param>
    private static int? PutBack(ServiceMachine pc, ServiceBefore before, string next)
    {
        void Report(string text)
        {
            Console.Error.WriteLine(text);
            try { pc.ReportError(text); } catch (Exception ex) { Console.Error.WriteLine($"Could not write that to the Application log: {ex.Message}"); }
        }
        if (ServiceUndo.Refusal(before, pc.WriteRisk) is { } why)
        {
            Report(ServiceUndo.RefusedMessage(before, why, next));
            return null;
        }
        string svc = before.Service;
        bool appGone = !before.Running && before.AppMonitored && pc.Engine() is null;
        bool run = before.Running || (appGone && before.Start != "disabled");
        if (appGone && !run)
            Report($"The BruceEDR desktop app monitored this PC and was closed by the uninstall that was undone. The service '{svc}' is disabled, so nothing monitors this PC until the app is started again.");
        // A service that ran although it was disabled has to be startable for a moment.
        bool disableAgain = before.Running && before.Start == "disabled";
        int rc = Register(svc, before.CommandLine, disableAgain ? "demand" : before.Start, before.Program, out bool exists, out bool changed);
        if (rc != 0) return ReportInstall(rc);
        ServiceConfigRecord.NoteInstalled(pc.Memory, svc, Console.Out);
        Sc("description", svc, ServiceDescription);
        SetRecovery(svc);

        int task = 0;
        bool watchdog = before.Watchdog != DoctorTaskState.NotFound;
        if (exists || !watchdog) Capture("schtasks", "/End", "/TN", WatchdogTask);
        if (!watchdog) Capture("schtasks", "/Delete", "/TN", WatchdogTask, "/F");
        else
        {
            // The definition is written into this program's own folder: the other one may be gone.
            task = WatchdogTaskXml.Create(WatchdogTask, before.Program, before.Config, args => RunTool("schtasks", args), pc.DefinitionFolder ?? pc.ProgramFolder);
            if (task == 0 && before.Watchdog == DoctorTaskState.Disabled) task = RunTool("schtasks", "/Change", "/TN", WatchdogTask, "/DISABLE");
            else if (task == 0 && (run || before.WatchdogRan)) task = RunTool("schtasks", "/Run", "/TN", WatchdogTask);
        }

        if (changed || !run) Stop(svc);
        int start = run ? Sc("start", svc) : 0;
        if (start == ErrorServiceAlreadyRunning) start = 0;
        bool done = start == 0 && (!run || WaitForState(svc, StateRunning, TimeSpan.FromSeconds(30)));
        if (disableAgain) Sc("config", svc, "start=", "disabled");
        Console.WriteLine(!done
            ? $"Service '{svc}' is back as it was registered ({before.CommandLine}) but NOT running (sc start exit {start})."
            : appGone && run
                ? $"Service '{svc}' is back ({before.CommandLine}) and running: the desktop app that monitored this PC was closed."
                : $"Service '{svc}' is back as it was: {before.CommandLine}, {(run ? "running" : before.WatchdogRan ? "stopped, with its watchdog running" : "stopped")}.");
        return ReportInstall(done ? task : start != 0 ? start : 1, serviceRuns: done && run);
    }

    /// <param name="serviceRuns">Whether the service runs at the end, also when the exit code says that something else failed.</param>
    /// <param name="takeOver">The installer passes it: a service that runs from another folder is noted first, so that a cancel can put it back.</param>
    /// <param name="noUndo">The installer passes it when Windows Installer will not undo this installation: then nothing is noted.</param>
    public static int Install(BruceConfig cfg, string configPath, out bool serviceRuns, bool takeOver = false, bool noUndo = false)
        => Install(cfg, configPath, Environment.ProcessPath ?? "", out serviceRuns, takeOver, noUndo);

    /// <summary>
    /// Leaves an <c>--install</c> that failed in the Application log, as a failed clean-up is. The MSI runs the command without a console and
    /// goes on whatever it answers, so after an upgrade nothing said that the service had not come back.
    /// </summary>
    /// <param name="serviceRuns">The service itself runs, so what failed is its watchdog task.</param>
    /// <returns><paramref name="exitCode"/>, unchanged.</returns>
    public static int ReportInstall(int exitCode, string? reason = null, bool serviceRuns = false)
    {
        if (exitCode == 0) return 0;
        try
        {
            ServiceMachine.Current.ReportError(
                (serviceRuns
                    ? $"The BruceEDR service is installed and running, but its watchdog task ({WatchdogTask}) could not be created or started (exit code {exitCode}), " +
                      "so nothing restarts the service if it stops. "
                    : $"The BruceEDR service could not be installed or started (exit code {exitCode}), so it may not be monitoring this PC. ") +
                (reason is null ? "" : reason + " ") + "To see why, run from an administrator prompt: BruceEDR.exe --install");
        }
        catch (Exception ex) { Console.Error.WriteLine($"Could not write the failed install to the Application log: {ex.Message}"); }
        return exitCode;
    }

    internal static int Install(BruceConfig cfg, string configPath, string exe) => Install(cfg, configPath, exe, out _);

    internal static int Install(BruceConfig cfg, string configPath, string exe, out bool serviceRuns, bool takeOver = false, bool noUndo = false)
    {
        serviceRuns = false;
        string fileName = Path.GetFileName(exe).ToLowerInvariant();
        if (string.IsNullOrEmpty(exe) || fileName is "dotnet.exe" or "dotnet")
        {
            Console.Error.WriteLine(
                "Install requires a self-contained executable. Publish first:\n" +
                "  dotnet publish -c Release -r win-x64 --self-contained true\n" +
                "then run \"BruceEDR.exe --install\" from the publish folder.");
            return 1;
        }

        // A service runs as LocalSystem from wherever its ImagePath points. Registering
        // an exe that lives in a user-writable folder (Downloads, a home directory, a
        // build tree) hands any local user a SYSTEM shell: replace the file, wait for the
        // restart. Only install from a location a standard user cannot write to.
        if (!IsProtectedInstallLocation(exe, out string why))
        {
            Console.Error.WriteLine(
                $"Refusing to install a SYSTEM service from '{Path.GetDirectoryName(exe)}': {why}\n" +
                "Copy the publish folder under Program Files (for example " +
                @"C:\Program Files\BruceEDR\" + ") and run --install from there.");
            return 1;
        }

        string svc = cfg.Service.ServiceName;
        string fullConfig = Path.GetFullPath(configPath);
        // The config path is baked into the service and the SYSTEM watchdog task, and the file
        // is hot-reloaded: it must be as admin-only as the exe (see ConfigLoader.TrustProblem).
        if (ConfigLoader.TrustProblem(fullConfig) is { } configProblem)
        {
            Console.Error.WriteLine(
                $"Refusing to install: {configProblem}\n" +
                "A standard user who can change that file controls what the SYSTEM service does. Put it " +
                @"beside the exe under Program Files (or in an admin-only folder) and pass --config again.");
            return 1;
        }
        // Quote the binPath value so the stored ImagePath is quoted (CWE-428). An
        // unquoted "C:\Program Files\...\BruceEDR.exe" lets a local user drop
        // C:\Program.exe and get it run as LocalSystem. sc.exe never adds quotes itself.
        // The config path travels with it so the service loads the file the operator
        // installed with, not whatever bruce.config.json sits next to the exe.
        string binPath = $"\"{exe}\" --config \"{fullConfig}\"";
        if (takeOver) NoteTakeOver(svc);
        if (!takeOver || noUndo) ServiceUndo.Forget(ServiceMachine.Current.Memory, ServiceUndo.CoreNote, Console.Out);
        int rc = Register(svc, binPath, "auto", exe, out bool exists, out bool changed);
        if (rc == ErrorServiceMarkedForDelete) return rc;
        if (rc == 0) ServiceConfigRecord.NoteInstalled(ServiceMachine.Current.Memory, svc, Console.Out);
        Sc("description", svc, ServiceDescription);
        SetRecovery(svc);

        // Register the watchdog as a SYSTEM scheduled task that starts at boot, and start it
        // now: a task with a boot trigger alone left the PC with no watchdog until the next reboot.
        // One that runs is ended first: it goes on with the config it was started with, and a task that runs is not started again.
        if (exists) Capture("schtasks", "/End", "/TN", WatchdogTask);
        int task = WatchdogTaskXml.Create(WatchdogTask, exe, fullConfig, args => RunTool("schtasks", args), ServiceMachine.Current.DefinitionFolder);
        int taskRun = task == 0 ? RunTool("schtasks", "/Run", "/TN", WatchdogTask) : task;

        // A service that runs on another registration is stopped first: it goes on with the program and the config it was started with.
        if (changed) Stop(svc);
        int start = Sc("start", svc);
        if (start == ErrorServiceAlreadyRunning) start = 0;             // on this very registration, so it goes on monitoring
        bool running = start == 0 && WaitForState(svc, StateRunning, TimeSpan.FromSeconds(30));
        Console.WriteLine(InstallSummary(svc, rc, running, start, task, taskRun, exists));
        serviceRuns = rc == 0 && running;
        if (rc == 0 && !running) rc = start != 0 ? start : 1;
        if (rc == 0 && taskRun != 0) rc = taskRun;
        return rc;
    }

    private const string ServiceDescription = "User-mode behavioural EDR agent for RAT / infostealer IOCs";

    /// <summary>
    /// Creates the service, or sets one that is there up again. --install is how a lost watchdog task is put back (the doctor says so), and
    /// it used to do that and then report that the service could not be created.
    /// </summary>
    /// <param name="changed">The service was there with another command line, so one that runs goes on with the old one until it is stopped.</param>
    private static int Register(string svc, string binPath, string startType, string exe, out bool exists, out bool changed)
    {
        (int Code, bool Exists, bool Changed) Once()
        {
            bool there = QueryState(svc) is not null;
            bool differs = there && !string.Equals(ServiceMachine.Current.CommandLine(svc), binPath, StringComparison.OrdinalIgnoreCase);
            var (code, said) = Capture("sc", there ? "config" : "create", svc, "binPath=", binPath, "start=", startType, "DisplayName=", "BruceEDR EDR");
            if (code != ErrorServiceMarkedForDelete && !string.IsNullOrWhiteSpace(said)) Console.WriteLine(said.Trim());
            return (code, there, differs);
        }
        (int rc, exists, changed) = Once();
        // An upgrade deletes the old service just before this, and Windows removes it only once every program that has it open (the
        // Services window, a monitoring tool) lets go. Until then it can be neither changed nor created. One try left the PC without the
        // service as soon as that program was closed. The companions wait in the same way (CompanionServiceInstaller).
        var deleteWait = ServiceMachine.Current.DeleteWait;
        var waited = Stopwatch.StartNew();
        if (rc == ErrorServiceMarkedForDelete)
            Console.WriteLine($"Service '{svc}' is still being removed because another program has it open. Waiting up to {deleteWait.TotalSeconds:0} seconds...");
        while (rc == ErrorServiceMarkedForDelete && waited.Elapsed < deleteWait)
        {
            Thread.Sleep(500);
            (rc, exists, changed) = Once();
        }
        if (rc == ErrorServiceMarkedForDelete)
            Console.Error.WriteLine($"Service '{svc}' could not be installed: another program keeps the old one open. Close the Services window and any tool that " +
                                    $"watches services, then run from an administrator prompt: \"{exe}\" --install");
        return rc;
    }

    /// <summary>
    /// The package installs over a service. One that runs from another folder is noted before it is changed, for the rollback. With no
    /// service the note of the removal before this install stays: that removal was the installer's too. One of this folder needs none.
    /// </summary>
    private static void NoteTakeOver(string svc)
    {
        var pc = ServiceMachine.Current;
        string found = InstalledName(pc, svc);
        if (pc.CommandLine(found) is not { } commandLine) return;
        if (!ServiceUndo.Elsewhere(commandLine, pc.ProgramFolder)) { ServiceUndo.Forget(pc.Memory, ServiceUndo.CoreNote, Console.Out); return; }
        Console.WriteLine($"The service '{found}' ran from {ServiceUndo.ProgramOf(commandLine)}. From now on it runs from this folder.");
        ServiceUndo.Remember(pc.Memory, ServiceUndo.CoreNote, Before(pc, found, commandLine), DateTime.UtcNow, Console.Out);
        // Its config could not be kept, so the new service has the usual name: two of them would fight for the one engine of this PC.
        if (string.Equals(found, svc, StringComparison.OrdinalIgnoreCase)) return;
        // Its watchdog first: that one would start it again, and one that runs is not replaced by the new one.
        Capture("schtasks", "/End", "/TN", WatchdogTask);
        Stop(found);
        Sc("delete", found);
    }

    /// <summary>
    /// What Windows does when the service crashes or stops with an error code (the failure flag): start it again after 5 s, 30 s, then
    /// every 5 minutes, and forget the count after a day. The waits grow because the last one repeats for as long as a start fails, beside
    /// a watchdog that tries too.
    /// </summary>
    private static void SetRecovery(string svc)
    {
        Sc("failure", svc, "reset=", "86400", "actions=", "restart/5000/restart/30000/restart/300000");
        Sc("failureflag", svc, "1");
    }

    /// <summary>
    /// What --install really achieved. It used to print "installed and started" whatever sc start
    /// said, so a service that refused its config looked installed and running.
    /// </summary>
    /// <param name="updated">The service was there already and was set up again.</param>
    internal static string InstallSummary(string svc, int createRc, bool running, int startRc, int taskRc, int taskRunRc, bool updated = false)
    {
        if (createRc != 0) return $"Install completed with warnings: the service could not be {(updated ? "updated" : "created")} (see the sc output above).";
        string done = updated ? "updated" : "installed";
        var lines = new List<string>
        {
            running
                ? $"Service '{svc}' {done} and running."
                : $"Service '{svc}' {done} but NOT running (sc start exit {startRc}). The reason is in Event Viewer > " +
                  "Windows Logs > Application, source BruceEDR. Fix it, then run: sc start " + svc
        };
        lines.Add(taskRc != 0
            ? $"The watchdog task could not be created (schtasks exit {taskRc}); nothing restarts the service if it stops."
            : taskRunRc != 0
                ? $"The watchdog task was created but could not be started now (schtasks exit {taskRunRc}); it starts at the next boot."
                : "The watchdog task is created and running.");
        return string.Join(Environment.NewLine, lines);
    }

    /// <summary>
    /// True when <paramref name="exe"/> lives under Program Files (either) or the Windows
    /// directory AND no account other than SYSTEM, Administrators or TrustedInstaller can
    /// change it, plant a file beside it or move a folder above it
    /// (<see cref="KernelPolicy.WriteRiskOfNearest"/>). The prefix alone is not enough: the
    /// Windows directory has user-writable folders (Temp, Tasks, tracing) and a junction can
    /// sit under any prefix. Anything else -- user profiles, Downloads, ProgramData, a
    /// repository checkout -- is refused. <paramref name="writeRisk"/> replaces the ACL check
    /// (tests); off Windows there are no ACLs and only the prefix is checked.
    /// </summary>
    internal static bool IsProtectedInstallLocation(string exe, out string why, Func<string, string?>? writeRisk = null)
    {
        why = "";
        string full;
        try { full = Path.GetFullPath(exe); }
        catch { why = "path could not be resolved"; return false; }

        var roots = new[]
        {
            Environment.GetEnvironmentVariable("ProgramFiles"),
            Environment.GetEnvironmentVariable("ProgramFiles(x86)"),
            Environment.GetEnvironmentVariable("ProgramW6432"),
            Environment.GetEnvironmentVariable("SystemRoot"),
        };
        foreach (var root in roots)
        {
            if (string.IsNullOrEmpty(root)) continue;
            string r = Path.GetFullPath(root).TrimEnd('\\') + "\\";
            if (!full.StartsWith(r, StringComparison.OrdinalIgnoreCase)) continue;

            writeRisk ??= OperatingSystem.IsWindows() ? KernelPolicy.WriteRiskOfNearest : null;
            if (writeRisk is null) return true;
            string? risk = SafePaths.FindLink(full) is { } link ? $"{link} is a link" : writeRisk(full);
            if (risk is null) return true;
            why = $"{risk}, so a replaced exe would run as SYSTEM";
            return false;
        }
        why = "standard users can write to that location, so a replaced exe would run as SYSTEM";
        return false;
    }

    /// <summary>sc.exe exit code when the named service does not exist.</summary>
    private const int ErrorServiceDoesNotExist = 1060;

    /// <summary>sc.exe exit code for a deleted service that another program still has open.</summary>
    private const int ErrorServiceMarkedForDelete = 1072;

    /// <summary>sc.exe exit code for starting a service that runs.</summary>
    private const int ErrorServiceAlreadyRunning = 1056;

    /// <param name="rememberForUpgrade">The installer passes it when it puts the service back afterwards: the config it runs on is noted first.</param>
    /// <param name="rememberForUndo">The installer passes it on an uninstall that Windows Installer can still undo: how the service is set up is noted
    /// first, and the package deletes the note when the uninstall has succeeded.</param>
    /// <param name="undo">The installer undoes an install: a service that install took over from another folder is put back there.</param>
    /// <param name="oldVersionReturns">With <paramref name="undo"/>, after an upgrade or a repair: the version in the install folder sets up a
    /// service again after this. After a cancelled first install nothing does, so nothing is left noted either (#109).</param>
    public static int Uninstall(BruceConfig cfg, bool rememberForUpgrade = false, bool rememberForUndo = false, bool undo = false, bool oldVersionReturns = false)
    {
        var pc = ServiceMachine.Current;
        string svc = undo ? InstalledName(pc, cfg.Service.ServiceName, own: true) : cfg.Service.ServiceName;
        string? commandLine = pc.CommandLine(svc);
        bool elsewhere = ServiceUndo.Elsewhere(commandLine, pc.ProgramFolder);
        if (undo && elsewhere)
        {
            // Cancelled before the install had taken it over.
            ServiceUndo.Forget(pc.Memory, ServiceUndo.CoreNote, Console.Out);
            Console.WriteLine($"Service '{svc}' runs from {ServiceUndo.ProgramOf(commandLine)} and is left as it is.");
            return 0;
        }
        if (rememberForUpgrade)
            ServiceConfigRecord.Remember(pc.Memory, svc, ServiceUndo.WithConfig(commandLine, pc.ProgramFolder),
                Path.Combine(pc.ProgramFolder, "bruce.config.json"), DateTime.UtcNow, Console.Out);
        else
            ServiceConfigRecord.Forget(pc.Memory, svc, Console.Out);     // nothing is left behind for a service that does not come back (#109)
        if (commandLine is not null && (rememberForUndo || (rememberForUpgrade && elsewhere)))
            ServiceUndo.Remember(pc.Memory, ServiceUndo.CoreNote, Before(pc, svc, commandLine), DateTime.UtcNow, Console.Out);
        else if (!undo && !(rememberForUpgrade && commandLine is null))
            ServiceUndo.Forget(pc.Memory, ServiceUndo.CoreNote, Console.Out);
        // The watchdog restarts a stopped service, and schtasks /Delete does not end an
        // instance that is already running, so end it first: otherwise it races the removal
        // and keeps BruceEDR.exe locked while an uninstaller tries to delete it.
        RunTool("schtasks", "/End", "/TN", WatchdogTask);
        RunTool("schtasks", "/Delete", "/TN", WatchdogTask, "/F");
        Stop(svc);
        if (pc.AwaitExit(Path.Combine(pc.ProgramFolder, "BruceEDR.exe"), TimeSpan.FromSeconds(10)) is { } waited) Console.WriteLine(waited);
        int rc = Sc("delete", svc);
        if (rc is 0 or ErrorServiceDoesNotExist or ErrorServiceMarkedForDelete) ServiceConfigRecord.NoteRemoved(pc.Memory, Console.Out);
        if (undo && ServiceUndo.Take(pc.Memory, ServiceUndo.CoreNote, DateTime.UtcNow, Console.Out) is { } before)
        {
            int? back = PutBack(pc, before, oldVersionReturns ? ServiceUndo.OwnServiceNext
                : "Nothing monitors this PC now. Install the BruceEDR package again and then run from an administrator prompt: BruceEDR.exe --install");
            // The service that note is for is back already, or no version is left that would read it.
            if (back is not null || !oldVersionReturns) ServiceConfigRecord.Forget(pc.Memory, svc, Console.Out);
            if (back is { } rcBack) return rcBack;
        }
        if (rc == ErrorServiceDoesNotExist)
        {
            Console.WriteLine($"Service '{svc}' is not installed; nothing to remove.");
            return 0;
        }
        Console.WriteLine(rc == 0 ? $"Service '{svc}' removed." : $"Service '{svc}' could not be removed (sc exit {rc}).");
        return rc;
    }

    public static int Start(string serviceName) => Sc("start", serviceName);

    /// <summary>Stops the service unless it is stopped, by force when it does not answer in 20 seconds.</summary>
    private static void Stop(string svc)
    {
        if (!IsNotStopped(svc)) return;
        Sc("stop", svc);
        if (!WaitForState(svc, StateStopped, TimeSpan.FromSeconds(20)))
            ForceKill(svc);                       // hung: won't honor SERVICE_CONTROL_STOP
    }

    // SERVICE_STATUS.dwCurrentState values. These numbers are part of the Win32 ABI and are
    // printed verbatim by sc.exe on every locale, unlike the words next to them.
    private const int StateStopped = 1;
    private const int StateRunning = 4;

    /// <summary>
    /// Real restart for the watchdog: a bare `sc start` is a no-op (error 1056) when the
    /// service process is alive-but-hung, which is exactly the case a heartbeat watchdog
    /// exists to recover. Stop it (force-killing the PID if it won't honor STOP), wait for
    /// STOPPED, then start.
    /// </summary>
    public static int Restart(string serviceName)
    {
        if (IsRunning(serviceName))
        {
            Sc("stop", serviceName);
            if (!WaitForState(serviceName, StateStopped, TimeSpan.FromSeconds(20)))
            {
                ForceKill(serviceName);                       // hung: won't honor SERVICE_CONTROL_STOP
                WaitForState(serviceName, StateStopped, TimeSpan.FromSeconds(10));
            }
        }
        int rc = Sc("start", serviceName);
        // SCM failure-actions may have already restarted a crashed service; treat
        // ERROR_SERVICE_ALREADY_RUNNING (1056) as success so recovery isn't a "failure".
        return rc == ErrorServiceAlreadyRunning ? 0 : rc;
    }

    private static bool IsRunning(string serviceName) => QueryState(serviceName) == StateRunning;

    /// <summary>Uninstall only: a service that is starting, stopping or paused still holds its files and has to be stopped first.
    /// The watchdog's Restart keeps <see cref="IsRunning"/> so a slow START_PENDING service is not killed.</summary>
    private static bool IsNotStopped(string serviceName)
        => QueryState(serviceName) is int state && state != StateStopped;

    private static bool WaitForState(string serviceName, int target, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            if (QueryState(serviceName) == target) return true;
            Thread.Sleep(500);
        }
        return QueryState(serviceName) == target;
    }

    private static int? QueryState(string serviceName)
    {
        var (rc, outp) = Capture("sc", "query", serviceName);
        if (rc != 0 || string.IsNullOrEmpty(outp)) return null;
        return ParseServiceState(outp);
    }

    /// <summary>
    /// Extracts the numeric SERVICE_STATUS state from `sc query` output, because sc.exe
    /// translates both its labels and its state words on a localized Windows (German prints
    /// "STATUS : 4  WIRD AUSGEFUEHRT"). Matching the English strings made the watchdog see
    /// every service as not-running, so Restart skipped the stop and issued a bare `sc start`
    /// that is a no-op for the alive-but-hung service it exists to recover: recovery never
    /// happened on any non-English install. The number is locale-invariant.
    /// Returns null when no state line can be identified. Internal purely so it can be unit
    /// tested without spawning sc.exe.
    /// </summary>
    /// <remarks>
    /// State codes: 1 STOPPED, 2 START_PENDING, 3 STOP_PENDING, 4 RUNNING,
    /// 5 CONTINUE_PENDING, 6 PAUSE_PENDING, 7 PAUSED.
    /// Identification is structural: sc prints numeric fields as "LABEL : &lt;n&gt;  &lt;WORD&gt;".
    /// Only TYPE and STATE have that shape (exit codes are followed by a parenthesised hex
    /// value, CHECKPOINT/WAIT_HINT print bare "0x0", queryex's PID has no trailing word), and
    /// sc always prints TYPE before STATE, so the last in-range match is the state. TYPE
    /// values for services are 10/20/110/120 and fall outside 1-7; a driver's TYPE of 1 or 2
    /// is in range but is overwritten by the STATE line that follows it. Limitation: this
    /// assumes the field order and "&lt;n&gt;  &lt;WORD&gt;" layout that every known Windows build of
    /// sc.exe uses; if nothing matches, the English label and state words are tried as a
    /// fallback and null is returned only when that fails too.
    /// </remarks>
    internal static int? ParseServiceState(string scQueryOutput)
    {
        if (string.IsNullOrEmpty(scQueryOutput)) return null;

        int? structural = null;
        string? labelledStateValue = null;

        foreach (var raw in scQueryOutput.Split('\n'))
        {
            string line = raw.Trim();
            int colon = line.IndexOf(':');
            if (colon < 0) continue;

            string label = line[..colon];
            string value = line[(colon + 1)..].Trim();

            int digits = 0;
            while (digits < value.Length && value[digits] is >= '0' and <= '9') digits++;
            if (digits > 0 && digits < value.Length && char.IsWhiteSpace(value[digits]))
            {
                string rest = value[digits..].TrimStart();
                // '(' means an exit-code line ("0  (0x0)"), not a state.
                if (rest.Length > 0 && rest[0] != '('
                    && int.TryParse(value[..digits], out int code) && code is >= 1 and <= 7)
                {
                    structural = code;
                }
            }

            if (label.Contains("STATE", StringComparison.OrdinalIgnoreCase)) labelledStateValue = value;
        }

        if (structural is not null) return structural;
        if (labelledStateValue is null) return null;

        // English fallback: a differently-formatted state line whose label we still recognise.
        string upper = labelledStateValue.ToUpperInvariant();
        if (upper.Contains("CONTINUE_PENDING")) return 5;
        if (upper.Contains("PAUSE_PENDING")) return 6;
        if (upper.Contains("START_PENDING")) return 2;
        if (upper.Contains("STOP_PENDING")) return 3;
        if (upper.Contains("RUNNING")) return StateRunning;
        if (upper.Contains("STOPPED")) return StateStopped;
        if (upper.Contains("PAUSED")) return 7;
        return null;
    }

    private static void ForceKill(string serviceName)
    {
        var (rc, outp) = Capture("sc", "queryex", serviceName);
        if (rc != 0 || string.IsNullOrEmpty(outp)) return;
        foreach (var line in outp.Split('\n'))
        {
            int idx = line.IndexOf("PID", StringComparison.OrdinalIgnoreCase);
            if (idx < 0) continue;
            int colon = line.IndexOf(':', idx);
            if (colon >= 0 && int.TryParse(line[(colon + 1)..].Trim(), out int pid) && pid > 0)
                RunTool("taskkill", "/F", "/PID", pid.ToString());
            return;
        }
    }

    private static int Sc(params string[] args) => RunTool("sc", args);

    // Like RunTool but returns captured stdout for parsing `sc query`/`queryex`.
    private static (int code, string stdout) Capture(string tool, params string[] args)
    {
        if (ServiceMachine.Test.Value?.Tool is { } standIn) return standIn(tool, args);
        try
        {
            string exe = Path.IsPathRooted(tool)
                ? tool
                : Path.Combine(Environment.SystemDirectory, tool.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? tool : tool + ".exe");
            var psi = new ProcessStartInfo(exe)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var p = Process.Start(psi);
            if (p is null) return (-1, "");
            var errTask = Task.Run(() => p.StandardError.ReadToEnd());
            string outp = p.StandardOutput.ReadToEnd();
            p.WaitForExit(15000);
            _ = errTask.Wait(2000);
            return (p.HasExited ? p.ExitCode : -1, outp);
        }
        catch { return (-1, ""); }
    }

    private static int RunTool(string tool, params string[] args)
    {
        if (ServiceMachine.Test.Value?.Tool is { } standIn) return standIn(tool, args).Code;
        try
        {
            string exe = Path.IsPathRooted(tool)
                ? tool
                : Path.Combine(Environment.SystemDirectory, tool.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? tool : tool + ".exe");
            var psi = new ProcessStartInfo(exe)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var p = Process.Start(psi);
            if (p is null) return -1;
            var errTask = Task.Run(() => p.StandardError.ReadToEnd());
            string outp = p.StandardOutput.ReadToEnd();
            p.WaitForExit(15000);
            string errp = errTask.Wait(2000) ? errTask.Result : "";
            if (!string.IsNullOrWhiteSpace(outp)) Console.WriteLine(outp.Trim());
            if (!string.IsNullOrWhiteSpace(errp)) Console.Error.WriteLine(errp.Trim());
            return p.HasExited ? p.ExitCode : -1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"{tool} failed: {ex.Message}");
            return -1;
        }
    }
}
