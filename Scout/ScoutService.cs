using System.Text;
using BruceEDR.Configuration;
using BruceEDR.Security;
using BruceEDR.Telemetry;

namespace BruceEDR.Scout;

/// <summary>
/// <see cref="IScoutService"/>. <see cref="ForEngine"/> belongs to a running engine; <see cref="Offline(string)"/> works with
/// no engine in this process (the desktop app while the service owns the engine, and the unlock and password commands):
/// it reads the config, the lockdown state and the history file, plans dry runs, and sets the password, acknowledges and
/// unlocks through the same lockdown store, so an unlock never needs the engine or the network.
/// </summary>
public sealed class ScoutService : IScoutService
{
    private readonly ScoutEngine? _engine;
    private readonly string? _configPath;
    private readonly ScoutPaths _paths;
    private readonly IScoutActuators? _actuators;
    private readonly IUnlockFactor _unlock;
    private readonly Action<BruceEvent> _emit;
    private readonly string _via;
    private readonly Func<DateTime> _now;
    private readonly string _installDirectory;

    private ScoutService(ScoutEngine? engine, string? configPath, ScoutPaths paths, IScoutActuators? actuators, IUnlockFactor? unlock,
        Action<BruceEvent> emit, string via, Func<DateTime>? now, string? installDirectory)
    {
        _engine = engine;
        _configPath = configPath;
        _paths = paths;
        _actuators = actuators;
        _unlock = unlock ?? new PasswordUnlockFactor(paths);
        _emit = emit;
        _via = via;
        _now = now ?? (() => DateTime.UtcNow);
        _installDirectory = installDirectory ?? AppContext.BaseDirectory;
    }

    /// <summary>The service of a running engine.</summary>
    public static ScoutService ForEngine(ScoutEngine engine, string via)
        => new(engine, null, engine.Options.Paths, engine.Options.Actuators, engine.UnlockFactor, engine.Options.Emit, via,
            engine.Options.Now, engine.Options.InstallDirectory);

    /// <summary>
    /// The service with no engine in this process. Its events go to <c>events.jsonl</c> in the private Scout folder, which
    /// a running engine forwards to the audit log and every sink; with no engine they stay there.
    /// </summary>
    public static ScoutService Offline(string configPath)
        => Offline(configPath, ScoutPaths.Machine, null, null, "the desktop app");

    /// <summary>Offline, naming the caller in its events ("BruceEDR.exe --scout-unlock").</summary>
    public static ScoutService Offline(string configPath, string via) => Offline(configPath, ScoutPaths.Machine, null, null, via);

    internal static ScoutService Offline(string configPath, ScoutPaths paths, IScoutActuators? actuators, IUnlockFactor? unlock, string via,
        Func<DateTime>? now = null, string? installDirectory = null)
    {
        var file = new ScoutEventFile(paths);
        return new ScoutService(null, configPath, paths, actuators, unlock, file.Append, via, now, installDirectory);
    }

    private IScoutActuators Actuators => _actuators ?? WindowsScoutActuators.ForOfflineUse();

    private BruceConfig LoadConfig()
    {
        try { return ConfigLoader.Load(_configPath ?? "", strict: false); }
        catch { return new BruceConfig(); }
    }

    public ScoutStatus Status()
    {
        if (_engine is not null) return _engine.Status();
        var cfg = LoadConfig();
        var statusFile = ReadStatusFile();
        var lockdown = ScoutEngine.LockdownOf(new ScoutLockdownStore(_paths), statusFile?.Status?.Lockdown?.Drift ?? Array.Empty<string>());
        var issues = ScoutValidation.Validate(cfg.Scout, new ScoutValidationContext
        {
            IsolationAllowlistEmpty = (cfg.Response.IsolationAllowlist ?? Array.Empty<string>()).Length == 0, InstallDirectory = _installDirectory,
            PowerOffAcknowledged = new ScoutPowerOffAckStore(_paths).IsAcknowledged
        });
        var invalid = ScoutValidation.InvalidRuleIds(issues);
        var rules = cfg.Scout.Rules.Select((r, i) => (r, i)).Where(p => !invalid.Contains(ScoutValidation.RuleLabel(p.r, p.i))).Select(p => p.r).ToArray();
        bool ack = new ScoutAckStore(_paths).IsAcknowledged;
        var history = new ScoutHistoryStore(_paths).Read();
        DateTime now = _now();
        bool fresh = statusFile is { Status: not null } && (now - statusFile.WrittenUtc).Duration() < TimeSpan.FromMinutes(2);
        var problems = new List<string>();
        if (!_unlock.IsConfigured && rules.Any(r => ScoutPlanner.EffectiveMode(cfg.Scout, r) == ScoutModes.Armed &&
                                                     r.Steps.Any(s => ScoutActions.IsNeedsUnlock(ScoutValidation.CanonicalAction(s.Action)))))
            problems.Add("no unlock password is set, so armed rules with a step only an unlock can undo run as dry runs");
        if (cfg.Scout.AllowCustomCommands && !ack) problems.Add("custom commands are switched on in the config but not acknowledged, so RunCommand steps are skipped");
        if (_paths.LockProblem() is { } squatted) problems.Add(squatted);
        if (fresh) problems.AddRange(statusFile!.Status!.Problems.Where(p => !problems.Contains(p)));
        return new ScoutStatus
        {
            Watching = fresh && statusFile!.Status!.Watching,
            NotWatchingReason = fresh ? statusFile!.Status!.NotWatchingReason
                : "no engine is running: start monitoring in the desktop app, or install the BruceEDR service to keep Scout watching",
            EngineHost = fresh ? statusFile!.Status!.EngineHost : "",
            Mode = ScoutValidation.CanonicalMode(cfg.Scout.Mode, ScoutModes.Off), AllowHostActions = cfg.Scout.AllowHostActions,
            ArmedRules = rules.Count(r => ScoutPlanner.EffectiveMode(cfg.Scout, r) == ScoutModes.Armed),
            DryRunRules = rules.Count(r => ScoutPlanner.EffectiveMode(cfg.Scout, r) == ScoutModes.DryRun),
            InvalidRules = invalid.Count, Names = rules.SelectMany(r => r.Names).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            CustomCommandsSwitch = cfg.Scout.AllowCustomCommands, CustomCommandsAcknowledged = ack,
            CustomCommandsActive = cfg.Scout.AllowCustomCommands && ack && cfg.Scout.AllowHostActions,
            PowerOffAcknowledged = new ScoutPowerOffAckStore(_paths).IsAcknowledged, PowerOffOverrideRules = ScoutValidation.OverrideRules(cfg.Scout),
            PowerOffHeldBack = new ScoutBootLoop(_paths).Held().Select(ScoutBootLoop.Banner).ToArray(),
            HostActionRunsLastHour = history.Count(r => now - r.TriggeredUtc < TimeSpan.FromHours(1) && ScoutHistoryStore.CountsAgainstCap(r)),
            MaxHostActionRunsPerHour = cfg.Scout.MaxHostActionRunsPerHour,
            Lockdown = lockdown, LastRun = history.FirstOrDefault(), UnlockRetryAfterSeconds = _unlock.RetryAfterSeconds(now), Problems = problems
        };
    }

    /// <summary>Where the engine that last wrote the status file runs, while that file is fresh; "" when no engine reports.</summary>
    private string FreshEngineHost()
    {
        var f = ReadStatusFile();
        return f is { Status: not null } && (_now() - f.WrittenUtc).Duration() < TimeSpan.FromMinutes(2) ? f.Status.EngineHost : "";
    }

    private ScoutStatusFile? ReadStatusFile()
    {
        try
        {
            if (!File.Exists(_paths.Status) || SafePaths.FindLink(_paths.Status) is not null) return null;
            return ScoutJson.Read<ScoutStatusFile>(File.ReadAllBytes(_paths.Status));
        }
        catch { return null; }
    }

    public IReadOnlyList<ScoutRun> History(int max = 50)
        => _engine is not null ? _engine.History(max) : new ScoutHistoryStore(_paths).Read(max);

    public ScoutPlan Test(ScoutRuleConfig rule, ScoutConfig scout, string processName)
    {
        if (_engine is not null) return _engine.Test(rule, scout, processName);
        var cfg = LoadConfig();
        var ctx = new ScoutGateContext
        {
            Scout = scout, Rule = rule, PasswordSet = _unlock.IsConfigured, FolderProblem = _paths.ExistingFolderProblem(),
            CustomCommandsAcknowledged = new ScoutAckStore(_paths).IsAcknowledged, PowerOffAcknowledged = new ScoutPowerOffAckStore(_paths).IsAcknowledged,
            PowerOffHeld = new ScoutBootLoop(_paths).IsHeld(rule.Id?.Trim() ?? ""), Account = ScoutText.Account(FreshEngineHost())
        };
        var issues = ScoutValidation.Validate(new ScoutConfig { Mode = scout.Mode, AllowHostActions = scout.AllowHostActions, AllowCustomCommands = scout.AllowCustomCommands, Rules = new[] { rule } },
            new ScoutValidationContext { IsolationAllowlistEmpty = (cfg.Response.IsolationAllowlist ?? Array.Empty<string>()).Length == 0, InstallDirectory = _installDirectory });
        return ScoutPlanner.Plan(ctx, processName, issues,
            s => ScoutEngine.DescribeCommand(s, rule, processName, ctx.Account, _installDirectory, _paths, ScoutCommandPath.MachineProblem));
    }

    public IReadOnlyList<ScoutIssue> Validate(ScoutConfig scout)
    {
        if (_engine is not null) return _engine.Validate(scout);
        var cfg = LoadConfig();
        return ScoutValidation.Validate(scout, new ScoutValidationContext
        {
            IsolationAllowlistEmpty = (cfg.Response.IsolationAllowlist ?? Array.Empty<string>()).Length == 0,
            CommandFileProblem = ScoutCommandPath.MachineProblem, InstallDirectory = _installDirectory,
            PowerOffAcknowledged = new ScoutPowerOffAckStore(_paths).IsAcknowledged
        });
    }

    /// <summary>
    /// The processes running now whose names <paramref name="rule"/> watches: what arming it would act on at once (owner
    /// decision 1). Never acts. Read through the engine's own process reader when there is an engine, so the list is the
    /// one the engine's reload scan matches. A failure to read the list is thrown, never turned into an empty list.
    /// </summary>
    public IReadOnlyList<ScoutRunningProcess> RunningMatches(ScoutRuleConfig rule) => RunningMatches(rule, null);

    /// <summary><see cref="RunningMatches(ScoutRuleConfig)"/> through <paramref name="reader"/> (tests).</summary>
    public IReadOnlyList<ScoutRunningProcess> RunningMatches(ScoutRuleConfig rule, IScoutProcessReader? reader)
    {
        var names = new HashSet<string>(rule.Names ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        return (reader ?? _engine?.Options.Processes ?? new WindowsProcessReader()).Running()
            .Where(p => names.Contains(p.ImagePath is { Length: > 0 } path ? Path.GetFileName(path) : p.Name)).ToArray();
    }

    public bool HasUnlockPassword => _unlock.IsConfigured;

    public ScoutResult SetUnlockPassword(string? currentPassword, string newPassword)
    {
        if (_unlock is not PasswordUnlockFactor password) return ScoutResult.Fail("This unlock factor has no password.");
        bool replacing = password.IsConfigured;
        var r = password.Set(currentPassword, newPassword, _now());
        _emit(new BruceEvent
        {
            Level = "ACTION", Category = "response", Trigger = r.Ok ? "Scout password set" : "Scout password not set",
            Message = r.Ok ? $"Scout unlock password {(replacing ? "replaced" : "set")} ({_via})" : $"Scout unlock password not changed ({_via}): {r.Message}"
        });
        return r;
    }

    public ScoutResult Unlock(string password)
    {
        if (_engine is not null) return _engine.Lockdown.Unlock(_unlock, password, _via);
        var manager = new ScoutLockdownManager(new ScoutLockdownStore(_paths), Actuators, _emit, _now);
        return manager.Unlock(_unlock, password, _via);
    }

    public ScoutResult AcknowledgeCustomCommands(string typedPhrase)
    {
        var r = new ScoutAckStore(_paths).Acknowledge(typedPhrase, _via, _now());
        _emit(new BruceEvent
        {
            Level = "ACTION", Category = "response", Trigger = r.Ok ? "Scout custom commands acknowledged" : "Scout custom commands not acknowledged",
            Message = $"Scout custom commands ({_via}): {r.Message}"
        });
        return r;
    }

    public ScoutResult AcknowledgePowerOff(IReadOnlyList<bool> stagesTicked)
    {
        var r = new ScoutPowerOffAckStore(_paths).Acknowledge(stagesTicked, _via, _now());
        _emit(new BruceEvent
        {
            Level = "ACTION", Category = "response", Trigger = r.Ok ? "Scout power-off override acknowledged" : "Scout power-off override not acknowledged",
            Message = $"Scout PowerOff override ({_via}): {r.Message}"
        });
        return r;
    }

    public ScoutResult RearmPowerOff(string ruleId)
    {
        var r = new ScoutBootLoop(_paths).RearmRule((ruleId ?? "").Trim(), _now());
        _emit(new BruceEvent
        {
            Level = "ACTION", Category = "response", Trigger = r.Ok ? "Scout power-off re-armed" : "Scout power-off not re-armed",
            Message = $"Scout PowerOff for rule '{ruleId}' ({_via}): {r.Message}"
        });
        return r;
    }
}

/// <summary>
/// Events written by a process with no engine (an unlock from the console, a password set in the app while the service
/// runs): appended to <c>events.jsonl</c> in the private Scout folder. A running engine forwards new lines to its logger,
/// so they reach the audit chain and every sink.
/// </summary>
public sealed class ScoutEventFile
{
    private readonly ScoutPaths _paths;
    private static readonly object Gate = new();

    public ScoutEventFile(ScoutPaths paths) => _paths = paths;

    private string FilePath => Path.Combine(_paths.Root, "events.jsonl");

    public void Append(BruceEvent e)
    {
        lock (Gate)
        {
            try
            {
                if (_paths.FolderProblem() is not null) return;
                byte[] line = Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(e) + "\n");
                if (!File.Exists(FilePath)) { SecretFiles.CreateProtected(FilePath, line); return; }
                if (SafePaths.FindLink(FilePath) is not null) return;
                if (new FileInfo(FilePath).Length > 4 * 1024 * 1024) { SafePaths.ReplacePrivateFile(FilePath, line); return; }
                using var fs = new FileStream(FilePath, FileMode.Append, FileAccess.Write, FileShare.Read);
                fs.Write(line, 0, line.Length);
            }
            catch { /* best effort: the caller also prints what happened */ }
        }
    }

    /// <summary>Events appended since <paramref name="offset"/>, which moves to the end of what was read.</summary>
    public IReadOnlyList<BruceEvent> ReadNew(ref long offset)
    {
        var list = new List<BruceEvent>();
        try
        {
            if (!File.Exists(FilePath) || SafePaths.FindLink(FilePath) is not null) return list;
            using var fs = new FileStream(FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < offset) offset = 0;   // the file was rotated
            fs.Seek(offset, SeekOrigin.Begin);
            using var reader = new StreamReader(fs, Encoding.UTF8);
            string rest = reader.ReadToEnd();
            int lastNewline = rest.LastIndexOf('\n');
            if (lastNewline < 0) return list;
            offset += Encoding.UTF8.GetByteCount(rest[..(lastNewline + 1)]);
            foreach (var l in rest[..lastNewline].Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                try { if (System.Text.Json.JsonSerializer.Deserialize<BruceEvent>(l) is { } e) list.Add(e); } catch { }
            }
        }
        catch { }
        return list;
    }

    public long Length() { try { return File.Exists(FilePath) ? new FileInfo(FilePath).Length : 0; } catch { return 0; } }
}
