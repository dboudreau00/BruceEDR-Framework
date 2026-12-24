using System.Text;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Security;
using BruceEDR.Telemetry;

namespace BruceEDR.Scout;

/// <summary>
/// <see cref="IScoutService"/> for a process with no Scout engine, which is every process of the core: the engine runs in
/// <c>BruceEDR.Scout.exe</c> (docs/COMPANIONS.md). It reads the config, the lockdown state, the history file and the status file the
/// companion writes, plans dry runs, and sets the password and the acknowledgements through the same stores, so none of that needs the
/// companion to be running. An unlock changes the PC, which only the companion's code does: it is asked of
/// <c>BruceEDR.Scout.exe --scout-unlock</c>, which works with its service stopped (the owner must always be able to get the PC back),
/// and says which installer feature to add when the program is not there.
/// </summary>
public sealed class ScoutService : IScoutService
{
    /// <summary>What an unlock does: the factor and the typed secret in, the answer out. The real one runs the companion's program.</summary>
    internal delegate ScoutResult UnlockHandler(ScoutPaths paths, IUnlockFactor factor, string secret, string via, Action<BruceEvent> emit, Func<DateTime> now);

    private readonly string? _configPath;
    private readonly ScoutPaths _paths;
    private readonly UnlockHandler _unlocker;
    private readonly IUnlockFactor _unlock;
    private readonly Action<BruceEvent> _emit;
    private readonly string _via;
    private readonly Func<DateTime> _now;
    private readonly string _installDirectory;
    private readonly Func<CompanionStatusReading> _companion;

    private ScoutService(string? configPath, ScoutPaths paths, UnlockHandler? unlocker, IUnlockFactor? unlock,
        Action<BruceEvent> emit, string via, Func<DateTime>? now, string? installDirectory, Func<CompanionStatusReading>? companion)
    {
        _configPath = configPath;
        _paths = paths;
        _unlocker = unlocker ?? CompanionUnlock.Run;
        _unlock = unlock ?? new PasswordUnlockFactor(paths);
        _emit = emit;
        _via = via;
        _now = now ?? (() => DateTime.UtcNow);
        _installDirectory = installDirectory ?? ScoutShared.InstallDirectory();
        _companion = companion ?? (() => CompanionStatusFile.Read(CompanionNames.Scout));
    }

    /// <summary>
    /// The service for the config at <paramref name="configPath"/>. Its events go to <c>events.jsonl</c> in the private Scout folder, which
    /// the running companion forwards to the audit log and every sink; with none running they stay there.
    /// </summary>
    public static ScoutService Offline(string configPath)
        => Offline(configPath, ScoutPaths.Machine, null, null, "the desktop app");

    /// <summary>Offline, naming the caller in its events ("BruceEDR.exe --scout-unlock").</summary>
    public static ScoutService Offline(string configPath, string via) => Offline(configPath, ScoutPaths.Machine, null, null, via);

    internal static ScoutService Offline(string configPath, ScoutPaths paths, UnlockHandler? unlocker, IUnlockFactor? unlock, string via,
        Func<DateTime>? now = null, string? installDirectory = null, Func<CompanionStatusReading>? companion = null, Action<BruceEvent>? emit = null)
    {
        var file = new ScoutEventFile(paths);
        return new ScoutService(configPath, paths, unlocker, unlock, emit ?? file.Append, via, now, installDirectory, companion);
    }

    private BruceConfig LoadConfig() => LoadConfig(out _);

    private BruceConfig LoadConfig(out bool unreadable)
    {
        unreadable = false;
        try { return ConfigLoader.Load(_configPath ?? "", strict: true); }
        catch { unreadable = true; return new BruceConfig(); }
    }

    /// <summary>
    /// What Scout does now. While the running Scout reports, its mode, switches and counts are the ones it reported: it keeps the settings
    /// it had when it refuses a changed file, so the file on disk says only what was saved. With none running, the file is all there is.
    /// </summary>
    public ScoutStatus Status()
    {
        var cfg = LoadConfig(out bool unreadable);
        cfg.Scout = ScoutShared.WithStarterRules(cfg.Scout, _installDirectory);
        var statusFile = ReadStatusFile();
        var lockdown = ScoutShared.LockdownOf(new ScoutLockdownStore(_paths), statusFile?.Status?.Lockdown?.Drift ?? Array.Empty<string>());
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
        problems.AddRange(ScoutValidation.ModeFallbacks(issues));
        if (fresh) problems.AddRange(statusFile!.Status!.Problems.Where(p => !problems.Contains(p)));
        string mode = ScoutValidation.CanonicalMode(cfg.Scout.Mode, ScoutModes.Off);
        int armed = rules.Count(r => ScoutPlanner.EffectiveMode(cfg.Scout, r) == ScoutModes.Armed);
        int dryRun = rules.Count(r => ScoutPlanner.EffectiveMode(cfg.Scout, r) == ScoutModes.DryRun);
        var running = fresh ? statusFile!.Status! : null;
        if (running is not null && (running.Mode != mode || running.AllowHostActions != cfg.Scout.AllowHostActions || running.ArmedRules != armed || running.DryRunRules != dryRun)
            && SavedBefore(statusFile!.WrittenUtc - TimeSpan.FromSeconds(10)))
            problems.Add("the running Scout has not taken over the saved settings: it refuses a config with an error in it and keeps what it had. " +
                         "What is shown here is what runs; 'BruceEDR.Scout.exe --doctor' says what is wrong with the file");
        return new ScoutStatus
        {
            Watching = fresh && statusFile!.Status!.Watching,
            // With Scout off there is nothing to watch: that is "off", not an alarm on every page, also on a PC the companion was
            // never installed on or was removed from (its last status file stays behind). A config that cannot be read is not "off".
            NotWatchingReason = fresh ? statusFile!.Status!.NotWatchingReason
                : mode == ScoutModes.Off && !unreadable ? ScoutStatus.OffReason
                : NoEngineReason(),
            EngineHost = fresh ? statusFile!.Status!.EngineHost : "",
            Mode = running?.Mode ?? mode, AllowHostActions = running?.AllowHostActions ?? cfg.Scout.AllowHostActions,
            ArmedRules = running?.ArmedRules ?? armed, DryRunRules = running?.DryRunRules ?? dryRun, InvalidRules = running?.InvalidRules ?? invalid.Count,
            Names = running?.Names ?? rules.SelectMany(r => r.Names).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            CustomCommandsSwitch = running?.CustomCommandsSwitch ?? cfg.Scout.AllowCustomCommands, CustomCommandsAcknowledged = ack,
            CustomCommandsActive = (running?.CustomCommandsSwitch ?? cfg.Scout.AllowCustomCommands) && ack && (running?.AllowHostActions ?? cfg.Scout.AllowHostActions),
            PowerOffAcknowledged = new ScoutPowerOffAckStore(_paths).IsAcknowledged, PowerOffOverrideRules = ScoutValidation.OverrideRules(cfg.Scout),
            PowerOffHeldBack = new ScoutBootLoop(_paths).Held().Select(ScoutBootLoop.Banner).ToArray(),
            // The running Scout counts with a clock that is never set back; the dates in the history are all there is without one.
            HostActionRunsLastHour = running?.HostActionRunsLastHour ?? history.Count(r => ScoutHistoryStore.AgeInCap(r, now) is not null),
            MaxHostActionRunsPerHour = running?.MaxHostActionRunsPerHour ?? cfg.Scout.MaxHostActionRunsPerHour,
            Lockdown = lockdown, LastRun = history.FirstOrDefault(), UnlockRetryAfterSeconds = _unlock.RetryAfterSeconds(now), Problems = problems
        };
    }

    /// <summary>True when the config file is older than <paramref name="whenUtc"/>, so a running Scout has had the time to take it over.</summary>
    private bool SavedBefore(DateTime whenUtc)
    {
        try { return File.GetLastWriteTimeUtc(_configPath ?? "") < whenUtc; }
        catch { return false; }
    }

    /// <summary>Why nothing is watching, from what the companion's own status file says (never from asking Windows or the pipe).</summary>
    private string NoEngineReason()
    {
        var reading = _companion();
        return "no engine is running: " + reading.Freshness switch
        {
            CompanionFreshness.Missing => "the Scout companion (BruceEDR.Scout.exe) is not installed or has never run; run the BruceEDR installer again and add the Scout feature",
            CompanionFreshness.Fresh when ScoutShared.CompanionProblem(reading) is { } said => "the Scout companion runs but does nothing: " + said,
            CompanionFreshness.Fresh => "the Scout companion is running but has not reported its state yet; wait half a minute",
            _ => "the Scout companion (the BruceEDRScout service) is not running; start it, or check 'BruceEDR.Scout.exe --doctor'"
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
        => new ScoutHistoryStore(_paths).Read(max);

    public ScoutPlan Test(ScoutRuleConfig rule, ScoutConfig scout, string processName)
    {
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
            s => ScoutShared.DescribeCommand(s, rule, processName, ctx.Account, _installDirectory, _paths, ScoutCommandPath.MachineProblem));
    }

    public IReadOnlyList<ScoutIssue> Validate(ScoutConfig scout)
    {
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
        return (reader ?? new WindowsProcessReader()).Running()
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
        return _unlocker(_paths, _unlock, password, _via, _emit, _now);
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
