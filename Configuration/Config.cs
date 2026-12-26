using System.Text.Json;
using System.Text.Json.Serialization;
using BruceEDR.Telemetry;

namespace BruceEDR.Configuration;

/// <summary>
/// The range each numeric setting may take. A value outside it is pulled to the nearest end and the loader
/// says so (an error issue naming the setting). Scores are points a process earns: a rule is worth -100 to
/// 100, so no single setting is worth more than that, and a threshold has headroom above it because a
/// process adds up the points of every rule it trips.
/// </summary>
public static class ConfigLimits
{
    /// <summary>Points for one thing: an indicator hit, a beacon, a DGA name, the signed-publisher discount, decay per interval, a watchlist score.</summary>
    public static readonly (int Min, int Max) Score = (0, 100);

    /// <summary><c>detection.warnThreshold</c>. At most 999 so that <c>quarantineThreshold</c> can be above it.</summary>
    public static readonly (int Min, int Max) WarnThreshold = (1, 999);

    /// <summary><c>detection.quarantineThreshold</c>, and above the warn threshold.</summary>
    public static readonly (int Min, int Max) QuarantineThreshold = (2, 1000);

    /// <summary>How long related events stay joined: a second to a day.</summary>
    public static readonly (int Min, int Max) CorrelationWindowSeconds = (1, 86400);

    public static readonly (int Min, int Max) ScoreDecayIntervalSeconds = (10, 86400);
    public static readonly (int Min, int Max) BeaconMinConnections = (3, 512);
    public static readonly (int Min, int Max) MaxTrackedProcesses = (128, 262144);
    public static readonly (int Min, int Max) HeartbeatIntervalSeconds = (1, 3600);

    /// <summary>The watchdog's stale window is at least three heartbeats and at most a day.</summary>
    public const int WatchdogStaleSecondsMax = 86400;

    /// <summary>A port a service without elevated rights may open, up to the last one.</summary>
    public static readonly (int Min, int Max) ControlPort = (1024, 65535);

    /// <summary>The mass-rename check: documents in the burst, its window, the note's folders, and how far apart recovery being switched off may be.</summary>
    public static readonly (int Min, int Max) MassRenameMinFiles = (3, 500);
    public static readonly (int Min, int Max) MassRenameWindowSeconds = (5, 3600);
    public static readonly (int Min, int Max) RansomNoteMinFolders = (2, 64);
    public static readonly (int Min, int Max) RecoveryInhibitedWindowSeconds = (60, 86400);

    /// <summary><c>telemetry.maxFileMegabytes</c> (0 is off) and <c>telemetry.keepFiles</c>: when the incident and audit logs roll over, and how many old files stay.</summary>
    public static readonly (int Min, int Max) MaxFileMegabytes = (0, 4096);
    public static readonly (int Min, int Max) KeepFiles = (1, LogRotation.MaxKeep);
}

public sealed class BruceConfig
{
    public DetectionConfig Detection { get; set; } = new();
    public AllowlistConfig Allowlist { get; set; } = new();
    public TelemetryConfig Telemetry { get; set; } = new();
    public ServiceConfig Service { get; set; } = new();
    public IntelConfig Intel { get; set; } = new();
    public ResponseConfig Response { get; set; } = new();
    public ApiConfig Api { get; set; } = new();
    public WatchlistConfig Watchlist { get; set; } = new();
    /// <summary>Scout: exact-name tripwires with their own switch, separate from <c>response.mode</c>. Off by default.</summary>
    public ScoutConfig Scout { get; set; } = new();
    /// <summary>Working beside antivirus and other security products (docs/AV_COEXISTENCE.md).</summary>
    public IntegrationsConfig Integrations { get; set; } = new();
    /// <summary>The local pipe the core offers to its companion programs (docs/COMPANIONS.md). On by default; nothing connects until a companion is installed.</summary>
    public CompanionsConfig Companions { get; set; } = new();

    /// <summary>
    /// Everything the loader found wrong with the file this config was read from and worked around: an
    /// unknown key, a value that was out of range and replaced, a section left null. Empty for a clean
    /// file and for a config built in code. Never written back to the file.
    /// </summary>
    [JsonIgnore]
    public IReadOnlyList<ConfigIssue> Issues { get; internal set; } = Array.Empty<ConfigIssue>();

    /// <summary>
    /// What the person should read after "Saved." about the last <see cref="ConfigLoader.Save"/> of this config, starting with a space,
    /// or "": comments that could not be kept, a name in the file that is probably a typo. Never written to the file.
    /// </summary>
    [JsonIgnore]
    public string SaveNote { get; internal set; } = "";

    /// <summary>
    /// The names in the file that are probably typos ("watchlist.entris"), without list positions, as it was read or last saved. A page
    /// that shows the default for such a setting must not write it once the name was corrected. Never written to the file.
    /// </summary>
    [JsonIgnore]
    public IReadOnlyList<string> MistypedNames { get; internal set; } = Array.Empty<string>();

    /// <summary>
    /// Makes the config safe to use: fills what the file left null, trims what it padded, and pulls
    /// out-of-range values back into range. Nothing is changed without saying so: each adjustment is
    /// added to <paramref name="issues"/> (when given) with the setting's name and what is used instead.
    /// </summary>
    public void ClampAndValidate(ICollection<ConfigIssue>? issues = null)
    {
        void Warn(string message) => issues?.Add(new ConfigIssue(ConfigSeverity.Warning, message));
        void Error(string message, string setting = "") => issues?.Add(new ConfigIssue(ConfigSeverity.Error, message) { Setting = setting });

        // A section written as null (or an array as null) is the same as one left out of the file: the
        // defaults. Left null it crashed later, in the start-up code that reads it.
        T Section<T>(T? value, string name) where T : class, new()
        {
            if (value is not null) return value;
            Warn($"'{name}' is null in the config; using the defaults for the whole section");
            return new T();
        }

        Detection = Section(Detection, "detection");
        Allowlist = Section(Allowlist, "allowlist");
        Telemetry = Section(Telemetry, "telemetry");
        Service = Section(Service, "service");
        Intel = Section(Intel, "intel");
        Response = Section(Response, "response");
        Api = Section(Api, "api");
        Watchlist = Section(Watchlist, "watchlist");
        Telemetry.Syslog = Section(Telemetry.Syslog, "telemetry.syslog");
        Telemetry.Webhook = Section(Telemetry.Webhook, "telemetry.webhook");
        Api.Control = Section(Api.Control, "api.control");
        Api.Studio = Section(Api.Studio, "api.studio");
        Scout = Section(Scout, "scout");
        SettleScout(issues);
        Integrations = Section(Integrations, "integrations");
        Integrations.SettleSecurityProducts(Warn, m => Error(m));
        Integrations.SettleScan(issues);
        Integrations.SettleSamples(issues);
        Companions = Section(Companions, "companions");
        Companions.Settle(issues);
        if (Watchlist.Entries is null)
        {
            Warn("'watchlist.entries' is null in the config; the watchlist has no entries");
            Watchlist.Entries = Array.Empty<WatchlistEntryConfig>();
        }

        ValidateAllowlist(Warn);

        // Closed sets. A value outside one used to fall back without a word (response.mode "enforse" ran in
        // monitor mode, profile "nuetral" ran as aggressive); the fallback is still the safe one, but it is said.
        Detection.Profile = Choice(Detection.Profile, "detection.profile",
            new[] { MonitoringProfiles.Aggressive, MonitoringProfiles.Neutral }, MonitoringProfiles.Aggressive, "", issues);
        Detection.MemoryScanEngine = Choice(Detection.MemoryScanEngine, "detection.memoryScanEngine",
            new[] { "builtin", "yara" }, "builtin", "", issues);
        Response.Mode = Choice(Response.Mode, "response.mode",
            new[] { ResponseModes.Monitor, ResponseModes.Enforce }, ResponseModes.Monitor,
            ", so nothing is suspended, blocked, quarantined or killed automatically", issues);
        Telemetry.Syslog.Protocol = Choice(Telemetry.Syslog.Protocol, "telemetry.syslog.protocol",
            new[] { "udp", "tcp", "tls" }, "udp", "", issues);
        Telemetry.Webhook.Envelope = Choice(Telemetry.Webhook.Envelope, "telemetry.webhook.envelope",
            new[] { WebhookEnvelopes.None, WebhookEnvelopes.SplunkHec }, WebhookEnvelopes.None, "", issues);
        OutputSettings.Settle(Telemetry, issues);
        if (!EventFormatters.TryResolve(Telemetry.Format, out _) && !string.IsNullOrWhiteSpace(Telemetry.Format))
        {
            string? near = ConfigKeyCheck.Nearest(Telemetry.Format.Trim(), EventFormatters.Names);
            issues?.Add(new ConfigIssue(ConfigSeverity.Error,
                $"'telemetry.format' is '{Telemetry.Format.Trim()}', which is not one of {List(EventFormatters.Names)}" +
                (near is null ? "" : $" (did you mean '{near}'?)") + "; using 'native'"));
            Telemetry.Format = "native";
        }
        else if (string.IsNullOrWhiteSpace(Telemetry.Format))
        {
            Warn("'telemetry.format' is empty; using 'native'");
            Telemetry.Format = "native";
        }

        // Numbers. Every one has a range, written beside the property it limits (ConfigLimits). A value outside
        // it is pulled to the nearest end and said so; before, some were rewritten in silence (quarantine 40 under
        // warn 80 became 81) and some were not checked at all (warn 100000 meant nothing ever alerted, a negative
        // indicator score subtracted points, an int-max warn overflowed so quarantine ended up under warn).
        Detection.WarnThreshold = Within(Detection.WarnThreshold, ConfigLimits.WarnThreshold, "detection.warnThreshold");
        Detection.QuarantineThreshold = Within(Detection.QuarantineThreshold, ConfigLimits.QuarantineThreshold, "detection.quarantineThreshold");
        if (Detection.QuarantineThreshold <= Detection.WarnThreshold)
        {
            // Warn is at most 999 and quarantine at most 1000, so one above warn is always in range and never overflows.
            int above = Detection.WarnThreshold + 1;
            Error($"'detection.quarantineThreshold' ({Detection.QuarantineThreshold}) is not above 'detection.warnThreshold' " +
                  $"({Detection.WarnThreshold}), so a program would be contained before it was ever warned about; using {above}", "detection.quarantineThreshold");
            Detection.QuarantineThreshold = above;
        }
        if (Detection.CorrelationWindowSeconds <= 0)
        {
            Error($"'detection.correlationWindowSeconds' is {Detection.CorrelationWindowSeconds}, which is not a window; using 30");
            Detection.CorrelationWindowSeconds = 30;
        }
        Detection.CorrelationWindowSeconds = Within(Detection.CorrelationWindowSeconds, ConfigLimits.CorrelationWindowSeconds, "detection.correlationWindowSeconds");
        Detection.TrustDiscount = Within(Detection.TrustDiscount, ConfigLimits.Score, "detection.trustDiscount");
        if (string.IsNullOrWhiteSpace(Detection.RulesPath)) Detection.RulesPath = "rules/detection";
        Detection.ScoreDecayPoints = Within(Detection.ScoreDecayPoints, ConfigLimits.Score, "detection.scoreDecayPoints");
        Detection.ScoreDecayIntervalSeconds = Within(Detection.ScoreDecayIntervalSeconds, ConfigLimits.ScoreDecayIntervalSeconds, "detection.scoreDecayIntervalSeconds");
        Detection.BeaconMinConnections = Within(Detection.BeaconMinConnections, ConfigLimits.BeaconMinConnections, "detection.beaconMinConnections");
        Detection.MaxTrackedProcesses = Within(Detection.MaxTrackedProcesses, ConfigLimits.MaxTrackedProcesses, "detection.maxTrackedProcesses");
        Detection.BeaconScore = Within(Detection.BeaconScore, ConfigLimits.Score, "detection.beaconScore");
        Detection.DgaScore = Within(Detection.DgaScore, ConfigLimits.Score, "detection.dgaScore");
        Detection.MassRenameMinFiles = Within(Detection.MassRenameMinFiles, ConfigLimits.MassRenameMinFiles, "detection.massRenameMinFiles");
        Detection.MassRenameWindowSeconds = Within(Detection.MassRenameWindowSeconds, ConfigLimits.MassRenameWindowSeconds, "detection.massRenameWindowSeconds");
        Detection.RansomNoteMinFolders = Within(Detection.RansomNoteMinFolders, ConfigLimits.RansomNoteMinFolders, "detection.ransomNoteMinFolders");
        Detection.RecoveryInhibitedWindowSeconds = Within(Detection.RecoveryInhibitedWindowSeconds, ConfigLimits.RecoveryInhibitedWindowSeconds, "detection.recoveryInhibitedWindowSeconds");
        Intel.HitScore = Within(Intel.HitScore, ConfigLimits.Score, "intel.hitScore");
        Telemetry.MaxFileMegabytes = Within(Telemetry.MaxFileMegabytes, ConfigLimits.MaxFileMegabytes, "telemetry.maxFileMegabytes");
        Telemetry.KeepFiles = Within(Telemetry.KeepFiles, ConfigLimits.KeepFiles, "telemetry.keepFiles");
        // "null" in the file would otherwise reach the policy builder as a null array.
        Detection.KernelExemptStores ??= Array.Empty<string>();
        Detection.KernelTrustedImages = (Detection.KernelTrustedImages ?? Array.Empty<KernelTrustedImageConfig>())
            .Where(t => t is not null).ToArray();
        foreach (var t in Detection.KernelTrustedImages)
        {
            t.Image ??= "";
            t.Stores ??= Array.Empty<string>();
        }

        Service.HeartbeatIntervalSeconds = Within(Service.HeartbeatIntervalSeconds, ConfigLimits.HeartbeatIntervalSeconds, "service.heartbeatIntervalSeconds");
        if (!string.IsNullOrWhiteSpace(Service.HeartbeatPath) && !Path.IsPathRooted(Service.HeartbeatPath))
            Service.HeartbeatPath = Path.Combine(AppContext.BaseDirectory, Service.HeartbeatPath);
        // The interval is at most an hour here, so three of them cannot overflow: the watchdog's window is never
        // shorter than the heartbeat it waits for (int-max seconds used to wrap it down to 30, under the interval).
        Service.WatchdogStaleSeconds = Within(Service.WatchdogStaleSeconds,
            (Service.HeartbeatIntervalSeconds * 3, ConfigLimits.WatchdogStaleSecondsMax), "service.watchdogStaleSeconds",
            "three heartbeats, so a healthy service is never called stale");
        if (string.IsNullOrWhiteSpace(Service.ServiceName)) Service.ServiceName = "BruceEDR";

        if (string.IsNullOrWhiteSpace(Response.QuarantineVaultPath)) Response.QuarantineVaultPath = "quarantine";
        Response.SafeProcessesPath ??= "";

        foreach (var w in Watchlist.Entries)
        {
            if (w is null) continue;
            // A Score entry is only meaningful with points; clamp so a hand-edited config
            // cannot make one worth more than the quarantine threshold by accident. The other
            // actions do not use the number, so it is kept in range without comment.
            bool scores = string.Equals((w.Action ?? "").Trim(), "score", StringComparison.OrdinalIgnoreCase)
                          || string.Equals((w.Action ?? "").Trim(), "points", StringComparison.OrdinalIgnoreCase);
            w.Score = scores
                ? Within(w.Score, ConfigLimits.Score, $"watchlist entry '{(w.Value ?? "").Trim()}' score", prefixed: true)
                : Math.Clamp(w.Score, ConfigLimits.Score.Min, ConfigLimits.Score.Max);
        }

        Api.Control.Port = Within(Api.Control.Port, ConfigLimits.ControlPort, "api.control.port");
        double perSecond = Api.Studio.MaxRequestsPerSecond;
        Api.Studio.MaxRequestsPerSecond = double.IsNaN(perSecond) ? 5.0 : Math.Clamp(perSecond, 0.1, 100.0);
        if (Api.Studio.MaxRequestsPerSecond != perSecond)
            Error($"'api.studio.maxRequestsPerSecond' is {perSecond}, outside 0.1 to 100; using {Api.Studio.MaxRequestsPerSecond}");
        long maxBytes = Api.Studio.MaxResponseBytes;
        Api.Studio.MaxResponseBytes = Math.Clamp(maxBytes, 4096L, 256L * 1024 * 1024);
        if (Api.Studio.MaxResponseBytes != maxBytes)
            Error($"'api.studio.maxResponseBytes' is {maxBytes}, outside 4096 to {256L * 1024 * 1024}; using {Api.Studio.MaxResponseBytes}");

        // A local function can only see what the method declared above it, so it sits at the end of the method.
        int Within(int value, (int Min, int Max) range, string setting, string? why = null, bool prefixed = false)
        {
            if (value >= range.Min && value <= range.Max) return value;
            int fixedValue = Math.Clamp(value, range.Min, range.Max);
            string subject = prefixed ? setting : $"'{setting}'";
            Error($"{subject} is {value}, outside the supported range {range.Min} to {range.Max}" +
                  (why is null ? "" : $" ({why})") + $"; using {fixedValue}", setting);
            return fixedValue;
        }
    }

    /// <summary>
    /// A setting that takes one of a few words. Returns the canonical word, or <paramref name="fallback"/> when
    /// the file has something else, which is an error that names the setting, the word typed and the nearest
    /// valid one. Only an explicit "enforce" arms automatic response; a typo stays hands-off.
    /// </summary>
    private static string Choice(string? value, string setting, IReadOnlyList<string> valid, string fallback,
        string consequence, ICollection<ConfigIssue>? issues)
    {
        string typed = (value ?? "").Trim();
        if (typed.Length == 0)
        {
            issues?.Add(new ConfigIssue(ConfigSeverity.Warning, $"'{setting}' is empty; using '{fallback}'{consequence}"));
            return fallback;
        }
        foreach (var word in valid)
            if (string.Equals(word, typed, StringComparison.OrdinalIgnoreCase)) return word;

        string? near = ConfigKeyCheck.Nearest(typed, valid);
        issues?.Add(new ConfigIssue(ConfigSeverity.Error,
            $"'{setting}' is '{typed}', which is not {List(valid)}" +
            (near is null ? "" : $" (did you mean '{near}'?)") + $"; using '{fallback}'{consequence}") { Setting = setting });
        return fallback;
    }

    /// <summary><see cref="ConfigIssue.Setting"/> of everything found in a Scout rule: those are kept in the file as they were typed.</summary>
    public const string ScoutRulesSetting = "scout.rules";

    /// <summary>
    /// The Scout part of <see cref="ClampAndValidate"/>. Every finding comes from <see cref="BruceEDR.Scout.ScoutValidation"/>,
    /// the same checks the Scout tab and <c>--selftest</c> show. Only what would crash a reader is changed here (a null
    /// list becomes empty, a null entry is dropped) and the global settings are pulled into range; a rule is never
    /// rewritten or removed, because the desktop app saves by read-modify-write and would delete it from the file. The
    /// engine skips a rule with an error, and a hot reload with any error is refused as for every other setting.
    /// </summary>
    private void SettleScout(ICollection<ConfigIssue>? issues)
    {
        var found = BruceEDR.Scout.ScoutValidation.Validate(Scout, BruceEDR.Scout.ScoutValidationContext.ForMachine(Response));
        foreach (var f in found)
            issues?.Add(new ConfigIssue(f.Severity == BruceEDR.Scout.ScoutIssueSeverity.Error ? ConfigSeverity.Error : ConfigSeverity.Warning,
                f.Message) { Setting = f.RuleId.Length > 0 || f.Field == "rules" ? ScoutRulesSetting : "scout." + f.Field });

        Scout.Mode = BruceEDR.Scout.ScoutValidation.CanonicalMode(Scout.Mode, ScoutModes.Off);
        Scout.CooldownSeconds = Math.Clamp(Scout.CooldownSeconds, ScoutLimits.CooldownSeconds.Min, ScoutLimits.CooldownSeconds.Max);
        Scout.MaxHostActionRunsPerHour = Math.Clamp(Scout.MaxHostActionRunsPerHour,
            ScoutLimits.MaxHostActionRunsPerHour.Min, ScoutLimits.MaxHostActionRunsPerHour.Max);
        Scout.Rules = (Scout.Rules ?? Array.Empty<ScoutRuleConfig>()).Where(r => r is not null).ToArray();
        foreach (var rule in Scout.Rules)
        {
            rule.Names ??= Array.Empty<string>();
            rule.Steps = (rule.Steps ?? Array.Empty<ScoutStepConfig>()).Where(s => s is not null).ToArray();
        }
    }

    private static string List(IReadOnlyList<string> words)
        => words.Count == 1 ? $"'{words[0]}'"
            : string.Join(", ", words.Take(words.Count - 1).Select(w => $"'{w}'")) + $" or '{words[^1]}'";

    /// <summary>
    /// Who is trusted must never be decided by a typo. A null list used to mean "trust nobody" (the check
    /// threw, and the catch answered no), a name with a space on the end never matched, and neither said so:
    /// every Microsoft program lost its trust discount and nothing told the operator why.
    /// </summary>
    private void ValidateAllowlist(Action<string> warn)
    {
        if (Allowlist.Publishers is null)
        {
            Allowlist.Publishers = new AllowlistConfig().Publishers;
            warn("'allowlist.publishers' is null; using the default trusted publishers (" +
                 string.Join(", ", Allowlist.Publishers) + ")");
        }
        if (Allowlist.Thumbprints is null)
        {
            Allowlist.Thumbprints = Array.Empty<string>();
            warn("'allowlist.thumbprints' is null; no thumbprints are pinned");
        }
        Allowlist.Publishers = CleanNames(Allowlist.Publishers, "allowlist.publishers", warn);
        Allowlist.Thumbprints = CleanNames(Allowlist.Thumbprints, "allowlist.thumbprints", warn);

        bool bySigner = Allowlist.AllowSubjectMatch && Allowlist.Publishers.Length > 0;
        if (!bySigner && Allowlist.Thumbprints.Length == 0)
            warn(Allowlist.Publishers.Length == 0
                ? "no program is trusted: 'allowlist.publishers' and 'allowlist.thumbprints' are both empty, so every program, " +
                  "Microsoft's included, is scored as untrusted"
                : "no program is trusted: 'allowlist.allowSubjectMatch' is off and 'allowlist.thumbprints' is empty, " +
                  "so the publishers named are never used and every program is scored as untrusted");
    }

    private static string[] CleanNames(string[] names, string setting, Action<string> warn)
    {
        var clean = new List<string>(names.Length);
        foreach (var name in names)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                warn($"'{setting}' has a blank entry; it was dropped");
                continue;
            }
            string trimmed = name.Trim();
            if (trimmed != name)
                warn($"'{setting}' entry '{name}' had spaces around it; using '{trimmed}'");
            if (!clean.Contains(trimmed, StringComparer.OrdinalIgnoreCase)) clean.Add(trimmed);
        }
        return clean.ToArray();
    }
}

public sealed class DetectionConfig
{
    public int WarnThreshold { get; set; } = 40;
    public int QuarantineThreshold { get; set; } = 70;

    /// <summary>
    /// <c>aggressive</c> (the default, and how every version before profiles behaves) or <c>neutral</c>: a program
    /// reading a folder named after itself is not flagged for it. The set-up screen also fills the two scores above
    /// from the profile; they stay editable. See <see cref="MonitoringProfiles"/>.
    /// </summary>
    public string Profile { get; set; } = MonitoringProfiles.Aggressive;

    public int CorrelationWindowSeconds { get; set; } = 30;
    public bool AutoKill { get; set; } = false;
    public int TrustDiscount { get; set; } = 30;
    public string MemoryScanEngine { get; set; } = "builtin";   // "builtin" | "yara"
    public string YaraRulesPath { get; set; } = "rules";
    public bool KernelBlocking { get; set; } = false;           // enforce via minifilter if installed

    /// <summary>
    /// Stores the minifilter leaves unguarded, by name (chrome, edge, firefox, electrum,
    /// exodus, discord, discordptb, discordcanary). A program installed per user cannot be trusted by its path, so with
    /// blocking on it is refused its own store; exempting the store keeps it working. Every
    /// store not named here is guarded, including any a later version adds.
    /// </summary>
    public string[] KernelExemptStores { get; set; } = Array.Empty<string>();

    /// <summary>
    /// Programs the minifilter lets into guarded stores beside each store's owner, such as a
    /// backup agent. An image is refused unless only administrators can change it and the
    /// folders above it.
    /// </summary>
    public KernelTrustedImageConfig[] KernelTrustedImages { get; set; } = Array.Empty<KernelTrustedImageConfig>();

    // --- v2 -----------------------------------------------------------------

    /// <summary>Directory of declarative JSON detection rules, hot-reloaded with the config.</summary>
    public string RulesPath { get; set; } = "rules/detection";
    /// <summary>
    /// Directory of Sigma rules (YAML), translated and loaded beside the JSON packs and reloaded with them. Blank turns
    /// Sigma rules off. A file a standard user can change is not loaded. See docs/DETECTION_LAB.md.
    /// </summary>
    public string SigmaRulesPath { get; set; } = "rules/sigma";
    /// <summary>Load the JSON rule packs at all. Off means builtin C# rules only.</summary>
    public bool EnableRuleEngine { get; set; } = true;

    /// <summary>
    /// Exceptions: one rule (a pack rule, a Sigma rule or a built-in check, by its id) stops counting for one program,
    /// and every other rule keeps watching it. Narrower than allowing the program, which stops all scoring. Kept in this
    /// file, so an upgrade does not undo them, and reloaded with it. See <see cref="Detection.DetectionExceptionList"/>
    /// for what an entry must name.
    /// </summary>
    public DetectionExceptionConfig[] Exceptions { get; set; } = Array.Empty<DetectionExceptionConfig>();
    /// <summary>
    /// Points shed per decay interval from a process that has gone quiet. Without decay a
    /// long-lived process accumulates score forever and eventually trips on noise alone.
    /// 0 disables decay (the pre-v2 behaviour).
    /// </summary>
    public int ScoreDecayPoints { get; set; } = 5;
    public int ScoreDecayIntervalSeconds { get; set; } = 300;
    /// <summary>Contained processes never decay; only un-contained ones cool off.</summary>
    public bool EnableScoreDecay { get; set; } = true;

    public bool EnableBeaconDetection { get; set; } = true;

    /// <summary>
    /// Statically analyse each process image (PE sections, entropy, imphash, packer
    /// indicators, suspicious imports). Runs off the detection thread and is cached per
    /// path, but it does read the binary, so it can be turned off on IO-constrained hosts.
    /// </summary>
    public bool EnablePeAnalysis { get; set; } = true;

    /// <summary>
    /// Score resolved DNS names for DGA, dynamic-DNS and tunnelling shape. Turn off if the
    /// heuristic is noisy against your estate's CDN or cloud hostnames -- it scores, it does
    /// not convict, but on some fleets it scores often.
    /// </summary>
    public bool EnableDomainAnalysis { get; set; } = true;
    public int BeaconMinConnections { get; set; } = 6;
    /// <summary>Score added once when a process is judged to be beaconing.</summary>
    public int BeaconScore { get; set; } = 35;

    /// <summary>Score added for a domain that scores as likely DGA.</summary>
    public int DgaScore { get; set; } = 25;

    /// <summary>Enable the registry / DNS / AMSI / process-access ETW monitors.</summary>
    public bool EnableExtendedMonitors { get; set; } = true;

    /// <summary>Hard cap on tracked process profiles, so telemetry floods cannot exhaust memory.</summary>
    public int MaxTrackedProcesses { get; set; } = 16384;

    /// <summary>
    /// The mass-rename check (ransomware encrypting the user's documents): how many documents under a user folder one
    /// program must rename, or replace with a copy under a new extension, within <see cref="MassRenameWindowSeconds"/>,
    /// before it looks for a new extension on them or the same note in <see cref="RansomNoteMinFolders"/> folders.
    /// Read when monitoring starts.
    /// </summary>
    public int MassRenameMinFiles { get; set; } = 10;
    public int MassRenameWindowSeconds { get; set; } = 60;
    public int RansomNoteMinFolders { get; set; } = 3;
    /// <summary>How far apart switching off Windows recovery and a mass rename by the same program (or the one that started it) count as one attack.</summary>
    public int RecoveryInhibitedWindowSeconds { get; set; } = 3600;
}

/// <summary>One detection.kernelTrustedImages entry.</summary>
public sealed class KernelTrustedImageConfig
{
    /// <summary>Full path of the executable, e.g. C:\Program Files\Vendor\agent.exe.</summary>
    public string Image { get; set; } = "";
    /// <summary>Store names it may open; empty means every guarded store.</summary>
    public string[] Stores { get; set; } = Array.Empty<string>();
}

/// <summary>
/// Operator-defined "if you see this, act" list. This is the custom-detection surface:
/// the JSON rule packs describe behaviour, this names specific binaries an operator has
/// decided do not belong on their estate (red-team tooling, unapproved remote access,
/// a hash pulled from an incident report).
/// </summary>
public sealed class WatchlistConfig
{
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Emit an alert for a hit even when the action is only <c>score</c> and the process
    /// never crosses a threshold. Operators generally want to know their named binary ran,
    /// regardless of whether it earned enough points to be contained.
    /// </summary>
    public bool AlertOnEveryHit { get; set; } = true;

    public WatchlistEntryConfig[] Entries { get; set; } = Array.Empty<WatchlistEntryConfig>();
}

/// <summary>One watchlist rule as it appears in bruce.config.json.</summary>
public sealed class WatchlistEntryConfig
{
    /// <summary><c>name</c> | <c>path</c> | <c>hash</c> | <c>cmdline</c>.</summary>
    public string Match { get; set; } = "name";
    /// <summary>The process name, path fragment, SHA-256 or command-line fragment to look for.</summary>
    public string Value { get; set; } = "";
    /// <summary>
    /// <c>quarantine</c> | <c>warn</c> | <c>score</c> | <c>allow</c>. Required: an entry with no action is
    /// rejected, never assumed to be <c>quarantine</c>.
    /// </summary>
    public string Action { get; set; } = "";
    /// <summary>Points added when <see cref="Action"/> is <c>score</c>.</summary>
    public int Score { get; set; } = 50;
    /// <summary>Why this is on the list. Carried into the alert and the audit log.</summary>
    public string Note { get; set; } = "";
    /// <summary>Optional ATT&amp;CK technique ids to attribute to a hit.</summary>
    public string[] Techniques { get; set; } = Array.Empty<string>();
    public bool Enabled { get; set; } = true;
    /// <summary>
    /// Optional, for a <c>path</c> entry: the publisher whose valid signature the file must carry for the entry to match.
    /// Lets an allow entry name a program in a folder a standard user can write (a per-user install) and still survive the
    /// program's updates, which a SHA-256 does not, while a different or unsigned file put at that path does not match.
    /// </summary>
    public string Signer { get; set; } = "";
}

/// <summary>One exception: <see cref="Rule"/> stops counting for the program the other fields name.</summary>
public sealed class DetectionExceptionConfig
{
    /// <summary>
    /// The id of the rule or built-in check, as a reason shows it (for example <c>builtin-beacon</c>). <c>credential-stores</c> stands for
    /// every rule about credential stores and needs <see cref="Folder"/>.
    /// </summary>
    public string Rule { get; set; } = "";
    /// <summary>The program's full image path. Variables that are the same for every user expand (<c>%ProgramFiles%</c>); per-user ones (<c>%TEMP%</c>) are refused. Required unless <see cref="Sha256"/> is given.</summary>
    public string Path { get; set; } = "";
    /// <summary>The publisher whose valid signature the program must carry. Required with a path a standard user can write, unless <see cref="Sha256"/> is given.</summary>
    public string Signer { get; set; } = "";
    /// <summary>The SHA-256 of the program's file. Matches only that build: an update needs a new exception.</summary>
    public string Sha256 { get; set; } = "";
    /// <summary>Optional: the full image path of the program that must have started it.</summary>
    public string Parent { get; set; } = "";
    /// <summary>The publisher whose valid signature the parent must carry. Required with a parent in a folder a standard user can write.</summary>
    public string ParentSigner { get; set; } = "";
    /// <summary>Optional: text its command line must contain (case is ignored).</summary>
    public string CommandLineContains { get; set; } = "";
    /// <summary>
    /// With the rule <c>credential-stores</c>: the full path of the one folder whose credential stores the program may read, for example the
    /// profile folder of an unsigned browser. The rules count for every other folder.
    /// </summary>
    public string Folder { get; set; } = "";
    /// <summary>Why the exception exists. Shown on the Watchlist page and in the reason the engine records.</summary>
    public string Note { get; set; } = "";
    public bool Enabled { get; set; } = true;
}

public sealed class IntelConfig
{
    /// <summary>
    /// Directory of operator-supplied indicator feeds (*.txt / *.ioc / *.csv). Kept
    /// separate from the Intel/ source folder so an operator dropping files here can
    /// never collide with shipped code.
    /// </summary>
    public string FeedPath { get; set; } = "intel/feeds";
    public bool Enabled { get; set; } = true;
    /// <summary>Score added when an image hash, domain or address matches a loaded feed.</summary>
    public int HitScore { get; set; } = 60;
}

/// <summary>Values for <see cref="ResponseConfig.Mode"/>.</summary>
public static class ResponseModes
{
    public const string Monitor = "monitor";
    public const string Enforce = "enforce";
}

public sealed class ResponseConfig
{
    /// <summary>
    /// "monitor" (the default): detect, score and log what the playbook WOULD do, but never
    /// suspend, firewall-block, quarantine, kill or isolate anything automatically.
    /// "enforce": run the playbook. Any other value is treated as monitor. Actions an
    /// analyst takes by hand (GUI buttons, console commands) are not affected.
    /// </summary>
    public string Mode { get; set; } = ResponseModes.Monitor;

    /// <summary>True only for an explicit "enforce".</summary>
    [JsonIgnore]
    public bool IsEnforcing
        => string.Equals(Mode?.Trim(), ResponseModes.Enforce, StringComparison.OrdinalIgnoreCase);

    /// <summary>Encrypt quarantined files at rest so a payload cannot simply be re-run.</summary>
    public bool UseEncryptedVault { get; set; } = true;
    public string QuarantineVaultPath { get; set; } = "quarantine";
    /// <summary>Path to a JSON playbook. Empty uses the built-in default playbook.</summary>
    public string PlaybookPath { get; set; } = "";
    /// <summary>Where CollectTriage playbook actions write their forensic zip.</summary>
    public string TriageOutputPath { get; set; } = "triage";
    /// <summary>
    /// Folder of *.json lists of programs never suspended, firewalled or killed (detection still
    /// reports them). Read at startup; empty turns the lists off. See safe-processes\README.md.
    /// </summary>
    public string SafeProcessesPath { get; set; } = "safe-processes";
    /// <summary>Addresses that stay reachable when the host is isolated (management/RDP/AD).</summary>
    public string[] IsolationAllowlist { get; set; } = Array.Empty<string>();

    /// <summary>
    /// Permit playbook rules to execute <c>IsolateHost</c>. Default false: having the
    /// action in a playbook JSON is not enough on its own — that is how a mis-copied
    /// playbook locks a fleet out of RDP/WinRM. The interactive console <c>isolate</c>
    /// command is unaffected (it already requires typing yes). Empty allowlists are
    /// still refused by <see cref="BruceEDR.Response.NetworkIsolation"/> regardless.
    /// </summary>
    public bool AllowPlaybookIsolation { get; set; } = false;
}

/// <summary>Configuration for both halves of the API feature: the control plane and API Studio.</summary>
public sealed class ApiConfig
{
    public ControlApiConfig Control { get; set; } = new();
    public ApiStudioConfig Studio { get; set; } = new();
    /// <summary>Build the observed endpoint inventory from network + DNS telemetry.</summary>
    public bool EnableSurfaceInventory { get; set; } = true;
}

public sealed class ControlApiConfig
{
    /// <summary>Off by default. The control plane is an attack surface; opt in deliberately.</summary>
    public bool Enabled { get; set; } = false;
    /// <summary>Loopback only. A non-loopback address is refused at startup.</summary>
    public string Address { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 8787;
    /// <summary>Bearer token. Empty means "generate a random one and log it once at startup".</summary>
    public string Token { get; set; } = "";
    /// <summary>Allow resume/suspend/kill over HTTP. Separate switch: read-only is the safe default.</summary>
    public bool AllowActions { get; set; } = false;
}

public sealed class ApiStudioConfig
{
    /// <summary>Hosts API Studio may send to. Nothing is reachable until this is populated.</summary>
    public string[] AllowedHosts { get; set; } = { "localhost", "127.0.0.1" };
    /// <summary>Permit verbs that can change something (POST, PUT, PATCH, DELETE, PURGE, ...). Read-only probing is the default.</summary>
    public bool AllowMutatingMethods { get; set; } = false;
    public bool AllowInsecureHttp { get; set; } = false;
    public double MaxRequestsPerSecond { get; set; } = 5.0;
    public long MaxResponseBytes { get; set; } = 8L * 1024 * 1024;
    /// <summary>
    /// Directory that File-kind request bodies may be read from (relative paths resolve
    /// against the agent directory). Empty, the default, disables file bodies entirely:
    /// an imported collection can name any path, and this process is elevated.
    /// </summary>
    public string FileBodyRoot { get; set; } = "";
}

public sealed class AllowlistConfig
{
    public string[] Publishers { get; set; } = { "Microsoft Windows", "Microsoft Corporation" };
    public string[] Thumbprints { get; set; } = Array.Empty<string>();
    /// <summary>
    /// When true, a valid Authenticode chain whose signer <c>SimpleName</c> equals an
    /// entry in <see cref="Publishers"/> is trusted. Weaker than thumbprint pinning:
    /// prefer populating <see cref="Thumbprints"/> and setting this false on production.
    /// </summary>
    public bool AllowSubjectMatch { get; set; } = true;
    // NOTE: there is deliberately no requireValidChain setting. Trust ALWAYS requires a
    // cryptographically valid Authenticode chain; a flag that appeared to relax that was
    // never honoured and has been removed (an old config carrying it still loads).
    public bool CheckRevocation { get; set; } = false;
}

public sealed class TelemetryConfig
{
    public string JsonlPath { get; set; } = "incidents.jsonl";
    public string AuditPath { get; set; } = "audit.log";
    public SyslogConfig Syslog { get; set; } = new();
    public WebhookConfig Webhook { get; set; } = new();

    /// <summary>
    /// Wire format for the JSONL/syslog/webhook sinks: <c>native</c>, <c>ecs</c>
    /// (Elastic Common Schema 8.x), <c>ocsf</c> (OCSF 1.1 Detection Finding) or <c>cef</c>.
    /// The audit chain always uses the native shape so its hashes stay comparable.
    /// </summary>
    public string Format { get; set; } = "native";

    /// <summary>Serve Prometheus metrics from the control API's /metrics route.</summary>
    public bool EnableMetrics { get; set; } = true;

    /// <summary>
    /// Save the process tree and file history of each run when monitoring stops, so it can be opened
    /// later in the process map, the file map and Insights. The files hold command lines and paths,
    /// so the folder is locked to SYSTEM, Administrators and the account that ran the agent.
    /// </summary>
    public bool SaveSessions { get; set; } = true;

    /// <summary>Where sessions go. Empty uses <c>%ProgramData%\BruceEDR\sessions</c> (the desktop app keeps its own under <c>%LOCALAPPDATA%\BruceEDR</c>).</summary>
    public string SessionsPath { get; set; } = "";

    /// <summary>How many sessions to keep; older ones are deleted on each save.</summary>
    public int SessionsKept { get; set; } = 30;

    /// <summary>
    /// The size, in megabytes, at which the incident log and the audit log roll over: the file is renamed with a number
    /// (<c>incidents.1.jsonl</c>, <c>audit.1.log</c>; older ones move up one) and a new one starts. 0 turns this off, and the files
    /// then grow without limit. Read when monitoring starts.
    /// </summary>
    public int MaxFileMegabytes { get; set; } = 64;

    /// <summary>How many rolled-over files of each log are kept (1 to 100); the oldest is deleted when another rolls over.</summary>
    public int KeepFiles { get; set; } = 5;
}

public sealed class SyslogConfig
{
    public bool Enabled { get; set; } = false;
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 514;
    /// <summary>
    /// <c>udp</c>, <c>tcp</c> (one message per line) or <c>tls</c> (RFC 5425: TLS, each message prefixed with its
    /// length). Only <c>tls</c> is encrypted; its registered port is 6514.
    /// </summary>
    public string Protocol { get; set; } = "udp";   // "udp" | "tcp" | "tls"
    public string AppName { get; set; } = "BruceEDR";

    /// <summary>
    /// <c>tls</c> only. On (the default), the server's certificate must chain to a root this PC trusts and carry the
    /// name in <see cref="Host"/> (or <see cref="TlsServerName"/>). Off, any certificate is accepted: the events are
    /// encrypted, but anyone on the network path can pose as the server. Prefer <see cref="TlsCertificateSha256"/>
    /// for a lab server with a self-signed certificate.
    /// </summary>
    public bool TlsValidateCertificate { get; set; } = true;

    /// <summary><c>tls</c> only. The name the server's certificate must carry, when it is not <see cref="Host"/> (a host given as an address).</summary>
    public string TlsServerName { get; set; } = "";

    /// <summary>
    /// <c>tls</c> only. The SHA-256 fingerprint of the one certificate the server must present (64 hex characters;
    /// colons and spaces are ignored). When set, that exact certificate is accepted and no other, whatever the
    /// trust store says: the way to use a self-signed certificate without turning validation off.
    /// </summary>
    public string TlsCertificateSha256 { get; set; } = "";
}

/// <summary>The body shapes the webhook can send; see <see cref="WebhookConfig.Envelope"/>.</summary>
public static class WebhookEnvelopes
{
    /// <summary>The event as rendered by <c>telemetry.format</c>, nothing around it.</summary>
    public const string None = "none";
    /// <summary>Splunk HTTP Event Collector: <c>{"time":..,"host":..,"source":..,"sourcetype":..,"event":..}</c>.</summary>
    public const string SplunkHec = "splunk-hec";
}

public sealed class WebhookConfig
{
    public bool Enabled { get; set; } = false;
    public string Url { get; set; } = "";

    /// <summary>
    /// Extra request headers that are not secrets (a routing or tenant header). The config file can be read by every
    /// user of the PC, so a header that looks like a credential is refused here: use <see cref="SecretHeader"/>.
    /// </summary>
    public WebhookHeaderConfig[] Headers { get; set; } = Array.Empty<WebhookHeaderConfig>();

    /// <summary>The header that carries the secret, for example <c>Authorization</c>. Empty sends no secret header.</summary>
    public string SecretHeader { get; set; } = "";

    /// <summary>Text put before the secret in the header value, for example <c>"Splunk "</c>, <c>"Bearer "</c> or <c>"ApiKey "</c>.</summary>
    public string SecretPrefix { get; set; } = "";

    /// <summary>
    /// Where the secret comes from: a file only SYSTEM and Administrators can read. <c>BruceEDR.exe
    /// --set-webhook-secret</c> creates it at the default place; write that path here. A file other users can read or
    /// change is refused. Used before <see cref="SecretEnv"/> when both are set.
    /// </summary>
    public string SecretFile { get; set; } = "";

    /// <summary>
    /// Where the secret comes from: the name of an environment variable of the agent's process. Weaker than
    /// <see cref="SecretFile"/> on Windows, where a machine-wide variable can be read by every user.
    /// </summary>
    public string SecretEnv { get; set; } = "";

    /// <summary>
    /// Off (the default), the secret header is only ever sent over https, or over http to this PC itself. On, it is
    /// also sent over plain http to another machine, where anyone on the network path can read it.
    /// </summary>
    public bool AllowSecretOverHttp { get; set; } = false;

    /// <summary><c>none</c> (the event as <c>telemetry.format</c> renders it) or <c>splunk-hec</c> (wrapped for Splunk's HTTP Event Collector).</summary>
    public string Envelope { get; set; } = WebhookEnvelopes.None;

    /// <summary><c>splunk-hec</c> only. The sourcetype; empty uses <c>bruceedr:&lt;format&gt;</c>, which the shipped Splunk props match.</summary>
    public string HecSourcetype { get; set; } = "";

    /// <summary><c>splunk-hec</c> only. The source.</summary>
    public string HecSource { get; set; } = "bruceedr";

    /// <summary><c>splunk-hec</c> only. The index; empty leaves it to the token's default index.</summary>
    public string HecIndex { get; set; } = "";
}

/// <summary>One extra webhook request header. An array of these, like every other list in the config.</summary>
public sealed class WebhookHeaderConfig
{
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
}

public sealed class ServiceConfig
{
    public string ServiceName { get; set; } = "BruceEDR";
    public string HeartbeatPath { get; set; } =
        Path.Combine(Environment.GetEnvironmentVariable("ProgramData") ?? @"C:\ProgramData",
                     "BruceEDR", "heartbeat");
    public int HeartbeatIntervalSeconds { get; set; } = 5;
    public int WatchdogStaleSeconds { get; set; } = 30;
}

public static class ConfigLoader
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        WriteIndented = true
    };

    /// <summary>
    /// Null when the config file at <paramref name="path"/> can only be changed (or, if it is
    /// missing, created) by SYSTEM, Administrators or TrustedInstaller; otherwise why not. The
    /// file decides the response mode, kernel blocking and its exemptions, the control token and
    /// its allowed actions, and the rule, feed and safe-process paths, and the service hot-reloads
    /// it as SYSTEM: a file a standard user can write is a way to disarm or drive the agent.
    /// Uses <see cref="BruceEDR.Driver.KernelPolicy.WriteRiskOfNearest"/>, the check trusted images
    /// and safe-process lists already pass. Off Windows there are no ACLs to read and the answer
    /// is null unless a <paramref name="writeRisk"/> is supplied (tests).
    /// </summary>
    public static string? TrustProblem(string path, Func<string, string?>? writeRisk = null)
    {
        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception ex) { return $"config path '{path}' is invalid ({ex.Message})"; }

        if (writeRisk is null)
        {
            if (!OperatingSystem.IsWindows()) return null;
            writeRisk = BruceEDR.Driver.KernelPolicy.WriteRiskOfNearest;
        }
        if (BruceEDR.Security.SafePaths.FindLink(full) is { } link)
            return $"config '{full}' is reached through a link ({link})";
        return writeRisk(full) is { } risk ? $"config '{full}' is not admin-only: {risk}" : null;
    }

    /// <summary>How long a start, and a reload, waits for a config another program holds open.</summary>
    internal static readonly TimeSpan StartPatience = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Start-up loader. A MISSING file is a first run and yields defaults with a warning.
    /// A file that exists but cannot be parsed is refused when <paramref name="strict"/>
    /// (the default): starting an EDR on factory defaults because the operator's config
    /// was truncated mid-save would silently drop their watchlist, thresholds and
    /// control-plane settings, which is a fail-open dressed up as resilience. The
    /// watchdog passes <c>strict:false</c> because it must keep running regardless.
    /// Whatever the loader had to work around in a file it did load is returned in
    /// <see cref="BruceConfig.Issues"/>, and each finding is also passed to <paramref name="warn"/>.
    /// </summary>
    /// <param name="patience">How long to wait for a file another program holds open: a start waits a few seconds rather than fail on it.</param>
    public static BruceConfig Load(string path, Action<string>? warn = null, bool strict = true, TimeSpan patience = default)
    {
        if (!File.Exists(path))
            return Defaults($"config '{path}' not found; using defaults", ConfigSeverity.Warning, warn, firstRun: true);

        BruceConfig cfg;
        try
        {
            var json = new BruceEDR.Security.HeldFiles(patience).ReadAllText(path);
            cfg = JsonSerializer.Deserialize<BruceConfig>(json, Options)
                  ?? throw new JsonException("document is empty or null");
            Settle(cfg, json);
        }
        catch (Exception ex) when (!strict)
        {
            return Defaults($"config load failed ({ex.Message}); using defaults", ConfigSeverity.Error, warn);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"config '{path}' exists but could not be parsed: {ex.Message}. " +
                "Refusing to start on default (disarmed) policy. Fix the file, or delete it to start from defaults.", ex);
        }

        Report(cfg, warn);
        return cfg;
    }

    /// <summary>A config of defaults that carries the one reason it is not the operator's own.</summary>
    /// <param name="firstRun">
    /// There is no file, so there is no earlier behaviour to keep: it is the posture a new install ships, as the shipped config has it.
    /// A file that is there and names no profile, or cannot be read, keeps the property defaults.
    /// </param>
    private static BruceConfig Defaults(string message, ConfigSeverity severity, Action<string>? warn, bool firstRun = false)
    {
        var def = new BruceConfig();
        if (firstRun)
        {
            var preset = MonitoringProfiles.NewInstall;
            def.Detection.Profile = preset.Id;
            def.Detection.WarnThreshold = preset.WarnAt;
            def.Detection.QuarantineThreshold = preset.ContainAt;
        }
        def.ClampAndValidate();
        def.Issues = new[] { new ConfigIssue(severity, message) };
        Report(def, warn);
        return def;
    }

    /// <summary>Validates a freshly read config and attaches what was wrong with it to <see cref="BruceConfig.Issues"/>.</summary>
    private static void Settle(BruceConfig cfg, string json)
    {
        var issues = new List<ConfigIssue>(ConfigKeyCheck.Inspect(json));
        issues.AddRange(SampleSettings.InspectJson(json));
        cfg.ClampAndValidate(issues);
        cfg.Issues = issues;
        cfg.MistypedNames = NamesIn(issues);
    }

    /// <summary>Hands every issue to the caller's callback. A callback that throws must not fail the load.</summary>
    private static void Report(BruceConfig cfg, Action<string>? warn)
    {
        if (warn is null) return;
        foreach (var issue in cfg.Issues)
        {
            try { warn(issue.Message); } catch { /* a logging callback must not break loading */ }
        }
    }

    /// <summary>
    /// Strict loader for hot-reload: returns false (and leaves <paramref name="config"/>
    /// as a throwaway default) when the file is missing, unparsable, or partially written,
    /// or holds a value that had to be replaced (an <see cref="ConfigIssue.IsError"/> issue),
    /// so the caller can KEEP its current tuned posture/allowlist instead of silently
    /// reverting to defaults. Use Load (not this) for first-time startup.
    /// </summary>
    public static bool TryLoad(string path, out BruceConfig config, Action<string>? warn = null)
    {
        try
        {
            if (!File.Exists(path))
            {
                warn?.Invoke($"config '{path}' missing on reload; keeping current config");
                config = new BruceConfig();
                return false;
            }
            var json = new BruceEDR.Security.HeldFiles(StartPatience).ReadAllText(path);
            var cfg = JsonSerializer.Deserialize<BruceConfig>(json, Options);
            if (cfg is null)
            {
                warn?.Invoke("config reload parsed to null; keeping current config");
                config = new BruceConfig();
                return false;
            }
            Settle(cfg, json);
            Report(cfg, warn);
            if (cfg.Issues.Any(i => i.IsError))
            {
                // A running agent keeps what it has: applying "monitor" because "enforce" was mistyped would
                // quietly disarm it, and applying a clamped number would run something nobody wrote.
                warn?.Invoke("config reload refused: a setting above could not be used; keeping current config");
                config = new BruceConfig();
                return false;
            }
            config = cfg;
            return true;
        }
        catch (Exception ex)
        {
            warn?.Invoke($"config reload parse failed ({ex.Message}); keeping current config");
            config = new BruceConfig();
            return false;
        }
    }

    /// <summary>
    /// The config for a read-change-write editor, or a refusal. A value that could not be used is already replaced in what
    /// <see cref="Load"/> returns, so writing it back put the replacement into the file: response.mode "enforse" became "monitor", the
    /// running engine then took the file, and enforcement was off without a word. Such a file is not written; the person is told what
    /// to correct in it. A mistyped NAME does not refuse: a save leaves it where it is, and says that it has no effect.
    /// </summary>
    /// <param name="rewritten">Settings the editor writes itself, or that are kept as typed; what is wrong with those does not refuse.</param>
    public static BruceConfig LoadToEdit(string path, params string[] rewritten)
    {
        var config = Load(path);
        return EditProblem(config, path, rewritten) is { } problem ? throw new InvalidOperationException(problem) : config;
    }

    /// <summary>Why a config read from <paramref name="path"/> must not be written back, or null (<see cref="LoadToEdit"/>).</summary>
    public static string? EditProblem(BruceConfig config, string path, params string[] rewritten)
        => config.Issues.FirstOrDefault(i => i.IsError && !rewritten.Contains(i.Setting, StringComparer.Ordinal)) is not { } issue
            ? null
            // A rule stays in the file as typed, so nothing would be lost, but the change would not take effect either.
            : issue.Setting == BruceConfig.ScoutRulesSetting
            ? $"{Path.GetFileName(path)} has a mistake in a Scout rule: {issue.Message}. While it is there a running BruceEDR refuses " +
              "the whole file, so this change would not take effect. Correct the rule on the Scout page or in the file first."
            : $"{Path.GetFileName(path)} has a mistake in it, and saving would write over what was typed: " +
              $"{issue.Message}. Correct it in the file first.";

    public static void WriteTemplate(string path)
    {
        try { File.WriteAllText(path, JsonSerializer.Serialize(new BruceConfig(), Options)); }
        catch { /* best effort */ }
    }

    /// <summary>
    /// Persist a config to disk (used by every editor in the app). Throws on failure. Only what differs from the file is changed in it
    /// (<see cref="ConfigPatch"/>); a file that cannot be changed that way is written whole, and <see cref="BruceConfig.SaveNote"/> says
    /// that its comments and unknown settings are gone. The text goes into a new file beside the config,
    /// is flushed to the disk and then takes the config's place in one step, keeping its permissions. Writing into the file itself
    /// emptied it first: a crash or power cut during a save lost the operator's policy, and a program reading it then saw nothing.
    /// </summary>
    public static void Save(BruceConfig config, string path)
    {
        config.ClampAndValidate();
        string full = Path.GetFullPath(path);
        // A file that cannot be read now fails the save: writing over it would drop comments nobody was told about.
        byte[]? file = File.Exists(full) ? new BruceEDR.Security.HeldFiles(TimeSpan.FromSeconds(2)).ReadAllBytes(full) : null;
        var (content, note) = Content(config, file, Path.GetFileName(full));
        string temp = full + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(content, 0, content.Length);
                stream.Flush(flushToDisk: true);
            }
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    if (File.Exists(full)) File.Replace(temp, full, destinationBackupFileName: null);
                    else File.Move(temp, full);
                    config.SaveNote = note;
                    config.MistypedNames = NamesIn(ConfigKeyCheck.Inspect(ConfigPatch.Decode(content)));
                    return;
                }
                // Somebody is reading the config at this moment (the engine, the app, a scanner): that passes.
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt < 40) { Thread.Sleep(50); }
            }
        }
        finally
        {
            try { File.Delete(temp); } catch { /* left beside the config; nothing reads it */ }
        }
    }

    /// <summary>
    /// What a save of a checked config writes: <paramref name="file"/> with the changes put in, or the whole config, and what to tell the
    /// person about it.
    /// </summary>
    internal static (byte[] Content, string Note) Content(BruceConfig config, byte[]? file, string name)
    {
        string whole = JsonSerializer.Serialize(config, Options);
        byte[] fresh = new System.Text.UTF8Encoding(false).GetBytes(whole);
        if (file is null) return (fresh, "");
        if (ConfigPatch.Apply(file, Read(whole), Read) is { } content) return (content, MistypedNames(ConfigPatch.Decode(content)));

        string old = ConfigPatch.Decode(file);
        if (old.Trim('\0', ' ', '\t', '\r', '\n').Length == 0) return (fresh, "");
        if (MistypedNames(old) is { Length: > 0 } names)
            throw new InvalidOperationException($"{name} can only be written anew, which would drop a name that looks " +
                                                $"mistyped.{names} Correct it in the file first.");
        return (fresh, " The file could not be changed in place, so it was written anew: its comments and any settings BruceEDR does not know are gone.");

        static ConfigPatch.Reading Read(string json)
        {
            var read = JsonSerializer.Deserialize<BruceConfig>(json, Options) ?? throw new JsonException("document is empty or null");
            var raw = JsonSerializer.SerializeToNode(read, Options)!;
            Settle(read, json);
            return new(raw, JsonSerializer.SerializeToNode(read, Options)!, read.Issues.Where(i => i.IsError).ToArray());
        }
    }

    private static string[] NamesIn(IEnumerable<ConfigIssue> issues)
        => issues.Where(i => i.NameMistyped).Select(i => ConfigKeyCheck.Generic(i.Setting)).ToArray();

    /// <summary>A sentence, starting with a space, about names in the file that are probably typos, or "". It has names in it, never values.</summary>
    private static string MistypedNames(string json)
    {
        var typos = ConfigKeyCheck.Inspect(json).Where(i => i.NameMistyped).ToList();
        return typos.Count == 0 ? ""
            : typos.Count == 1 ? $" One name in the file is probably a typo and has no effect: {typos[0].Message}."
            : $" {typos.Count} names in the file are probably typos and have no effect. The first: {typos[0].Message}.";
    }

    /// <summary>What tells one version of the config file from the next: when it was written and how long it is. Zeroes for no file.</summary>
    private static (DateTime WrittenUtc, long Length) StampOf(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? (info.LastWriteTimeUtc, info.Length) : default;
        }
        catch { return default; }
    }

    /// <summary>Hot-reload watcher: one reload per version of the file. Returns the watcher so the caller can dispose it.</summary>
    public static FileSystemWatcher? Watch(string path, Action<BruceConfig> onReload, Action<string>? warn = null)
    {
        try
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(path));
            var file = Path.GetFileName(path);
            if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(file)) return null;

            var w = new FileSystemWatcher(dir, file)
            {
                // FileName is required for Created/Renamed to ever fire -- editors that
                // save via write-temp-then-atomic-rename (VS Code, many others) only
                // surface as a Renamed/Created of the target, not a LastWrite/Size change.
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                EnableRaisingEvents = true
            };
            // One save raises several events, so an event is ignored while the file is still the one last read. It used to be
            // ignored for half a second instead, and a second save inside that half second was never read: the agent ran on the
            // older settings and nothing said so.
            var gate = new object();
            (DateTime WrittenUtc, long Length)? read = null;
            void Handler(object _, FileSystemEventArgs __)
            {
                lock (gate)
                {
                    // Bounded, so a file that is rewritten without end cannot keep this thread: the next event carries on.
                    for (int i = 0; i < 20 && StampOf(path) is var now && (read is null || now != read); i++)
                    {
                        System.Threading.Thread.Sleep(150);               // let the writer finish
                        // Taken before the read: a write that lands during it leaves another stamp, and the file is read again.
                        read = StampOf(path);
                        // Only push a successfully-parsed config; a malformed/partial edit keeps
                        // the current posture instead of silently reverting to defaults.
                        try { if (TryLoad(path, out var cfg, warn)) onReload(cfg); }
                        catch (Exception ex) { warn?.Invoke($"config reload failed: {ex.Message}"); }
                    }
                }
            }
            w.Changed += Handler;
            w.Created += Handler;
            w.Renamed += Handler;
            return w;
        }
        catch (Exception ex)
        {
            warn?.Invoke($"config watch failed: {ex.Message}");
            return null;
        }
    }
}
