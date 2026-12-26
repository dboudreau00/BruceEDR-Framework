using System.Text.Json;
using System.Text.Json.Nodes;
using BruceEDR.Activity;
using BruceEDR.Api;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

/// <summary>
/// Bridges the HTTP control plane to the running agent. Every method returns
/// already-serialised JSON, which keeps <see cref="ControlServer"/> responsible for
/// transport and authorisation only and makes the whole routing table testable against a
/// fake backend.
///
/// Reads that touch engine-owned state go through BruceHost's owner-thread query
/// mechanism, so an HTTP handler thread never races the detection loop.
/// </summary>
internal sealed class ControlBackend : IControlBackend
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };

    private readonly Composition _composition;
    private readonly DateTime _startedUtc = DateTime.UtcNow;

    public ControlBackend(Composition composition) => _composition = composition;

    public string AgentVersion => EventFormatters.AgentVersion;

    public string ScoutTest(string processName)
    {
        var cfg = BruceEDR.Scout.ScoutShared.WithStarterRules(_composition.Config.Scout, BruceEDR.Scout.ScoutShared.InstallDirectory());
        var plans = cfg.Rules.Where(r => r.Names.Any(n => string.Equals(n, processName, StringComparison.OrdinalIgnoreCase)))
            .Select(r => new { rule = r.Id, plan = _composition.Scout.Test(r, cfg, processName) })
            .Select(x => new
            {
                x.rule, blocked = x.plan.Blocked,
                steps = x.plan.Steps.Select(s => new { s.StepId, s.Action, s.AfterSeconds, outcome = s.Outcome.ToString(), s.Message })
            });
        return JsonSerializer.Serialize(new { dryRun = true, processName, rules = plans });
    }

    private object ScoutStatusJson()
    {
        var s = _composition.Scout.Status();
        return new
        {
            watching = s.Watching, notWatching = s.NotWatchingReason, mode = s.Mode, armedRules = s.ArmedRules, dryRunRules = s.DryRunRules,
            invalidRules = s.InvalidRules, customCommandsSwitch = s.CustomCommandsSwitch, customCommandsAcknowledged = s.CustomCommandsAcknowledged,
            customCommandsActive = s.CustomCommandsActive, lockdown = s.Lockdown is not null, lockdownChanges = s.Lockdown?.Changes ?? Array.Empty<string>(),
            hostActionRunsLastHour = s.HostActionRunsLastHour, maxHostActionRunsPerHour = s.MaxHostActionRunsPerHour,
            powerOffHeldBack = s.PowerOffHeldBack,
            lastTrigger = s.LastRun is { } r ? new { r.RunId, r.RuleId, r.ProcessName, r.TriggeredUtc, r.DryRun } : null
        };
    }

    private object? SecurityProductsJson()
    {
        if (_composition.SecurityProducts?.Latest is not { } report) return null;
        return new
        {
            checkedUtc = report.CheckedUtc == DateTime.MinValue ? (DateTime?)null : report.CheckedUtc,
            note = report.Note,
            anyEnabled = report.AnyEnabled,
            products = report.Products.Select(p => new
            {
                name = p.Name, state = p.State, enabled = p.Enabled, upToDate = p.UpToDate,
                realTimeProtection = p.RealTimeProtection, microsoftDefender = p.IsMicrosoftDefender, source = p.Source, detail = p.Detail
            })
        };
    }

    public string Status()
    {
        var host = _composition.Host;
        var m = host.Metrics.Snapshot();
        // Asked once: an engine that is stuck costs the caller one wait of 10 s, and its numbers are null, not 0.
        bool answering = host.TryCounts(out int tracked, out int endpoints);
        return JsonSerializer.Serialize(new
        {
            product = "BruceEDR",
            version = AgentVersion,
            startedUtc = _startedUtc,
            uptimeSeconds = (int)(DateTime.UtcNow - _startedUtc).TotalSeconds,
            machine = Environment.MachineName,
            monitors = host.ActiveMonitors,
            // "monitor" reports and never touches a process; "enforce" contains. A contain verdict means nothing without it.
            mode = host.MonitorOnly ? "monitor" : "enforce",
            // What the agent is NOT seeing, so a dashboard reading this never shows healthy over a blind agent.
            engineAlive = host.EngineAlive,
            engineAnswering = answering,
            notMonitoring = host.NotMonitoringReason(),
            monitorProblems = host.GetMonitorHealth().Where(h => !h.Alive).Select(h => h.Problem).ToArray(),
            coverageGaps = host.CoverageGaps,
            sinkProblems = _composition.SinkProblems(),
            trackedProcesses = answering ? tracked : (int?)null,
            detectionRules = _composition.Rules.Rules.Count,
            ruleErrors = _composition.Rules.Errors.Count(e => e.IsBlocking),
            indicators = _composition.Intel.Count,
            surfaceEndpoints = answering ? endpoints : (int?)null,
            vaultEnabled = _composition.Vault is not null,
            isolationActive = _composition.Isolation.HostIsolated,
            signals = m.Signals,
            dropped = m.Dropped,
            // Thrown away by Windows before BruceEDR could read them, and so not in "dropped".
            eventsLost = host.EventsLost(),
            // Whole buffers of them. Each held many events; how many is not known, so it is never added to a count of events.
            buffersLost = host.BuffersLost(),
            warns = m.Warns,
            quarantines = m.Quarantines,
            // Read only: the control API can see Scout and dry-run a rule; it can never arm, edit, acknowledge or unlock.
            scout = ScoutStatusJson(),
            // The antivirus products on this PC as last looked up, and whether Defender's detections are being read.
            securityProducts = SecurityProductsJson(),
            defenderEvents = host.DefenderEvents
        }, Json);
    }

    /// <summary>"Nothing is contained" and "no answer" must not look the same, so no answer is the documented 500 (the server's, on an exception).</summary>
    private static TimeoutException NoAnswer() => new("the engine did not answer");

    private IReadOnlyList<ProfileSnapshot> ProfilesOrThrow(bool onlyContained)
        => _composition.Host.TryListProfiles(onlyContained, out var profiles) ? profiles : throw NoAnswer();

    public string Profiles(bool onlyContained)
        => ProfilesJson(ProfilesOrThrow(onlyContained), _composition.Host.MonitorOnly);

    internal static string ProfilesJson(IEnumerable<ProfileSnapshot> profiles, bool monitorOnly)
        => JsonSerializer.Serialize(profiles.Select(p => WithContainmentWord(p, monitorOnly)).ToArray(), Json);

    /// <summary>
    /// A profile as the engine keeps it, plus the word every screen shows for it. <c>Contained</c> alone is set by a monitor-mode
    /// verdict too, so a client that reads nothing else takes a program that still runs for one that was stopped.
    /// The command line and the reasons go through the redaction an event's go through: a dashboard that polls this keeps what it reads.
    /// </summary>
    private static JsonObject WithContainmentWord(ProfileSnapshot profile, bool monitorOnly)
    {
        var json = JsonSerializer.SerializeToNode(Logger.WithoutSecrets(profile), Json)!.AsObject();
        json["Containment"] = ContainmentWord.Of(profile, monitorOnly);
        return json;
    }

    public string Profile(int pid) => ProfileJson(_composition.Host, pid);

    /// <summary>The process that holds the pid now, whatever its score; a flagged one that has exited only when nothing followed runs under it.</summary>
    internal static string ProfileJson(BruceHost host, int pid)
    {
        if (!host.TryProfileOf(pid, out var match, out string lineage)) throw NoAnswer();
        if (match is null) return JsonSerializer.Serialize(new { error = "no tracked process", pid }, Json);
        return JsonSerializer.Serialize(new { profile = WithContainmentWord(match, host.MonitorOnly), lineage }, Json);
    }

    public string Surface()
        => _composition.Host.TrySurfaceEndpoints(out var endpoints) ? JsonSerializer.Serialize(endpoints, Json) : throw NoAnswer();

    /// <summary>
    /// Prometheus exposition for the /metrics route. When telemetry.enableMetrics is off the
    /// route stays reachable (the control server owns routing) but exposes no series, so an
    /// operator who turned metrics off does not keep publishing them. The switch is read per
    /// request, which makes it hot-reloadable.
    /// </summary>
    public string Metrics()
        => _composition.Config.Telemetry.EnableMetrics
            ? _composition.Host.Metrics.ToPrometheusText()
            : "# metrics disabled by configuration (telemetry.enableMetrics=false)\n";

    public string Events(int limit) => _composition.Events.RecentJson(limit);

    public string Rules()
    {
        var set = _composition.Rules;
        return JsonSerializer.Serialize(new
        {
            count = set.Rules.Count,
            errors = set.Errors.Select(e => new { e.RuleId, e.Message, blocking = e.IsBlocking }),
            rules = set.Rules.Select(r => new
            {
                r.Id, r.Title, r.Severity, r.Score, r.Enabled,
                r.Techniques, r.Kinds, r.FalsePositives
            })
        }, Json);
    }

    public string AttackCoverage()
    {
        var fromRules = new RuleEngine(_composition.Rules).TechniqueCoverage();
        if (!_composition.Host.TryObservedTechniques(out var observed)) throw NoAnswer();

        // Union of what the rules can detect and what has actually been seen, so a
        // dashboard can render coverage and activity in one matrix.
        var ids = new SortedSet<string>(fromRules.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (var id in observed.Keys) ids.Add(id);

        return JsonSerializer.Serialize(new
        {
            framework = "MITRE ATT&CK",
            techniques = ids.Select(id =>
            {
                var t = AttackCatalog.Lookup(id);
                return new
                {
                    id = t.Id,
                    name = t.Name,
                    tactic = t.Tactic,
                    url = t.Url,
                    rules = fromRules.TryGetValue(id, out var n) ? n : 0,
                    observedProcesses = observed.TryGetValue(id, out var o) ? o : 0
                };
            })
        }, Json);
    }

    public (bool ok, string message) Action(string verb, int pid, long generation)
    {
        var host = _composition.Host;
        var result = verb.ToLowerInvariant() switch
        {
            "resume" or "release" => host.Resume(pid, generation),
            "suspend" => host.Suspend(pid, generation),
            "kill" or "terminate" => host.Kill(pid, generation),
            _ => ActionResult.Fail($"unknown action '{verb}'")
        };
        return (result.Ok, result.Message);
    }

    public (bool ok, string message) VerifyAudit()
    {
        var (ok, _, message) = CheckAudit();
        return (ok, message);
    }

    public (bool ok, string state, string message) CheckAudit()
    {
        var (state, message) = _composition.CheckAudit();
        return (state == AuditState.Intact, state switch
        {
            AuditState.Intact => "intact", AuditState.Broken => "broken", _ => "not-checked"
        }, message);
    }
}
