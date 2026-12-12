using System.Text.Json;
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
        var cfg = _composition.Config.Scout;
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
        return JsonSerializer.Serialize(new
        {
            product = "BruceEDR",
            version = AgentVersion,
            startedUtc = _startedUtc,
            uptimeSeconds = (int)(DateTime.UtcNow - _startedUtc).TotalSeconds,
            machine = Environment.MachineName,
            monitors = host.ActiveMonitors,
            // What the agent is NOT seeing, so a dashboard reading this never shows healthy over a blind agent.
            engineAlive = host.EngineAlive,
            notMonitoring = host.NotMonitoringReason(),
            monitorProblems = host.GetMonitorHealth().Where(h => !h.Alive).Select(h => h.Problem).ToArray(),
            coverageGaps = host.CoverageGaps,
            sinkProblems = _composition.SinkProblems(),
            trackedProcesses = host.TrackedProcesses(),
            detectionRules = _composition.Rules.Rules.Count,
            ruleErrors = _composition.Rules.Errors.Count(e => e.IsBlocking),
            indicators = _composition.Intel.Count,
            // ApiSurfaceInventory is owner-thread-only; read its size through the same
            // owner-thread query the /surface route uses rather than touching the field
            // from this HTTP handler thread.
            surfaceEndpoints = host.SurfaceEndpoints().Count,
            vaultEnabled = _composition.Vault is not null,
            isolationActive = _composition.Isolation.State.Active,
            signals = m.Signals,
            dropped = m.Dropped,
            warns = m.Warns,
            quarantines = m.Quarantines,
            // Read only: the control API can see Scout and dry-run a rule; it can never arm, edit, acknowledge or unlock.
            scout = ScoutStatusJson(),
            // The antivirus products on this PC as last looked up, and whether Defender's detections are being read.
            securityProducts = SecurityProductsJson(),
            defenderEvents = host.DefenderEvents
        }, Json);
    }

    public string Profiles(bool onlyContained)
        => JsonSerializer.Serialize(_composition.Host.ListProfiles(onlyContained), Json);

    public string Profile(int pid)
    {
        var match = _composition.Host.ListProfiles(onlyContained: false).FirstOrDefault(p => p.Pid == pid);
        if (match is null) return JsonSerializer.Serialize(new { error = "no tracked process", pid }, Json);
        return JsonSerializer.Serialize(new
        {
            profile = match,
            lineage = _composition.Host.Lineage(pid)
        }, Json);
    }

    public string Surface()
        => JsonSerializer.Serialize(_composition.Host.SurfaceEndpoints(), Json);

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
        var observed = _composition.Host.ObservedTechniques();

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
        string message = _composition.VerifyAudit();
        return (!message.StartsWith("AUDIT LOG", StringComparison.Ordinal), message);
    }
}
