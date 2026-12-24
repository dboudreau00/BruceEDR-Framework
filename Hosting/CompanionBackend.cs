using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Response;
using BruceEDR.Scout;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

/// <summary>
/// What the engine does for the companions (the other half of <see cref="CompanionHub"/>, which checks who is asking and how
/// often). Everything here goes through the code an analyst's own action goes through: a pid is only ever acted on together with
/// its start time, the containment guard and the vendor and safe-process lists apply, and nothing a companion sends can change
/// the config, a key, a rule or the response mode, because nothing here reads or writes those.
/// </summary>
internal sealed class CompanionBackend : ICompanionBackend
{
    /// <summary>The pieces of the composition the backend needs. A test fills in fakes.</summary>
    internal sealed class Parts
    {
        public required Logger Log { get; init; }
        public required BruceHost Host { get; init; }
        public required Func<BruceConfig> Config { get; init; }
        /// <summary>When Windows created the process now holding the pid; null when none runs.</summary>
        public Func<int, DateTime?> ProcessCreated { get; init; } = pid => ContainmentGuard.CreatedUtc(pid);
        /// <summary>The forensic package of a process (Scout's CollectTriage step).</summary>
        public required Func<ScoutMatch, ActionResult> Triage { get; init; }
        public required Func<ScoutMatch, int, ScoutActResult> MemoryDump { get; init; }
        public required Func<ScoutMatch, ScoutActResult> FirewallBlock { get; init; }
        public required Func<ScoutMatch, ScoutActResult> QuarantineImage { get; init; }
        public required Func<IReadOnlyList<string>, ActionResult> Isolate { get; init; }
        public required Func<ActionResult> ReleaseIsolation { get; init; }
        public int SelfPid { get; init; } = Environment.ProcessId;
    }

    private readonly Parts _p;
    private readonly object _seenGate = new();
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private readonly Queue<string> _seenOrder = new();
    private const int MaxSeen = 10_000;

    public CompanionBackend(Parts parts) => _p = parts;

    // ------------------------------------------------------------------ events

    public CompanionResult IngestEvent(string companion, BruceEvent e)
    {
        // The hub stamped Source and checked who may say what. Only the core's own logger decides what reaches the sinks.
        _p.Log.Forward(e);
        return CompanionResult.Success("logged");
    }

    // ------------------------------------------------------------------ detections

    public CompanionResult IngestDetection(string companion, IngestDetectionMessage d)
    {
        if (d.ProcessStartUtc is not { } claimed) return CompanionResult.Fail("the process start time is needed");
        if (d.Pid <= 4 || d.Pid == _p.SelfPid) return CompanionResult.Fail("that process cannot be scored");

        // Pid AND start time: a pid passes to the next process soon after one exits, and a scan that took seconds can finish after that.
        var created = _p.ProcessCreated(d.Pid);
        if (created is null) return CompanionResult.Fail($"pid {d.Pid} is not running now, so nothing was scored");
        if ((created.Value.ToUniversalTime() - claimed.ToUniversalTime()).Duration() > ResponseManager.StartTolerance)
            return CompanionResult.Fail($"stale: pid {d.Pid} now belongs to a process that started at {created.Value.ToUniversalTime():HH:mm:ss} UTC, " +
                                        $"not at {claimed.ToUniversalTime():HH:mm:ss} UTC; nothing was scored");

        // Once per process and reason, whatever the number of times it is reported.
        string key = $"{d.Pid}|{created.Value.ToUniversalTime().Ticks / TimeSpan.TicksPerSecond}|{d.Source}|{d.ReasonId}";
        lock (_seenGate)
        {
            if (!_seen.Add(key)) return CompanionResult.Fail("that detection was already scored for this process");
            _seenOrder.Enqueue(key);
            while (_seenOrder.Count > MaxSeen) _seen.Remove(_seenOrder.Dequeue());
        }

        bool queued = _p.Host.ReportExternalDetection(new ExternalDetection
        {
            Source = SourceLabel(d.Source),
            Threat = d.Summary ?? "",
            Id = d.ReasonId,
            Points = d.Points,
            RuleId = "companion-" + d.Source,
            Processes = new[] { (d.Pid, (DateTime?)created.Value.ToUniversalTime()) },
            TimeUtc = DateTime.UtcNow
        });
        if (!queued)
        {
            // Forgotten again: the same report must be taken when it comes once more.
            lock (_seenGate) _seen.Remove(key);
            _p.Log.Warn($"companion {companion}: {SourceLabel(d.Source)} detection '{d.ReasonId}' for pid {d.Pid} could not be scored: the engine had no room for it " +
                        $"({d.Points} points were not added). It is scored if it is reported again");
            return CompanionResult.Fail("the engine is busy and had no room for it, so it was not scored; report it again") with { Again = true };
        }
        _p.Log.Info($"companion {companion}: {SourceLabel(d.Source)} detection '{d.ReasonId}' for pid {d.Pid} passed to the engine ({d.Points} points)");
        return CompanionResult.Success("passed to the engine");
    }

    private static string SourceLabel(string source) => source switch
    {
        CompanionDetectionSources.Defender => "Microsoft Defender",
        CompanionDetectionSources.VirusTotal => "VirusTotal",
        _ => "Antivirus"
    };

    // ------------------------------------------------------------------ actions

    public Task<CompanionResult> ActAsync(string companion, ActMessage act) => Task.Run(() => Act(act));

    internal CompanionResult Act(ActMessage a)
    {
        string action = a.Action;
        bool aboutProcess = CompanionActions.IsAboutProcess(action);
        // The hub refused these already; the engine does not rely on that.
        if (aboutProcess && (a.Pid <= 4 || a.Pid == _p.SelfPid)) return CompanionResult.Fail($"refused: pid {a.Pid} is never a target");
        if (aboutProcess && a.ProcessStartUtc is null) return CompanionResult.Fail("refused: the start time of the process was not given");

        string Arg(string key) => a.Args is not null && a.Args.TryGetValue(key, out var v) ? v ?? "" : "";
        var match = new ScoutMatch
        {
            RunId = a.RunId ?? "", RuleId = Arg("ruleId"), ConfiguredName = Arg("configuredName"), Pid = a.Pid,
            ProcessName = Arg("processName"), ImagePath = Arg("imagePath"), ProcessStartUtc = a.ProcessStartUtc?.ToUniversalTime()
        };

        try
        {
            switch (action)
            {
                case CompanionActions.Suspend:
                    return From(_p.Host.ScoutAct(ScoutProcessAction.Suspend, a.Pid, match.Identity, match.RunId));
                case CompanionActions.Kill:
                    return From(_p.Host.ScoutAct(ScoutProcessAction.Kill, a.Pid, match.Identity, match.RunId));
                case CompanionActions.Resume:
                    return Report(match, "resume", Resume(match));
                case CompanionActions.Triage:
                {
                    if (StaleIdentity(match) is { } stale) return Report(match, "triage", CompanionResult.Fail(stale));
                    return Report(match, "triage", From(_p.Triage(match)));
                }
                case CompanionActions.MemoryDump:
                {
                    int max = int.TryParse(Arg("maxMegabytes"), out int m) ? m : ScoutLimits.DefaultMaxMegabytes;
                    max = Math.Clamp(max, ScoutLimits.MaxMegabytes.Min, ScoutLimits.MaxMegabytes.Max);
                    return Report(match, "memory dump", From(_p.MemoryDump(match, max)));
                }
                case CompanionActions.FirewallBlock:
                    return Report(match, "firewall block", From(_p.FirewallBlock(match)));
                case CompanionActions.QuarantineImage:
                    return Report(match, "quarantine of the program file", From(_p.QuarantineImage(match)));
                case CompanionActions.Isolate:
                {
                    // The core's own allowlist, never one from the pipe: a companion cannot widen or empty what isolation lets through.
                    var allow = _p.Config().Response.IsolationAllowlist ?? Array.Empty<string>();
                    if (allow.Length == 0)
                        return Report(null, "host isolation", CompanionResult.Fail("refused: response.isolationAllowlist is empty, and isolation never cuts every address"));
                    return Report(null, "host isolation", From(_p.Isolate(allow)));
                }
                case CompanionActions.ReleaseIsolation:
                    return Report(null, "release of host isolation", From(_p.ReleaseIsolation()));
                default:
                    return CompanionResult.Fail("refused: unknown action");
            }
        }
        catch (Exception ex)
        {
            _p.Log.Error($"companion action '{action}'", ex);
            return CompanionResult.Fail($"the engine could not run it: {ex.GetType().Name}");
        }
    }

    private static CompanionResult From(ActionResult r) => new(r.Ok && !r.Incomplete, r.Message);
    private static CompanionResult From(ScoutActResult r) => new(r.Ok, r.Message);

    /// <summary>Why this pid no longer holds the process the companion named, or null when it still does.</summary>
    private string? StaleIdentity(ScoutMatch m)
    {
        var created = _p.ProcessCreated(m.Pid);
        if (created is null) return $"pid {m.Pid} is not running now";
        return (created.Value.ToUniversalTime() - m.ProcessStartUtc!.Value).Duration() > ResponseManager.StartTolerance
            ? $"pid {m.Pid} now belongs to another process (it started at {created.Value.ToUniversalTime():HH:mm:ss} UTC, not {m.ProcessStartUtc.Value:HH:mm:ss} UTC); nothing was done"
            : null;
    }

    /// <summary>
    /// Resume: the engine's own analyst resume, which also lifts the firewall block, for the profile the engine follows under that
    /// pid when its start time is the one named. A process the engine does not follow is refused: a bare pid would reach whatever holds it now.
    /// </summary>
    private CompanionResult Resume(ScoutMatch m)
    {
        if (StaleIdentity(m) is { } stale) return CompanionResult.Fail(stale);
        if (_p.Host.FollowedGeneration(m.Pid, m.ProcessStartUtc!.Value) is not { } generation)
            return CompanionResult.Fail($"the engine does not follow pid {m.Pid} as that process, so it was not resumed");
        return From(_p.Host.Resume(m.Pid, generation));
    }

    /// <summary>Writes the ACTION event an analyst action would write (the process actions are reported by the host itself) and passes the result on.</summary>
    private CompanionResult Report(ScoutMatch? m, string what, CompanionResult r)
    {
        try
        {
            string who = m is null ? "the host" : $"pid {m.Pid} ({(string.IsNullOrEmpty(m.ProcessName) ? "unnamed" : m.ProcessName)})";
            _p.Log.Action(new BruceEvent
            {
                Pid = m?.Pid ?? 0, Process = m?.ProcessName ?? "", ProcessStartUtc = m?.ProcessStartUtc,
                Trigger = r.Ok ? BruceHost.ScoutActionTrigger : BruceHost.ScoutActionFailedTrigger,
                Reasons = new[] { "run: " + (m?.RunId ?? "") },
                Message = r.Ok ? $"Scout {what} of {who}: {r.Message}" : $"Scout {what} of {who} FAILED: {r.Message}"
            });
        }
        catch (Exception ex) { _p.Log.Error("report companion action", ex); }
        return r;
    }
}
