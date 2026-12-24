using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using BruceEDR.Response;

namespace BruceEDR.ConsoleUi;

/// <summary>
/// Interactive analyst REPL. Lists contained/flagged processes and resumes /
/// suspends / kills them by the number from the last listing. 'reload' re-reads
/// config; 'audit' verifies the tamper-evident log. Runs on the main thread.
/// </summary>
public sealed class AnalystConsole : IDisposable
{
    private readonly BruceHost _host;
    private readonly Logger _log;
    private readonly Action? _reloadConfig;
    private readonly Func<string>? _verifyAudit;
    private readonly Composition? _composition;
    private readonly ApiStudioConsole? _api;
    // Each entry keeps the generation of the profile that was listed, so 'kill 2' acts on the process the
    // analyst saw and is refused once its pid belongs to another process.
    private List<(int Pid, long Generation)> _listing = new();

    public void Dispose() => _api?.Dispose();

    public AnalystConsole(BruceHost host, Logger log,
        Action? reloadConfig = null, Func<string>? verifyAudit = null,
        Composition? composition = null)
    {
        _host = host;
        _log = log;
        _reloadConfig = reloadConfig;
        _verifyAudit = verifyAudit;
        _composition = composition;
        _api = composition is null ? null : new ApiStudioConsole(composition, log);
    }

    /// <summary>True when <see cref="Run"/> ended because input ran out (stdin closed or not a terminal), not on 'quit'.</summary>
    public bool EndedByEndOfInput { get; private set; }

    public void Run()
    {
        PrintHelp();
        while (true)
        {
            Console.Write("bruce> ");
            string? line;
            try { line = Console.ReadLine(); }
            catch { EndedByEndOfInput = true; break; }
            if (line is null) { EndedByEndOfInput = true; break; }

            line = line.Trim();
            if (line.Length == 0) continue;

            var parts = line.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            string cmd = parts[0].ToLowerInvariant();
            string arg = parts.Length > 1 ? parts[1] : "";

            try
            {
                if (Handle(cmd, arg)) return;
            }
            catch (ConsoleInputException cie) { _log.Raw("  " + cie.Message); }
            catch (Exception ex) { _log.Error("console command", ex); }
        }
    }

    private bool Handle(string cmd, string arg)
    {
        switch (cmd)
        {
            case "help" or "?": PrintHelp(); return false;
            case "list" or "ls": RenderList(arg.Equals("all", StringComparison.OrdinalIgnoreCase)); return false;
            case "info": { var (pid, gen) = ResolveTarget(arg); _log.Raw(_host.Info(pid, gen).Message); return false; }
            case "resume": { var (pid, gen) = ResolveTarget(arg); Report(_host.Resume(pid, gen)); return false; }
            case "suspend": { var (pid, gen) = ResolveTarget(arg); Report(_host.Suspend(pid, gen)); return false; }
            case "kill": { var (pid, gen) = ResolveTarget(arg); KillWithConfirm(pid, gen); return false; }
            case "stats": _log.Raw("  " + _host.Stats()); return false;

            case "reload":
                if (_reloadConfig is null) { _log.Raw("  reload not available in this mode."); }
                else { _reloadConfig(); _log.Raw("  config reload requested."); }
                return false;

            case "audit":
                if (arg.Equals("ack", StringComparison.OrdinalIgnoreCase))
                {
                    var audit = _composition?.Audit;
                    if (audit is null) _log.Raw("  audit sink not available in this mode.");
                    else if (!audit.AnchorLocked) _log.Raw("  nothing to acknowledge: the audit anchor is intact.");
                    else
                    {
                        audit.AcknowledgeIntegrityWarning();
                        _log.Raw("  acknowledged: the audit chain is re-anchored at its current head. " +
                                 "Whatever was truncated before this point is NOT recoverable from the anchor.");
                    }
                    return false;
                }
                _log.Raw("  " + (_verifyAudit?.Invoke() ?? "audit verification not available."));
                return false;

            // --- v2 -----------------------------------------------------------
            case "tree" or "lineage": { var (pid, gen) = ResolveTarget(arg); RenderLineage(pid, gen); return false; }
            case "attack" or "mitre": RenderAttack(); return false;
            case "rules": RenderRules(arg); return false;
            case "intel": RenderIntel(); return false;
            case "surface": RenderSurface(arg); return false;
            case "metrics": _log.Raw(_host.Metrics.ToPrometheusText()); return false;
            case "vault": Vault(arg); return false;
            case "isolate": Isolate(arg); return false;
            case "triage": { var (pid, gen) = ResolveTarget(arg); Triage(pid, gen); return false; }
            case "replay": Replay(arg); return false;
            case "api":
                if (_api is null) _log.Raw("  API Studio is not available in this mode.");
                else _api.Handle(arg);
                return false;

            case "scout": Scout(arg); return false;
            case "clear" or "cls": try { Console.Clear(); } catch { } return false;
            case "quit" or "exit" or "q": return true;
            default: _log.Raw($"  unknown command '{cmd}'. type 'help'."); return false;
        }
    }

    private void RenderList(bool showAll)
    {
        var snaps = _host.ListProfiles(onlyContained: !showAll);
        _listing = snaps.Select(s => (s.Pid, s.Generation)).ToList();
        if (_listing.Count == 0)
        {
            _log.Raw(showAll ? "  no flagged processes." : "  no contained processes.");
            return;
        }
        _log.Raw($"  {"#",-3} {"PID",-7} {"SCORE",-6} {"STATE",-20} NAME");
        for (int i = 0; i < snaps.Count; i++)
        {
            var s = snaps[i];
            string state = s.Terminated ? "terminated"
                         : s.SuspendedByAnalyst ? "suspended"
                         : s.Contained ? ContainmentWord.Of(s, _host.MonitorOnly).ToLowerInvariant() : "flagged";
            if (s.Exited && !s.Terminated) state = "ended";
            if (s.Trusted) state += "/trusted";
            _log.Raw($"  {i + 1,-3} {s.Pid,-7} {s.Score,-6} {state,-20} {s.ProcessName}");
        }
        _log.Raw("  (use: info N | resume N | suspend N | kill N)");
    }

    private void KillWithConfirm(int pid, long generation)
    {
        Console.Write($"  terminate pid {pid} and its child tree? type 'yes': ");
        string? confirm;
        try { confirm = Console.ReadLine(); } catch { confirm = null; }
        if (!string.Equals(confirm?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
        {
            _log.Raw("  cancelled.");
            return;
        }
        Report(_host.Kill(pid, generation));
    }

    /// <summary>
    /// The pid an argument names, and the generation of the listed profile when it names a listing entry. A
    /// bare pid:N has no generation (0): it means whatever BruceEDR follows under that pid now.
    /// </summary>
    private (int Pid, long Generation) ResolveTarget(string arg)
    {
        if (string.IsNullOrWhiteSpace(arg))
            throw new ConsoleInputException("missing number. run 'list', then e.g. 'kill 2'.");
        if (arg.StartsWith("pid:", StringComparison.OrdinalIgnoreCase))
        {
            if (int.TryParse(arg.AsSpan(4), out int rawPid) && rawPid > 0) return (rawPid, 0);
            throw new ConsoleInputException($"'{arg}' is not a valid pid.");
        }
        if (!int.TryParse(arg, out int index))
            throw new ConsoleInputException($"'{arg}' is not a number.");
        if (_listing.Count == 0)
            throw new ConsoleInputException("no listing yet. run 'list' first.");
        if (index < 1 || index > _listing.Count)
            throw new ConsoleInputException($"index {index} is out of range (1..{_listing.Count}).");
        return _listing[index - 1];
    }

    private void Report(ActionResult r) => _log.Raw("  " + (r.Ok ? r.Message : "error: " + r.Message));

    // ------------------------------------------------------------------ v2 views

    /// <summary>
    /// True, having said so, when a listing entry's process has ended. The process tree and the triage collector read whatever
    /// runs under the pid now, which may be another program.
    /// </summary>
    private bool Gone(int pid, long generation)
    {
        if (generation == 0) return false;   // a bare pid:N means whatever runs under it now
        if (_host.ListProfiles(onlyContained: false).Any(p => p.Pid == pid && p.Generation == generation && !p.Exited)) return false;
        _log.Raw($"  that process has ended or is no longer listed, and pid {pid} may belong to another program now, so nothing was read. " +
                 $"'info' still shows what was recorded; 'pid:{pid}' asks about whatever has the pid now.");
        return true;
    }

    private void RenderLineage(int pid, long generation)
    {
        if (Gone(pid, generation)) return;
        string lineage = _host.Lineage(pid);
        _log.Raw("  " + (string.IsNullOrEmpty(lineage)
            ? $"no lineage recorded for pid {pid} (the process tree only sees starts observed since the agent began)"
            : lineage));
    }

    private void RenderAttack()
    {
        var observed = _host.ObservedTechniques();
        var covered = _composition is null
            ? new Dictionary<string, int>()
            : new RuleEngine(_composition.Rules).TechniqueCoverage();

        if (covered.Count == 0 && observed.Count == 0)
        {
            _log.Raw("  no ATT&CK data: no rules loaded and nothing observed yet.");
            return;
        }

        _log.Raw($"  ATT&CK coverage -- {covered.Count} technique(s) across the loaded rules, " +
                 $"{observed.Count} observed on this host");
        var ids = new SortedSet<string>(covered.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (var id in observed.Keys) ids.Add(id);

        foreach (var group in ids.Select(AttackCatalog.Lookup)
                                 .GroupBy(t => t.Tactic)
                                 .OrderBy(g => Array.IndexOf(AttackCatalog.Tactics, g.Key)))
        {
            _log.Raw($"  {group.Key}");
            foreach (var t in group.OrderBy(t => t.Id, StringComparer.Ordinal))
            {
                covered.TryGetValue(t.Id, out int rules);
                observed.TryGetValue(t.Id, out int seen);
                string mark = seen > 0 ? "*" : " ";
                _log.Raw($"   {mark} {t.Id,-12} {Clip(t.Name, 52),-52} rules={rules} seen={seen}");
            }
        }
        _log.Raw("  (* = observed on this host during this run)");
    }

    private void RenderRules(string arg)
    {
        if (_composition is null) { _log.Raw("  rule inspection is not available in this mode."); return; }
        var set = _composition.Rules;

        if (!string.IsNullOrWhiteSpace(arg))
        {
            var one = set.Rules.FirstOrDefault(r => string.Equals(r.Id, arg, StringComparison.OrdinalIgnoreCase));
            if (one is null) { _log.Raw($"  no rule with id '{arg}'"); return; }
            _log.Raw($"  {one.Id}  [{one.Severity}] +{one.Score}");
            _log.Raw($"  {one.Title}");
            if (!string.IsNullOrWhiteSpace(one.Description)) _log.Raw("  " + one.Description);
            _log.Raw("  techniques : " + string.Join(", ", one.Techniques));
            _log.Raw("  kinds      : " + (one.Kinds.Count == 0 ? "(any)" : string.Join(", ", one.Kinds)));
            foreach (var fp in one.FalsePositives) _log.Raw("  known FP   : " + fp);
            foreach (var r in one.References) _log.Raw("  reference  : " + r);
            return;
        }

        int blocking = set.Errors.Count(e => e.IsBlocking);
        _log.Raw($"  {set.Rules.Count} rule(s) loaded" + (blocking == 0 ? "" : $", {blocking} rejected"));
        foreach (var r in set.Rules.OrderBy(r => r.Id, StringComparer.OrdinalIgnoreCase))
            _log.Raw($"  {r.Id,-42} [{r.Severity,-13}] +{r.Score,-4} {string.Join(",", r.Techniques.Take(3))}");
        foreach (var e in set.Errors.Where(e => e.IsBlocking).Take(10))
            _log.Raw($"  REJECTED {e.RuleId}: {e.Message}");
        foreach (var (id, times) in _composition.SlowRules().Take(10))
            _log.Raw($"  SLOW {id}: skipped {times} time(s), its pattern did not finish in {RuleEngine.RegexBudget.TotalMilliseconds:F0} ms");
        _log.Raw("  (use 'rules <id>' for detail; edit rules/detection/*.json and 'reload')");
    }

    private void RenderIntel()
    {
        if (_composition is null) { _log.Raw("  intel status is not available in this mode."); return; }
        int n = _composition.Intel.Count;
        _log.Raw(n == 0
            ? $"  no indicators loaded. drop feeds into '{_composition.Config.Intel.FeedPath}' and 'reload'."
            : $"  {n} indicator(s) loaded from '{_composition.Config.Intel.FeedPath}' " +
              $"(a match scores +{_composition.Config.Intel.HitScore})");
    }

    private void RenderSurface(string arg)
    {
        int pid = 0;
        if (!string.IsNullOrWhiteSpace(arg))
        {
            var token = arg.Trim();
            if (token.StartsWith("pid:", StringComparison.OrdinalIgnoreCase)) token = token[4..].Trim();
            if (!int.TryParse(token, out pid) || pid <= 0)
                throw new ConsoleInputException($"'{arg.Trim()}' is not a valid pid.");
        }

        var endpoints = _host.SurfaceEndpoints(pid);
        if (endpoints.Count == 0)
        {
            _log.Raw("  no endpoints observed yet (needs the ETW network/DNS monitors and some traffic).");
            return;
        }

        _log.Raw($"  {"PID",-7} {"PROCESS",-22} {"SCHEME",-7} {"CONNS",-6} {"BEACON",-7} ENDPOINT");
        foreach (var e in endpoints.OrderByDescending(e => e.Connections).Take(60))
        {
            string beacon = e.Beaconing ? $"{e.BeaconConfidence:F2}" : "-";
            string host = e.Host == e.Address ? e.Address : $"{e.Host} [{e.Address}]";
            _log.Raw($"  {e.Pid,-7} {Clip(e.ProcessName, 22),-22} {e.Scheme,-7} {e.Connections,-6} {beacon,-7} {host}:{e.Port}");
        }
        _log.Raw("  (use 'api surface' to turn these into an inspectable API collection)");
    }

    // ---------------------------------------------------------------- v2 actions

    private void Vault(string arg)
    {
        var vault = _composition?.Vault;
        if (vault is null) { _log.Raw("  the encrypted quarantine vault is disabled in config."); return; }

        var parts = arg.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string sub = parts.Length > 0 ? parts[0].ToLowerInvariant() : "list";

        switch (sub)
        {
            case "restore" when parts.Length >= 3:
            {
                string targetPath = parts[2].Trim().Trim('"');
                if (targetPath.Length == 0) { _log.Raw("  restore failed: destination path is empty."); return; }
                _log.Raw(vault.Restore(parts[1], Path.GetFullPath(targetPath), out var rerr)
                    ? $"  restored {parts[1]} -> {targetPath}"
                    : "  restore failed: " + rerr);
                return;
            }
            case "purge" when parts.Length >= 2:
                _log.Raw(vault.Purge(parts[1], out var perr) ? $"  purged {parts[1]}" : "  purge failed: " + perr);
                return;
            case "verify" when parts.Length >= 2:
                _log.Raw(vault.VerifyIntegrity(parts[1], out var verr)
                    ? $"  {parts[1]}: intact (decrypts and re-hashes to the recorded digest)"
                    : $"  {parts[1]}: FAILED -- {verr}");
                return;
            default:
            {
                var entries = vault.List();
                if (entries.Count == 0) { _log.Raw("  vault is empty."); return; }
                _log.Raw($"  {entries.Count} item(s), {vault.TotalBytes / 1024} KiB encrypted at rest");
                _log.Raw($"  {"ID",-30} {"PID",-7} {"SIZE",-10} ORIGINAL");
                foreach (var e in entries)
                    _log.Raw($"  {e.Id,-30} {e.Pid,-7} {e.OriginalSize,-10} " +
                             $"{Clip(e.OriginalPath, 70)}{(e.Restored ? "  (restored)" : "")}");
                _log.Raw("  (vault restore <id> <path> | vault verify <id> | vault purge <id>)");
                return;
            }
        }
    }

    private void Isolate(string arg)
    {
        var isolation = _composition?.Isolation;
        if (isolation is null) { _log.Raw("  host isolation is not available in this mode."); return; }

        string sub = arg.Trim().ToLowerInvariant();
        if (sub is "off" or "release")
        {
            Report(isolation.Release());
            return;
        }
        if (sub is not ("on" or ""))
        {
            _log.Raw("  usage: isolate [on|off]");
            return;
        }

        var allow = _composition!.Config.Response.IsolationAllowlist ?? Array.Empty<string>();
        if (allow.Length == 0)
        {
            _log.Raw("  isolation is refused while response.isolationAllowlist is empty, because it would cut every remote session, yours included.");
            _log.Raw("  Add at least one management address to it first.");
            return;
        }
        _log.Raw($"  This blocks network traffic that no allow rule covers, except to and from {allow.Length} allowlisted address(es).");
        _log.Raw("  Programs and services with an allow rule of their own, and connections already open, keep their network.");
        Console.Write("  type 'yes' to isolate this host: ");
        string? confirm;
        try { confirm = Console.ReadLine(); } catch { confirm = null; }
        if (!string.Equals(confirm?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
        {
            _log.Raw("  cancelled.");
            return;
        }
        Report(isolation.Isolate(allow));
    }

    private void Triage(int pid, long generation)
    {
        if (_composition is null) { _log.Raw("  triage collection is not available in this mode."); return; }
        string dir = Composition.ResolvePath(_composition.Config.Response.TriageOutputPath);
        if (Gone(pid, generation)) return;
        // The running process first: an ended one that held the pid before it may still be listed.
        var snapshot = _host.ListProfiles(onlyContained: false).Where(p => p.Pid == pid && (generation == 0 || p.Generation == generation))
            .OrderBy(p => p.Exited).FirstOrDefault();
        var result = new TriageCollector().Collect(pid, dir, snapshot);
        _log.Raw(result.Ok
            ? $"  triage package: {result.ZipPath} ({result.Bytes} bytes, " +
              $"{result.Included.Count} item(s), {result.Skipped.Count} skipped)"
            : "  triage failed: " + result.Error);
        foreach (var s in result.Skipped.Take(8)) _log.Raw("    skipped: " + s);
    }

    private void Replay(string arg)
    {
        if (string.IsNullOrWhiteSpace(arg))
        {
            _log.Raw("  usage: replay <scenario.jsonl | recording.evtx | sysmon.xml | events.json | events.zip>   (see Replay/scenarios/)");
            return;
        }
        string path = Path.GetFullPath(arg.Trim().Trim('"'));
        if (!File.Exists(path)) { _log.Raw($"  no such scenario: {path}"); return; }

        // Replay runs a throwaway engine against a simulated clock. It never touches the
        // live agent's state, so it is safe to run mid-incident.
        try
        {
            var loaded = ReplayLoader.Load(path);
            foreach (var note in loaded.Notes) _log.Raw("  " + note);
            foreach (var warning in loaded.Warnings.Take(10)) _log.Raw("  warning: " + warning);
            var scenario = loaded.Scenario;
            var rules = _composition?.Rules;
            var replay = new TraceReplay(clock => new ConsoleReplayEngine(clock, rules));
            var result = replay.Run(scenario);
            foreach (var line in result.Summary.Split('\n')) _log.Raw("  " + line.TrimEnd());
        }
        catch (Exception ex) { _log.Raw("  replay failed: " + ex.Message); }
    }

    private static string Clip(string s, int max)
        => string.IsNullOrEmpty(s) ? "" : s.Length <= max ? s : s[..(max - 1)] + "…";

    /// <summary>scout status | test &lt;name&gt; | history | unlock</summary>
    private void Scout(string arg)
    {
        var scout = _composition?.Scout;
        if (scout is null) { _log.Raw("  Scout is not part of this console's engine."); return; }
        var parts = arg.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string sub = parts.Length > 0 ? parts[0].ToLowerInvariant() : "status";
        switch (sub)
        {
            case "status":
                _log.Raw(BruceEDR.Scout.ScoutText.Status(scout.Status()));
                return;
            case "test" when parts.Length > 1:
            {
                var cfg = BruceEDR.Scout.ScoutShared.WithStarterRules(_composition!.Config.Scout, BruceEDR.Scout.ScoutShared.InstallDirectory());
                string name = parts[1];
                var rules = cfg.Rules.Where(r => r.Names.Any(n => string.Equals(n, name, StringComparison.OrdinalIgnoreCase))).ToArray();
                if (rules.Length == 0) { _log.Raw($"  No Scout rule watches '{name}'. Names are exact file names such as mimikatz.exe."); return; }
                _log.Raw("  Scout dry run: nothing below is executed.");
                foreach (var r in rules)
                {
                    var plan = scout.Test(r, cfg, name);
                    _log.Raw($"  Rule '{r.Id}':" + (plan.Blocked.Length > 0 ? " would not run at all: " + plan.Blocked : ""));
                    foreach (var s in plan.Steps) _log.Raw($"    T+{s.AfterSeconds,4} s  {s.StepId,-8} {s.Action,-16} {s.Outcome}: {s.Message}");
                }
                return;
            }
            case "history":
                foreach (var run in scout.History(20))
                    _log.Raw($"  {run.TriggeredUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  {run.RuleId}  {run.ProcessName} (pid {run.Pid})" +
                             (run.DryRun ? "  dry run" : "") + (run.DowngradedBecause.Length > 0 ? "  DOWNGRADED: " + run.DowngradedBecause : "") + "\n" +
                             string.Join("\n", run.Steps.Select(s => $"      {s.StepId,-8} {s.Action,-16} {s.Outcome}: {s.Message}")));
                return;
            case "unlock":
            {
                var status = scout.Status();
                if (status.Lockdown is null) { _log.Raw("  This machine is not in a Scout lockdown."); return; }
                _log.Raw("  " + BruceEDR.Configuration.ScoutWarnings.UnlockIsNotABoundary);
                var r = scout.Unlock(BruceEDR.Hosting.ScoutCommandLine.ReadSecret("  Unlock password: "));
                _log.Raw("  " + r.Message);
                return;
            }
            default:
                _log.Raw("  scout status | scout test <name> | scout history | scout unlock");
                return;
        }
    }

    private void PrintHelp()
    {
        _log.Raw(
            "\n  BruceEDR analyst console\n" +
            "  ---------------------------------------------------------------\n" +
            "  list [all]   show contained (or all flagged) processes\n" +
            "  info N       full reason breakdown for entry N\n" +
            "  resume N     un-suspend entry N (release a false positive)\n" +
            "  suspend N    re-suspend entry N\n" +
            "  kill N       terminate entry N (asks for confirmation)\n" +
            "  tree N       process ancestry for entry N\n" +
            "  stats        engine / queue counters\n" +
            "  metrics      Prometheus exposition of the same counters\n" +
            "  reload       re-read bruce.config.json (incl. rules and intel feeds)\n" +
            "  audit        verify the tamper-evident audit log\n" +
            "  audit ack    accept a missing/corrupt audit anchor and re-anchor at the current head\n" +
            "\n" +
            "  attack       MITRE ATT&CK coverage vs. what has been observed\n" +
            "  rules [id]   list loaded detection rules, or show one in detail\n" +
            "  intel        indicator-feed status\n" +
            "  surface [pid] endpoints this host has been seen talking to\n" +
            "  api ...      API Studio: import, send, assert, grade, export ('api help')\n" +
            "\n" +
            "  vault ...    encrypted quarantine: list | restore <id> <path> | verify <id> | purge <id>\n" +
            "  isolate on|off   cut this host off the network except the config allowlist\n" +
            "  triage N     collect a forensic package for entry N\n" +
            "  replay <f>   replay a detection scenario offline against a throwaway engine\n" +
            "  scout ...    Scout: status | test <name> (dry run) | history | unlock\n" +
            "\n" +
            "  clear        clear the screen\n" +
            "  quit         stop the agent and exit\n" +
            "  (N is the number from the last 'list'; or use pid:1234)\n");
    }
}

/// <summary>
/// Throwaway engine used by the console's <c>replay</c> command. It mirrors the adapter in
/// <see cref="SelfTest"/> but is built from whatever rules the live agent currently has
/// loaded, so an analyst can check a rule edit against a scenario without restarting.
/// </summary>
internal sealed class ConsoleReplayEngine : IReplayEngine
{
    private readonly DetectionEngine _engine;

    public ConsoleReplayEngine(ManualClock clock, RuleSet? rules)
    {
        var deps = new EngineDependencies
        {
            Clock = clock,
            Tree = new ProcessTree(clock),
            Beacons = new BeaconAnalyzer(clock),
            Rules = rules is null ? null : new RuleEngine(rules),
            ResolveProcessName = _ => null
        };
        _engine = new DetectionEngine(
            new EngineOptions
            {
                WarnThreshold = 40,
                QuarantineThreshold = 70,
                CorrelationWindow = TimeSpan.FromSeconds(30),
                TrustDiscount = 30
            },
            _ => false,
            deps);
    }

    public IReadOnlyList<ReplayVerdict> Feed(Signal signal)
    {
        var verdicts = _engine.Ingest(signal);
        if (verdicts.Count == 0) return Array.Empty<ReplayVerdict>();
        var list = new List<ReplayVerdict>(verdicts.Count);
        foreach (var v in verdicts)
            list.Add(new ReplayVerdict
            {
                AtUtc = signal.TimestampUtc,
                Pid = v.Snapshot.Pid,
                Verdict = v.Verdict.ToString(),
                Trigger = v.Trigger,
                Score = v.Snapshot.Score,
                Techniques = v.Snapshot.Techniques,
                Reasons = v.Snapshot.Reasons
            });
        return list;
    }

    public IReadOnlyDictionary<int, int> Scores() => _engine.AllScores();

    public IReadOnlyList<ReplayFinding>? Findings() => SelfTest.FindingsOf(_engine);
}

internal sealed class ConsoleInputException : Exception
{
    public ConsoleInputException(string message) : base(message) { }
}
