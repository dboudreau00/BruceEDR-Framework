using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Replay;
using BruceEDR.Response;

namespace BruceEDR.Hosting;

/// <summary>
/// Everything BruceEDR can verify about itself without Administrator rights, a live
/// ETW session or a real threat: the configuration file and the safe-process lists load
/// without a finding, the shipped detection rule packs parse and validate, and every replay
/// scenario still produces the verdicts it is supposed to.
///
/// This is what <c>tools/verify.ps1</c> and CI run, and it is the loop a rule author uses
/// while iterating: edit a JSON rule, run <c>BruceEDR.exe --selftest</c>, see whether
/// the malicious scenarios still fire and the benign one still stays quiet.
/// </summary>
public static class SelfTest
{
    /// <summary>
    /// Process exit code: 0 when everything passed.
    /// </summary>
    /// <param name="allowEmpty">
    /// Accept a run that found no rule directory and/or no scenarios. Off by default: a
    /// self-test that validated nothing must not report PASS, because CI and
    /// <c>tools/verify.ps1</c> read that exit code as "the shipped content is good". The
    /// same switch is honoured as <c>--allow-empty</c> on the process command line, since
    /// the argument dispatcher forwards only the path options.
    /// </param>
    /// <param name="configPath">The config file to check; null looks for bruce.config.json beside the exe.</param>
    /// <param name="safeProcessesPath">The safe-process list folder to check; null looks for safe-processes beside the exe.</param>
    public static int Run(string? rulesPath = null, string? scenariosPath = null,
        TextWriter? outWriter = null, bool allowEmpty = false,
        string? configPath = null, string? safeProcessesPath = null)
    {
        var w = outWriter ?? Console.Out;
        int failures = 0;
        bool allow = allowEmpty || CommandLineAllowsEmpty();

        w.WriteLine("BruceEDR self-test");
        w.WriteLine("=======================");
        w.WriteLine();

        failures += CheckConfig(configPath, ResolveFile(configPath, "bruce.config.json"), w, allow);

        w.WriteLine();
        var rulesDir = Resolve(rulesPath, "rules/detection");
        failures += CheckRules(rulesDir, w, allow);

        w.WriteLine();
        failures += CheckSafeProcesses(Resolve(safeProcessesPath, "safe-processes"), w, allow);

        w.WriteLine();
        var scenarioDir = Resolve(scenariosPath, "Replay/scenarios");
        failures += CheckScenarios(scenarioDir, rulesDir, w, allow);

        w.WriteLine();
        w.WriteLine(failures == 0
            ? (allow ? "self-test PASSED (--allow-empty: missing content was tolerated)" : "self-test PASSED")
            : $"self-test FAILED with {failures} problem(s)");
        return failures == 0 ? 0 : 1;
    }

    /// <summary>True when the process was started with <c>--allow-empty</c>.</summary>
    private static bool CommandLineAllowsEmpty()
    {
        try
        {
            foreach (var a in Environment.GetCommandLineArgs())
                if (string.Equals(a, "--allow-empty", StringComparison.OrdinalIgnoreCase)) return true;
        }
        catch { /* nothing readable: treat as not set, i.e. the strict default */ }
        return false;
    }

    // ------------------------------------------------------------------ config

    /// <summary>
    /// Loads the config the way the agent does and lists every finding. Any finding is a problem here, a
    /// warning as much as an error: this is the check that a shipped or an operator's file is clean, and a
    /// mistyped key that "only" warns is exactly what it exists to catch.
    /// </summary>
    private static int CheckConfig(string? explicitPath, string? file, TextWriter w, bool allowEmpty)
    {
        w.WriteLine("[1] configuration");
        if (file is null)
        {
            if (explicitPath is not null)
            {
                w.WriteLine($"    FAIL: config '{explicitPath}' not found, so no setting was checked.");
                return 1;
            }
            if (allowEmpty)
            {
                w.WriteLine("    no bruce.config.json found; skipped (--allow-empty)");
                return 0;
            }
            w.WriteLine("    FAIL: no bruce.config.json found, so no setting was checked.");
            w.WriteLine("          Point --config at the file, or pass --allow-empty to accept this.");
            return 1;
        }

        w.WriteLine($"    file      : {file}");
        BruceConfig cfg;
        try { cfg = ConfigLoader.Load(file); }
        catch (Exception ex)
        {
            w.WriteLine("    FAIL: " + ex.Message);
            return 1;
        }

        w.WriteLine($"    mode      : {(cfg.Response.IsEnforcing ? "enforce" : "monitor")}");
        w.WriteLine($"    findings  : {(cfg.Issues.Count == 0 ? "none" : cfg.Issues.Count.ToString())}");
        foreach (var issue in cfg.Issues.Take(25))
            w.WriteLine($"      - {(issue.IsError ? "error" : "warning")}: {issue.Message}");
        if (cfg.Issues.Count > 25) w.WriteLine($"      ... and {cfg.Issues.Count - 25} more");
        return cfg.Issues.Count;
    }

    // ------------------------------------------------------------------- rules

    private static int CheckRules(string? dir, TextWriter w, bool allowEmpty)
    {
        w.WriteLine("[2] detection rule packs");
        if (dir is null)
        {
            if (allowEmpty)
            {
                w.WriteLine("    no rules/detection directory found; skipped (--allow-empty)");
                return 0;
            }
            w.WriteLine("    FAIL: no rules/detection directory found, so no rule pack was validated.");
            w.WriteLine("          Point --rules at the directory, or pass --allow-empty to accept this.");
            return 1;
        }

        var set = RuleEngine.LoadDirectory(dir, m => w.WriteLine("    warn: " + m));
        w.WriteLine($"    directory : {dir}");
        w.WriteLine($"    rules     : {set.Rules.Count}");

        // Only blocking errors fail the self-test. A note-level entry (an ATT&CK id this
        // build's table does not know yet, say) is surfaced but must not stop a rule
        // author whose technique is newer than the local catalog.
        var blocking = set.BlockingErrors.ToArray();
        var notes = set.Errors.Where(e => !e.IsBlocking).ToArray();

        w.WriteLine($"    errors    : {(blocking.Length == 0 ? "none" : blocking.Length.ToString())}");
        foreach (var e in blocking.Take(25))
            w.WriteLine($"      - [{e.RuleId}] {e.Message}");
        if (blocking.Length > 25) w.WriteLine($"      ... and {blocking.Length - 25} more");

        if (notes.Length > 0)
        {
            w.WriteLine($"    notes     : {notes.Length}");
            foreach (var e in notes.Take(10)) w.WriteLine($"      - [{e.RuleId}] {e.Message}");
        }

        int failures = blocking.Length;

        if (set.Rules.Count == 0)
        {
            w.WriteLine("    FAIL: the rule directory exists but produced zero usable rules");
            return failures + 1;
        }

        var engine = new RuleEngine(set);
        var coverage = engine.TechniqueCoverage();
        var tactics = coverage.Keys
            .Select(AttackCatalog.Lookup)
            .GroupBy(t => t.Tactic)
            .OrderBy(g => Array.IndexOf(AttackCatalog.Tactics, g.Key))
            .ToArray();

        w.WriteLine($"    ATT&CK    : {coverage.Count} technique(s) across {tactics.Length} tactic(s)");
        foreach (var g in tactics)
            w.WriteLine($"      {g.Key,-22} {string.Join(" ", g.Select(t => t.Id).OrderBy(x => x, StringComparer.Ordinal))}");

        var unmapped = coverage.Keys.Where(id => !AttackCatalog.IsKnown(id)).ToArray();
        if (unmapped.Length > 0)
            w.WriteLine($"    note      : {unmapped.Length} technique id(s) not in the local ATT&CK table: " +
                        string.Join(", ", unmapped));

        return failures;
    }

    // ----------------------------------------------------------- safe processes

    /// <summary>
    /// Loads the safe-process lists and counts every note as a problem: a list that did not load, or an entry
    /// that was ignored, is a program enforce mode will suspend. The administrator-only check on the folder is a
    /// run-time one (a source tree is writable by its developer) and is not made here.
    /// </summary>
    private static int CheckSafeProcesses(string? dir, TextWriter w, bool allowEmpty)
    {
        w.WriteLine("[3] safe-process lists");
        if (dir is null)
        {
            if (allowEmpty)
            {
                w.WriteLine("    no safe-processes directory found; skipped (--allow-empty)");
                return 0;
            }
            w.WriteLine("    FAIL: no safe-processes directory found, so no list was checked.");
            w.WriteLine("          Point at it with the config, or pass --allow-empty to accept this.");
            return 1;
        }

        var problems = new List<string>();
        SafeProcesses safe;
        try { safe = SafeProcesses.Load(dir, _ => null, problems.Add); }
        catch (Exception ex)
        {
            w.WriteLine("    FAIL: " + ex.Message);
            return 1;
        }

        w.WriteLine($"    directory : {dir}");
        w.WriteLine($"    programs  : {safe.Count}");
        w.WriteLine($"    problems  : {(problems.Count == 0 ? "none" : problems.Count.ToString())}");
        foreach (var p in problems.Take(25)) w.WriteLine($"      - {p}");
        if (problems.Count > 25) w.WriteLine($"      ... and {problems.Count - 25} more");

        int failures = problems.Count;
        if (safe.Count == 0)
        {
            w.WriteLine("    FAIL: the folder produced no safe program, so enforce mode would have no exemptions");
            failures++;
        }
        return failures;
    }

    // --------------------------------------------------------------- scenarios

    private static int CheckScenarios(string? dir, string? rulesDir, TextWriter w, bool allowEmpty)
    {
        w.WriteLine("[4] replay scenarios");
        if (dir is null)
        {
            if (allowEmpty)
            {
                w.WriteLine("    no Replay/scenarios directory found; skipped (--allow-empty)");
                return 0;
            }
            w.WriteLine("    FAIL: no Replay/scenarios directory found, so no detection was exercised.");
            w.WriteLine("          Point --scenarios at the directory, or pass --allow-empty to accept this.");
            return 1;
        }

        string[] files;
        try { files = Directory.GetFiles(dir, "*.jsonl", SearchOption.AllDirectories); }
        catch (Exception ex) { w.WriteLine("    FAIL: " + ex.Message); return 1; }

        if (files.Length == 0)
        {
            if (allowEmpty)
            {
                w.WriteLine($"    {dir} contains no .jsonl scenarios; skipped (--allow-empty)");
                return 0;
            }
            w.WriteLine($"    FAIL: {dir} contains no .jsonl scenarios, so no detection was exercised.");
            w.WriteLine("          Pass --allow-empty to accept this.");
            return 1;
        }

        Array.Sort(files, StringComparer.OrdinalIgnoreCase);

        RuleSet? rules = rulesDir is null ? null : RuleEngine.LoadDirectory(rulesDir);
        int failures = 0;

        foreach (var file in files)
        {
            TraceScenario scenario;
            IReadOnlyList<string> warnings;
            try { scenario = TraceFormat.Load(file, out warnings); }
            catch (Exception ex)
            {
                w.WriteLine($"    {Path.GetFileName(file),-32} PARSE FAILED: {ex.Message}");
                failures++;
                continue;
            }

            // A line the parser dropped is a step that never ran, so a scenario that "passes" with dropped lines
            // proves less than it says; each one is a problem.
            foreach (var warning in warnings.Take(10))
                w.WriteLine($"    {Path.GetFileName(file),-32} warning: {warning}");
            if (warnings.Count > 10) w.WriteLine($"        ... and {warnings.Count - 10} more line(s) dropped");
            failures += warnings.Count;

            var replay = new TraceReplay(clock => new DetectionReplayEngine(clock, rules));
            var result = replay.Run(scenario);

            // Nothing fed means nothing was tested, however the expectations came out.
            bool fedNothing = result.SignalsFed == 0;
            w.WriteLine($"    {Path.GetFileName(file),-32} {(result.Success && !fedNothing ? "PASS" : "FAIL")} " +
                        $"({result.SignalsFed} signals, {result.Verdicts.Count} verdict(s))");
            if (fedNothing)
            {
                w.WriteLine("        unmet: the scenario fed no signal to the engine, so it tested nothing");
                failures++;
            }
            if (result.Success) continue;

            failures++;
            foreach (var unmet in result.UnmetExpectations)
                w.WriteLine($"        unmet: {unmet}");
        }

        return failures;
    }

    /// <summary>
    /// Adapts the real <see cref="DetectionEngine"/> to the replay harness's narrow
    /// interface. The harness deliberately does not depend on the engine's concrete shape,
    /// so this adapter is the single place the two meet.
    /// </summary>
    private sealed class DetectionReplayEngine : IReplayEngine
    {
        private readonly DetectionEngine _engine;

        public DetectionReplayEngine(ManualClock clock, RuleSet? rules)
        {
            var tree = new ProcessTree(clock);
            var deps = new EngineDependencies
            {
                Clock = clock,
                Tree = tree,
                Beacons = new BeaconAnalyzer(clock),
                Rules = rules is null ? null : new RuleEngine(rules)
            };
            _engine = new DetectionEngine(
                new EngineOptions
                {
                    WarnThreshold = 40,
                    QuarantineThreshold = 70,
                    CorrelationWindow = TimeSpan.FromSeconds(30),
                    TrustDiscount = 30
                },
                // Replay has no real processes, so nothing is Authenticode-trusted. A
                // scenario that needs a trusted process can model it with a negative-score
                // allowlist rule instead, which is deterministic.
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
    }

    // ----------------------------------------------------------------- helpers

    /// <summary>
    /// Resolves a content directory. Prefers an explicit path, then the directory next to
    /// the executable (the published layout), then walks up from the executable looking for
    /// the repository layout, so the same command works from bin/ and from a source tree.
    ///
    /// The upward walk is safe HERE and only here: --selftest is an offline developer/CI
    /// command that starts no monitor and runs at the invoking user's own privilege. The
    /// running agent deliberately does NOT use this method (see Composition.ResolveContentDir),
    /// because a SYSTEM-level service walking up from C:\Program Files\ would happily load a
    /// rule pack planted by a standard user.
    /// </summary>
    /// <summary>
    /// Like <see cref="Resolve"/> for one file: an explicit path must exist, otherwise the file beside the
    /// executable, otherwise the repository copy found by walking up (developer use only, as with directories).
    /// </summary>
    internal static string? ResolveFile(string? explicitPath, string name)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
            return File.Exists(explicitPath) ? Path.GetFullPath(explicitPath) : null;

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int depth = 0; depth < 8 && dir is not null; depth++, dir = dir.Parent)
        {
            var probe = Path.Combine(dir.FullName, name);
            if (File.Exists(probe)) return Path.GetFullPath(probe);
        }
        return null;
    }

    internal static string? Resolve(string? explicitPath, string relative)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
            return Directory.Exists(explicitPath) ? Path.GetFullPath(explicitPath) : null;

        var candidate = Path.Combine(AppContext.BaseDirectory, relative);
        if (Directory.Exists(candidate)) return Path.GetFullPath(candidate);

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int depth = 0; depth < 8 && dir is not null; depth++, dir = dir.Parent)
        {
            var probe = Path.Combine(dir.FullName, relative);
            if (Directory.Exists(probe)) return Path.GetFullPath(probe);
        }
        return null;
    }
}
