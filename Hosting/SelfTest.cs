using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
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
    /// <param name="verbose">
    /// Also print, for every scenario, the replay summary and the reasons that scored each process, with the id of
    /// the rule behind each. Without it a rule author sees only PASS or FAIL, and cannot tell whether the rule they
    /// wrote is the one that fired. Honoured as <c>--verbose</c> on the command line too.
    /// </param>
    /// <param name="configPath">The config file to check; null looks for bruce.config.json beside the exe.</param>
    /// <param name="safeProcessesPath">The safe-process list folder to check; null looks for safe-processes beside the exe.</param>
    /// <param name="sigmaPath">The Sigma rule folder to check; null looks for rules/sigma beside the exe.</param>
    public static int Run(string? rulesPath = null, string? scenariosPath = null,
        TextWriter? outWriter = null, bool allowEmpty = false, bool verbose = false,
        string? configPath = null, string? safeProcessesPath = null, string? sigmaPath = null)
    {
        var w = outWriter ?? Console.Out;
        int failures = 0;
        bool allow = allowEmpty || CommandLineHas("--allow-empty");
        bool talk = verbose || CommandLineHas("--verbose");

        w.WriteLine("BruceEDR self-test");
        w.WriteLine("=======================");
        w.WriteLine();

        string? configFile = ResolveFile(configPath, "bruce.config.json");
        failures += CheckConfig(configPath, configFile, w, allow);

        w.WriteLine();
        failures += CheckScout(configFile, ResolveFile(null, Path.Combine("scout", "starter-rules.json")), w, allow);

        // The folders the config names, where the command line names none: the agent reads those, not the shipped ones beside it.
        BruceConfig? own = null;
        try { if (configFile is not null) own = ConfigLoader.Load(configFile); }
        catch { /* [1] has said why */ }
        rulesPath ??= Configured(own?.Detection.RulesPath, "rules/detection", "detection.rulesPath", w, ref failures);
        sigmaPath ??= Configured(own?.Detection.SigmaRulesPath, SigmaLoader.DefaultFolder, "detection.sigmaRulesPath", w, ref failures);
        safeProcessesPath ??= Configured(own?.Response.SafeProcessesPath, "safe-processes", "response.safeProcessesPath", w, ref failures);

        w.WriteLine();
        var rulesDir = Resolve(rulesPath, "rules/detection");
        failures += CheckRules(rulesDir, w, allow);

        w.WriteLine();
        SigmaLoadResult? sigma = null;
        if (own is not null && string.IsNullOrWhiteSpace(sigmaPath) && string.IsNullOrWhiteSpace(own.Detection.SigmaRulesPath))
            w.WriteLine("[2b] Sigma rules" + Environment.NewLine + "    switched off: detection.sigmaRulesPath is empty.");
        else
        {
            var sigmaDir = Resolve(sigmaPath, SigmaLoader.DefaultFolder);
            sigma = sigmaDir is null ? null : SigmaLoader.LoadDirectory(sigmaDir);
            failures += CheckSigma(sigmaPath, sigmaDir, sigma, w, allow);
        }

        w.WriteLine();
        if (own is not null && safeProcessesPath is null && string.IsNullOrWhiteSpace(own.Response.SafeProcessesPath))
            w.WriteLine("[3] Safe-process lists" + Environment.NewLine + "    switched off: response.safeProcessesPath is empty.");
        else
            failures += CheckSafeProcesses(Resolve(safeProcessesPath, "safe-processes"), w, allow);

        w.WriteLine();
        var scenarioDir = Resolve(scenariosPath, "Replay/scenarios");
        failures += CheckScenarios(scenarioDir, rulesDir, sigma, w, allow, talk);

        w.WriteLine();
        w.WriteLine(failures == 0
            ? (allow ? "self-test PASSED (--allow-empty: missing content was tolerated)" : "self-test PASSED")
            : $"self-test FAILED with {failures} problem(s)");
        return failures == 0 ? 0 : 1;
    }

    /// <summary>True when the process was started with the given flag, such as <c>--allow-empty</c> or <c>--verbose</c>.</summary>
    private static bool CommandLineHas(string flag)
    {
        try
        {
            foreach (var a in Environment.GetCommandLineArgs())
                if (string.Equals(a, flag, StringComparison.OrdinalIgnoreCase)) return true;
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
    internal static int CheckConfig(string? explicitPath, string? file, TextWriter w, bool allowEmpty)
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
        // What loads and is thrown away when the engine is built. Who can write the named files is not asked here.
        var refused = PolicyRefusals.Of(cfg, AppContext.BaseDirectory, _ => true);
        foreach (var (text, _) in refused) w.WriteLine("    FAIL: " + text);
        // The custom commands warning and the PowerOff override line say a switch the operator turned on is on: they are
        // repeated at every start on purpose, and they do not fail the check (an error would refuse every reload).
        return cfg.Issues.Count(i => !IsScoutNotice(i)) + refused.Count;
    }

    /// <summary>
    /// The folder the config names, as the agent would resolve it, or null when it names the shipped one (or none), so that the
    /// default is looked up as before.
    /// </summary>
    private static string? Configured(string? value, string shipped, string setting, TextWriter w, ref int failures)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            string.Equals(value.Replace('\\', '/').TrimEnd('/'), shipped.Replace('\\', '/'), StringComparison.OrdinalIgnoreCase)) return null;
        if (PolicyRefusals.LeavesFolder(AppContext.BaseDirectory, value))
        {
            w.WriteLine();
            w.WriteLine($"    FAIL: {setting} '{value}' resolves outside the agent directory, so the agent refuses it.");
            failures++;
        }
        return Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, value));
    }

    private static bool IsScoutNotice(ConfigIssue i)
        => !i.IsError && (i.Message == ScoutWarnings.CustomCommands || i.Message.StartsWith(ScoutWarnings.PowerOffOverride, StringComparison.Ordinal));

    // ------------------------------------------------------------------- Scout

    /// <summary>
    /// Scout's rules and the shipped starter rules: counts, every finding, and a failure for a rule that cannot load.
    /// The starter rules must all be dry runs with no RunCommand and no PowerOff. Nothing is armed or run here.
    /// </summary>
    internal static int CheckScout(string? configFile, string? starterFile, TextWriter w, bool allowEmpty)
    {
        w.WriteLine("[Scout] exact-name tripwires");
        int failures = 0;
        if (configFile is not null)
        {
            BruceConfig cfg;
            try { cfg = ConfigLoader.Load(configFile); }
            catch (Exception ex) { w.WriteLine("    FAIL: " + ex.Message); return 1; }
            var s = cfg.Scout;
            var issues = BruceEDR.Scout.ScoutValidation.Validate(s, BruceEDR.Scout.ScoutValidationContext.ForMachine(cfg.Response));
            var invalid = BruceEDR.Scout.ScoutValidation.InvalidRuleIds(issues);
            w.WriteLine($"    mode      : {s.Mode}{(s.AllowHostActions ? ", host actions allowed" : "")}{(s.AllowCustomCommands ? ", CUSTOM COMMANDS ON" : "")}");
            w.WriteLine($"    rules     : {s.Rules.Length} ({s.Rules.Count(r => BruceEDR.Scout.ScoutPlanner.EffectiveMode(s, r) == ScoutModes.Armed)} armed, " +
                        $"{s.Rules.Count(r => BruceEDR.Scout.ScoutPlanner.EffectiveMode(s, r) == ScoutModes.DryRun)} dry run, {invalid.Count} that cannot load), " +
                        $"{s.Rules.SelectMany(r => r.Names).Distinct(StringComparer.OrdinalIgnoreCase).Count()} name(s), {s.Rules.Sum(r => r.Steps.Length)} step(s)");
            foreach (var issue in issues)
                w.WriteLine($"      - {(issue.Severity == BruceEDR.Scout.ScoutIssueSeverity.Error ? "error" : "warning")}: {issue.Message}");
            foreach (var id in invalid)
            {
                w.WriteLine($"    FAIL: Scout rule '{id}' cannot load, so it never fires.");
                failures++;
            }
        }

        if (starterFile is null)
        {
            if (allowEmpty) { w.WriteLine("    starter rules: scout\\starter-rules.json not found; skipped (--allow-empty)"); return failures; }
            w.WriteLine("    FAIL: scout\\starter-rules.json not found beside the agent.");
            return failures + 1;
        }
        string json = File.ReadAllText(starterFile);
        ScoutConfig? starter;
        try
        {
            starter = System.Text.Json.JsonSerializer.Deserialize<ScoutConfig>(json, new System.Text.Json.JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true, ReadCommentHandling = System.Text.Json.JsonCommentHandling.Skip, AllowTrailingCommas = true
            });
        }
        catch (Exception ex) { w.WriteLine($"    FAIL: {starterFile}: {ex.Message}"); return failures + 1; }
        var rules = starter?.Rules ?? Array.Empty<ScoutRuleConfig>();
        foreach (var key in ConfigKeyCheck.Inspect("{\"scout\":" + json + "}"))
        {
            w.WriteLine($"    FAIL: starter rules: {key.Message}");
            failures++;
        }
        var starterIssues = BruceEDR.Scout.ScoutValidation.Validate(new ScoutConfig { Mode = ScoutModes.DryRun, AllowHostActions = true, Rules = rules },
            new BruceEDR.Scout.ScoutValidationContext());
        foreach (var e in starterIssues.Where(i => i.Severity == BruceEDR.Scout.ScoutIssueSeverity.Error))
        {
            w.WriteLine($"    FAIL: starter rules: {e.Message}");
            failures++;
        }
        foreach (var r in rules.Where(r => r is not null))
        {
            if (!string.Equals(r.Mode, ScoutModes.DryRun, StringComparison.OrdinalIgnoreCase))
            { w.WriteLine($"    FAIL: starter rule '{r.Id}' is '{r.Mode}'; every starter rule ships as a dry run"); failures++; }
            if (r.Steps.Any(st => BruceEDR.Scout.ScoutValidation.CanonicalAction(st.Action) is ScoutActions.RunCommand or ScoutActions.PowerOff))
            { w.WriteLine($"    FAIL: starter rule '{r.Id}' holds RunCommand or PowerOff, which starter rules never do"); failures++; }
            if (string.IsNullOrWhiteSpace(r.Note))
            { w.WriteLine($"    FAIL: starter rule '{r.Id}' has no note saying why its names are there"); failures++; }
        }
        w.WriteLine($"    starter   : {starterFile}: {rules.Length} rule(s), {rules.SelectMany(r => r.Names).Count()} name(s), " +
                    $"{rules.Sum(r => r.Steps.Length)} step(s), all dry runs");
        return failures;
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

    // ------------------------------------------------------------- Sigma rules

    /// <summary>
    /// Loads the Sigma rules the way the agent does and lists each one left out, with the reason. A file that cannot be
    /// read at all fails the check; a rule left out does not, because a community rule BruceEDR cannot match exactly is
    /// expected, and the line says so. The administrator-only check on the folder is a run-time one, as for the
    /// safe-process lists, and is not made here.
    /// </summary>
    private static int CheckSigma(string? explicitPath, string? dir, SigmaLoadResult? sigma, TextWriter w, bool allowEmpty)
    {
        w.WriteLine("[2b] Sigma rules");
        if (dir is null || sigma is null)
        {
            if (explicitPath is not null)
            {
                w.WriteLine($"    FAIL: Sigma folder '{explicitPath}' not found, so no Sigma rule was checked.");
                return 1;
            }
            if (allowEmpty)
            {
                w.WriteLine("    no rules/sigma directory found; skipped (--allow-empty)");
                return 0;
            }
            w.WriteLine("    FAIL: no rules/sigma directory found, so no Sigma rule was checked.");
            w.WriteLine("          Point --sigma at the directory, or pass --allow-empty to accept this.");
            return 1;
        }

        w.WriteLine($"    directory : {dir}");
        w.WriteLine($"    rules     : {sigma.LoadedCount} loaded, {sigma.LeftOutCount} left out");
        foreach (var o in sigma.Outcomes.Where(o => !o.Loaded).Take(25))
            w.WriteLine($"      - left out {o.File} '{o.Title}': {o.Reason}");
        if (sigma.LeftOutCount > 25) w.WriteLine($"      ... and {sigma.LeftOutCount - 25} more (BruceEDR.exe --sigma-report lists them all)");
        if (sigma.LeftOutCount > 0)
            w.WriteLine("      (a rule left out is not a failure: BruceEDR runs only what it can match exactly)");

        w.WriteLine($"    errors    : {(sigma.Unreadable.Count == 0 ? "none" : sigma.Unreadable.Count.ToString())}");
        foreach (var p in sigma.Unreadable.Take(25))
            w.WriteLine($"      - {p}");
        if (sigma.Notes.Count > 0)
        {
            w.WriteLine($"    notes     : {sigma.Notes.Count}");
            foreach (var e in sigma.Notes.Take(10)) w.WriteLine($"      - [{e.RuleId}] {e.Message}");
        }
        return sigma.Unreadable.Count;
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

    private static int CheckScenarios(string? dir, string? rulesDir, SigmaLoadResult? sigma, TextWriter w, bool allowEmpty, bool verbose)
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

        // A scenario is a .jsonl file, or a Windows event recording (.evtx, Sysmon .xml, a .json or .zip event export)
        // that ReplayLoader reads into the same shape.
        string[] files;
        try { files = ReplayLoader.FindIn(dir, SearchOption.AllDirectories); }
        catch (Exception ex) { w.WriteLine("    FAIL: " + ex.Message); return 1; }

        if (files.Length == 0)
        {
            if (allowEmpty)
            {
                w.WriteLine($"    {dir} contains no scenarios (.jsonl) or recordings (.evtx, .xml, .json, .zip); skipped (--allow-empty)");
                return 0;
            }
            w.WriteLine($"    FAIL: {dir} contains no scenarios (.jsonl) or recordings (.evtx, .xml, .json, .zip), so no detection was exercised.");
            w.WriteLine("          Pass --allow-empty to accept this.");
            return 1;
        }

        RuleSet? rules = rulesDir is null ? null : RuleEngine.LoadDirectory(rulesDir);
        // The Sigma rules replay beside the packs, as the agent runs them, so a scenario can expect a rule:sigma-... id.
        if (sigma is not null) rules = SigmaLoader.Merge(rules ?? RuleSet.Empty, sigma);
        int failures = 0;

        foreach (var file in files)
        {
            TraceScenario scenario;
            IReadOnlyList<string> warnings;
            try
            {
                var loaded = ReplayLoader.Load(file);
                scenario = loaded.Scenario;
                warnings = loaded.Warnings;
                // What a recording held that BruceEDR has no signal for: said, not counted as a failure.
                foreach (var note in loaded.Notes.Take(12))
                    w.WriteLine($"    {Path.GetFileName(file),-32} note: {note}");
            }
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

            // Nothing fed means nothing was tested, however the expectations came out. A file whose every line failed
            // to parse replays nothing and meets no expectation; the warnings printed above say which line and why.
            bool nothingFed = result.SignalsFed == 0;
            bool replayOk = result.Success && !nothingFed;
            bool ok = replayOk && warnings.Count == 0;

            w.WriteLine($"    {Path.GetFileName(file),-32} {(ok ? "PASS" : "FAIL")} " +
                        $"({result.SignalsFed} signals, {result.Verdicts.Count} verdict(s))");
            if (nothingFed)
            {
                w.WriteLine("        unmet: the scenario fed no signal to the engine, so it tested nothing");
                if (scenario.Events.Count == 0)
                {
                    w.WriteLine("        no signal was read from this file, so nothing was replayed. Check the recording and any warnings above.");
                    if (Path.GetExtension(file).Equals(".jsonl", StringComparison.OrdinalIgnoreCase))
                        w.WriteLine("        a backslash in a JSON string must be doubled (\"C:\\\\Windows\\\\cmd.exe\").");
                }
            }

            // Nothing was replayed, so a summary would only say "0 signals" again, and might say PASS beside a FAIL.
            if (verbose && !nothingFed) WriteVerbose(w, result, warnings.Count);

            if (replayOk) continue; // Import warnings were counted individually above.

            failures++;
            foreach (var unmet in result.UnmetExpectations)
                w.WriteLine($"        unmet: {unmet}");
        }

        return failures;
    }

    private const int MaxReasonChars = 200;

    /// <summary>
    /// What a rule author needs and PASS does not give: the replay summary, then for every process that was scored,
    /// each reason with its points and the id of the rule or heuristic that scored it. Two shipped rules can already
    /// push a process over the line before the rule you wrote adds anything, and only this shows it.
    /// </summary>
    private static void WriteVerbose(TextWriter w, ReplayResult result, int importWarnings)
    {
        foreach (var line in result.Summary.TrimEnd().Split('\n'))
        {
            if (importWarnings > 0 && line.Trim() == "RESULT: PASS")
                w.WriteLine($"        |   RESULT: FAIL ({importWarnings} import warning(s))");
            else
                w.WriteLine("        | " + line.TrimEnd());
        }

        var findings = result.Findings;
        if (findings is null || findings.Count == 0)
        {
            w.WriteLine("        | reasons: none scored any process");
            return;
        }

        w.WriteLine("        | reasons, by process (points, rule id, what the engine saw):");
        foreach (var group in findings.GroupBy(f => f.Pid).OrderBy(g => g.Key))
        {
            result.FinalScores.TryGetValue(group.Key, out int score);
            string name = group.First().ProcessName;
            w.WriteLine($"        |   pid {group.Key} {(name.Length > 0 ? name : "(unnamed)")}  score {score}");
            foreach (var f in group)
            {
                string text = f.Text.Length <= MaxReasonChars ? f.Text : f.Text[..MaxReasonChars] + "...";
                w.WriteLine($"        |     {f.Points,4:+0;-0;0}  {(f.RuleId.Length > 0 ? f.RuleId : "(no rule id)"),-38} {text}");
            }
        }
    }

    /// <summary>
    /// Every reason that scored a process, read back from the engine after a replay. Shared by the self-test and the
    /// console's replay command so both can answer a <c>rule:</c> expectation. Walks every pid the engine tracked, not
    /// only the flagged ones: a rule that scored a process below the warn score still fired.
    /// </summary>
    internal static IReadOnlyList<ReplayFinding> FindingsOf(DetectionEngine engine)
    {
        var list = new List<ReplayFinding>();
        foreach (int pid in engine.AllScores().Keys.OrderBy(p => p))
        {
            var snap = engine.SnapshotOne(pid);
            if (snap is null) continue;
            foreach (var r in snap.ReasonLog)
                list.Add(new ReplayFinding(pid, snap.ProcessName, r.RuleId, r.Points, r.Text));
        }
        return list;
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
                // A recorded pid can belong to an unrelated process on the replay machine.
                ResolveProcessName = _ => null,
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

        public IReadOnlyList<ReplayFinding>? Findings() => FindingsOf(_engine);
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
