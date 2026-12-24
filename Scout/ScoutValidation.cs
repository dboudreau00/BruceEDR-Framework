using System.Text.RegularExpressions;
using BruceEDR.Configuration;
using BruceEDR.Detection;

namespace BruceEDR.Scout;

/// <summary>
/// What the validator may look at beyond the Scout section itself. Every field is optional: a check whose input is
/// missing is skipped, never guessed. The config loader and the services fill what they know.
/// </summary>
public sealed record ScoutValidationContext
{
    /// <summary>True when <c>response.isolationAllowlist</c> is empty (an IsolateHost step would fail); null when unknown.</summary>
    public bool? IsolationAllowlistEmpty { get; init; }

    /// <summary>
    /// The machine check of a RunCommand file, given the resolved full path: null when it is fine, otherwise the
    /// problem (missing, a link on the path, writable by a standard user). Null skips the check.
    /// </summary>
    public Func<string, string?>? CommandFileProblem { get; init; }

    /// <summary>The folder bare RunCommand names are looked up in (its <c>scout\commands</c>). Defaults to the agent's own.</summary>
    public string InstallDirectory { get; init; } = AppContext.BaseDirectory;

    /// <summary>True when the engine runs inside the desktop app, whose session a LogOffUser step can end.</summary>
    public bool EngineInDesktopApp { get; init; }

    /// <summary>Whether the multi-stage PowerOff acknowledgement is on record; null skips that check.</summary>
    public bool? PowerOffAcknowledged { get; init; }

    /// <summary>The checks the config loader runs on this machine.</summary>
    /// <param name="baseDirectory">A test's program folder; null is this program's.</param>
    public static ScoutValidationContext ForMachine(ResponseConfig? response, string? baseDirectory = null) => new()
    {
        // In a companion the program's own folder is companions\, while the engine that runs a step looks beside BruceEDR.exe.
        InstallDirectory = ScoutShared.InstallDirectory(baseDirectory),
        IsolationAllowlistEmpty = response is null ? null : (response.IsolationAllowlist ?? Array.Empty<string>()).Length == 0,
        CommandFileProblem = ScoutCommandPath.MachineProblem,
        PowerOffAcknowledged = new ScoutPowerOffAckStore(ScoutPaths.Machine).IsAcknowledged
    };
}

/// <summary>
/// Every check of the <c>scout</c> section, in one place, so the config loader, <c>--selftest</c> and the Scout tab
/// say the same words. It never changes the config: a rule with an error is reported and skipped by the engine, but
/// stays in the object, because the desktop app saves by read-modify-write and would otherwise delete it from the file.
/// </summary>
public static class ScoutValidation
{
    /// <summary>Names a rule with a stronger step than Log, Notify or MessageUser may not hold.</summary>
    public static readonly IReadOnlyList<string> OwnNames = new[]
    {
        "BruceEDR.exe", "BruceEDR.Gui.exe",
        // The companion programs are BruceEDR too: a rule may not end the Scout service, the forwarder or the antivirus bridge.
        "BruceEDR.Scout.exe", "BruceEDR.Forwarder.exe", "BruceEDR.AvBridge.exe"
    };

    /// <summary>The only steps a rule watching a protected Windows name or BruceEDR's own name may hold.</summary>
    public static readonly IReadOnlyList<string> AlertOnlyActions = new[] { ScoutActions.Log, ScoutActions.Notify, ScoutActions.MessageUser };

    /// <summary>Windows tools whose blocking through Image File Execution Options breaks the machine.</summary>
    public static readonly IReadOnlyList<string> BlockImageRefused = new[]
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "explorer.exe", "rundll32.exe", "msiexec.exe", "conhost.exe",
        "dllhost.exe", "mmc.exe", "regedit.exe", "taskmgr.exe", "svchost.exe", "services.exe"
    };

    /// <summary>A batch-file argument may hold only these: cmd.exe re-parses its command line.</summary>
    internal static readonly Regex BatchArgument = new(@"^[A-Za-z0-9 ._:\\/=,+-]*$", RegexOptions.CultureInvariant);

    /// <summary>True when the name is a protected Windows process or BruceEDR's own.</summary>
    public static bool IsProtectedName(string name)
        => Watchlist.IsProtected(name) || OwnNames.Contains(name, StringComparer.OrdinalIgnoreCase);

    /// <summary>Null when <paramref name="name"/> is a bare file name Scout can match, otherwise why not.</summary>
    public static string? NameProblem(string? name)
    {
        if (name is null) return "a name is null";
        if (name.Length < ScoutLimits.NameLength.Min || name.Length > ScoutLimits.NameLength.Max)
            return $"'{Shown(name)}' is {name.Length} characters; a name is {ScoutLimits.NameLength.Min} to {ScoutLimits.NameLength.Max}";
        foreach (char c in name)
        {
            if (char.IsControl(c)) return $"'{Shown(name)}' holds a control character";
            if (c is '\\' or '/' or ':' or '*' or '?' or '"' or '<' or '>' or '|')
                return $"'{Shown(name)}' holds '{c}': write the exact file name only (mimikatz.exe), no folder, no wildcard";
        }
        if (name.EndsWith('.') || name.EndsWith(' ')) return $"'{Shown(name)}' ends with a dot or a space, which Windows never gives a file";
        if (name.Trim().Length == 0) return "a name is blank";
        return null;
    }

    /// <summary>The steps in the order they run: ascending afterSeconds, ties in list order (a stable sort).</summary>
    public static IReadOnlyList<ScoutStepConfig> ExecutionOrder(IEnumerable<ScoutStepConfig?>? steps)
        => (steps ?? Array.Empty<ScoutStepConfig?>()).OfType<ScoutStepConfig>()
            .Select((s, i) => (s, i)).OrderBy(p => p.s.AfterSeconds).ThenBy(p => p.i).Select(p => p.s).ToArray();

    /// <summary>The id a rule is reported under: its own, or its position when it has none.</summary>
    public static string RuleLabel(ScoutRuleConfig? rule, int index)
        => rule is not null && !string.IsNullOrWhiteSpace(rule.Id) ? rule.Id.Trim() : $"#{index + 1}";

    /// <summary>
    /// Fields whose error does not keep the rule from loading: the rule runs with that switch off, and one whose mode is not a mode runs as a
    /// dry run (<see cref="ScoutPlanner.EffectiveMode"/>), never for real.
    /// </summary>
    public static readonly IReadOnlyList<string> FallbackFields = new[] { "powerOffOnRunningMatch", "immediate", "mode" };

    /// <summary>The rules that run as a dry run only because their mode is not a mode, in the words of the finding, for the status.</summary>
    public static IEnumerable<string> ModeFallbacks(IEnumerable<ScoutIssue> issues)
        => issues.Where(i => i.Severity == ScoutIssueSeverity.Error && i.RuleId.Length > 0 && i.Field == "mode").Select(i => i.Message);

    /// <summary>The ids of the rules an error keeps from loading.</summary>
    public static ISet<string> InvalidRuleIds(IEnumerable<ScoutIssue> issues)
        => issues.Where(i => i.Severity == ScoutIssueSeverity.Error && i.RuleId.Length > 0 && !FallbackFields.Contains(i.Field))
            .Select(i => i.RuleId).ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Everything wrong with <paramref name="scout"/>. Changes nothing.</summary>
    public static IReadOnlyList<ScoutIssue> Validate(ScoutConfig? scout, ScoutValidationContext? context = null)
    {
        var issues = new List<ScoutIssue>();
        context ??= new ScoutValidationContext();
        if (scout is null)
        {
            issues.Add(Warn("", "", "scout", "'scout' is null in the config; using the defaults (Scout off)"));
            return issues;
        }

        CheckChoice(issues, "", "", "mode", "scout.mode", scout.Mode, ScoutModes.All, ScoutModes.Off, ", so Scout acts on nothing");
        CheckRange(issues, "", "", "cooldownSeconds", "scout.cooldownSeconds", scout.CooldownSeconds, ScoutLimits.CooldownSeconds);
        CheckRange(issues, "", "", "maxHostActionRunsPerHour", "scout.maxHostActionRunsPerHour", scout.MaxHostActionRunsPerHour,
            ScoutLimits.MaxHostActionRunsPerHour);
        if (scout.AllowCustomCommands)
            issues.Add(Warn("", "", "allowCustomCommands", ScoutWarnings.CustomCommands));

        var rules = scout.Rules;
        if (rules is null)
        {
            issues.Add(Warn("", "", "rules", "'scout.rules' is null in the config; Scout has no rules of its own"));
            return issues;
        }
        if (rules.Length > ScoutLimits.MaxRules)
            issues.Add(Error("", "", "rules", $"'scout.rules' holds {rules.Length} rules; at most {ScoutLimits.MaxRules} are loaded, " +
                                              $"the rest are not running"));

        var overrides = OverrideRules(scout);
        if (overrides.Count > 0)
            issues.Add(Warn("", "", "powerOffOnRunningMatch", ScoutWarnings.PowerOffOverride + " " + string.Join(", ", overrides)));

        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < rules.Length; i++)
        {
            var rule = rules[i];
            if (rule is null)
            {
                issues.Add(Warn("", "", "rules", $"scout rule #{i + 1} is null; it was skipped"));
                continue;
            }
            string label = RuleLabel(rule, i);
            if (i >= ScoutLimits.MaxRules)
            {
                issues.Add(Error(label, "", "rules", $"scout rule '{label}' is past the {ScoutLimits.MaxRules}-rule limit and does not load"));
                continue;
            }
            ValidateRule(issues, scout, rule, label, ids, context);
        }
        return issues;
    }

    private static void ValidateRule(List<ScoutIssue> issues, ScoutConfig scout, ScoutRuleConfig rule, string label,
        HashSet<string> ids, ScoutValidationContext context)
    {
        string where = $"scout rule '{label}'";
        if (string.IsNullOrWhiteSpace(rule.Id))
            issues.Add(Error(label, "", "id", $"scout rule {label} has no id; give it one so its events and history can name it"));
        else if (!ids.Add(rule.Id.Trim()))
            issues.Add(Error(label, "", "id", $"{where}: the id is used by another rule (ids are compared without case)"));

        CheckChoice(issues, label, "", "mode", where + " mode", rule.Mode, ScoutModes.All, ScoutModes.DryRun,
            ", so it only logs what it would do");
        CheckRange(issues, label, "", "bootLoopLimit", where + " bootLoopLimit", rule.BootLoopLimit, ScoutLimits.BootLoopLimit);

        var names = rule.Names;
        if (names is null)
        {
            issues.Add(Warn(label, "", "names", $"{where}: 'names' is null; the rule watches nothing"));
            names = Array.Empty<string>();
        }
        if (names.Length == 0)
            issues.Add(Error(label, "", "names", $"{where} watches no names; add the exact file name of a program (mimikatz.exe)"));
        if (names.Length > ScoutLimits.MaxNamesPerRule)
            issues.Add(Error(label, "", "names", $"{where} holds {names.Length} names; at most {ScoutLimits.MaxNamesPerRule}"));
        foreach (var name in names)
        {
            if (NameProblem(name) is { } problem)
                issues.Add(Error(label, "", "names", $"{where}: {problem}"));
        }
        bool protectedName = names.Any(n => n is not null && IsProtectedName(n));

        var stepsRaw = rule.Steps;
        if (stepsRaw is null)
        {
            issues.Add(Warn(label, "", "steps", $"{where}: 'steps' is null; a match is only logged"));
            stepsRaw = Array.Empty<ScoutStepConfig>();
        }
        for (int i = 0; i < stepsRaw.Length; i++)
            if (stepsRaw[i] is null) issues.Add(Warn(label, "", "steps", $"{where}: step #{i + 1} is null; it was skipped"));
        var steps = stepsRaw.Where(s => s is not null).ToArray();
        if (steps.Length == 0 && rule.Steps is not null)
            issues.Add(Warn(label, "", "steps", $"{where} has no steps; a match is only logged"));
        if (steps.Length > ScoutLimits.MaxSteps)
            issues.Add(Error(label, "", "steps", $"{where} holds {steps.Length} steps; at most {ScoutLimits.MaxSteps}"));

        var stepIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < steps.Length; i++)
        {
            var step = steps[i];
            string stepLabel = string.IsNullOrWhiteSpace(step.Id) ? $"#{i + 1}" : step.Id.Trim();
            string at = $"{where} step '{stepLabel}'";
            if (string.IsNullOrWhiteSpace(step.Id))
                issues.Add(Error(label, stepLabel, "id", $"{where} step {stepLabel} has no id"));
            else if (!stepIds.Add(step.Id.Trim()))
                issues.Add(Error(label, stepLabel, "id", $"{at}: the id is used by another step of this rule"));

            string action = CanonicalAction(step.Action);
            if (action.Length == 0)
            {
                string typed = (step.Action ?? "").Trim();
                string? near = typed.Length == 0 ? null : Configuration.ConfigKeyCheck.Nearest(typed, ScoutActions.All);
                issues.Add(Error(label, stepLabel, "action", typed.Length == 0
                    ? $"{at} has no action"
                    : $"{at}: '{typed}' is not a Scout action" + (near is null ? "" : $" (did you mean '{near}'?)")));
            }
            CheckRange(issues, label, stepLabel, "afterSeconds", at + " afterSeconds", step.AfterSeconds, ScoutLimits.AfterSeconds);
            if (step.TimeoutSeconds is { } timeout)
                CheckRange(issues, label, stepLabel, "timeoutSeconds", at + " timeoutSeconds", timeout, ScoutLimits.TimeoutSeconds);
            if (step.MaxMegabytes is { } mb)
                CheckRange(issues, label, stepLabel, "maxMegabytes", at + " maxMegabytes", mb, ScoutLimits.MaxMegabytes);
            if (step.Sessions is not null)
                CheckChoice(issues, label, stepLabel, "sessions", at + " sessions", step.Sessions, ScoutSessions.Values, ScoutSessions.Owner, "");
            if (step.Message is { Length: > ScoutLimits.MaxMessageLength })
                issues.Add(Error(label, stepLabel, "message", $"{at}: the message is {step.Message.Length} characters; at most {ScoutLimits.MaxMessageLength}"));
            if (step.Message is not null && step.Message.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t')))
                issues.Add(Error(label, stepLabel, "message", $"{at}: the message holds a control character"));
            if (step.Adapters is { } adapters && adapters.Any(a => string.IsNullOrWhiteSpace(a)))
                issues.Add(Error(label, stepLabel, "adapters", $"{at}: an adapter name is blank"));

            if (action.Length == 0) continue;
            CheckUnusedArguments(issues, label, stepLabel, at, action, step);

            if (protectedName && !AlertOnlyActions.Contains(action, StringComparer.Ordinal))
                issues.Add(Error(label, stepLabel, "action",
                    $"{at}: the rule watches a protected Windows name or BruceEDR's own, so it may only hold Log, Notify and " +
                    $"MessageUser steps, not {action}"));

            if (action == ScoutActions.BlockImage)
            {
                foreach (var n in names.Where(n => n is not null && BlockImageRefused.Contains(n, StringComparer.OrdinalIgnoreCase)))
                    issues.Add(Error(label, stepLabel, "action",
                        $"{at}: BlockImage would stop every start of {n}, which Windows needs to work; it is refused for that name"));
            }

            if (action == ScoutActions.RunCommand)
                ValidateCommand(issues, scout, label, stepLabel, at, step, context);

            if (ScoutActions.IsHostLevel(action) && !scout.AllowHostActions)
                issues.Add(Warn(label, stepLabel, "action",
                    $"{at}: {action} acts on the whole machine and 'scout.allowHostActions' is false, so it will be skipped"));
            if (action == ScoutActions.IsolateHost && context.IsolationAllowlistEmpty == true)
                issues.Add(Warn(label, stepLabel, "action",
                    $"{at}: 'response.isolationAllowlist' is empty, so IsolateHost will fail (it never cuts every address)"));
        }

        CheckOrder(issues, label, where, steps, context);

        const string howToAck = "tick the four consequences in the Scout tab, or run BruceEDR.exe --scout-ack-poweroff as an administrator";
        if (rule.PowerOffOnRunningMatch)
        {
            if (!steps.Any(s => CanonicalAction(s.Action) == ScoutActions.PowerOff))
                issues.Add(Warn(label, "", "powerOffOnRunningMatch", $"{where}: 'powerOffOnRunningMatch' is on but the rule has no PowerOff step"));
            if (context.PowerOffAcknowledged == false)
                issues.Add(Error(label, "", "powerOffOnRunningMatch",
                    $"{where}: 'powerOffOnRunningMatch' is on but the PowerOff acknowledgement is not recorded, so the rule runs as if " +
                    $"it were off (no power-off for a running match or in the first 10 minutes after boot). To record it, {howToAck}"));
        }
        foreach (var step in steps.Where(s => s.Immediate && CanonicalAction(s.Action) == ScoutActions.PowerOff))
        {
            if (context.PowerOffAcknowledged == false)
                issues.Add(Error(label, step.Id ?? "", "immediate",
                    $"{where} step '{step.Id}': 'immediate' is on but the PowerOff acknowledgement is not recorded, so the step uses " +
                    $"the forced shutdown request instead. To record it, {howToAck}"));
        }
    }

    /// <summary>The ids of the rules with powerOffOnRunningMatch or an immediate PowerOff step.</summary>
    public static IReadOnlyList<string> OverrideRules(ScoutConfig? scout)
        => (scout?.Rules ?? Array.Empty<ScoutRuleConfig>()).Select((r, i) => (r, i))
            .Where(p => p.r is not null && (p.r.PowerOffOnRunningMatch ||
                        (p.r.Steps ?? Array.Empty<ScoutStepConfig>()).Any(s => s is not null && s.Immediate && CanonicalAction(s.Action) == ScoutActions.PowerOff)))
            .Select(p => RuleLabel(p.r, p.i)).ToArray();

    private static void ValidateCommand(List<ScoutIssue> issues, ScoutConfig scout, string label, string stepLabel, string at,
        ScoutStepConfig step, ScoutValidationContext context)
    {
        if (string.IsNullOrWhiteSpace(step.Command))
        {
            issues.Add(Error(label, stepLabel, "command", $"{at}: RunCommand needs 'command', the program or script to run"));
        }
        else if (ScoutCommandPath.ShapeProblem(step.Command) is { } shape)
        {
            issues.Add(Error(label, stepLabel, "command", $"{at}: {shape}"));
        }
        else if (context.CommandFileProblem is { } check)
        {
            string full = ScoutCommandPath.Resolve(step.Command, context.InstallDirectory);
            string? problem;
            try { problem = check(full); }
            catch (Exception ex) { problem = $"it could not be checked ({ex.GetType().Name})"; }
            if (problem is not null)
                issues.Add(Warn(label, stepLabel, "command",
                    $"{at}: {full}: {problem}. The check runs again before every run, and the step fails while this holds"));
        }

        var args = step.Arguments ?? Array.Empty<string>();
        if (args.Length > ScoutLimits.MaxArguments)
            issues.Add(Error(label, stepLabel, "arguments", $"{at}: {args.Length} arguments; at most {ScoutLimits.MaxArguments}"));
        bool batch = step.Command is { } c && ScoutCommandPath.IsBatch(c);
        for (int i = 0; i < args.Length; i++)
        {
            string? a = args[i];
            if (a is null) { issues.Add(Error(label, stepLabel, "arguments", $"{at}: argument {i + 1} is null")); continue; }
            if (a.Length > ScoutLimits.MaxArgumentLength)
                issues.Add(Error(label, stepLabel, "arguments", $"{at}: argument {i + 1} is {a.Length} characters; at most {ScoutLimits.MaxArgumentLength}"));
            if (a.Any(char.IsControl))
                issues.Add(Error(label, stepLabel, "arguments", $"{at}: argument {i + 1} holds a control character"));
            else if (batch && !BatchArgument.IsMatch(a))
                issues.Add(Error(label, stepLabel, "arguments",
                    $"{at}: argument {i + 1} holds a character cmd.exe would read as a command (one of & | < > ^ % ! \" ( )); " +
                    "a batch file's arguments may hold letters, digits, spaces and . _ : \\ / = , + - only"));
        }

        if (!scout.AllowCustomCommands)
            issues.Add(Warn(label, stepLabel, "action",
                $"{at}: 'scout.allowCustomCommands' is false, so this RunCommand step will be skipped"));
    }

    private static void CheckUnusedArguments(List<ScoutIssue> issues, string label, string stepLabel, string at, string action,
        ScoutStepConfig step)
    {
        void Unused(bool given, string field, params string[] readers)
        {
            if (given && !readers.Contains(action, StringComparer.Ordinal))
                issues.Add(Warn(label, stepLabel, field, $"{at}: '{field}' is ignored by {action} (only {string.Join(", ", readers)} read it)"));
        }
        Unused(step.Message is not null, "message", ScoutActions.Log, ScoutActions.MessageUser);
        Unused(step.Adapters is not null, "adapters", ScoutActions.NetworkCut);
        Unused(step.DenyRemovableStorage, "denyRemovableStorage", ScoutActions.UsbLock);
        Unused(step.IncludeConnected, "includeConnected", ScoutActions.UsbLock);
        Unused(step.AllowOnPhysicalHost, "allowOnPhysicalHost", ScoutActions.PowerOff);
        Unused(step.Immediate, "immediate", ScoutActions.PowerOff);
        Unused(step.RecordCache, "recordCache", ScoutActions.FlushDns);
        Unused(step.MaxMegabytes is not null, "maxMegabytes", ScoutActions.MemoryDump);
        Unused(step.Sessions is not null, "sessions", ScoutActions.LockSession, ScoutActions.LogOffUser, ScoutActions.MessageUser);
        Unused(step.Command is not null, "command", ScoutActions.RunCommand);
        Unused(step.Arguments is not null, "arguments", ScoutActions.RunCommand);
        Unused(step.TimeoutSeconds is not null, "timeoutSeconds", ScoutActions.RunCommand);
    }

    /// <summary>The order warnings of the spec's schedule section, in execution order.</summary>
    private static void CheckOrder(List<ScoutIssue> issues, string label, string where, IReadOnlyList<ScoutStepConfig> steps,
        ScoutValidationContext context)
    {
        var ordered = ExecutionOrder(steps);
        bool killed = false, suspended = false, poweredOff = false, loggedOff = false, flushedUnrecorded = false;
        foreach (var step in ordered)
        {
            string action = CanonicalAction(step.Action);
            string id = (step.Id ?? "").Trim();
            string at = $"{where} step '{id}'";
            if (poweredOff)
                issues.Add(Warn(label, id, "afterSeconds", $"{at} comes after PowerOff: the agent shuts down with the machine and never runs it"));
            else if (loggedOff && context.EngineInDesktopApp)
                issues.Add(Warn(label, id, "afterSeconds",
                    $"{at} comes after LogOffUser while the engine runs in the desktop app: logging off its session ends the engine"));
            if (killed && ScoutActions.BeforeKill.Contains(action, StringComparer.Ordinal))
                issues.Add(Warn(label, id, "afterSeconds", $"{at}: {action} comes after Kill, when there is nothing left to read"));
            if (!killed && ScoutActions.AfterKill.Contains(action, StringComparer.Ordinal))
                issues.Add(Warn(label, id, "afterSeconds",
                    $"{at}: {action} has no Kill before it; a running program's file cannot be moved, so it will wait 5 s and fail"));
            if (action == ScoutActions.MemoryDump && !suspended)
                issues.Add(Warn(label, id, "afterSeconds", $"{at}: put a Suspend before MemoryDump so the dump is consistent"));
            if (action == ScoutActions.CollectTriage && flushedUnrecorded)
                issues.Add(Warn(label, id, "afterSeconds",
                    $"{at}: a FlushDns without recordCache runs before it, and the resolver cache it empties is evidence"));

            if (action == ScoutActions.Kill) killed = true;
            if (action == ScoutActions.Suspend) suspended = true;
            if (action == ScoutActions.PowerOff) poweredOff = true;
            if (action == ScoutActions.LogOffUser) loggedOff = true;
            if (action == ScoutActions.FlushDns && !step.RecordCache) flushedUnrecorded = true;
        }
    }

    /// <summary>The action's canonical spelling, or "" for one Scout does not know.</summary>
    public static string CanonicalAction(string? typed)
    {
        string t = (typed ?? "").Trim();
        foreach (var a in ScoutActions.All)
            if (string.Equals(a, t, StringComparison.OrdinalIgnoreCase)) return a;
        return "";
    }

    /// <summary>The mode's canonical spelling, or <paramref name="fallback"/> for one that is not a mode.</summary>
    public static string CanonicalMode(string? typed, string fallback)
    {
        string t = (typed ?? "").Trim();
        foreach (var m in ScoutModes.All)
            if (string.Equals(m, t, StringComparison.OrdinalIgnoreCase)) return m;
        return fallback;
    }

    private static void CheckChoice(List<ScoutIssue> issues, string rule, string step, string field, string setting, string? value,
        IReadOnlyList<string> valid, string fallback, string consequence)
    {
        string typed = (value ?? "").Trim();
        if (typed.Length == 0)
        {
            issues.Add(Warn(rule, step, field, $"'{setting}' is empty; using '{fallback}'{consequence}"));
            return;
        }
        if (valid.Any(v => string.Equals(v, typed, StringComparison.OrdinalIgnoreCase))) return;
        string? near = Configuration.ConfigKeyCheck.Nearest(typed, valid);
        issues.Add(Error(rule, step, field, $"'{setting}' is '{typed}', which is not {string.Join(", ", valid.Select(v => $"'{v}'"))}" +
                                            (near is null ? "" : $" (did you mean '{near}'?)") +
                                            (FallbackFields.Contains(field) ? $"; using '{fallback}'{consequence}" : "; the rule does not load")));
    }

    private static void CheckRange(List<ScoutIssue> issues, string rule, string step, string field, string setting, int value,
        (int Min, int Max) range)
    {
        if (value >= range.Min && value <= range.Max) return;
        issues.Add(Error(rule, step, field,
            $"'{setting}' is {value}, outside the supported range {range.Min} to {range.Max}; " +
            (rule.Length > 0 ? "the rule does not load" : $"using {Math.Clamp(value, range.Min, range.Max)}")));
    }

    private static string Shown(string s) => s.Length > 60 ? s[..60] + "..." : new string(s.Select(c => char.IsControl(c) ? '?' : c).ToArray());

    private static ScoutIssue Warn(string rule, string step, string field, string message)
        => new() { Severity = ScoutIssueSeverity.Warning, RuleId = rule, StepId = step, Field = field, Message = message };

    private static ScoutIssue Error(string rule, string step, string field, string message)
        => new() { Severity = ScoutIssueSeverity.Error, RuleId = rule, StepId = step, Field = field, Message = message };
}

/// <summary>
/// Where a RunCommand step's program may live, and how a configured value becomes a full path. The shape checks are
/// pure; <see cref="MachineProblem"/> reads the disk and runs again before every launch.
/// </summary>
public static class ScoutCommandPath
{
    public static readonly IReadOnlyList<string> Extensions = new[] { ".exe", ".cmd", ".bat", ".ps1" };

    /// <summary>The folder bare names are looked up in.</summary>
    public static string CommandsFolder(string installDirectory) => Path.Combine(installDirectory, "scout", "commands");

    public static bool IsBatch(string command)
    {
        string ext = Extension(command);
        return ext is ".cmd" or ".bat";
    }

    public static bool IsBareName(string command) => command.IndexOfAny(new[] { '\\', '/', ':' }) < 0;

    /// <summary>Null when the value has an allowed shape (a bare name, or a full local path), otherwise why not. Pure.</summary>
    public static string? ShapeProblem(string command)
    {
        if (string.IsNullOrEmpty(command)) return "'command' is empty";
        if (command.Any(char.IsControl)) return "'command' holds a control character";
        if (command.StartsWith(@"\\", StringComparison.Ordinal) || command.StartsWith("//", StringComparison.Ordinal))
            return $"'{command}' is a network or device path; only a file on a local fixed drive can be run";
        if (command.IndexOfAny(Path.GetInvalidPathChars()) >= 0 || command.IndexOfAny(new[] { '*', '?', '"', '<', '>', '|' }) >= 0)
            return "'command' holds a character a file name cannot have";
        if (!Extensions.Contains(Extension(command), StringComparer.Ordinal))
            return $"'{command}' is not a .exe, .cmd, .bat or .ps1 file; only those can be run";
        if (IsBareName(command))
        {
            if (command.Trim() != command || command.EndsWith('.')) return "'command' starts or ends with a space or a dot";
            return null;
        }
        if (!Path.IsPathFullyQualified(command) || command.Length < 3 || !char.IsAsciiLetter(command[0]) || command[1] != ':' ||
            command[2] != '\\')
            return $"'{command}' is neither a bare file name (found in scout\\commands) nor a full path such as C:\\Tools\\collect.ps1";
        if (command.IndexOf(':', 2) >= 0)
            return $"'{command}' names an alternate data stream (a ':' after the drive); refused";
        string full;
        try { full = Path.GetFullPath(command); }
        catch (Exception ex) { return $"'{command}' is not a valid path ({ex.GetType().Name})"; }
        if (!string.Equals(full, command, StringComparison.OrdinalIgnoreCase))
            return $"'{command}' holds '.' or '..' parts or doubled separators; write the path in full ({full})";
        return null;
    }

    /// <summary>The full path a valid command names. Call only after <see cref="ShapeProblem"/> said null.</summary>
    public static string Resolve(string command, string installDirectory)
        => IsBareName(command) ? Path.Combine(CommandsFolder(installDirectory), command) : command;

    private static string Extension(string command)
    {
        try { return Path.GetExtension(command).ToLowerInvariant(); }
        catch { return ""; }
    }

    /// <summary>
    /// The machine check: null when the file exists, sits on a local fixed drive, has no link on its path, and only
    /// SYSTEM, Administrators or TrustedInstaller can change it or the folders above it. Otherwise the problem.
    /// </summary>
    public static string? MachineProblem(string fullPath)
    {
        if (!OperatingSystem.IsWindows()) return "RunCommand works on Windows only";
        if (!File.Exists(fullPath)) return "the file does not exist";
        string root = Path.GetPathRoot(fullPath) ?? "";
        if (BruceEDR.Native.ScoutNative.DriveType(root) != BruceEDR.Native.ScoutNative.DRIVE_FIXED)
            return "it is not on a local fixed drive";
        if (BruceEDR.Security.SafePaths.FindLink(fullPath) is { } link) return $"{link} is a link (junction or symbolic link)";
        return BruceEDR.Driver.KernelPolicy.WriteRisk(fullPath) is { } risk ? "a standard account can change it: " + risk : null;
    }
}
