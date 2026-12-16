using BruceEDR.Configuration;

namespace BruceEDR.Scout;

/// <summary>What decides, before a run starts, whether each of its steps runs, is skipped or is only shown.</summary>
public sealed record ScoutGateContext
{
    public required ScoutConfig Scout { get; init; }
    public required ScoutRuleConfig Rule { get; init; }
    public bool PasswordSet { get; init; }
    /// <summary>Why the private Scout folder cannot be trusted, or null.</summary>
    public string? FolderProblem { get; init; }
    public bool CustomCommandsAcknowledged { get; init; }
    public bool PowerOffAcknowledged { get; init; }
    public bool InCooldown { get; init; }
    public bool CapReached { get; init; }
    public bool FromStartupScan { get; init; }
    /// <summary>The boot loop breaker holds this rule's PowerOff back.</summary>
    public bool PowerOffHeld { get; init; }
    /// <summary>Who commands run as (<see cref="ScoutText.Account"/>: "SYSTEM", "the signed-in administrator", ...).</summary>
    public string Account { get; init; } = "SYSTEM";
}

/// <summary>The run-level decision: real or dry, and why a run meant to be real is not.</summary>
public sealed record ScoutRunGate(bool DryRun, string DowngradedBecause, IReadOnlyList<string> Problems);

/// <summary>
/// The rules that turn a rule and the switches into a schedule. Shared by the engine (a live match), the Test dry run,
/// <c>--scout-test</c> and the control API, so they always agree. Executes nothing.
/// </summary>
public static class ScoutPlanner
{
    private static int Rank(string mode) => mode switch { ScoutModes.Armed => 2, ScoutModes.DryRun => 1, _ => 0 };

    /// <summary>The lower of the global and the rule mode (off &lt; dryrun &lt; armed). A word that is not a mode counts as its safe fallback.</summary>
    public static string EffectiveMode(ScoutConfig scout, ScoutRuleConfig rule)
    {
        string g = ScoutValidation.CanonicalMode(scout.Mode, ScoutModes.Off);
        string r = ScoutValidation.CanonicalMode(rule.Mode, ScoutModes.DryRun);
        return Rank(g) <= Rank(r) ? g : r;
    }

    /// <summary>True when a rule's own PowerOff override is in force: switched on AND acknowledged.</summary>
    public static bool OverrideInForce(ScoutGateContext c) => c.Rule.PowerOffOnRunningMatch && c.PowerOffAcknowledged;

    public static ScoutRunGate RunGate(ScoutGateContext c)
    {
        string mode = EffectiveMode(c.Scout, c.Rule);
        if (mode != ScoutModes.Armed) return new ScoutRunGate(true, "", Array.Empty<string>());
        var steps = (c.Rule.Steps ?? Array.Empty<ScoutStepConfig>()).Where(s => s is not null).ToArray();
        bool needsUnlock = steps.Any(s => ScoutActions.IsNeedsUnlock(ScoutValidation.CanonicalAction(s.Action)));
        var problems = new List<string>();
        if (needsUnlock && !c.PasswordSet)
            problems.Add($"rule '{c.Rule.Id}' holds a step that only an unlock can undo, and no unlock password is set: it runs as a dry run. " +
                         "Set one with BruceEDR.exe --scout-set-password or on the Scout tab");
        if (needsUnlock && c.FolderProblem is not null)
            problems.Add($"rule '{c.Rule.Id}' runs as a dry run: the Scout folder cannot be trusted, so nothing reversible could be recorded first ({c.FolderProblem})");
        return problems.Count > 0 ? new ScoutRunGate(true, problems[0], problems) : new ScoutRunGate(false, "", problems);
    }

    /// <summary>
    /// Whether one step would execute (null) or what it becomes instead (Skipped or WouldRun, with the reason). The
    /// checks a step can only make when it runs (VM, uptime, the command file) are the runner's.
    /// </summary>
    public static ScoutStepResult? Gate(ScoutStepConfig step, ScoutGateContext c, ScoutRunGate run)
    {
        string action = ScoutValidation.CanonicalAction(step.Action);
        ScoutStepResult As(ScoutStepOutcome o, string why) => new()
        {
            StepId = step.Id ?? "", Action = action.Length > 0 ? action : step.Action ?? "", AfterSeconds = step.AfterSeconds, Outcome = o, Message = why
        };
        if (action.Length == 0) return As(ScoutStepOutcome.Skipped, $"'{step.Action}' is not a Scout action");
        bool host = ScoutActions.IsHostLevel(action);
        if (c.InCooldown && !ScoutActions.IsProcessLevel(action))
            return As(ScoutStepOutcome.Skipped, $"cooldown: the rule ran less than {c.Scout.CooldownSeconds} s ago, so only the steps that act on this process run");
        if (host && !c.Scout.AllowHostActions)
            return As(ScoutStepOutcome.Skipped, "'scout.allowHostActions' is false, so steps that act on the whole machine are skipped");
        if (action == ScoutActions.RunCommand)
        {
            if (!c.Scout.AllowCustomCommands)
                return As(ScoutStepOutcome.Skipped, "'scout.allowCustomCommands' is false, so RunCommand steps are skipped");
            if (!c.CustomCommandsAcknowledged)
                return As(ScoutStepOutcome.Skipped, "custom commands are switched on in the config but not acknowledged: open the Scout tab or run BruceEDR.exe --scout-ack-commands");
        }
        if (action == ScoutActions.PowerOff)
        {
            if (c.FromStartupScan && !OverrideInForce(c))
                return As(ScoutStepOutcome.Skipped, c.Rule.PowerOffOnRunningMatch
                    ? "PowerOff never runs for a process that was already running: powerOffOnRunningMatch is on but its acknowledgement is not recorded"
                    : "PowerOff never runs for a process that was already running when the rule was armed, the agent started or the config reloaded");
            if (c.PowerOffHeld)
                return As(ScoutStepOutcome.WouldRun, $"held back by the boot loop breaker: this rule powered the machine off at too many boots in a row; re-arm it on the Scout tab or with BruceEDR.exe --scout-rearm {c.Rule.Id}");
        }
        if (run.DryRun)
            return As(ScoutStepOutcome.WouldRun, run.DowngradedBecause.Length > 0 ? "dry run: " + run.DowngradedBecause : "dry run: nothing is done");
        if (c.CapReached && host)
            return As(ScoutStepOutcome.WouldRun, $"the hourly cap of {c.Scout.MaxHostActionRunsPerHour} run(s) with a machine-wide step is reached, so this step only shows what it would do");
        return null;
    }

    /// <summary>
    /// The dry run of <paramref name="rule"/> for <paramref name="processName"/>: every step in execution order, with
    /// what would happen to it. <paramref name="describeCommand"/> adds the RunCommand details. Executes nothing.
    /// </summary>
    public static ScoutPlan Plan(ScoutGateContext c, string processName, IReadOnlyList<ScoutIssue> issues,
        Func<ScoutStepConfig, string>? describeCommand = null)
    {
        var rule = c.Rule;
        string blocked = "";
        var ruleErrors = issues.Where(i => i.Severity == ScoutIssueSeverity.Error &&
                                           string.Equals(i.RuleId, rule.Id?.Trim() ?? "", StringComparison.OrdinalIgnoreCase) &&
                                           !ScoutValidation.FallbackFields.Contains(i.Field)).ToArray();
        string mode = EffectiveMode(c.Scout, rule);
        if (ruleErrors.Length > 0) blocked = "the rule has an error and does not load: " + ruleErrors[0].Message;
        else if (!(rule.Names ?? Array.Empty<string>()).Any(n => string.Equals(n, processName, StringComparison.OrdinalIgnoreCase)))
            blocked = $"no name of this rule is '{processName}' (names are compared whole, without case)";
        else if (mode == ScoutModes.Off)
            blocked = ScoutValidation.CanonicalMode(c.Scout.Mode, ScoutModes.Off) == ScoutModes.Off
                ? "Scout is off ('scout.mode'), so nothing is matched"
                : "the rule is off";

        var run = RunGate(c);
        var steps = new List<ScoutStepResult>();
        foreach (var step in ScoutValidation.ExecutionOrder(rule.Steps))
        {
            var gated = Gate(step, c, run);
            string action = ScoutValidation.CanonicalAction(step.Action);
            string? command = null;
            if (action == ScoutActions.RunCommand && describeCommand is not null)
            {
                try { command = describeCommand(step); }
                catch (Exception ex) { command = $"the command could not be resolved ({ex.GetType().Name})"; }
            }
            if (gated is null || gated.Outcome == ScoutStepOutcome.WouldRun)
            {
                string what = command ?? WhatItDoes(step, action, c);
                // A rule that does not run at all (Scout off, the rule off or not loading, a name it does not watch) runs none of its
                // steps: each says what it is for, never that it would run, so the lines agree with the "would not run at all" above them.
                if (blocked.Length > 0)
                {
                    steps.Add(new ScoutStepResult
                    {
                        StepId = step.Id ?? "", Action = action.Length > 0 ? action : step.Action ?? "", AfterSeconds = step.AfterSeconds,
                        Outcome = ScoutStepOutcome.Skipped, Message = "not run, because the rule does not run at all; this step is to " + what
                    });
                    continue;
                }
                string prefix = gated is null ? (mode == ScoutModes.Armed && !run.DryRun ? "would run for real: " : "would run: ") : gated.Message + ". ";
                steps.Add(new ScoutStepResult
                {
                    StepId = step.Id ?? "", Action = action, AfterSeconds = step.AfterSeconds, Outcome = ScoutStepOutcome.WouldRun,
                    Message = prefix + what
                });
            }
            // A RunCommand step that a switch skips still shows what it would run, so the operator can check it before turning the switch on.
            else if (command is not null && gated.Outcome == ScoutStepOutcome.Skipped)
                steps.Add(gated with { Message = gated.Message + "; once allowed it would " + command });
            else steps.Add(gated);
        }
        return new ScoutPlan { Steps = steps, Blocked = blocked };
    }

    private static string WhatItDoes(ScoutStepConfig s, string action, ScoutGateContext c) => action switch
    {
        ScoutActions.Log => "write an event" + (string.IsNullOrEmpty(s.Message) ? "" : ": " + s.Message),
        ScoutActions.Notify => "raise an escalation event that every sink forwards",
        ScoutActions.MessageUser => $"show a message to the {(s.Sessions ?? ScoutSessions.All)} session(s)",
        ScoutActions.FlushDns => "flush the Windows DNS cache" + (s.RecordCache ? ", recording its names first" : ""),
        ScoutActions.Suspend => "freeze the matched process",
        ScoutActions.CollectTriage => "write a forensic package of the matched process",
        ScoutActions.MemoryDump => $"dump the matched process's memory into the vault (up to {s.MaxMegabytes ?? ScoutLimits.DefaultMaxMegabytes} MB)",
        ScoutActions.FirewallBlock => "block the matched program's outbound traffic",
        ScoutActions.Kill => "end the matched process and its children",
        ScoutActions.QuarantineImage => "move the matched program's file into the vault once it has exited",
        ScoutActions.LockSession => $"disconnect the {(s.Sessions ?? ScoutSessions.Owner)} session(s) to the sign-in screen",
        ScoutActions.LogOffUser => $"log off the {(s.Sessions ?? ScoutSessions.Owner)} session(s); unsaved work is lost",
        ScoutActions.BlockImage => "stop every future start of the rule's names (undone by unlock)",
        ScoutActions.IsolateHost => "isolate the machine with the firewall, keeping response.isolationAllowlist (undone by unlock)",
        ScoutActions.NetworkCut => "disable " + (s.Adapters is { Length: > 0 } a ? string.Join(", ", a) : "every enabled hardware network adapter") + " (undone by unlock)",
        ScoutActions.UsbLock => "block USB mass storage, never keyboards or mice (undone by unlock)",
        ScoutActions.RunCommand => $"run {s.Command} as {c.Account}",
        ScoutActions.PowerOff => (s.Immediate && c.PowerOffAcknowledged ? "power the machine off at once (NtShutdownSystem, no program is told)" : "force a shutdown and power-off") +
                                 (s.AllowOnPhysicalHost ? "" : ", on a virtual machine only"),
        ScoutActions.RequireUnlock => "put the machine in LOCKDOWN until the unlock password is entered",
        _ => action
    };
}
