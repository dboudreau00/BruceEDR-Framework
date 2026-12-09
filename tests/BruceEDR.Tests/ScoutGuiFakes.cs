using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Scout;

namespace BruceEDR.Tests;

// Stand-ins for the engine's side of the Scout tab. They hold the few rules the screen's behaviour depends on (what a valid name
// is, what a dry run lists, which switches an acknowledgement needs) so the view model can be tested before the real engine is
// merged, and so the offscreen harness can draw the tab in every state. They execute nothing and touch nothing outside memory.
// This file uses no test framework: the harness project compiles it too.

public sealed class FakeScoutService : IScoutService
{
    /// <summary>The unlock password this fake accepts (a test value).</summary>
    public const string GoodPassword = "test-unlock-password-12";

    private string _password = GoodPassword;

    public ScoutStatus StatusValue { get; set; } = new()
    {
        Watching = true,
        EngineHost = "this app (administrator)",
        Mode = ScoutModes.Off,
        MaxHostActionRunsPerHour = 3,
    };

    public List<ScoutRun> Runs { get; } = new();
    public bool HasPassword { get; set; } = true;
    public bool CustomAcknowledged { get; set; }
    public bool ThrowOnValidate { get; set; }

    /// <summary>Findings the test wants returned on top of the fake's own checks.</summary>
    public List<ScoutIssue> ExtraIssues { get; } = new();

    public int ValidateCalls { get; private set; }
    public List<(ScoutRuleConfig Rule, ScoutConfig Scout, string Name)> TestCalls { get; } = new();
    public List<string> UnlockAttempts { get; } = new();
    public List<string> CustomAckTyped { get; } = new();
    public ScoutResult? CustomAckResult { get; set; }

    // ----- PowerOff override: the acknowledgement, the boot loop breaker's holds, re-arm
    /// <summary>The ticks each acknowledgement was given, in order.</summary>
    public List<IReadOnlyList<bool>> PowerOffAckTicks { get; } = new();
    public int PowerOffAcks => PowerOffAckTicks.Count;
    public bool PowerOffAcknowledged { get; private set; }
    public ScoutResult PowerOffAckResult { get; set; } = ScoutResult.Success("Acknowledgement recorded.");
    public List<(string RuleId, int Boots)> Held { get; } = new();
    public List<string> RearmCalls { get; } = new();
    public ScoutResult RearmResult { get; set; } = ScoutResult.Success("Re-armed.");

    /// <summary>The status, with the held-back lines written the way the engine writes them (ScoutWarnings.PowerOffHeldBack).</summary>
    public ScoutStatus Status()
        => StatusValue with
        {
            CustomCommandsAcknowledged = CustomAcknowledged || StatusValue.CustomCommandsAcknowledged,
            LastRun = Runs.FirstOrDefault() ?? StatusValue.LastRun,
            PowerOffAcknowledged = PowerOffAcknowledged || StatusValue.PowerOffAcknowledged,
            PowerOffHeldBack = StatusValue.PowerOffHeldBack.Concat(Held.Select(h =>
                string.Format(System.Globalization.CultureInfo.InvariantCulture, ScoutWarnings.PowerOffHeldBack, h.RuleId, h.Boots))).ToArray(),
        };

    public IReadOnlyList<ScoutRun> History(int max = 50) => Runs.Take(max).ToList();

    public bool HasUnlockPassword => HasPassword;

    public ScoutResult SetUnlockPassword(string? currentPassword, string newPassword)
    {
        if (HasPassword && currentPassword != _password) return ScoutResult.Fail("The current password is wrong.");
        if (newPassword.Length < 12) return ScoutResult.Fail("Use at least 12 characters.");
        _password = newPassword;
        HasPassword = true;
        return ScoutResult.Success("Unlock password set.");
    }

    public ScoutResult Unlock(string password)
    {
        UnlockAttempts.Add("attempt");
        if (!HasPassword) return ScoutResult.Fail("No unlock password is set.");
        if (password != _password) return ScoutResult.Fail("Wrong password.");
        StatusValue = StatusValue with { Lockdown = null };
        return ScoutResult.Success("Unlocked. Every change in the lockdown was undone.");
    }

    public ScoutResult AcknowledgeCustomCommands(string typedPhrase)
    {
        CustomAckTyped.Add(typedPhrase);
        if (CustomAckResult is { } forced) return forced;
        if (typedPhrase != ScoutWarnings.CustomCommandsPhrase) return ScoutResult.Fail("The phrase does not match.");
        CustomAcknowledged = true;
        return ScoutResult.Success("Acknowledged.");
    }

    /// <summary>Like the engine: one true per stage of <see cref="ScoutWarnings.PowerOffStages"/>, or it is refused.</summary>
    public ScoutResult AcknowledgePowerOff(IReadOnlyList<bool> stagesTicked)
    {
        PowerOffAckTicks.Add(stagesTicked.ToList());
        if (stagesTicked.Count != ScoutWarnings.PowerOffStages.Count || stagesTicked.Any(t => !t))
            return ScoutResult.Fail("Every consequence must be ticked.");
        if (PowerOffAckResult.Ok) PowerOffAcknowledged = true;
        return PowerOffAckResult;
    }

    /// <summary>Makes the boot loop breaker hold <paramref name="ruleId"/>'s PowerOff back, as the engine reports it in the status.</summary>
    public void Hold(string ruleId, int boots) => Held.Add((ruleId, boots));

    public ScoutResult RearmPowerOff(string ruleId)
    {
        RearmCalls.Add(ruleId);
        if (RearmResult.Ok) Held.RemoveAll(h => h.RuleId == ruleId);
        return RearmResult;
    }

    // ----- what runs now
    /// <summary>The processes "running now" that <see cref="RunningMatches"/> picks from.</summary>
    public List<ScoutRunningProcess> RunningNow { get; } = new();
    /// <summary>When set, <see cref="RunningMatches"/> throws with this message, like a process list that cannot be read.</summary>
    public string? RunningProblem { get; set; }
    public List<IReadOnlyList<string>> RunningAsked { get; } = new();

    /// <summary>A process running now under <paramref name="name"/>, as the engine's process reader reports one.</summary>
    public void Run(int pid, string name) => RunningNow.Add(new ScoutRunningProcess(pid, name, @"C:\Users\lab\Downloads\" + name, null));

    public IReadOnlyList<ScoutRunningProcess> RunningMatches(ScoutRuleConfig rule)
    {
        var names = rule.Names ?? Array.Empty<string>();
        RunningAsked.Add(names.ToList());
        if (RunningProblem is not null) throw new InvalidOperationException(RunningProblem);
        return RunningNow.Where(p => names.Contains(p.Name, StringComparer.OrdinalIgnoreCase)).ToList();
    }

    // ----- the checks the screen relies on
    public IReadOnlyList<ScoutIssue> Validate(ScoutConfig scout)
    {
        ValidateCalls++;
        if (ThrowOnValidate) throw new InvalidOperationException("the checks are not available");
        var issues = new List<ScoutIssue>();
        void Add(ScoutIssueSeverity sev, string rule, string step, string field, string message)
            => issues.Add(new ScoutIssue { Severity = sev, RuleId = rule, StepId = step, Field = field, Message = message });

        if (!ScoutModes.All.Contains(scout.Mode)) Add(ScoutIssueSeverity.Error, "", "", "mode", $"'{scout.Mode}' is not a mode. Use off, dryrun or armed.");

        var seenRules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in scout.Rules ?? Array.Empty<ScoutRuleConfig>())
        {
            string rid = rule.Id ?? "";
            if (rid.Length == 0) Add(ScoutIssueSeverity.Error, "", "", "id", "A rule needs an id.");
            else if (!seenRules.Add(rid)) Add(ScoutIssueSeverity.Error, rid, "", "id", $"Another rule is already called {rid}.");
            if ((rule.Names ?? Array.Empty<string>()).Length == 0) Add(ScoutIssueSeverity.Error, rid, "", "names", "A rule needs at least one name.");
            foreach (var name in rule.Names ?? Array.Empty<string>())
                if (NameProblem(name) is { } problem) Add(ScoutIssueSeverity.Error, rid, "", "names", problem);
            if (!ScoutModes.All.Contains(rule.Mode)) Add(ScoutIssueSeverity.Error, rid, "", "mode", $"'{rule.Mode}' is not a mode.");

            var steps = rule.Steps ?? Array.Empty<ScoutStepConfig>();
            if (steps.Length > ScoutLimits.MaxSteps) Add(ScoutIssueSeverity.Error, rid, "", "steps", $"A rule holds at most {ScoutLimits.MaxSteps} steps.");
            var seenSteps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool killed = false;
            foreach (var s in steps)
            {
                string sid = s.Id ?? "";
                if (sid.Length == 0 || !seenSteps.Add(sid)) Add(ScoutIssueSeverity.Error, rid, sid, "id", "Every step needs its own id.");
                if (!ScoutActions.All.Contains(s.Action ?? "")) Add(ScoutIssueSeverity.Error, rid, sid, "action", $"'{s.Action}' is not an action.");
                if (s.AfterSeconds < ScoutLimits.AfterSeconds.Min || s.AfterSeconds > ScoutLimits.AfterSeconds.Max)
                    Add(ScoutIssueSeverity.Error, rid, sid, "afterSeconds", "Offsets run from 0 s to 1 h (3600 s).");
                if (s.Action == ScoutActions.RunCommand && string.IsNullOrWhiteSpace(s.Command))
                    Add(ScoutIssueSeverity.Error, rid, sid, "command", "RunCommand needs a command: a file in scout\\commands, or a full path.");
                if (s.Action == ScoutActions.RunCommand && !string.IsNullOrWhiteSpace(s.Command)
                    && !new[] { ".exe", ".cmd", ".bat", ".ps1" }.Any(e => s.Command.EndsWith(e, StringComparison.OrdinalIgnoreCase)))
                    Add(ScoutIssueSeverity.Error, rid, sid, "command", "The command must be an .exe, .cmd, .bat or .ps1 file.");
                if (s.Action == ScoutActions.Kill) killed = true;
                if (killed && (s.Action == ScoutActions.CollectTriage || s.Action == ScoutActions.MemoryDump))
                    Add(ScoutIssueSeverity.Warning, rid, sid, "action", $"{s.Action} comes after Kill, so there is nothing left to read.");
                if (ScoutActions.IsHostLevel(s.Action ?? "") && !scout.AllowHostActions)
                    Add(ScoutIssueSeverity.Warning, rid, sid, "action", "Host-level steps are switched off, so this step will be skipped.");
            }
        }
        issues.AddRange(ExtraIssues);
        return issues;
    }

    /// <summary>The name rule from the spec: a bare file name, no path, no wildcard, no control character, not too long, no trailing dot or space.</summary>
    public static string? NameProblem(string? name)
    {
        name ??= "";
        if (name.Length < ScoutLimits.NameLength.Min || name.Length > ScoutLimits.NameLength.Max) return "A name is 1 to 255 characters.";
        if (name.IndexOfAny(new[] { '\\', '/', ':' }) >= 0) return $"{name} has a path in it. Type only the file name, like mimikatz.exe.";
        if (name.IndexOfAny(new[] { '*', '?' }) >= 0) return $"{name} has a wildcard in it. Scout matches whole names only.";
        if (name.IndexOfAny(new[] { '"', '<', '>', '|' }) >= 0 || name.Any(char.IsControl)) return $"{name} has a character a file name cannot have.";
        if (name.EndsWith('.') || name.EndsWith(' ')) return $"{name} ends with a dot or a space.";
        return null;
    }

    public ScoutPlan Test(ScoutRuleConfig rule, ScoutConfig scout, string processName)
    {
        TestCalls.Add((rule, scout, processName));
        string effective = Lower(scout.Mode, rule.Mode);
        if (effective == ScoutModes.Off) return new ScoutPlan { Blocked = "Scout or this rule is off, so nothing would be matched." };
        if (!(rule.Names ?? Array.Empty<string>()).Contains(processName, StringComparer.OrdinalIgnoreCase))
            return new ScoutPlan { Blocked = $"{processName} is not one of the names this rule watches." };

        var steps = (rule.Steps ?? Array.Empty<ScoutStepConfig>())
            .Select((s, i) => (s, i)).OrderBy(t => t.s.AfterSeconds).ThenBy(t => t.i).Select(t => t.s)
            .Select(s =>
            {
                bool skip = ScoutActions.IsHostLevel(s.Action) && !scout.AllowHostActions;
                bool noCommands = s.Action == ScoutActions.RunCommand && !scout.AllowCustomCommands;
                return new ScoutStepResult
                {
                    StepId = s.Id,
                    Action = s.Action,
                    AfterSeconds = s.AfterSeconds,
                    Outcome = skip || noCommands ? ScoutStepOutcome.Skipped : ScoutStepOutcome.WouldRun,
                    Message = skip ? "host-level steps are not allowed (scout.allowHostActions is off)"
                        : noCommands ? "custom commands are off (scout.allowCustomCommands is off)"
                        : "would run (dry run)",
                };
            }).ToList();
        return new ScoutPlan { Steps = steps };
    }

    private static string Lower(string a, string b)
    {
        int Rank(string m) => m == ScoutModes.Armed ? 2 : m == ScoutModes.DryRun ? 1 : 0;
        return Rank(a) <= Rank(b) ? a : b;
    }
}

public sealed class FakeAdapterSource : IScoutAdapterSource
{
    public List<ScoutAdapterInfo> Adapters { get; } = new();
    public IReadOnlyList<ScoutAdapterInfo> Present() => Adapters.ToList();
}

public sealed class FakeCommandFileSource : IScoutCommandFileSource
{
    public List<ScoutCommandFile> Files { get; } = new();
    public IReadOnlyList<ScoutCommandFile> List() => Files.ToList();
}
