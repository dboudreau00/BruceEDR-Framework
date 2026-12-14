using BruceEDR.Configuration;

namespace BruceEDR.Scout;

/// <summary>
/// What the desktop app, the console and the control API may ask of Scout. The GUI is written against it, so a test can hand the GUI a
/// fake. Editing rules goes through the config file (bruce.config.json) and its hot reload, not through this interface. Nothing here
/// arms a rule or runs a host-level step.
///
/// Scout's engine is the companion program <c>BruceEDR.Scout.exe</c> (docs/COMPANIONS.md), so in the core, the app and the console this is
/// answered by <see cref="ScoutService"/>, which works with no engine in the process: it reads the config, the lockdown state, the
/// history file and the status file the companion writes, plans dry runs, and sets the password and the acknowledgements through the same
/// stores. An unlock changes the PC, which only the companion's code does, so it is asked of that program and never needs the engine or
/// the network to be up. The companion's own tests use a second implementation over a running engine.
/// </summary>
public interface IScoutService
{
    /// <summary>What Scout is doing now: whether it is watching at all, global mode, rule counts, lockdown, last trigger.</summary>
    ScoutStatus Status();

    /// <summary>The last triggers, newest first, each with what every step did.</summary>
    IReadOnlyList<ScoutRun> History(int max = 50);

    /// <summary>
    /// A dry run of <paramref name="rule"/> as if <paramref name="processName"/> had just started: the steps in the order and at
    /// the times they would run, and for each whether it would run, be skipped (and why). Executes nothing, ever.
    /// </summary>
    ScoutPlan Test(ScoutRuleConfig rule, ScoutConfig scout, string processName);

    /// <summary>
    /// Everything wrong with <paramref name="scout"/>, each finding tied to the rule, step and field it is about so the screen
    /// can show it beside that field. The same checks the config loader runs; nothing is changed.
    /// </summary>
    IReadOnlyList<ScoutIssue> Validate(ScoutConfig scout);

    /// <summary>True when an unlock password has been set.</summary>
    bool HasUnlockPassword { get; }

    /// <summary>Sets or replaces the unlock password. Requires the current one when one is set.</summary>
    ScoutResult SetUnlockPassword(string? currentPassword, string newPassword);

    /// <summary>Checks the password and, when it is right, undoes everything the lockdown state lists.</summary>
    ScoutResult Unlock(string password);

    /// <summary>
    /// Records that the operator read <see cref="ScoutWarnings.CustomCommands"/> and typed
    /// <see cref="ScoutWarnings.CustomCommandsPhrase"/>: who, when, and the warning's version, in an admin-only file. Refused
    /// when the phrase does not match exactly. It does not switch custom commands on; the config does that.
    /// </summary>
    ScoutResult AcknowledgeCustomCommands(string typedPhrase);

    /// <summary>
    /// Records that the operator ticked every consequence of <see cref="ScoutWarnings.PowerOffStages"/>, in order: who,
    /// when, and the text's version, in an admin-only file. <paramref name="stagesTicked"/> must hold one true per stage;
    /// anything else is refused. It does not switch the override on; the config does that.
    /// </summary>
    ScoutResult AcknowledgePowerOff(IReadOnlyList<bool> stagesTicked);

    /// <summary>
    /// Lifts the boot loop breaker's hold on <paramref name="ruleId"/>'s PowerOff step and clears its count of
    /// consecutive boot power-offs. Local only; the control API never offers it.
    /// </summary>
    ScoutResult RearmPowerOff(string ruleId);

    /// <summary>
    /// The processes running now whose image file name is one of <paramref name="rule"/>'s names: what arming it would act
    /// on at once (owner decision 1). The rule may be unsaved; only its names are read. Opens no process for writing and
    /// acts on nothing. Throws when the process list cannot be read, so a caller never shows "none running" for "unknown".
    /// </summary>
    IReadOnlyList<ScoutRunningProcess> RunningMatches(ScoutRuleConfig rule);
}

/// <summary>The three values of <see cref="ScoutStatus.EngineHost"/> while an engine runs, so no surface guesses from a substring. <see cref="Service"/> is the Scout companion's own Windows service; <see cref="App"/> is no longer produced (the engine is never inside the app).</summary>
public static class ScoutEngineHosts
{
    /// <summary>The BruceEDR service: RunCommand runs as SYSTEM.</summary>
    public const string Service = "the BruceEDR service (SYSTEM)";
    /// <summary>The desktop app's own engine: RunCommand runs as the signed-in administrator.</summary>
    public const string App = "this app (administrator)";
    /// <summary><c>BruceEDR.exe --console</c> in an elevated console: RunCommand runs as the administrator who started it.</summary>
    public const string Console = "this console (administrator)";
}

public sealed record ScoutStatus
{
    public const string OffReason = "Scout is off";
    /// <summary>
    /// True only while an engine with Scout runs and a process-start monitor is alive. False means no rule can fire, whatever
    /// the modes say, and <see cref="NotWatchingReason"/> says why.
    /// </summary>
    public bool Watching { get; init; }
    /// <summary>"no engine is running", "the process monitors failed: ...", or null while watching.</summary>
    public string? NotWatchingReason { get; init; }
    /// <summary>Where the engine runs: one of <see cref="ScoutEngineHosts"/>, or "" when none does.</summary>
    public string EngineHost { get; init; } = "";

    public string Mode { get; init; } = ScoutModes.Off;
    public bool AllowHostActions { get; init; }
    public int ArmedRules { get; init; }
    public int DryRunRules { get; init; }
    /// <summary>Rules in the config that did not load (an error in the rule), so they never fire.</summary>
    public int InvalidRules { get; init; }
    public int Names { get; init; }

    /// <summary><c>scout.allowCustomCommands</c> as the config has it.</summary>
    public bool CustomCommandsSwitch { get; init; }
    /// <summary>The typed acknowledgement for the current warning version is on record.</summary>
    public bool CustomCommandsAcknowledged { get; init; }
    /// <summary>RunCommand steps will really run: the switch is on, the acknowledgement is recorded and host actions are allowed.</summary>
    public bool CustomCommandsActive { get; init; }

    /// <summary>The multi-stage PowerOff acknowledgement for the current text version is on record.</summary>
    public bool PowerOffAcknowledged { get; init; }
    /// <summary>Rules with <c>powerOffOnRunningMatch</c> or an <c>immediate</c> PowerOff step; the chip says "powers off on running match".</summary>
    public IReadOnlyList<string> PowerOffOverrideRules { get; init; } = Array.Empty<string>();

    /// <summary>
    /// One line per rule whose PowerOff the boot loop breaker holds back (<see cref="ScoutWarnings.PowerOffHeldBack"/>),
    /// shown as a red banner on every screen until the rule is re-armed.
    /// </summary>
    public IReadOnlyList<string> PowerOffHeldBack { get; init; } = Array.Empty<string>();

    /// <summary>Runs with a host-level step in the last hour, and the cap they count against.</summary>
    public int HostActionRunsLastHour { get; init; }
    public int MaxHostActionRunsPerHour { get; init; }

    /// <summary>Non-null while a lockdown is in force: what it holds, since when, and which rule caused it.</summary>
    public ScoutLockdown? Lockdown { get; init; }
    public ScoutRun? LastRun { get; init; }
    /// <summary>Seconds to wait before the next unlock attempt is accepted (back-off after wrong passwords), 0 when none.</summary>
    public int UnlockRetryAfterSeconds { get; init; }
    /// <summary>Problems that keep a rule from arming or a step from running (no unlock password, host actions not allowed), in plain words.</summary>
    public IReadOnlyList<string> Problems { get; init; } = Array.Empty<string>();
}

public sealed record ScoutLockdown
{
    public DateTime SinceUtc { get; init; }
    public string RuleId { get; init; } = "";
    /// <summary>One line per change in force ("network adapter 'Ethernet0' disabled"), in the order they were made.</summary>
    public IReadOnlyList<string> Changes { get; init; } = Array.Empty<string>();
    /// <summary>
    /// Changes of the lockdown that were undone on the machine (an adapter someone re-enabled by hand), one plain line each,
    /// as the agent last checked: what was undone and how many times Scout re-applied it this hour ("network adapter
    /// 'Ethernet0' was re-enabled by hand; Scout re-applied it 2 times"). Scout re-applies a change at most 5 times per
    /// hour (owner decision 2); after that its line is <see cref="ScoutWarnings.LockdownStoppedReapplying"/> and the change
    /// stays undone until an unlock.
    /// </summary>
    public IReadOnlyList<string> Drift { get; init; } = Array.Empty<string>();
}

public sealed record ScoutRun
{
    public string RunId { get; init; } = "";
    public string RuleId { get; init; } = "";
    public int Pid { get; init; }
    public string ProcessName { get; init; } = "";
    public DateTime ProcessStartUtc { get; init; }
    public DateTime TriggeredUtc { get; init; }
    /// <summary>True when the match came from the list of processes already running (agent start or a reload), not a live start.</summary>
    public bool FromStartupScan { get; init; }
    /// <summary>True when the run executed nothing (dry run, a cap reached, or Scout off for real runs).</summary>
    public bool DryRun { get; init; }
    /// <summary>Why a run that was meant to be real ran as a dry run (the hourly cap), or "".</summary>
    public string DowngradedBecause { get; init; } = "";
    public IReadOnlyList<ScoutStepResult> Steps { get; init; } = Array.Empty<ScoutStepResult>();
}

public enum ScoutStepOutcome { Pending, Running, Done, Failed, Skipped, WouldRun, Cancelled }

public sealed record ScoutStepResult
{
    public string StepId { get; init; } = "";
    public string Action { get; init; } = "";
    public int AfterSeconds { get; init; }
    public ScoutStepOutcome Outcome { get; init; }
    /// <summary>What happened, or why it was skipped, in plain words. Never a secret.</summary>
    public string Message { get; init; } = "";
    /// <summary>When the step really started; null until it does. Later than T + AfterSeconds when the step before it ran long.</summary>
    public DateTime? StartedUtc { get; init; }
    /// <summary>RunCommand: the command's exit code; null for every other action and for a command that never started or timed out.</summary>
    public int? ExitCode { get; init; }
    /// <summary>RunCommand: stdout and stderr together, redacted and capped at <see cref="ScoutLimits.CommandOutputChars"/>; "" otherwise.</summary>
    public string Output { get; init; } = "";
}

/// <summary>The schedule of a dry run, in execution order.</summary>
public sealed record ScoutPlan
{
    public IReadOnlyList<ScoutStepResult> Steps { get; init; } = Array.Empty<ScoutStepResult>();
    /// <summary>Why the rule would not run at all (off, no names match, invalid), or empty.</summary>
    public string Blocked { get; init; } = "";
}

public enum ScoutIssueSeverity { Warning, Error }

/// <summary>
/// One finding about the Scout config. An error keeps the rule from loading (at start) or the whole reload from applying (a
/// running agent keeps what it has), like every other config error; a warning loads as written.
/// </summary>
public sealed record ScoutIssue
{
    public ScoutIssueSeverity Severity { get; init; }
    /// <summary>The rule it is about, or "" for a global setting.</summary>
    public string RuleId { get; init; } = "";
    /// <summary>The step it is about, or "".</summary>
    public string StepId { get; init; } = "";
    /// <summary>The setting in the file's spelling ("names", "afterSeconds", "command"), or "".</summary>
    public string Field { get; init; } = "";
    public string Message { get; init; } = "";
}

public sealed record ScoutResult(bool Ok, string Message)
{
    public static ScoutResult Success(string message) => new(true, message);
    public static ScoutResult Fail(string message) => new(false, message);
}
