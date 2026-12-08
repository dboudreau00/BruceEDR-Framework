using BruceEDR.Configuration;

namespace BruceEDR.Scout;

/// <summary>
/// What the desktop app, the console and the control API may ask of Scout. The engine implements it; the GUI is written against
/// it, so a test can hand the GUI a fake. Editing rules goes through the config file (bruce.config.json) and its hot reload, not
/// through this interface. Nothing here arms a rule or runs a host-level step.
/// </summary>
public interface IScoutService
{
    /// <summary>What Scout is doing now: global mode, rule counts, lockdown, last trigger.</summary>
    ScoutStatus Status();

    /// <summary>The last triggers, newest first, each with what every step did.</summary>
    IReadOnlyList<ScoutRun> History(int max = 50);

    /// <summary>
    /// A dry run of <paramref name="rule"/> as if <paramref name="processName"/> had just started: the steps in the order and at
    /// the times they would run, and for each whether it would run, be skipped (and why). Executes nothing, ever.
    /// </summary>
    ScoutPlan Test(ScoutRuleConfig rule, ScoutConfig scout, string processName);

    /// <summary>True when an unlock password has been set.</summary>
    bool HasUnlockPassword { get; }

    /// <summary>Sets or replaces the unlock password. Requires the current one when one is set.</summary>
    ScoutResult SetUnlockPassword(string? currentPassword, string newPassword);

    /// <summary>Checks the password and, when it is right, undoes everything the lockdown state lists.</summary>
    ScoutResult Unlock(string password);
}

public sealed record ScoutStatus
{
    public string Mode { get; init; } = ScoutModes.Off;
    public bool AllowHostActions { get; init; }
    public int ArmedRules { get; init; }
    public int DryRunRules { get; init; }
    public int Names { get; init; }
    /// <summary>Non-null while a lockdown is in force: what it holds, since when, and which rule caused it.</summary>
    public ScoutLockdown? Lockdown { get; init; }
    public ScoutRun? LastRun { get; init; }
    /// <summary>Seconds to wait before the next unlock attempt is accepted (back-off after wrong passwords), 0 when none.</summary>
    public int UnlockRetryAfterSeconds { get; init; }
    /// <summary>Problems that keep a rule from arming (no unlock password, host actions not allowed), in plain words.</summary>
    public IReadOnlyList<string> Problems { get; init; } = Array.Empty<string>();
}

public sealed record ScoutLockdown
{
    public DateTime SinceUtc { get; init; }
    public string RuleId { get; init; } = "";
    /// <summary>One line per change in force ("network adapter 'Ethernet0' disabled"), in the order they were made.</summary>
    public IReadOnlyList<string> Changes { get; init; } = Array.Empty<string>();
}

public sealed record ScoutRun
{
    public string RuleId { get; init; } = "";
    public int Pid { get; init; }
    public string ProcessName { get; init; } = "";
    public DateTime ProcessStartUtc { get; init; }
    public DateTime TriggeredUtc { get; init; }
    /// <summary>True when the run executed nothing (dry run, a cap reached, or Scout off for real runs).</summary>
    public bool DryRun { get; init; }
    public IReadOnlyList<ScoutStepResult> Steps { get; init; } = Array.Empty<ScoutStepResult>();
}

public enum ScoutStepOutcome { Pending, Done, Failed, Skipped, WouldRun, Cancelled }

public sealed record ScoutStepResult
{
    public string StepId { get; init; } = "";
    public string Action { get; init; } = "";
    public int AfterSeconds { get; init; }
    public ScoutStepOutcome Outcome { get; init; }
    /// <summary>What happened, or why it was skipped, in plain words. Never a secret.</summary>
    public string Message { get; init; } = "";
}

/// <summary>The schedule of a dry run, in execution order.</summary>
public sealed record ScoutPlan
{
    public IReadOnlyList<ScoutStepResult> Steps { get; init; } = Array.Empty<ScoutStepResult>();
    /// <summary>Why the rule would not run at all (off, no names match, invalid), or empty.</summary>
    public string Blocked { get; init; } = "";
}

public sealed record ScoutResult(bool Ok, string Message)
{
    public static ScoutResult Success(string message) => new(true, message);
    public static ScoutResult Fail(string message) => new(false, message);
}
