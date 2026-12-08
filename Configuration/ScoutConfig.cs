namespace BruceEDR.Configuration;

/// <summary>
/// Scout: a light watcher inside the agent that looks for EXACT process image names and runs an ordered list of steps when
/// one starts. It has its own switch, separate from <c>response.mode</c>: the detection engine can stay in monitor mode while a
/// rule the operator armed here still acts. A rule runs for real only when both <see cref="Mode"/> and the rule's own mode are
/// "armed". See docs/SCOUT.md.
/// </summary>
public sealed class ScoutConfig
{
    /// <summary>"off" (default), "dryrun" or "armed". Caps every rule: nothing runs for real unless this is "armed".</summary>
    public string Mode { get; set; } = ScoutModes.Off;

    /// <summary>
    /// Steps that act on the whole machine (NetworkCut, UsbLock, PowerOff) also need this. Default false: a rule may hold them,
    /// but they are skipped and the skip is logged.
    /// </summary>
    public bool AllowHostActions { get; set; }

    /// <summary>After a rule fires, further matches of the same rule within this many seconds are logged and not run.</summary>
    public int CooldownSeconds { get; set; } = 60;

    /// <summary>
    /// At most this many runs per hour may include a host-level step. Beyond it a run is downgraded to a dry run and an error is
    /// raised: a tripwire on a name can be set off by anyone who can start a renamed copy of any program.
    /// </summary>
    public int MaxHostActionRunsPerHour { get; set; } = 3;

    /// <summary>Also load the shipped example rules from <c>scout\starter-rules.json</c> (every one of them is a dry run).</summary>
    public bool LoadStarterRules { get; set; }

    public List<ScoutRuleConfig> Rules { get; set; } = new();
}

/// <summary>One tripwire: the exact names it watches for and the schedule of steps it runs, top first.</summary>
public sealed class ScoutRuleConfig
{
    public string Id { get; set; } = "";
    public string Note { get; set; } = "";

    /// <summary>"off", "dryrun" (default) or "armed".</summary>
    public string Mode { get; set; } = ScoutModes.DryRun;

    /// <summary>Exact image file names, compared whole and case-insensitively ("mimikatz.exe"). No paths, no wildcards.</summary>
    public List<string> Names { get; set; } = new();

    /// <summary>The schedule. Runs in ascending <see cref="ScoutStepConfig.AfterSeconds"/>, ties in list order (top first).</summary>
    public List<ScoutStepConfig> Steps { get; set; } = new();
}

/// <summary>One block of the schedule.</summary>
public sealed class ScoutStepConfig
{
    public string Id { get; set; } = "";

    /// <summary>One of <see cref="ScoutActions"/>.</summary>
    public string Action { get; set; } = "";

    /// <summary>Seconds after the match (0 to 3600).</summary>
    public int AfterSeconds { get; set; }

    /// <summary>Stop the rest of the schedule when this step fails. Default false: a failure is logged and the next step runs.</summary>
    public bool StopOnFailure { get; set; }

    /// <summary>Log: the message to write.</summary>
    public string? Message { get; set; }

    /// <summary>NetworkCut: adapter names to disable. Empty means every physical adapter that is up.</summary>
    public List<string>? Adapters { get; set; }

    /// <summary>UsbLock: also deny read and write on removable storage by policy.</summary>
    public bool DenyRemovableStorage { get; set; }

    /// <summary>PowerOff: allow it on a machine that is not a virtual machine. Default false.</summary>
    public bool AllowOnPhysicalHost { get; set; }
}

/// <summary>The words <c>scout.mode</c> and a rule's <c>mode</c> accept.</summary>
public static class ScoutModes
{
    public const string Off = "off";
    public const string DryRun = "dryrun";
    public const string Armed = "armed";
    public static readonly IReadOnlyList<string> All = new[] { Off, DryRun, Armed };
}

/// <summary>The actions a Scout step may name. Host-level ones act on the whole machine and need <c>scout.allowHostActions</c>.</summary>
public static class ScoutActions
{
    public const string Log = "Log";
    public const string Notify = "Notify";
    public const string FlushDns = "FlushDns";
    public const string Suspend = "Suspend";
    public const string Kill = "Kill";
    public const string NetworkCut = "NetworkCut";
    public const string UsbLock = "UsbLock";
    public const string PowerOff = "PowerOff";
    public const string RequireUnlock = "RequireUnlock";

    public static readonly IReadOnlyList<string> All = new[]
    {
        Log, Notify, FlushDns, Suspend, Kill, NetworkCut, UsbLock, PowerOff, RequireUnlock
    };

    /// <summary>Steps that act on the whole machine.</summary>
    public static readonly IReadOnlyList<string> HostLevel = new[] { NetworkCut, UsbLock, PowerOff };

    /// <summary>Steps whose effect stays until an unlock undoes it (and that therefore need an unlock password set).</summary>
    public static readonly IReadOnlyList<string> NeedsUnlock = new[] { NetworkCut, UsbLock, RequireUnlock };

    public static bool IsHostLevel(string action) => HostLevel.Contains(action, StringComparer.Ordinal);
}
