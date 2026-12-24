namespace BruceEDR.Configuration;

/// <summary>
/// Scout: a light watcher inside the agent that looks for EXACT process image names and runs an ordered list of steps when
/// one starts. It has its own switch, separate from <c>response.mode</c>: the detection engine can stay in monitor mode while a
/// rule the operator armed here still acts. A rule runs for real only when both <see cref="Mode"/> and the rule's own mode are
/// "armed". See docs/SCOUT.md.
///
/// Lists are arrays, like every other list in the config, so that <see cref="ConfigKeyCheck"/> walks into each rule and step
/// and names a mistyped key ("actoin", "afterSecond"). It does not walk into a <c>List&lt;T&gt;</c>.
/// </summary>
public sealed class ScoutConfig
{
    /// <summary>"off" (default), "dryrun" or "armed". Caps every rule: nothing runs for real unless this is "armed".</summary>
    public string Mode { get; set; } = ScoutModes.Off;

    /// <summary>
    /// Steps that act on the whole machine (see <see cref="ScoutActions.HostLevel"/>) also need this. Default false: a rule may
    /// hold them, but they are skipped and the skip is logged.
    /// </summary>
    public bool AllowHostActions { get; set; }

    /// <summary>
    /// Lets a <see cref="ScoutActions.RunCommand"/> step run an operator-supplied program or script with the agent's own rights:
    /// SYSTEM under the service, an elevated administrator under the desktop app. Default false, and separate from
    /// <see cref="AllowHostActions"/>. Setting it in the file is not enough on its own: the agent also needs the typed
    /// acknowledgement the desktop app or <c>--scout-ack-commands</c> records, and while this is true every start, reload,
    /// <c>--selftest</c> and console says <see cref="ScoutWarnings.CustomCommands"/>.
    /// </summary>
    public bool AllowCustomCommands { get; set; }

    /// <summary>After a rule fires, further matches of the same rule within this many seconds are logged and not run.</summary>
    public int CooldownSeconds { get; set; } = 60;

    /// <summary>
    /// At most this many runs per hour may include a host-level step. Beyond it a run is downgraded to a dry run and an error is
    /// raised: a tripwire on a name can be set off by anyone who can start a renamed copy of any program.
    /// </summary>
    public int MaxHostActionRunsPerHour { get; set; } = 3;

    /// <summary>Also load the shipped example rules from <c>scout\starter-rules.json</c> (every one of them is a dry run).</summary>
    public bool LoadStarterRules { get; set; }

    public ScoutRuleConfig[] Rules { get; set; } = Array.Empty<ScoutRuleConfig>();
}

/// <summary>One tripwire: the exact names it watches for and the schedule of steps it runs, top first.</summary>
public sealed class ScoutRuleConfig
{
    public string Id { get; set; } = "";
    public string Note { get; set; } = "";

    /// <summary>"off", "dryrun" (default) or "armed".</summary>
    public string Mode { get; set; } = ScoutModes.DryRun;

    /// <summary>Exact image file names, compared whole and case-insensitively ("mimikatz.exe"). No paths, no wildcards.</summary>
    public string[] Names { get; set; } = Array.Empty<string>();

    /// <summary>
    /// The schedule. Runs in ascending <see cref="ScoutStepConfig.AfterSeconds"/>, ties in list order (top first). The desktop
    /// app writes the list back in execution order, so the file reads top to bottom as it runs.
    /// </summary>
    public ScoutStepConfig[] Steps { get; set; } = Array.Empty<ScoutStepConfig>();

    /// <summary>
    /// Lets this rule's PowerOff step run for a process that was already running (an armed rule, an agent start, a
    /// reload), and lifts the 10-minute-after-boot guard for this rule. Default false. Needs the recorded multi-stage
    /// acknowledgement of <see cref="ScoutWarnings.PowerOffStages"/>; without it the loader reports an error and the
    /// rule runs as if this were false.
    /// </summary>
    public bool PowerOffOnRunningMatch { get; set; }

    /// <summary>
    /// The boot power-off loop breaker: after this many boots in a row on which this rule powered the machine off within
    /// 10 minutes of boot, its PowerOff step runs as a dry run (the other steps still act) until the operator re-arms it
    /// on the Scout tab or with <c>--scout-rearm</c>. 1 to 10, default 2.
    /// </summary>
    public int BootLoopLimit { get; set; } = 2;
}

/// <summary>
/// One block of the schedule. The arguments are flat and optional; each says which action reads it, and a value given to an
/// action that does not read it is a warning that names the step.
/// </summary>
public sealed class ScoutStepConfig
{
    public string Id { get; set; } = "";

    /// <summary>One of <see cref="ScoutActions"/>.</summary>
    public string Action { get; set; } = "";

    /// <summary>
    /// Earliest start, in seconds after the match (0 to 3600). The steps of one run never overlap: a step whose time comes
    /// while the one before it is still working starts when that one ends, and its result says how late it started.
    /// </summary>
    public int AfterSeconds { get; set; }

    /// <summary>Stop the rest of the schedule when this step fails. Default false: a failure is logged and the next step runs.</summary>
    public bool StopOnFailure { get; set; }

    /// <summary>Log: the message to write. MessageUser: the text shown to the signed-in user.</summary>
    public string? Message { get; set; }

    /// <summary>NetworkCut: adapter names or interface GUIDs to disable. Empty means every physical adapter that is enabled.</summary>
    public string[]? Adapters { get; set; }

    /// <summary>UsbLock: also deny read and write on removable storage by policy.</summary>
    public bool DenyRemovableStorage { get; set; }

    /// <summary>UsbLock: also disable USB mass-storage devices that are already plugged in (never an input device).</summary>
    public bool IncludeConnected { get; set; }

    /// <summary>PowerOff: allow it on a machine that is not a virtual machine. Default false.</summary>
    public bool AllowOnPhysicalHost { get; set; }

    /// <summary>
    /// PowerOff: power off through NtShutdownSystem(ShutdownPowerOff), which tells no program first, instead of the forced
    /// InitiateShutdownW request. Default false. Needs the same recorded acknowledgement as
    /// <see cref="ScoutRuleConfig.PowerOffOnRunningMatch"/>; without it the step uses the forced request and says so.
    /// </summary>
    public bool Immediate { get; set; }

    /// <summary>FlushDns: write the names in the resolver cache into the step's result before flushing it (capped).</summary>
    public bool RecordCache { get; set; }

    /// <summary>MemoryDump: refuse to dump a process whose private memory is larger than this many megabytes. Null uses 256.</summary>
    public int? MaxMegabytes { get; set; }

    /// <summary>LockSession, LogOffUser, MessageUser: "owner" (the session of the matched process) or "all" (every active session).</summary>
    public string? Sessions { get; set; }

    /// <summary>
    /// RunCommand: the program or script. A bare file name is looked up in <c>scout\commands</c> under the install folder; a full
    /// path is accepted only on a local fixed drive, where the file and every folder above it can be changed by administrators
    /// only. Never a command line: arguments go in <see cref="Arguments"/>.
    /// </summary>
    public string? Command { get; set; }

    /// <summary>
    /// RunCommand: fixed arguments, passed one by one, never joined into a command line from input. Nothing about the matched
    /// process is put here; it reaches the command through BRUCE_SCOUT_* environment variables.
    /// </summary>
    public string[]? Arguments { get; set; }

    /// <summary>RunCommand: seconds before the command and every process it started are ended. Null uses 30.</summary>
    public int? TimeoutSeconds { get; set; }
}

/// <summary>The words <c>scout.mode</c> and a rule's <c>mode</c> accept.</summary>
public static class ScoutModes
{
    public const string Off = "off";
    public const string DryRun = "dryrun";
    public const string Armed = "armed";
    public static readonly IReadOnlyList<string> All = new[] { Off, DryRun, Armed };
}

/// <summary>The words a step's <c>sessions</c> accepts.</summary>
public static class ScoutSessions
{
    public const string Owner = "owner";
    public const string All = "all";
    public static readonly IReadOnlyList<string> Values = new[] { Owner, All };
}

/// <summary>The actions a Scout step may name. Host-level ones act on the whole machine and need <c>scout.allowHostActions</c>.</summary>
public static class ScoutActions
{
    public const string Log = "Log";
    public const string Notify = "Notify";
    public const string MessageUser = "MessageUser";
    public const string FlushDns = "FlushDns";
    public const string Suspend = "Suspend";
    public const string CollectTriage = "CollectTriage";
    public const string MemoryDump = "MemoryDump";
    public const string FirewallBlock = "FirewallBlock";
    public const string Kill = "Kill";
    public const string QuarantineImage = "QuarantineImage";
    public const string LockSession = "LockSession";
    public const string LogOffUser = "LogOffUser";
    public const string BlockImage = "BlockImage";
    public const string IsolateHost = "IsolateHost";
    public const string NetworkCut = "NetworkCut";
    public const string UsbLock = "UsbLock";
    public const string RunCommand = "RunCommand";
    public const string PowerOff = "PowerOff";
    public const string RequireUnlock = "RequireUnlock";

    public static readonly IReadOnlyList<string> All = new[]
    {
        Log, Notify, MessageUser, FlushDns, Suspend, CollectTriage, MemoryDump, FirewallBlock, Kill, QuarantineImage,
        LockSession, LogOffUser, BlockImage, IsolateHost, NetworkCut, UsbLock, RunCommand, PowerOff, RequireUnlock
    };

    /// <summary>
    /// Steps that act on the whole machine, or on people rather than the matched process. They need
    /// <c>scout.allowHostActions</c>, are listed by name in the arming confirmation, and count against
    /// <c>scout.maxHostActionRunsPerHour</c>.
    /// </summary>
    public static readonly IReadOnlyList<string> HostLevel = new[]
    {
        LogOffUser, BlockImage, IsolateHost, NetworkCut, UsbLock, RunCommand, PowerOff
    };

    /// <summary>
    /// Steps whose effect stays until an unlock undoes it. A rule that holds one cannot be armed until an unlock password is
    /// set, and the change is written to the lockdown state before it is made.
    /// </summary>
    public static readonly IReadOnlyList<string> NeedsUnlock = new[] { BlockImage, IsolateHost, NetworkCut, UsbLock, RequireUnlock };

    /// <summary>Steps that act on the matched process itself, through the identity-checked, guard-checked response path.</summary>
    public static readonly IReadOnlyList<string> ProcessLevel = new[]
    {
        Suspend, CollectTriage, MemoryDump, FirewallBlock, Kill, QuarantineImage
    };

    /// <summary>Steps that read the live process and are worthless after a Kill: the validator warns when one comes after it.</summary>
    public static readonly IReadOnlyList<string> BeforeKill = new[] { CollectTriage, MemoryDump };

    /// <summary>Steps that need the process gone first (a running image cannot be removed): the validator warns without a Kill before them.</summary>
    public static readonly IReadOnlyList<string> AfterKill = new[] { QuarantineImage };

    public static bool IsHostLevel(string action) => HostLevel.Contains(action, StringComparer.Ordinal);
    public static bool IsNeedsUnlock(string action) => NeedsUnlock.Contains(action, StringComparer.Ordinal);
    public static bool IsProcessLevel(string action) => ProcessLevel.Contains(action, StringComparer.Ordinal);
}

/// <summary>The range each Scout setting may take. A value outside it is pulled to the nearest end and the loader says so.</summary>
public static class ScoutLimits
{
    public static readonly (int Min, int Max) CooldownSeconds = (0, 86400);
    public static readonly (int Min, int Max) MaxHostActionRunsPerHour = (1, 20);
    public static readonly (int Min, int Max) AfterSeconds = (0, 3600);
    public static readonly (int Min, int Max) NameLength = (1, 255);
    public static readonly (int Min, int Max) TimeoutSeconds = (1, 600);
    public static readonly (int Min, int Max) MaxMegabytes = (16, 512);
    public static readonly (int Min, int Max) BootLoopLimit = (1, 10);

    public const int MaxRules = 100;
    public const int MaxNamesPerRule = 200;
    public const int MaxSteps = 20;
    public const int MaxArguments = 32;
    public const int MaxArgumentLength = 1024;
    public const int MaxMessageLength = 500;

    public const int DefaultTimeoutSeconds = 30;
    public const int DefaultMaxMegabytes = 256;

    /// <summary>Characters of a command's output (stdout and stderr together) kept in its event, after redaction.</summary>
    public const int CommandOutputChars = 4000;

    /// <summary>Resolver-cache names a FlushDns step with <c>recordCache</c> writes into its result.</summary>
    public const int RecordedDnsNames = 200;

    /// <summary>Runs whose steps may execute at the same time; each run's own steps are always one after another.</summary>
    public const int MaxConcurrentRuns = 4;

    /// <summary>PowerOff is skipped while the machine has been up for less than this: a tripwire that fires at boot must not become a shutdown loop.</summary>
    public const int PowerOffMinUptimeMinutes = 10;
}

/// <summary>
/// Words every surface must use exactly, so the desktop app, the config loader, <c>--selftest</c>, the console and the docs
/// never tell the operator different things about the same risk.
/// </summary>
public static class ScoutWarnings
{
    /// <summary>
    /// Shown in the desktop app's modal before custom commands can be turned on, and as a warning at every start, reload,
    /// <c>--selftest</c> and console start while <c>scout.allowCustomCommands</c> is true.
    /// </summary>
    public const string CustomCommands =
        "Custom commands are ON. A RunCommand step runs a program or script you choose with this agent's full rights: as " +
        "SYSTEM under the Scout service, or as an elevated administrator when Scout runs in a console. That is unrestricted " +
        "console access to this machine. Anyone who can edit bruce.config.json, the scout\\commands folder or a script a rule " +
        "names can make BruceEDR run anything as SYSTEM, and anyone who can start a program with a name your rules watch can " +
        "make your command run whenever they choose. BruceEDR checks that only administrators can change those files and " +
        "records every run in the audit log, but it cannot tell a good script from a bad one. Use it only on a machine you " +
        "own, keep the scripts short and reviewed, and turn it off when you no longer need it.";

    /// <summary>What the operator must type, exactly, to acknowledge <see cref="CustomCommands"/>.</summary>
    public const string CustomCommandsPhrase = "RUN AS SYSTEM";

    /// <summary>
    /// Bumped whenever <see cref="CustomCommands"/> changes in substance. An acknowledgement recorded for an older version no
    /// longer counts, so the operator reads the new words before RunCommand works again.
    /// </summary>
    public const int CustomCommandsVersion = 1;

    /// <summary>
    /// The four consequences the operator ticks, one at a time, before <c>powerOffOnRunningMatch</c> or a PowerOff step's
    /// <c>immediate</c> can be turned on. Recorded with <see cref="PowerOffVersion"/>.
    /// </summary>
    public static readonly IReadOnlyList<string> PowerOffStages = new[]
    {
        "PowerOff cuts power immediately. Unsaved work in every program is lost, and with Immediate no program is told " +
        "first, so open files and disks can be left inconsistent.",
        "If a watched name is running when Windows starts, this rule powers the machine off at every boot, until Scout " +
        "holds it back after {bootLoopLimit} boots in a row. To recover: start Windows in Safe Mode (the BruceEDR service " +
        "does not run there) and turn the rule off, or edit bruce.config.json from another system.",
        "Anyone who can start a program can rename it to a watched name and power this machine off.",
        "On a physical machine this also needs the step's Allow on a physical machine setting. I have tested this rule as " +
        "a dry run first."
    };

    /// <summary>Stage <paramref name="index"/> of <see cref="PowerOffStages"/> with the rule's boot loop limit filled in.</summary>
    public static string PowerOffStageText(int index, int bootLoopLimit)
        => PowerOffStages[index].Replace("{bootLoopLimit}", bootLoopLimit.ToString(System.Globalization.CultureInfo.InvariantCulture));

    /// <summary>The banner and ERROR event when the loop breaker holds a rule's PowerOff back; {0} is the rule id, {1} the count.</summary>
    public const string PowerOffHeldBack =
        "Scout held back power-off for {0}: it powered this machine off at the last {1} boots. Re-arm it on the Scout tab " +
        "(or with BruceEDR.exe --scout-rearm {0}) when the cause is gone.";

    /// <summary>Bumped whenever <see cref="PowerOffStages"/> change in substance; an older acknowledgement no longer counts.</summary>
    public const int PowerOffVersion = 1;

    /// <summary>
    /// The one line the config loader, <c>--selftest</c>, the console and the status bar repeat at every start while any rule
    /// has <c>powerOffOnRunningMatch</c> or a PowerOff step has <c>immediate</c>; the rule ids follow it.
    /// </summary>
    public const string PowerOffOverride =
        "PowerOff override is ON: a watched name that is already running, or that starts in the first 10 minutes after " +
        "boot, powers this machine off (with Immediate, no program is told first). If it powers off at every boot, start " +
        "Windows in Safe Mode and turn the rule off. Rules:";

    /// <summary>Said beside the unlock box and in the docs: the password is a consent gate, not a wall against an administrator.</summary>
    public const string UnlockIsNotABoundary =
        "The unlock password stops a person from undoing a lockdown by accident or without being told why. It is not a " +
        "barrier against an administrator or malware running as one, who can re-enable an adapter or USB storage by hand.";

    /// <summary>
    /// The drift line and ERROR event once Scout has re-applied a lockdown change 5 times in an hour and stops (owner
    /// decision 2); {0} is the change as the lockdown lists it. The lockdown banner shows this line in its strongest colour.
    /// </summary>
    public const string LockdownStoppedReapplying = "lockdown keeps being undone: Scout stopped re-applying {0}";
}
