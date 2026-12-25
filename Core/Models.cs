namespace BruceEDR.Core;

public enum Verdict { Allow, Warn, Quarantine }

public enum SignalKind
{
    ProcessStart,
    ImageLoad,
    FileCreate,
    NetworkConnect,
    MemoryMatch,

    // --- extended telemetry (v2) -------------------------------------------
    /// <summary>A process exited. Lets the engine close out lineage and beacon state.</summary>
    ProcessStop,
    /// <summary>A registry value/key was written (persistence, defence evasion).</summary>
    RegistryWrite,
    /// <summary>A DNS name was resolved by a process (C2 domains, DGA, tunnelling).</summary>
    DnsQuery,
    /// <summary>One process opened a handle to another (credential theft, injection).</summary>
    ProcessAccess,
    /// <summary>Script/macro content surfaced by AMSI before execution.</summary>
    ScriptContent,
    /// <summary>A named pipe was created or connected to (C2 / lateral movement).</summary>
    NamedPipe,
    /// <summary>The BruceFilter minifilter refused a process a guarded credential store (<see cref="KernelRefusalDetail"/>).</summary>
    KernelRefusal,
    /// <summary>
    /// A file was deleted. <see cref="Signal.FilePath"/> is the file; <see cref="Signal.Detail"/> is
    /// <c>delete</c>, or <c>on-close</c> when it was opened delete-on-close (how a program removes
    /// itself once it ends). Pid 0 when the folder watcher saw it and cannot say who did it.
    /// </summary>
    FileDelete,
    /// <summary>
    /// A file was renamed or moved. <see cref="Signal.FilePath"/> is the old path and
    /// <see cref="Signal.Detail"/> the new one, or null when the monitor cannot see it (the kernel
    /// rename event names only the old file).
    /// </summary>
    FileRename
}

/// <summary>
/// The <see cref="Signal.Detail"/> of a <see cref="SignalKind.KernelRefusal"/> signal:
/// <c>operation:store</c>, for example <c>open:chrome</c>. The operation is open, reopen, rename
/// or link; the store is a <see cref="KernelGuard.Name"/>, or empty when the driver refused a
/// name it could not resolve.
/// </summary>
/// <summary>
/// <see cref="Signal.Detail"/> of a ProcessStart that is the kernel session's list of the processes already running
/// when monitoring began (its rundown), not a process starting. It carries the process's identity, parent and command
/// line, and its creation time in <see cref="Signal.ProcessCreatedUtc"/> when that could be read; it is not scored.
/// </summary>
public static class ProcessRundown
{
    public const string Detail = "rundown";
    public static bool Is(Signal s) => s.Kind == SignalKind.ProcessStart && string.Equals(s.Detail, Detail, StringComparison.Ordinal);
}

public static class KernelRefusalDetail
{
    public static string Format(string operation, string? store) => operation + ":" + store;

    public static (string Operation, string Store) Parse(string? detail)
    {
        int colon = detail?.IndexOf(':') ?? -1;
        return colon < 0 ? ("open", "") : (detail![..colon], detail[(colon + 1)..]);
    }
}

/// <summary>A single piece of telemetry emitted by any monitor.</summary>
public sealed record Signal
{
    public required SignalKind Kind { get; init; }
    public required int Pid { get; init; }
    public int ParentPid { get; init; }
    public string ProcessName { get; init; } = "";
    public string ImagePath { get; init; } = "";
    public string CommandLine { get; init; } = "";
    public string? FilePath { get; init; }          // FileCreate / ImageLoad
    public string? RemoteAddress { get; init; }      // NetworkConnect
    public int RemotePort { get; init; }
    public string? Detail { get; init; }
    public DateTime TimestampUtc { get; init; } = DateTime.UtcNow;

    // --- extended telemetry (v2). All optional, so every existing producer and
    //     every existing test keeps compiling unchanged. -----------------------

    /// <summary>ProcessAccess: the process being opened. 0 when not applicable.</summary>
    public int TargetPid { get; init; }
    /// <summary>ProcessAccess: the requested access mask (PROCESS_VM_READ etc.).</summary>
    public uint DesiredAccess { get; init; }
    /// <summary>RegistryWrite: full key path, e.g. <c>HKLM\...\Run</c>.</summary>
    public string? RegistryKey { get; init; }
    /// <summary>RegistryWrite: value name written under <see cref="RegistryKey"/>.</summary>
    public string? RegistryValue { get; init; }
    /// <summary>DnsQuery: the queried name, already lower-cased by the monitor.</summary>
    public string? Domain { get; init; }
    /// <summary>ScriptContent: the script/macro body AMSI handed to the scanner.</summary>
    public string? ScriptText { get; init; }
    /// <summary>NamedPipe: the pipe name, without the <c>\\.\pipe\</c> prefix.</summary>
    public string? PipeName { get; init; }
    /// <summary>Owning user (DOMAIN\user) when the monitor can attribute one.</summary>
    public string? User { get; init; }
    /// <summary>
    /// ProcessStart / ProcessStop: the process's own creation time when the source reports it (WMI's
    /// CreationDate). A stop whose creation time differs from the start BruceEDR saw for the pid belongs to
    /// another process that held the same pid.
    /// </summary>
    public DateTime? ProcessCreatedUtc { get; init; }

    /// <summary>
    /// The single most descriptive path-like field for this signal, used by rule
    /// matching so one rule can target files, images, registry keys, pipes and
    /// domains without knowing which monitor produced the event.
    /// </summary>
    public string PrimaryTarget => Kind switch
    {
        SignalKind.RegistryWrite => RegistryKey ?? "",
        SignalKind.DnsQuery => Domain ?? "",
        SignalKind.NamedPipe => PipeName ?? "",
        SignalKind.NetworkConnect => RemoteAddress is null ? "" : $"{RemoteAddress}:{RemotePort}",
        SignalKind.ScriptContent => ScriptText ?? "",
        _ => FilePath ?? ImagePath
    };
}

/// <summary>Result of a single OS action, with a human-readable reason on failure.</summary>
public readonly struct ActionResult
{
    public bool Ok { get; }
    public string Message { get; }
    /// <summary>
    /// The main step worked but a later one did not (a process resumed whose firewall block could not be lifted).
    /// <see cref="Ok"/> is true, and the message says what is still left to do: show it as a warning, not a success.
    /// </summary>
    public bool Incomplete { get; }
    private ActionResult(bool ok, string message, bool incomplete = false) { Ok = ok; Message = message; Incomplete = incomplete; }
    public static ActionResult Success(string message = "ok") => new(true, message);
    public static ActionResult Fail(string message) => new(false, message);
    /// <summary>Done in part: see <see cref="Incomplete"/>.</summary>
    public static ActionResult Partial(string message) => new(true, message, incomplete: true);
}

/// <summary>
/// What the agent knows about the process it means to act on. A pid names a process only while it runs:
/// Windows hands the number to the next process soon after, so a name and a start time are what tell the
/// two apart. <see cref="StartedUtc"/> is set only when the process's own start was seen.
/// </summary>
public readonly record struct ProcessIdentity(string? Name, DateTime? StartedUtc)
{
    /// <summary>The identity of the process a snapshot describes; nothing for no snapshot.</summary>
    public static ProcessIdentity Of(ProfileSnapshot? s)
        => s is null ? default : new(s.ProcessName, s.StartSeen ? s.StartedUtc : null);

    /// <summary>Nothing is known: the caller named a bare pid that BruceEDR does not follow.</summary>
    public bool IsEmpty => string.IsNullOrWhiteSpace(Name) && StartedUtc is null;
}

/// <summary>
/// One scored observation, kept structured so alerts can carry ATT&amp;CK technique
/// IDs and the originating rule instead of only a rendered sentence.
/// </summary>
public sealed record ReasonEntry
{
    public required int Points { get; init; }
    public required string Text { get; init; }
    /// <summary>Rule id that fired, e.g. <c>lolbin-unusual-parent</c>. Empty for builtins.</summary>
    public string RuleId { get; init; } = "";
    /// <summary>MITRE ATT&amp;CK technique ids, e.g. <c>["T1059.001"]</c>.</summary>
    public IReadOnlyList<string> Techniques { get; init; } = Array.Empty<string>();
    public DateTime TimeUtc { get; init; } = DateTime.UtcNow;

    /// <summary>The legacy one-line rendering used by the console and the log.</summary>
    public override string ToString()
    {
        string tech = Techniques.Count == 0 ? "" : " {" + string.Join(",", Techniques) + "}";
        return Points >= 0 ? $"[+{Points}] {Text}{tech}" : $"[{Points}] {Text}{tech}";
    }
}

/// <summary>
/// Immutable copy of a profile's state, safe to hand to other threads (the console
/// and the response worker) without touching the live, owner-thread-only object.
/// </summary>
public sealed record ProfileSnapshot
{
    public required int Pid { get; init; }
    public required string ProcessName { get; init; }
    public required string ImagePath { get; init; }
    public required int Score { get; init; }
    public required bool Trusted { get; init; }

    /// <summary>
    /// The points the verdict takes off <see cref="Score"/> because a trusted publisher signed the image: the reason listed
    /// as "[-N] Signed by a trusted publisher". 0 for a program nobody trusted. <see cref="Score"/> is what was counted.
    /// </summary>
    public int TrustDiscount { get; init; }

    /// <summary>The score the verdict was decided on: <see cref="Score"/> less <see cref="TrustDiscount"/>, never below zero.</summary>
    public int VerdictScore => Math.Max(0, Score - Math.Max(0, TrustDiscount));

    public required bool Contained { get; init; }
    public required bool SuspendedByAnalyst { get; init; }
    public bool ReleasedByAnalyst { get; init; }
    public required bool Terminated { get; init; }
    public required IReadOnlyList<string> Reasons { get; init; }
    public required IReadOnlyList<string> StagedArchives { get; init; }
    public required DateTime FirstSeenUtc { get; init; }
    public required DateTime LastUpdatedUtc { get; init; }

    // --- v2 additions. Defaulted so existing construction sites still compile. ---

    public int ParentPid { get; init; }
    public string CommandLine { get; init; } = "";
    /// <summary>Ancestry, nearest parent first. Populated by the process tree.</summary>
    public IReadOnlyList<string> Ancestry { get; init; } = Array.Empty<string>();
    /// <summary>Stable id grouping every alert raised for this process.</summary>
    public string IncidentId { get; init; } = "";
    /// <summary>Distinct MITRE ATT&amp;CK technique ids observed, sorted.</summary>
    public IReadOnlyList<string> Techniques { get; init; } = Array.Empty<string>();
    /// <summary>Structured form of <see cref="Reasons"/>.</summary>
    public IReadOnlyList<ReasonEntry> ReasonLog { get; init; } = Array.Empty<ReasonEntry>();
    /// <summary>Distinct remote endpoints this process contacted (<c>ip:port</c>).</summary>
    public IReadOnlyList<string> RemoteEndpoints { get; init; } = Array.Empty<string>();
    /// <summary>Distinct DNS names this process resolved.</summary>
    public IReadOnlyList<string> Domains { get; init; } = Array.Empty<string>();
    /// <summary>Connections to addresses that are not in <see cref="RemoteEndpoints"/> because that list is full.</summary>
    public long RemoteEndpointsNotKept { get; init; }
    /// <summary>Lookups of names that are not in <see cref="Domains"/> because that list is full.</summary>
    public long DomainsNotKept { get; init; }
    /// <summary>Peak score reached before any decay, for triage ordering.</summary>
    public int PeakScore { get; init; }

    /// <summary>
    /// True when an operator watchlist entry has forced a Quarantine verdict. This is the
    /// bridge across the engine/host seam that was missing: the host asks the playbook
    /// what to do, and the playbook only sees score and trust -- so a policy conviction
    /// at score 0 matched no rule and nothing was ever frozen. The host now treats this
    /// flag as a containment floor regardless of what the playbook selects.
    /// </summary>
    public bool ContainmentRequired { get; init; }

    /// <summary>Rule id of the watchlist entry behind <see cref="ContainmentRequired"/>, for the audit trail.</summary>
    public string ForcedBy { get; init; } = "";

    /// <summary>
    /// True when a Quarantine verdict was only reported because response.mode was monitor.
    /// <see cref="Contained"/> is still set (it is the one-shot gate against repeat verdicts),
    /// but nothing was frozen, blocked or quarantined: read the pair as "would contain".
    /// </summary>
    public bool ContainmentSkipped { get; init; }

    /// <summary>
    /// Set only beside <see cref="ContainmentSkipped"/> by a monitor-mode verdict: why enforce mode would not have frozen
    /// the process either (the containment guard would refuse it, or the playbook selects no action, or none that
    /// suspends). "" when enforce mode would contain it. Without it every verdict monitor mode skipped read "would
    /// contain", also the ones enforce mode would only log.
    /// </summary>
    public string WouldNotContain { get; init; } = "";

    /// <summary>
    /// Identity of the profile instance this snapshot was taken from. Async work (memory
    /// scans, PE analysis) carries it back so a result cannot land on a different process
    /// that has since reused the pid.
    /// </summary>
    public long Generation { get; init; }

    /// <summary>When the process started, as reported by the telemetry source.</summary>
    public DateTime StartedUtc { get; init; }

    /// <summary>
    /// True when the process's own start was seen, so <see cref="StartedUtc"/> is its real start. False for a
    /// process that was already running when monitoring began: then <see cref="StartedUtc"/> is the time of
    /// the first event seen from it.
    /// </summary>
    public bool StartSeen { get; init; }

    /// <summary>SHA-256 of the image, when it has been computed (for an indicator feed, a hash watchlist entry, or a verdict).</summary>
    public string Sha256 { get; init; } = "";

    /// <summary>
    /// The process had exited. A verdict on an exited process comes from telemetry that was
    /// still queued behind its stop: there is nothing left to contain, and its pid may
    /// already belong to another process.
    /// </summary>
    public bool Exited { get; init; }

    /// <summary>
    /// Who signed the image, in a few words ("signed by Mozilla Corporation", "unsigned", "protected
    /// process"), or "" when it has not been looked at. <see cref="Trusted"/> says something narrower:
    /// that the signer is on the operator's trusted-publisher list.
    /// </summary>
    public string Signature { get; init; } = "";
}

/// <summary>
/// Rolling risk state per process. Mutated ONLY by the single owner thread in
/// BruceHost, so it needs no internal locking. Attack chains such as
/// collect -> archive -> exfil accumulate here so the combined score rises even
/// when each step looks benign alone.
/// </summary>
public sealed class ThreatProfile
{
    public int Pid { get; }
    public string ProcessName { get; set; } = "";
    public string ImagePath
    {
        get => _imagePath;
        set
        {
            // What was read of the file belongs to its path: another path is another file, looked at anew.
            if (!string.Equals(_imagePath, value, StringComparison.OrdinalIgnoreCase))
            {
                Sha256 = "";
                HashConfirmed = false;
                HashAttempts = 0;
                HashComing = false;
                FreshSignature = null;
            }
            _imagePath = value;
        }
    }
    private string _imagePath = "";
    public string CommandLine { get; set; } = "";
    public int ParentPid { get; set; }
    public int Score { get; set; }
    /// <summary>Highest score ever reached, unaffected by decay.</summary>
    public int PeakScore { get; set; }

    public bool Trusted { get; set; }
    public bool SignatureChecked { get; set; }
    public bool Contained { get; set; }
    /// <summary>Contained by a verdict that monitor mode only reported. See ProfileSnapshot.ContainmentSkipped.</summary>
    public bool ContainmentSkipped { get; set; }
    /// <summary>Why enforce mode would not have contained it either. See ProfileSnapshot.WouldNotContain.</summary>
    public string WouldNotContain { get; set; } = "";
    public bool SuspendedByAnalyst { get; set; }
    public bool ReleasedByAnalyst { get; set; }
    public bool Terminated { get; set; }
    public bool MemoryScanned { get; set; }
    /// <summary>Whether the image has been PE-analyzed; the parse is claimed once per process.</summary>
    public bool ImageAnalyzed { get; set; }
    /// <summary>The indicator feed the image's hash was last compared with; a reload brings another one, which is compared once too.</summary>
    public object? HashComparedWith { get; set; }

    /// <summary>Timestamp of the applied ProcessStop; null while the process is believed alive.</summary>
    public DateTime? ExitUtc { get; set; }
    public bool Exited => ExitUtc.HasValue;

    /// <summary>Rendered reason lines. Kept in lockstep with <see cref="ReasonLog"/>.</summary>
    public readonly List<string> Reasons = new();
    /// <summary>Structured reasons carrying rule id and ATT&amp;CK techniques.</summary>
    public readonly List<ReasonEntry> ReasonLog = new();
    /// <summary>Distinct ATT&amp;CK technique ids observed on this process.</summary>
    public readonly HashSet<string> Techniques = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Rule ids that have already fired, so a repeat cannot re-score.</summary>
    public readonly HashSet<string> FiredOnce = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The points that a valid signature does not take away: switching off Windows recovery (shadow copies, the backup catalog,
    /// boot repair). The tools for it are signed by Microsoft, so a discount for the signer would hide every such command.
    /// </summary>
    public int UndiscountedPoints;

    /// <summary>What the rules about credential stores gave for a file, with the file: an exception for one folder takes back exactly those.</summary>
    internal readonly List<StorePoints> StoreReasons = new();
    internal const int MaxStoreReasons = 64;
    /// <summary>
    /// Opens of credential stores that are this program's own if its signature is valid, kept unscored while that signature is still being
    /// read (<see cref="Detection.DetectionEngine.SignatureWait"/>). Once for each file, by its path.
    /// </summary>
    internal readonly Dictionary<string, Signal> WaitingReads = new(StringComparer.OrdinalIgnoreCase);
    internal const int MaxWaitingReads = 1024;
    internal DateTime WaitingSince;
    /// <summary>It had its wait: nothing it opens is kept back again.</summary>
    internal bool WaitOver;
    /// <summary>The one profile tree that looks like this program's own (<see cref="Detection.OwnStores.OwnProfileTree"/>), once it read there.</summary>
    internal string? OwnProfile;
    /// <summary>
    /// It was scored for something other than reading its own profile and what any browser's traffic looks like. Then nothing it read is
    /// limited any more, and nothing it reads later is.
    /// </summary>
    internal bool OtherEvidence;

    public DateTime? SuspiciousSpawnUtc;
    public DateTime? CredentialAccessUtc;
    public DateTime? ArchiveStagedUtc;
    public readonly HashSet<string> StagedArchives = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>
    /// Most addresses, and most names, kept for one process. A flagged process is kept as long as it runs, so without a limit a busy
    /// browser, or a program that does it on purpose, grew these lists for days, and every snapshot copies them. Events past the limit are
    /// scored like the others and counted here.
    /// </summary>
    public const int MaxKeptDestinations = 2_000;
    public long RemoteEndpointsNotKept, DomainsNotKept;

    /// <summary>Distinct <c>ip:port</c> destinations contacted, the first <see cref="MaxKeptDestinations"/> of them.</summary>
    public readonly HashSet<string> RemoteEndpoints = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Distinct DNS names resolved, the first <see cref="MaxKeptDestinations"/> of them.</summary>
    public readonly HashSet<string> Domains = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Stable incident id, assigned the first time this process is flagged.</summary>
    public string IncidentId { get; set; } = "";

    /// <summary>
    /// Verdict floor set by an operator watchlist hit. Applied in Decide AFTER the score
    /// has been turned into a verdict, so a forced Quarantine bypasses the trusted-publisher
    /// discount entirely -- "signed" is not a defence when the operator named the binary.
    /// </summary>
    public Verdict? ForcedVerdict { get; set; }

    /// <summary>The watchlist entry that fired, for the alert and the audit trail.</summary>
    public string WatchlistRuleId { get; set; } = "";

    /// <summary>
    /// Identity fingerprint (name|path|hash) at the last watchlist evaluation. The engine
    /// re-checks only when it changes, so a process whose ImagePath arrives after its
    /// ProcessStart still gets matched, without re-scanning the list on every signal.
    /// </summary>
    public string WatchlistFingerprint { get; set; } = "";

    /// <summary>
    /// Version of the compiled watchlist this profile was last evaluated against. A reload
    /// mints a new version, which is what forces a re-match; comparing process identity alone
    /// would leave every already-running process pinned to the list it first saw.
    /// </summary>
    public int WatchlistVersion { get; set; }
    /// <summary>Windows has been asked which file this process runs, for the watchlist: once per process.</summary>
    public bool WatchlistPathAsked { get; set; }
    /// <summary>
    /// How many distinct techniques had been reported the last time a verdict was emitted.
    /// Containment fires once, but evidence keeps arriving afterwards; comparing against
    /// this is what lets the engine publish an incident update instead of going silent.
    /// </summary>
    public int ReportedTechniques { get; set; }
    /// <summary>Whether a Warn has already been raised, so Warn is one-shot like Quarantine.</summary>
    public bool WarnRaised { get; set; }
    /// <summary>
    /// Signature checks that threw (image locked, transient access denied). The check is
    /// retried on later signals rather than recorded as "untrusted" on the first failure,
    /// but only a few times, because each attempt is a WinVerifyTrust call.
    /// </summary>
    public int SignatureAttempts { get; set; }
    /// <summary>Whether the name of a process first seen without one has been looked up.</summary>
    public bool NameLookedUp { get; set; }
    /// <summary>The name came from a live lookup by pid, not from the process's own events: a name an event carries may replace it.</summary>
    public bool NameFromLookup { get; set; }
    /// <summary>
    /// The first .exe a process with no name yet loaded: its main image, when the kernel delivered that load before the
    /// process's own start. The start names the process, and this becomes its path if the names agree.
    /// </summary>
    public string MainImageCandidate { get; set; } = "";
    /// <summary>SHA-256 of <see cref="ImagePath"/> once computed; "" until then.</summary>
    public string Sha256 { get; set; } = "";
    /// <summary>How often the image could not be hashed so far, and when that was last tried: a failed read is not repeated for every signal.</summary>
    public int HashAttempts { get; set; }
    public DateTime HashTriedUtc { get; set; }
    /// <summary>The image is a large file whose hash is being made in the background (DetectionEngine.ApplyLateHashes looks again).</summary>
    public bool HashComing { get; set; }
    /// <summary><see cref="Sha256"/> was read from the file for this process, not answered from the cache by size and write time.</summary>
    public bool HashConfirmed { get; set; }
    /// <summary>Who signed the image, read from the file once for this process, when an operator's entry names a signer.</summary>
    public (bool Signed, string Publisher)? FreshSignature { get; set; }
    /// <summary>Name, image and trust last given to the network map, so they are sent again only when they change.</summary>
    public string SurfaceIdentity { get; set; } = "";
    /// <summary>Whether <see cref="PlatformName"/> has been looked up; it is resolved once, when a rule first needs it.</summary>
    public bool PlatformChecked { get; set; }
    /// <summary>Canonical name of the Windows component this process really is (verified by image location), or null.</summary>
    public string? PlatformName { get; set; }
    /// <summary>
    /// Whether this process is the Windows Installer's own service instance (msiexec.exe /V under SYSTEM, started by services.exe),
    /// looked up live once; null until a check that needs it has asked.
    /// </summary>
    public bool? InstallerService { get; set; }
    /// <summary>The image's signature, location and protection, looked up once, when a rule or a verdict first needs it.</summary>
    public Security.ImageStanding? Standing { get; set; }
    /// <summary>When <see cref="Standing"/> was looked up (Environment.TickCount64): one whose file could not be read yet is asked for again.</summary>
    public long StandingTick { get; set; }
    /// <summary>True once this process's own ProcessStart was seen, so <see cref="StartedUtc"/> is its real start.</summary>
    public bool StartSeen { get; set; }
    /// <summary>Distinct processes this one was scored for opening with rights that change them. Capped.</summary>
    public readonly HashSet<int> ChangedTargets = new();
    /// <summary>How many distinct addresses were scored as traffic from a flagged process. Capped.</summary>
    public int FlaggedEgressScored { get; set; }
    /// <summary>How many distinct targets each repeating rule has scored for on this process. Capped.</summary>
    public readonly Dictionary<string, int> RepeatCounts = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>An operator allow entry matched: nothing more is scored and the process is left off the verdict list.</summary>
    public bool Allowed { get; set; }
    /// <summary>Last time decay was applied, so decay is charged once per interval.</summary>
    public DateTime LastDecayUtc { get; set; }

    public DateTime FirstSeenUtc { get; }
    public DateTime LastUpdatedUtc { get; set; }

    /// <summary>
    /// Process start as the telemetry source reported it (the ProcessStart signal's own
    /// timestamp), falling back to first-seen. A ProcessStop older than this belongs to a
    /// previous tenant of the pid and must not mark this one exited.
    /// </summary>
    public DateTime StartedUtc { get; set; }

    private static long _nextGeneration;

    /// <summary>
    /// Unique per profile instance. Off-thread results (memory scan, PE analysis) are
    /// stamped with the generation they were claimed under and applied only if it still
    /// matches, so a scan of process A can never score process B after pid reuse.
    /// </summary>
    public long Generation { get; } = Interlocked.Increment(ref _nextGeneration);

    /// <summary>
    /// Credit banked by negative-score (allowlist) rules. A -50 rule against a process
    /// sitting at 10 used to clamp to 0 and throw the other 40 away, so the "allowlist"
    /// was really a one-shot discount. The excess now waits here and absorbs the next
    /// positive points before they reach <see cref="Score"/>, which is what a persistent
    /// allowlist means. Decay leaves it alone: an operator statement does not fade.
    /// </summary>
    public int Allowance { get; private set; }

    public ThreatProfile(int pid) : this(pid, DateTime.UtcNow) { }

    /// <summary>Clock-injectable ctor so replay and tests are deterministic.</summary>
    public ThreatProfile(int pid, DateTime nowUtc)
    {
        Pid = pid;
        FirstSeenUtc = nowUtc;
        StartedUtc = nowUtc;
        LastUpdatedUtc = nowUtc;
        LastDecayUtc = nowUtc;
    }

    public void Add(int points, string reason) => Add(points, reason, "", Array.Empty<string>(), DateTime.UtcNow);

    /// <summary>
    /// Score an observation. <paramref name="ruleId"/> and <paramref name="techniques"/>
    /// are carried into the alert so downstream consumers get ATT&amp;CK context.
    /// </summary>
    public void Add(int points, string reason, string ruleId, IReadOnlyList<string> techniques, DateTime nowUtc)
    {
        var entry = new ReasonEntry
        {
            Points = points,
            Text = reason,
            RuleId = ruleId,
            Techniques = techniques,
            TimeUtc = nowUtc
        };
        if (points < 0)
        {
            int after = Score + points;
            if (after < 0) { Allowance += -after; Score = 0; }
            else Score = after;
        }
        else
        {
            int absorbed = Math.Min(Allowance, points);
            Allowance -= absorbed;
            Score += points - absorbed;
        }
        if (Score > PeakScore) PeakScore = Score;
        ReasonLog.Add(entry);
        Reasons.Add(entry.ToString());
        foreach (var t in techniques) Techniques.Add(t);
        LastUpdatedUtc = nowUtc;
    }
}

/// <summary>One reason about a credential store: the file, what the rule gives for it, and how much of that is in the score.</summary>
internal sealed class StorePoints
{
    public required string RuleId { get; init; }
    public required string Reason { get; init; }
    public required IReadOnlyList<string> Techniques { get; init; }
    public required string Path { get; init; }
    public required int Points { get; init; }
    public int Counted;
    /// <summary>Every rule about credential stores this file used up, the ones that did not count included.</summary>
    public IReadOnlyList<string> Spent { get; init; } = Array.Empty<string>();
    /// <summary>The file is in the program's own profile, so what it adds is limited.</summary>
    public bool OwnProfile;
}

/// <summary>
/// Editable indicator sets. Ordinary DETECTION artifacts (as found in AV
/// signatures, MITRE ATT&amp;CK, and public Sigma/YARA rules). Replace or extend
/// with your own threat-intel feed.
/// </summary>
/// <summary>One credential store the minifilter can guard: a name operators use in config,
/// the directory fragment the driver matches, and the executables that own it.</summary>
public sealed record KernelGuard(string Name, string Fragment, IReadOnlyList<string> Owners);

public static class IocDatabase
{
    public static readonly string[] LolBins =
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
        "bitsadmin.exe", "installutil.exe", "msbuild.exe", "curl.exe"
    };

    public static readonly string[] UnusualParents =
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
        "acrobat.exe", "acrord32.exe", "chrome.exe", "msedge.exe", "firefox.exe"
    };

    public static readonly string[] CommandLineIocs =
    {
        "-enc", "-encodedcommand", "-nop", "-w hidden", "-windowstyle hidden",
        "downloadstring", "downloadfile", "net.webclient", "invoke-webrequest",
        "invoke-expression", "iex(", "frombase64string", "-urlcache", "/transfer",
        "-executionpolicy bypass"
    };

    /// <summary>
    /// Paths interesting enough to watch. Includes whole profile DIRECTORIES, which is right
    /// for "watch this area" but far too broad for scoring -- see <see cref="CredentialArtifacts"/>
    /// -- and for the kernel, which guards the narrower <see cref="KernelGuards"/>.
    /// </summary>
    public static readonly string[] SensitiveFileFragments =
    {
        @"\google\chrome\user data\", @"\microsoft\edge\user data\",
        @"\mozilla\firefox\profiles\", "login data", "cookies.sqlite",
        "local state", "key4.db", "logins.json",
        "wallet.dat", @"\electrum\wallets\", @"\exodus\", @"\discord\leveldb\"
    };

    /// <summary>
    /// The credential stores the minifilter guards while detection.kernelBlocking is on, and
    /// the programs that own each one. The driver refuses any path containing a store's
    /// fragment as whole names, so a fragment names the store itself and never the program's
    /// own folder: \exodus\ also matched Exodus's install directory and would have kept the
    /// wallet from starting, and \discord\leveldb\ matched nothing Discord writes. An owner is
    /// trusted only where HKLM App Paths puts it in a folder no standard user can change
    /// (Driver.KernelPolicy). Discord and Exodus install per user, so with blocking on they
    /// are refused their own stores unless detection.kernelExemptStores names them.
    /// </summary>
    public static readonly KernelGuard[] KernelGuards =
    {
        new("chrome", @"\google\chrome\user data\", new[] { "chrome.exe" }),
        new("edge", @"\microsoft\edge\user data\", new[] { "msedge.exe" }),
        new("firefox", @"\mozilla\firefox\profiles\", new[] { "firefox.exe" }),
        new("electrum", @"\electrum\wallets\", new[] { "electrum.exe" }),
        new("exodus", @"\exodus\exodus.wallet\", new[] { "exodus.exe" }),
        new("discord", @"\discord\local storage\leveldb\", new[] { "discord.exe" }),
        // The PTB and Canary builds keep their tokens in folders of their own, which stealers read too.
        new("discordptb", @"\discordptb\local storage\leveldb\", new[] { "discordptb.exe" }),
        new("discordcanary", @"\discordcanary\local storage\leveldb\", new[] { "discordcanary.exe" })
    };

    /// <summary>
    /// The specific secret artifacts whose access is worth scoring.
    ///
    /// Deliberately NOT the profile directories above. A browser touches thousands of files
    /// under its own User Data folder during a normal start, so matching the directory made
    /// a clean machine cross the quarantine threshold within milliseconds of the user
    /// opening Chrome -- suspending and firewall-blocking their browser. Match the loot, not
    /// the neighbourhood.
    /// </summary>
    public static readonly string[] CredentialArtifacts =
    {
        "login data", "cookies.sqlite", "local state", "key4.db", "key3.db",
        "logins.json", "signons.sqlite", "wallet.dat", "formhistory.sqlite",
        @"\electrum\wallets\", @"\discord\leveldb\",
        @"\discord\local storage\leveldb\", @"\discordptb\local storage\leveldb\", @"\discordcanary\local storage\leveldb\",
        "credentials.json"
    };

    /// <summary>
    /// Which process legitimately owns which credential store. Chrome reading Chrome's own
    /// Login Data is a browser starting up; anything else reading it is the interesting case.
    ///
    /// HONEST LIMIT: this matches on image name, which malware can trivially copy. It is a
    /// false-positive suppressor, not a security boundary -- the Authenticode trust check is
    /// what actually distinguishes the real browser from something merely named like it.
    /// </summary>
    public static readonly (string Process, string PathFragment)[] CredentialStoreOwners =
    {
        ("chrome.exe", @"\google\chrome\"),
        ("chromium.exe", @"\chromium\"),
        ("brave.exe", @"\bravesoftware\"),
        ("msedge.exe", @"\microsoft\edge\"),
        ("msedgewebview2.exe", @"\microsoft\edge\"),
        ("opera.exe", @"\opera software\"),
        ("vivaldi.exe", @"\vivaldi\"),
        ("yandex.exe", @"\yandex\"),
        ("firefox.exe", @"\mozilla\"),
        ("thunderbird.exe", @"\thunderbird\"),
        ("discord.exe", @"\discord\"),
        ("discordptb.exe", @"\discordptb\"),
        ("discordcanary.exe", @"\discordcanary\"),
        ("exodus.exe", @"\exodus\"),
        ("electrum.exe", @"\electrum\")
    };

    public static readonly string[] ArchiveExtensions =
    { ".zip", ".7z", ".rar", ".tar", ".gz", ".cab" };

    public static readonly string[] StagingDirFragments =
    { @"\temp\", @"\appdata\local\temp\", @"\programdata\", @"\public\", @"\windows\temp\" };

    public static readonly string[] MemoryStringIocs =
    {
        "select * from logins", "encrypted_key", @"chrome\user data",
        "grabber", "stealer", "exfil", "keylog",
        "setwindowshookex", "getasynckeystate", "keybd_event"
    };

    /// <summary>
    /// The entries of <see cref="MemoryStringIocs"/> that ordinary programs hold too: plain words any
    /// text can carry and API names any input or overlay tool imports. Found alone they do not score.
    /// </summary>
    public static readonly string[] CommonMemoryStrings =
    {
        "grabber", "stealer", "exfil", "keylog", "setwindowshookex", "getasynckeystate", "keybd_event"
    };

    /// <summary>
    /// Module names of remote-control products IT installs (VNC servers and viewers). One scores, except in a signed
    /// program installed where only administrators write, which is the product itself.
    /// </summary>
    public static readonly string[] RemoteControlProductFragments = { "vnc", "tightvnc" };

    /// <summary>
    /// Module names of malware families (hidden VNC, Remcos, Quasar, AsyncRAT, njRAT, Meterpreter). One scores whoever
    /// loads it. "hvnc" contains "vnc": the family name is judged on its own, so the product relief never hides it.
    /// </summary>
    public static readonly string[] MalwareModuleFragments = { "hvnc", "remcos", "quasar", "asyncrat", "njrat", "meterpreter" };

    /// <summary>Every module name the remote-control check looks for: the products, then the families.</summary>
    public static readonly string[] SuspiciousModuleFragments =
        RemoteControlProductFragments.Concat(MalwareModuleFragments).ToArray();
}
