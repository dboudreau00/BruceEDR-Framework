using BruceEDR.Analysis;
using BruceEDR.Api;
using BruceEDR.Core;
using BruceEDR.Intel;

namespace BruceEDR.Detection;

public sealed class EngineOptions
{
    public int WarnThreshold { get; init; } = 40;
    public int QuarantineThreshold { get; init; } = 70;
    public TimeSpan CorrelationWindow { get; init; } = TimeSpan.FromSeconds(30);
    public bool AutoKillOnQuarantine { get; init; } = false;
    public int TrustDiscount { get; init; } = 30;

    // --- v2 knobs. Defaults reproduce the v1 behaviour exactly, so an engine built
    //     the old way (options + isTrusted) scores identically to before. -----------

    /// <summary>Shed points from a quiet, un-contained process so score cannot only ever rise.</summary>
    public bool EnableScoreDecay { get; init; }
    public int ScoreDecayPoints { get; init; } = 5;
    public TimeSpan ScoreDecayInterval { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Points added once when the beacon analyzer judges a process to be beaconing.</summary>
    public int BeaconScore { get; init; } = 35;
    /// <summary>Points added for a DNS name that scores as likely DGA or a DNS tunnel.</summary>
    public int DgaScore { get; init; } = 25;
    /// <summary>Run DGA / dynamic-DNS / tunnelling analysis on resolved names.</summary>
    public bool EnableDomainAnalysis { get; init; } = true;
    /// <summary>Points added when an indicator feed matches the process image, a domain or an address.</summary>
    public int IntelHitScore { get; init; } = 60;

    /// <summary>Hard ceiling on tracked profiles so a telemetry flood cannot exhaust memory.</summary>
    public int MaxTrackedProcesses { get; init; } = 16384;

    /// <summary>
    /// BruceEDR's own folders (its data folder, the quarantine vault, triage output, saved sessions). An archive
    /// BruceEDR writes there is its own work, never a sign that someone is staging data: a saved session landing in
    /// ProgramData was charged to whichever flagged process was active and helped contain it (3.7.1 VM test).
    /// </summary>
    public IReadOnlyList<string> OwnFolders { get; init; } = Array.Empty<string>();

    /// <summary>
    /// The mass-rename check (<see cref="FileBurstAnalyzer"/>): how many of the user's documents one process must rename,
    /// or replace with a copy under a new extension, inside <see cref="MassRenameWindow"/> before it looks for a new
    /// extension or a ransom note.
    /// </summary>
    public int MassRenameMinFiles { get; init; } = 10;
    public TimeSpan MassRenameWindow { get; init; } = TimeSpan.FromSeconds(60);
    /// <summary>In how many folders the same note must be left to count as a ransom note.</summary>
    public int RansomNoteMinFolders { get; init; } = 3;
    /// <summary>
    /// How far apart switching off Windows recovery (deleting shadow copies, the backup catalog, boot repair) and a mass
    /// rename by the same program, or the program that started the one that did it, still count as one attack.
    /// </summary>
    public TimeSpan RecoveryInhibitedWindow { get; init; } = TimeSpan.FromHours(1);

    // NOTE: the watchlist's "alert on every hit" policy deliberately does NOT live here.
    // EngineOptions is captured once at construction, so a setting parked here could never
    // be changed by a config reload. It rides on the compiled Watchlist instead.
}

/// <summary>
/// Optional collaborators. Every one is nullable and the engine degrades cleanly when a
/// collaborator is absent, so the console, the service, a unit test and the offline replay
/// harness can each wire up exactly as much machinery as they need.
/// </summary>
public sealed class EngineDependencies
{
    public static readonly EngineDependencies Empty = new();

    public IClock Clock { get; init; } = SystemClock.Instance;
    /// <summary>
    /// Declarative JSON rules. Null means builtin C# rules only.
    ///
    /// This is a STATIC binding, for tests, the replay harness and any embedding that never
    /// reloads. A host that hot-reloads config must supply <see cref="RulesProvider"/>
    /// instead: a compiled RuleEngine is immutable, so a reload builds a new one, and an
    /// engine holding this reference would keep evaluating the pack it was born with.
    /// </summary>
    public RuleEngine? Rules { get; init; }

    /// <summary>
    /// Late-bound rules, re-read on every signal so a config reload actually takes effect.
    /// Takes precedence over <see cref="Rules"/> when both are set.
    /// </summary>
    public Func<RuleEngine?>? RulesProvider { get; init; }
    /// <summary>Process lineage, used for ancestry-aware rules and richer alerts.</summary>
    public ProcessTree? Tree { get; init; }
    /// <summary>C2 cadence analysis over outbound connections.</summary>
    public BeaconAnalyzer? Beacons { get; init; }
    /// <summary>Operator-supplied indicator feeds. Static binding; see <see cref="IntelProvider"/>.</summary>
    public IocFeed? Intel { get; init; }

    /// <summary>Late-bound indicator feed, so a reloaded feed reaches the engine.</summary>
    public Func<IocFeed?>? IntelProvider { get; init; }

    /// <summary>Operator-defined process watchlist. Null or empty disables the check entirely.</summary>
    public Watchlist? Watchlist { get; init; }

    /// <summary>Late-bound watchlist, so an edited watchlist takes effect without a restart.</summary>
    public Func<Watchlist?>? WatchlistProvider { get; init; }

    /// <summary>
    /// The operator's exceptions (<c>detection.exceptions</c>): one rule stops counting for one program. Static binding; a
    /// host that reloads its config supplies <see cref="ExceptionsProvider"/>. Null or empty excepts nothing.
    /// </summary>
    public DetectionExceptionList? Exceptions { get; init; }

    /// <summary>Late-bound exceptions, so an edited list takes effect without a restart, and is applied to running processes.</summary>
    public Func<DetectionExceptionList?>? ExceptionsProvider { get; init; }

    /// <summary>
    /// Resolves a pid to an image name when the process tree has never seen it (anything
    /// that started before the agent did -- lsass, for one). Defaults to a live OS lookup;
    /// tests supply a table. Null disables resolution and ProcessAccess events keep only
    /// the pid, which is what made every LSASS rule blind.
    /// </summary>
    public Func<int, string?>? ResolveProcessName { get; init; } = DefaultResolveProcessName;

    /// <summary>
    /// Names the Windows component a pid really is (Security/PlatformImages: the image sits at
    /// the component's own location and no standard user could have written it). Rules use it
    /// to let the operating system do what it always does without scoring it. Null, the default,
    /// means nothing is ever treated as one, so a test or a replay scores everything.
    /// </summary>
    public Func<int, string?>? IdentifyPlatform { get; init; }

    /// <summary>
    /// When the process running as a pid now was created (null when unknown). A pid names a process only while it
    /// runs, and the stop of the one a profile describes reaches the engine up to a second late: every live lookup by
    /// pid (its name, signature, Windows-component status) is refused when the process answering was created after
    /// the profile's process started. Null, the default, checks nothing (tests and replays, whose pids are not this
    /// machine's, never look anything up live).
    /// </summary>
    public Func<int, DateTime?>? ProcessCreated { get; init; }

    /// <summary>
    /// Names the Windows user-session component an image path is (conhost and the like), for a process
    /// whose events are scored after it exited, when its pid can no longer be looked at. Null names nothing.
    /// </summary>
    public Func<string, string?>? IdentifyPlatformImage { get; init; }

    /// <summary>
    /// True when the process running as a pid now is the Windows Installer's own service instance: the genuine msiexec.exe at its
    /// own place, running under a service account and started by the real services.exe (Security/PlatformImages). The engine adds
    /// the one fact the process-access signal does not carry, the command line, before it lets that instance open LSASS. Null, the
    /// default, means nothing is ever treated as one, so a test or a replay scores everything.
    /// </summary>
    public Func<int, bool>? IdentifyInstallerService { get; init; }

    /// <summary>
    /// True when a full path is BruceEDR's own antivirus bridge where the installer put it and only administrators can write. It hands
    /// the files it is asked to check to AMSI, and that text is not what the bridge does. Null, the default, knows no such program.
    /// </summary>
    public Func<string, bool>? IsInstalledScanner { get; init; }

    /// <summary>
    /// The signature, publisher, location and protection of a process's image (pid 0 for one that has
    /// exited: judged by its own path alone). Null, the default, knows nothing, so a test or a replay,
    /// whose pids are not this machine's, scores everything.
    /// </summary>
    public Func<int, string, Security.ImageStanding>? Standing { get; init; }

    /// <summary>
    /// The file the process running as a pid runs, as the kernel names it now, and when that process was created; null when it has
    /// ended or cannot be opened. A program can rename its own running file and put a vendor's in its place, so the file is read
    /// (signature, hash) where this says it is. Null, the default, reads it where the process's own events said it was.
    /// </summary>
    public Func<int, (string? ImagePath, DateTime CreatedUtc)?>? RunningImage { get; init; }

    /// <summary>
    /// True when a publisher name is on the operator's trusted-publisher list (the set-up screen's box). Read when needed, so
    /// an edited list applies live. Null, the default, trusts no publisher.
    /// </summary>
    public Func<string, bool>? TrustedPublisher { get; init; }

    /// <summary>
    /// Whether a publisher the operator trusts signed the image of the process running as a pid now, or null when that
    /// process cannot be read (it has exited, or access is denied). Asked instead of the constructor's trust check when set.
    /// On null the engine judges the file the process's own events named, by path, and only where no standard user could
    /// have put it (<see cref="Standing"/> and <see cref="TrustedPublisher"/>). Null, the default, keeps the constructor's
    /// check, which never says "cannot read".
    /// </summary>
    public Func<int, bool?>? ProcessTrust { get; init; }

    /// <summary>
    /// Reads who signed the file at a path, now, from the file itself: (a valid signature covers it, the publisher). Never
    /// answered from a cache. An allow entry that names a signer asks this once for each new process, because a standard
    /// user can put another file at a per-user program's path and the entry must not match it. Null, the default, falls back
    /// to <see cref="Standing"/>, which tests fake.
    /// </summary>
    public Func<string, (bool Signed, string Publisher)>? FileSignature { get; init; }

    /// <summary>
    /// Changes when a config reload changes who is trusted (the trusted-publisher list, pinned thumbprints). The engine then
    /// drops every process's signature verdict, discount line included, and judges the flagged ones again at once. Null,
    /// the default, never changes.
    /// </summary>
    public Func<long>? TrustVersion { get; init; }

    /// <summary>
    /// True under the neutral monitoring profile: a program reading a folder named after itself is not scored for it. Read on
    /// every signal, so a profile change applies live. Null, the default, is the aggressive profile.
    /// </summary>
    public Func<bool>? OwnStoreExemption { get; init; }

    /// <summary>
    /// The agent's own pid. Its signals are dropped: the triage collector writes csv files into a
    /// staging folder, and the agent's memory holds every IOC string it scans for, so scoring it
    /// only produces incidents about itself. 0, the default, ignores nothing.
    /// </summary>
    public int SelfPid { get; init; }

    internal static string? DefaultResolveProcessName(int pid)
    {
        try
        {
            // ProcessName drops ".exe", and a name with dots of its own (a.b.exe is "a.b") would
            // never get it back, so the pid-reuse check compared "a" with "a.b" and refused to act.
            using var proc = System.Diagnostics.Process.GetProcessById(pid);
            return proc.ProcessName + ".exe";
        }
        catch { return null; }
    }

    /// <summary>Resolves the rules to evaluate right now.</summary>
    internal RuleEngine? CurrentRules() => RulesProvider is null ? Rules : RulesProvider();
    /// <summary>Resolves the indicator feed to match against right now.</summary>
    internal IocFeed? CurrentIntel() => IntelProvider is null ? Intel : IntelProvider();
    /// <summary>Resolves the watchlist in force right now.</summary>
    internal Watchlist? CurrentWatchlist() => WatchlistProvider is null ? Watchlist : WatchlistProvider();
    /// <summary>Resolves the exceptions in force right now.</summary>
    internal DetectionExceptionList? CurrentExceptions() => ExceptionsProvider is null ? Exceptions : ExceptionsProvider();
    /// <summary>Observed endpoint inventory, fed from network and DNS signals.</summary>
    public ApiSurfaceInventory? Surface { get; init; }
    /// <summary>
    /// Resolves an image path to a SHA-256 so hash indicators can match. Hashing is slow
    /// and touches disk, so the host supplies a cached implementation and the engine
    /// treats a null result as "not known yet" rather than blocking. For a large file it answers <see cref="HashIsComing"/>
    /// and has <see cref="DetectionEngine.ApplyLateHashes"/> called once the hash is there.
    /// </summary>
    public Func<string, string?>? ImageHash { get; init; }

    /// <summary>What a hasher answers instead of a hash while a large file is read in the background.</summary>
    internal const string HashIsComing = "coming";

    /// <summary>
    /// The same, always read from the file. The cached answer goes by path, size and write time, all three of which a standard
    /// user can give another file, so it is not enough to let a program off. Null: the cached one is all there is.
    /// </summary>
    public Func<string, string?>? FreshImageHash { get; init; }

    /// <summary>The file's MD5, asked only when the indicator feed holds one; many feeds still give nothing else.</summary>
    public Func<string, string?>? ImageMd5 { get; init; }

    /// <summary>
    /// Parses a process image (PE sections, entropy, imphash, packer indicators, suspicious
    /// imports). Reads up to tens of megabytes, so BruceHost runs it on the response worker
    /// and folds the result back in -- never on the detection thread.
    /// </summary>
    public Func<string, FileAnalysis?>? AnalyzeImage { get; init; }
}

public sealed class DetectionResult
{
    public required Verdict Verdict { get; init; }
    public required string Trigger { get; init; }
    public required ProfileSnapshot Snapshot { get; init; }
}

/// <summary>
/// A detection another security product made (Microsoft Defender, through its event log), handed to the engine so
/// the processes it is about carry it in their score. See <see cref="DetectionEngine.ApplyExternalDetection"/>.
/// </summary>
public sealed record ExternalDetection
{
    /// <summary>The product, as the reason line names it: "Microsoft Defender".</summary>
    public required string Source { get; init; }
    /// <summary>The product's name for what it found.</summary>
    public string Threat { get; init; } = "";
    /// <summary>The product's own id for this detection, so two reports of one detection score once.</summary>
    public string Id { get; init; } = "";
    /// <summary>Points for each process the detection is about. 0 scores nothing.</summary>
    public int Points { get; init; }
    /// <summary>The rule id the reason carries.</summary>
    public string RuleId { get; init; } = "integration-external-detection";
    /// <summary>Full paths of the files the product detected.</summary>
    public IReadOnlyList<string> Files { get; init; } = Array.Empty<string>();
    /// <summary>Processes the product named by pid, each with its start time when the product gave one.</summary>
    public IReadOnlyList<(int Pid, DateTime? StartedUtc)> Processes { get; init; } = Array.Empty<(int, DateTime?)>();
    /// <summary>The pids among <see cref="Processes"/> that the product names only for having fetched the file, not for what they are.</summary>
    public IReadOnlyCollection<int> Openers { get; init; } = Array.Empty<int>();
    /// <summary>Full path of the program that was handling the file, when the product says.</summary>
    public string ActingImage { get; init; } = "";
    public DateTime TimeUtc { get; init; } = DateTime.UtcNow;
}

/// <summary>
/// Pure detection state machine. Every public method is invoked ONLY from the
/// single BruceHost owner thread, so the profile store needs no locking. Ingest
/// returns zero or more verdicts (a single archive signal can implicate several
/// processes). Thresholds are hot-updatable via UpdateThresholds (also owner-thread).
///
/// v2 keeps the v1 scoring path byte-for-byte and layers optional analytics on top:
/// declarative JSON rules, indicator feeds, beacon cadence, domain scoring, process
/// lineage and score decay. Anything not supplied via <see cref="EngineDependencies"/>
/// is simply skipped.
/// </summary>
public sealed class DetectionEngine
{
    private int _warn;
    private int _quarantine;
    private int _scanAt;
    private TimeSpan _window;
    private int _trustDiscount;

    private readonly Func<int, bool> _isTrusted;
    private readonly EngineOptions _opt;
    private readonly EngineDependencies _deps;
    private readonly IClock _clock;

    private readonly Dictionary<int, ThreatProfile> _profiles = new();
    private DateTime _lastPrune;
    private long _incidentCounter;

    // The mass-rename check's state, per process and bounded (see FileBurstAnalyzer), and the verdicts it raised on a
    // process other than the one whose signal is being read (a parent whose child deleted the shadow copies after the
    // parent had renamed the documents). Ingest hands them out with the signal's own.
    private readonly FileBurstAnalyzer _bursts;
    private readonly List<DetectionResult> _sideResults = new();

    // pid -> image name for ProcessAccess targets. Cleared for a pid on its start/stop so
    // a recycled pid is re-resolved rather than answered from a dead process's name.
    private readonly Dictionary<int, string> _targetNames = new();
    private const int MaxTargetNames = 4096;

    // Exited profiles a new tenant displaced from their pid, still reachable by telemetry
    // stamped before their stop (see ExitedOwner). Only queue latency can deliver that.
    // A few per pid, oldest first: a busy machine can hand one pid on twice inside the TTL.
    private readonly Dictionary<int, List<ThreatProfile>> _tombstones = new();
    private const int MaxTombstones = 4096;
    private const int MaxTombstonesPerPid = 4;
    private static readonly TimeSpan TombstoneTtl = TimeSpan.FromMinutes(2);

    /// <summary>
    /// How far before a process's seen start an event stamped by the same clock may still be its own. The
    /// kernel writes a process's start before any of its threads run, so its own events are later; this
    /// only absorbs rounding between event sessions.
    /// </summary>
    private static readonly TimeSpan StartSlack = TimeSpan.FromSeconds(1);

    /// <summary>
    /// A kernel refusal carries the time the agent RECEIVED it (the driver sends none), so it happened at or
    /// before that time. This is how far before it the refusal may have happened, for matching it to a process
    /// that has since exited.
    /// </summary>
    private static readonly TimeSpan RefusalLag = TimeSpan.FromSeconds(10);

    /// <summary>How far a creation time a source reports may sit from the start BruceEDR recorded and still be the same process.</summary>
    private static readonly TimeSpan CreationSlack = TimeSpan.FromSeconds(2);

    public DetectionEngine(EngineOptions opt, Func<int, bool> isTrusted)
        : this(opt, isTrusted, EngineDependencies.Empty) { }

    public DetectionEngine(EngineOptions opt, Func<int, bool> isTrusted, EngineDependencies deps)
    {
        _opt = opt;
        _deps = deps;
        _clock = deps.Clock;
        _isTrusted = isTrusted;
        _lastPrune = _clock.UtcNow;
        _bursts = new FileBurstAnalyzer(opt.MassRenameMinFiles, opt.MassRenameWindow, opt.RansomNoteMinFolders, opt.RecoveryInhibitedWindow);
        Apply(opt.WarnThreshold, opt.QuarantineThreshold,
              (int)opt.CorrelationWindow.TotalSeconds, opt.TrustDiscount);
        _trustVersion = ReadTrustVersion();
    }

    /// <summary>Number of processes currently tracked. Exposed for metrics and tests.</summary>
    public int TrackedProcesses => _profiles.Count;

    /// <summary>Hot-reload of detection posture. Owner thread only.</summary>
    public void UpdateThresholds(int warn, int quarantine, int windowSeconds, int trustDiscount)
        => Apply(warn, quarantine, windowSeconds, trustDiscount);

    private void Apply(int warn, int quarantine, int windowSeconds, int trustDiscount)
    {
        _warn = Math.Max(1, warn);
        _quarantine = Math.Max(_warn + 1, quarantine);
        _scanAt = Math.Max(20, _warn / 2);
        _window = TimeSpan.FromSeconds(windowSeconds > 0 ? windowSeconds : 30);
        _trustDiscount = Math.Max(0, trustDiscount);
    }

    public IReadOnlyList<DetectionResult> Ingest(Signal s)
    {
        var results = new List<DetectionResult>();
        _sideResults.Clear();
        MaybePrune();
        ApplyExceptionsChange(_clock.UtcNow);
        ApplyTrustChange(_clock.UtcNow);
        if (_waiting.Count > 0) JudgeWaitingReads(s, results);

        if (s.Kind == SignalKind.FileCreate && string.Equals(s.Detail, "dir", StringComparison.Ordinal))
            return results;

        // The agent's own file events say nothing about any program, and answering one must cost no disk access: what the agent
        // reads to answer is a file event of its own, which comes back here, and an answer that reads the disk for every one of
        // its own events never ends (it ran the idle agent at one full core once a path with a tilde in it, a Windows catalog
        // file, had been touched). They are dropped before their path is looked at.
        if (s.Kind is SignalKind.FileCreate && s.Pid > 0 && s.Pid == _deps.SelfPid) return results;

        // Only BruceEDR's own writes are excused there: an unattributed watcher event (pid 0, the session save) or a
        // write by this process. Another process writing into BruceEDR's folders is still seen and scored.
        if (s.Kind is SignalKind.FileCreate && (s.Pid == 0 || s.Pid == OwnPid) && IsOwnFile(s.FilePath)) return results;

        if (s.Kind == SignalKind.FileCreate && s.Pid == 0)
        {
            if (!string.Equals(s.Detail, "open", StringComparison.Ordinal))
                CorrelateUnattributedArchive(s, results);
            return results;
        }
        if (s.Pid <= 0) return results;

        // The System process (pid 4) does file I/O on everyone's behalf: the cache manager writing back other programs'
        // files is charged to it, so Edge's Local State, the Widgets' WebView store and Discord's leveldb arrived as reads
        // by System, which then sat at the top of the list as "would contain" on every clean machine. None of it says
        // anything about pid 4, which nothing can contain anyway, so its file events are not scored.
        if (s.Pid == SystemPid && s.Kind == SignalKind.FileCreate) return results;

        if (s.Pid == _deps.SelfPid)
        {
            // Keep the lineage (the agent's children still name it as their parent) and score nothing.
            if (s.Kind == SignalKind.ProcessStart)
                _deps.Tree?.OnStart(s.Pid, s.ParentPid, s.ProcessName, s.ImagePath, s.CommandLine, s.TimestampUtc);
            else if (s.Kind == SignalKind.ProcessStop)
                _deps.Tree?.OnExit(s.Pid, s.TimestampUtc);
            return results;
        }

        // The registry and process-access monitors name a process the way ETW does, without
        // ".exe" ("sihost", "svchost"); the kernel process events and the rule packs use the file
        // name. Left alone, the last signal to arrive decided whether every exclusion by name,
        // in the packs and in the credential-store owner table, applied to that process at all.
        s = s with { ProcessName = NormaliseProcessName(s.ProcessName) };

        // A second ProcessStart for a PID means Windows recycled it: drop any stale
        // profile so the reused PID starts clean and cannot inherit the prior process's
        // Contained/Terminated/Score state (which would suppress containment on a new,
        // possibly malicious, process -- a fail-open PID-reuse hole).
        if (ProcessRundown.Is(s))
        {
            ApplyRundown(s);
            return results;
        }

        bool adopted = false;
        if (s.Kind == SignalKind.ProcessStart)
        {
            // The kernel can deliver some of a process's own events (its main image load, its first file reads)
            // before its start, from another CPU's buffer. Those built a profile a moment ago; it is this process,
            // not a previous tenant of the pid, and the start completes it instead of throwing its evidence away.
            adopted = _profiles.TryGetValue(s.Pid, out var early) && IsOwnEarlyProfile(early, s);
            if (!adopted)
            {
                Retire(s.Pid);
                _deps.Beacons?.Forget(s.Pid);
                _deps.Surface?.Retire(s.Pid);
                _bursts.Forget(s.Pid);
            }
            _targetNames.Remove(s.Pid);
            _deps.Tree?.OnStart(s.Pid, s.ParentPid, s.ProcessName, s.ImagePath, s.CommandLine, s.TimestampUtc);
        }
        else if (s.Kind == SignalKind.ProcessStop)
        {
            _deps.Tree?.OnExit(s.Pid, s.TimestampUtc, s.ProcessCreatedUtc);
            _deps.Beacons?.Forget(s.Pid);
            _targetNames.Remove(s.Pid);
            // A stop that predates this tenant's start belongs to the PREVIOUS occupant of
            // the pid, delivered late. Marking the new process exited on its behalf would
            // exempt it from containment (a verdict on an exited row is only reported).
            // So does a stop whose creation time (WMI reports it) is not this tenant's start.
            // A duplicate stop keeps the first time, so it cannot widen ExitedOwner's window.
            _profiles.TryGetValue(s.Pid, out var gone);
            if (gone is { Exited: false } && s.TimestampUtc >= gone.StartedUtc && SameCreation(gone, s))
                gone.ExitUtc = s.TimestampUtc;
            else if (gone is null || !gone.Exited)
                // A process BruceEDR has no profile for (it ran before monitoring, or was pruned) exited, or a
                // previous tenant's stop arrived late. Its last events can still be queued behind this stop, and
                // must not be scored on whatever holds the pid next: they go to this stub.
                AddStopStub(s);
            return results;   // a dead process cannot be contained; nothing further to score
        }

        bool predatesCurrent = false;
        var p = s.Kind == SignalKind.ProcessStart ? null : ExitedOwner(s, out predatesCurrent);
        // Stamped before the process holding the pid now had started, and matching no process that held it
        // before: it is not this process's, and BruceEDR no longer knows whose it is. Scoring it here would
        // charge one program with another's evidence.
        if (p is null && predatesCurrent) return results;
        if (p is null)
        {
            // Never build on an exited row. Telemetry stamped after the stop means Windows
            // recycled the pid and the new tenant's ProcessStart was dropped; the old
            // Contained/Score/ForcedVerdict state must not be inherited by whatever is
            // running under that number now.
            if (_profiles.TryGetValue(s.Pid, out var stale) && stale.Exited)
            {
                Retire(s.Pid);
                _deps.Beacons?.Forget(s.Pid);
                _deps.Surface?.Retire(s.Pid);   // or the dead program's connections take the next one's name and trust
                _bursts.Forget(s.Pid);
            }
            bool made = !_profiles.ContainsKey(s.Pid);
            p = GetOrAdd(s.Pid, s.TimestampUtc);
            if (made) SeedFromTree(p, s.TimestampUtc);
        }
        if (s.Kind == SignalKind.ProcessStart)
        {
            p.StartedUtc = s.TimestampUtc;
            p.StartSeen = true;
            if (adopted) p.NameLookedUp = true;   // its own start names it; no live lookup needed
        }
        // Without its start, the earliest event seen is the best bound on when the process started.
        else if (!p.StartSeen && s.TimestampUtc < p.StartedUtc) p.StartedUtc = s.TimestampUtc;
        // A name or path a signal carries fills a gap or refines what is there (a file name into its full path,
        // a looked-up name into the process's own), but never renames the process into another one: the late
        // event of the pid's previous process did exactly that.
        if (!string.IsNullOrEmpty(s.ProcessName) && (p.NameFromLookup || SameProgram(p.ProcessName, s.ProcessName)))
        {
            p.ProcessName = Longer(p.ProcessName, s.ProcessName);
            p.NameFromLookup = false;
        }
        else if (p.ProcessName.Length == 0 && !p.NameLookedUp && s.Kind != SignalKind.ProcessStart)
        {
            // A process that started before the agent sends no ProcessStart, so its events carry
            // only the pid. Name it once, as a ProcessAccess target is named: unnamed, the
            // watchlist, the pid-reuse check and the incident all saw "" for csrss and svchost.
            p.NameLookedUp = true;
            // Only from the process that holds the pid now if it existed when this event happened; a younger one got
            // the pid after this process exited, and its name is not this process's.
            p.ProcessName = LiveIsThisProcess(s.Pid, s.TimestampUtc) ? ResolveTargetName(s.Pid, running: !p.Exited) : "";
            p.NameFromLookup = p.ProcessName.Length > 0;
        }
        if (!string.IsNullOrEmpty(s.ImagePath) && MayRefinePath(p.ImagePath, s.ImagePath)) p.ImagePath = Longer(p.ImagePath, s.ImagePath);
        if (!string.IsNullOrEmpty(s.CommandLine)) p.CommandLine = s.CommandLine;
        if (s.ParentPid > 0) p.ParentPid = s.ParentPid;

        // The kernel ProcessStart event carries only the image BASENAME. The full path
        // arrives moments later on the main image's ImageLoad. Without this promotion a
        // profile from the default (ETW) source never has a real path, so hashing opened a
        // cwd-relative name and every path/hash watchlist entry was inert on live data.
        if (s.Kind == SignalKind.ImageLoad && !string.IsNullOrEmpty(s.FilePath))
        {
            PromoteImagePath(p, s.FilePath);
            if (p.ProcessName.Length == 0 && p.MainImageCandidate.Length == 0 &&
                s.FilePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                p.MainImageCandidate = s.FilePath;
        }
        if (adopted && p.MainImageCandidate.Length > 0) PromoteImagePath(p, p.MainImageCandidate);

        // ProcessAccess events name their target by pid only. Resolve it so the LSASS
        // rules (builtin and JSON) can see what was opened; they match on the name.
        string targetName = "";
        if (s.Kind == SignalKind.ProcessAccess && s.TargetPid > 0)
            s = EnrichTargetName(s, out targetName);

        if (s.Kind == SignalKind.ScriptContent && IsOwnScan(p, s)) return results;

        // Identity first: an operator's allow entry has to be in force before this signal's rules score it.
        EvaluateWatchlist(p, s.TimestampUtc);
        // An allowed program is not evaluated at all, so nothing it does while allowed counts against it
        // if the entry is removed. Its endpoints still go into the API surface inventory, which is not scoring.
        if (p.Allowed)
        {
            if (OwnsPid(p)) _deps.Surface?.Observe(s);
            return results;
        }

        // The built-in rules' points for this signal are held until the rule packs have looked at the same signal,
        // so that one observation that both describe is counted once (see EvaluateDeclarativeRules).
        _held.Clear();
        _holding = p;
        _current = p;
        _signalKind = s.Kind;
        _touchedStore = false;
        _keptBack = false;
        try
        {
            switch (s.Kind)
            {
                case SignalKind.ProcessStart:   RuleProcessStart(p, s); break;
                case SignalKind.ImageLoad:      RuleImageLoad(p, s);    break;
                case SignalKind.FileCreate:     RuleFileCreate(p, s);   break;
                case SignalKind.FileRename:     RuleFileRename(p, s);   break;
                case SignalKind.FileDelete:     RuleFileDelete(p, s);   break;
                case SignalKind.NetworkConnect: RuleNetwork(p, s);      break;
                case SignalKind.RegistryWrite:  RuleRegistry(p, s);     break;
                case SignalKind.DnsQuery:       RuleDns(p, s);          break;
                case SignalKind.ProcessAccess:  RuleProcessAccess(p, s, targetName); break;
                case SignalKind.ScriptContent:  RuleScript(p, s);       break;
                case SignalKind.NamedPipe:      RuleNamedPipe(p, s);    break;
                case SignalKind.KernelRefusal:  RuleKernelRefusal(p, s); break;
            }
            _holding = null;
            EvaluateDeclarativeRules(p, s);
            MatchIndicators(p, s);
        }
        finally { _holding = null; _current = null; _signalKind = null; }

        if (OwnsPid(p)) _deps.Surface?.Observe(s);

        // NB: the memory scan is NOT run here. It can take up to ~2s per process, which
        // would stall the single detection thread. BruceHost claims the scan via
        // TryClaimMemoryScan and runs it on the response worker, folding results back in
        // through ApplyMemoryHits. See fix for the concurrency-starvation issue.
        var r = Decide(p, s.Kind.ToString(), s.TimestampUtc);
        if (r is not null) results.Add(r);
        if (_sideResults.Count > 0)
        {
            results.AddRange(_sideResults);
            _sideResults.Clear();
        }
        if (s.Kind is SignalKind.NetworkConnect or SignalKind.DnsQuery) SyncSurfaceIdentity(p);
        return results;
    }

    /// <summary>
    /// A process that was already running when monitoring began, as the kernel session listed it. Its lineage goes in the
    /// tree (a process that started since keeps its own node), and a profile its events already made gets its identity,
    /// parent, command line and, when it could be read, its real start. Nothing is scored: it did not just start.
    /// The list comes again when the session restarts, and a pid can have passed to another program while it was down. Only a
    /// creation time later than the start BruceEDR saw proves that; without one nothing is replaced and nothing is given away.
    /// </summary>
    private void ApplyRundown(Signal s)
    {
        var start = s.ProcessCreatedUtc ?? DateTime.MinValue;
        if (_deps.Tree is { } tree && (tree.Get(s.Pid) is not { } node ||
            s.ProcessCreatedUtc is { } later && node.StartUtc != DateTime.MinValue && later > node.StartUtc + CreationSlack))
            tree.OnStart(s.Pid, s.ParentPid, s.ProcessName, s.ImagePath, s.CommandLine, start);
        if (!_profiles.TryGetValue(s.Pid, out var p)) return;
        if (p.StartSeen && s.ProcessCreatedUtc is { } next && next > p.StartedUtc + CreationSlack)
        {
            // Its end was not seen. It ended before the next one was created, so it is kept as an ended process, with what it did.
            p.ExitUtc ??= next;
            Retire(s.Pid);
            _deps.Beacons?.Forget(s.Pid);
            _deps.Surface?.Retire(s.Pid);
            _bursts.Forget(s.Pid);
            _targetNames.Remove(s.Pid);
            p = GetOrAdd(s.Pid, next);
        }
        if (p.StartSeen || p.Exited) return;
        if (s.ProcessCreatedUtc is { } created && created > p.StartedUtc + CreationSlack) return;   // another process's
        FillIdentity(p, s.ProcessName, s.ImagePath, s.CommandLine, s.ParentPid, s.ProcessCreatedUtc);
    }

    /// <summary>
    /// A profile made for a process seen without its start takes what the process tree knows of the process holding the
    /// pid (from the rundown, or from a start whose profile was pruned), when that node was running at the event's time.
    /// </summary>
    private void SeedFromTree(ThreatProfile p, DateTime eventUtc)
    {
        if (_deps.Tree?.Get(p.Pid) is not { } node || node.ExitUtc is not null || node.StartUtc > eventUtc + StartSlack) return;
        FillIdentity(p, node.Name, node.ImagePath, node.CommandLine, node.ParentPid, node.StartUtc == DateTime.MinValue ? null : node.StartUtc);
    }

    private static void FillIdentity(ThreatProfile p, string name, string image, string commandLine, int parentPid, DateTime? startedUtc)
    {
        string normalised = NormaliseProcessName(name);
        if (normalised.Length > 0 && (p.ProcessName.Length == 0 || p.NameFromLookup || SameProgram(p.ProcessName, normalised)))
        {
            p.ProcessName = Longer(p.ProcessName, normalised);
            p.NameFromLookup = false;
            p.NameLookedUp = true;
        }
        if (!string.IsNullOrEmpty(image) && MayRefinePath(p.ImagePath, image)) p.ImagePath = Longer(p.ImagePath, image);
        if (p.CommandLine.Length == 0 && !string.IsNullOrEmpty(commandLine)) p.CommandLine = commandLine;
        if (p.ParentPid == 0 && parentPid > 0) p.ParentPid = parentPid;
        if (startedUtc is { } started && started <= p.StartedUtc + CreationSlack)
        {
            p.StartedUtc = started;
            p.StartSeen = true;
        }
    }

    /// <summary>
    /// Gives the network map the process's name, image and trust as the engine knows them. Kernel connection events
    /// carry no name, and nothing else ever told the inventory, so every endpoint showed no process and "untrusted".
    /// Sent when they change, only for a process that made connections, and only while it holds its pid.
    /// </summary>
    private void SyncSurfaceIdentity(ThreatProfile p)
    {
        if (_deps.Surface is not { } surface || !OwnsPid(p)) return;
        string identity = p.ProcessName + "|" + p.ImagePath + "|" + (p.Trusted ? "1" : "0");
        if (string.Equals(identity, p.SurfaceIdentity, StringComparison.Ordinal)) return;
        p.SurfaceIdentity = identity;
        surface.SetProcessInfo(p.Pid, p.ProcessName, p.ImagePath, p.Trusted);
    }

    public IReadOnlyList<ProfileSnapshot> Snapshot(bool onlyContained)
    {
        ApplyWatchlistChange();
        ApplyExceptionsChange(_clock.UtcNow);
        ApplyTrustChange(_clock.UtcNow);
        var list = new List<ProfileSnapshot>();
        foreach (var p in _profiles.Values)
        {
            // An allowed program leaves the list, unless it is actually frozen: then it stays, so the
            // operator can release it. A monitor-mode "would contain" froze nothing.
            if (p.Allowed && !(p.Contained && !p.ContainmentSkipped && !p.Terminated) && !p.SuspendedByAnalyst) continue;
            if (onlyContained) { if (!p.Contained) continue; }
            // A watchlist conviction is contained at score 0, so "all flagged" must not filter
            // on score alone: it hid those processes from the GUI table and `list all`.
            // A program the analyst froze stays listed whatever its score has become: Release is offered on its row.
            else if (p.Score < _warn && !p.Contained && !HeldByAnalyst(p)) continue;
            list.Add(ToSnapshot(p));
        }
        // A flagged process that exited and whose pid another process then took is a tombstone. It stays listed (as
        // exited) until its tombstone expires: it used to vanish from the dashboard the moment its pid was reused, and
        // a verdict its late events raised there reached no list, incident or map at all.
        foreach (var gone in _tombstones.Values.SelectMany(t => t))
        {
            if (gone.IncidentId.Length == 0) continue;   // never flagged
            if (gone.Allowed) continue;
            if (onlyContained ? !gone.Contained : gone.Score < _warn && !gone.Contained) continue;
            list.Add(ToSnapshot(gone));
        }
        list.Sort((a, b) => b.Score.CompareTo(a.Score));
        return list;
    }

    public ProfileSnapshot? SnapshotOne(int pid)
        => _profiles.TryGetValue(pid, out var p) ? ToSnapshot(p) : null;

    /// <summary>The process that holds <paramref name="pid"/> now, else the last flagged one that held it and has exited; null when neither is known.</summary>
    internal ProfileSnapshot? SnapshotByPid(int pid)
        => SnapshotOne(pid) ?? (_tombstones.TryGetValue(pid, out var gone) && gone.FindLast(t => t.IncidentId.Length > 0) is { } last ? ToSnapshot(last) : null);

    /// <summary>
    /// The process that held <paramref name="pid"/> as profile <paramref name="generation"/>, whether it
    /// still holds the pid or has exited and been displaced; null when BruceEDR no longer keeps it.
    /// </summary>
    public ProfileSnapshot? SnapshotOf(int pid, long generation)
    {
        if (_profiles.TryGetValue(pid, out var p) && p.Generation == generation) return ToSnapshot(p);
        var gone = _tombstones.TryGetValue(pid, out var list) ? list.Find(t => t.Generation == generation) : null;
        return gone is null ? null : ToSnapshot(gone);
    }

    private int _listedWatchlistVersion;

    /// <summary>
    /// A reloaded watchlist otherwise reaches a process only with its next signal, so a program allowed
    /// while it sat idle stayed on the verdict list. Every profile is checked once against each new list.
    /// </summary>
    private void ApplyWatchlistChange()
    {
        var list = _deps.CurrentWatchlist();
        if (list is null || list.Version == _listedWatchlistVersion) return;
        _listedWatchlistVersion = list.Version;
        var now = _clock.UtcNow;
        foreach (var p in _profiles.Values)
        {
            // A list with hashes would otherwise read every running program's file here, on the detection thread, before the
            // caller gets its list. A process that is not on it is checked at its next signal.
            if (list.NeedsHash && p.Sha256.Length == 0 && p.Score < _warn && !p.Contained && p.ForcedVerdict is null && !p.Allowed) continue;
            EvaluateWatchlist(p, now);
        }
    }

    private long _appliedExceptions;

    /// <summary>
    /// A reloaded exception list otherwise reaches a running process only for what it does next: what an excepted rule had
    /// already given it stayed, and so did its row. Each new list is applied once to every profile: the points the rule
    /// gave a process it now names are taken back with a reason line, once per rule and process, and a warning or a
    /// monitor-mode "would contain" that no longer holds is withdrawn, so the row drops at once. A process that was
    /// actually frozen stays so until someone releases it. Owner thread only.
    /// </summary>
    private void ApplyExceptionsChange(DateTime now)
    {
        var list = _deps.CurrentExceptions();
        long version = list?.Version ?? 0;
        if (version == _appliedExceptions) return;
        _appliedExceptions = version;
        if (list is null || list.Count == 0) return;
        foreach (var p in _profiles.Values)
        {
            p.HashAttempts = 0;   // a new exception that names a hash is worth another look at the file
            TakeBackExcepted(p, list, now);
        }
    }

    private void TakeBackExcepted(ThreatProfile p, DetectionExceptionList list, DateTime now)
    {
        TakeBackStores(p, list, now);
        Dictionary<string, (int Points, bool Recovery)>? given = null;
        foreach (var r in p.ReasonLog)
        {
            if (r.RuleId.Length == 0 || !list.Names(r.RuleId)) continue;
            given ??= new Dictionary<string, (int, bool)>(StringComparer.OrdinalIgnoreCase);
            given.TryGetValue(r.RuleId, out var sum);
            given[r.RuleId] = (sum.Points + r.Points, sum.Recovery || r.Techniques.Contains(InhibitRecovery, StringComparer.OrdinalIgnoreCase));
        }
        if (given is null) return;

        ExceptionSubject? subject = null;
        bool taken = false;
        foreach (var (rule, (points, recovery)) in given)
        {
            if (points <= 0 || p.FiredOnce.Contains(TakenBackKey + rule)) continue;
            subject ??= SubjectOf(p);
            if (list.Find(rule, subject) is not { } exception) continue;
            p.FiredOnce.Add(TakenBackKey + rule);
            p.FiredOnce.Add(ExceptedKey + rule);   // this line says it; later hits of the rule add nothing more
            // Never below zero: points decay took off already are not taken twice, and no credit is banked.
            int back = Math.Min(points, p.Score);
            if (back <= 0) continue;
            p.Add(-back, $"Taken back: your exception for {rule} on this program{NoteOf(exception)}", rule, Array.Empty<string>(), now);
            if (recovery || p.FiredOnce.Contains(UndiscountedKey + rule)) p.UndiscountedPoints = Math.Max(0, p.UndiscountedPoints - back);
            if (p.StoreReasons.RemoveAll(r => string.Equals(r.RuleId, rule, StringComparison.OrdinalIgnoreCase)) > 0) FillOwnProfile(p, now);
            taken = true;
        }
        if (taken) VerdictAfterTakingBack(p);
    }

    /// <summary>
    /// The same for the exceptions that name a folder: what the credential rules gave for files below it is taken back, and those rules
    /// are free again, because the exception says nothing about any other folder.
    /// </summary>
    private void TakeBackStores(ThreatProfile p, DetectionExceptionList list, DateTime now)
    {
        if (!list.NamesFolders || p.StoreReasons.Count == 0) return;
        var subject = SubjectOf(p);
        bool taken = false, counted = false;
        foreach (var r in p.StoreReasons.ToList())
        {
            if (list.FindForStore(subject, r.Path) is not { } exception) continue;
            p.StoreReasons.Remove(r);
            string target = r.Path.ToLowerInvariant();
            // Every rule this file spent, not only the one that counted: a spent one keeps the others that say the same from counting.
            foreach (string rule in r.Spent.Append(r.RuleId))
            {
                p.FiredOnce.Remove(rule);
                if (p.FiredOnce.Remove("repeat:" + rule + ":" + target) && p.RepeatCounts.TryGetValue(rule, out int n)) p.RepeatCounts[rule] = n - 1;
            }
            counted |= r.Counted > 0;
            if (CredentialArtifactIn(target) is { } artifact) p.FiredOnce.Remove("credstore:" + artifact);
            p.FiredOnce.Add(ExceptedKey + exception.RuleId);
            taken = true;
            int back = Math.Min(r.Counted, p.Score);
            if (back > 0)
                p.Add(-back, $"Taken back: your exception for this program{BelowOf(exception)}{NoteOf(exception)}", r.RuleId, Array.Empty<string>(), now);
        }
        if (!taken) return;
        // Nothing it read elsewhere is left: an archive it makes later is not "staged after reading secrets".
        if (p.StoreReasons.Count == 0 && !p.ReasonLog.Any(r => r.RuleId == "builtin-kernel-refusal")) p.CredentialAccessUtc = null;
        FillOwnProfile(p, now);
        // A signed, installed program is counted for one store. That one is gone: another it read takes its place, or the next one will.
        if (counted && !p.StoreReasons.Any(r => r.Counted > 0) && p.FiredOnce.Remove(CredentialStoresCountedKey) &&
            p.StoreReasons.FirstOrDefault(r => !r.OwnProfile && ExceptionFor(p, r.RuleId) is null) is { } next)
        {
            p.FiredOnce.Add(CredentialStoresCountedKey);
            next.Counted = next.Points;
            p.Add(next.Points, next.Reason, next.RuleId, next.Techniques, now);
        }
        VerdictAfterTakingBack(p);
    }

    private void VerdictAfterTakingBack(ThreatProfile p)
    {
        int verdictScore = VerdictScoreOf(p);
        // A monitor-mode "would contain" froze nothing: when the score no longer reaches contain, the verdict goes with it.
        if (p.Contained && p.ContainmentSkipped && !p.Terminated && verdictScore < _quarantine && p.ForcedVerdict != Verdict.Quarantine)
        {
            p.Contained = false;
            p.ContainmentSkipped = false;
            p.WouldNotContain = "";
            p.ReportedTechniques = 0;
        }
        // Below the warn score again: a later climb is told, as a new warning.
        if (verdictScore < _warn && p.ForcedVerdict is null && !p.Contained) p.WarnRaised = false;
    }

    private const string ExceptedKey = "exception:";
    private const string TakenBackKey = "exception-taken-back:";

    private long _trustVersion;

    private long ReadTrustVersion()
    {
        try { return _deps.TrustVersion?.Invoke() ?? 0; }
        catch { return _trustVersion; }
    }

    /// <summary>
    /// A reload changed who is trusted. The signature verdict was taken once per process, so a publisher trusted while its
    /// program ran (Settings says the change applies live) changed nothing for that program, and one taken off the list
    /// kept its discount. Every profile's verdict is dropped, discount line included, and the flagged ones are judged again
    /// at once, so their rows change now; the others are judged when they next reach the warn score. Owner thread only.
    /// </summary>
    private void ApplyTrustChange(DateTime now)
    {
        if (_deps.TrustVersion is null) return;
        long version = ReadTrustVersion();
        if (version == _trustVersion) return;
        _trustVersion = version;
        foreach (var p in _profiles.Values)
        {
            if (!p.SignatureChecked && !p.Trusted) continue;
            p.SignatureChecked = false;
            p.SignatureAttempts = 0;
            if (p.Trusted)
            {
                p.Trusted = false;
                // The discount line goes with the verdict; Reasons and ReasonLog are kept in step, one line each.
                for (int i = p.ReasonLog.Count - 1; i >= 0; i--)
                {
                    if (!string.Equals(p.ReasonLog[i].RuleId, "builtin-trust-discount", StringComparison.Ordinal)) continue;
                    p.ReasonLog.RemoveAt(i);
                    if (i < p.Reasons.Count) p.Reasons.RemoveAt(i);
                }
            }
            if (p.Score >= _warn) CheckTrust(p, now);
        }
    }

    private static string BelowOf(DetectionException e) => e.Folder.Length > 0 ? " below " + e.Folder : "";

    private static string NoteOf(DetectionException e) => e.Note.Length > 0 ? $" ({e.Note})" : "";

    /// <summary>
    /// The exception in force that stops <paramref name="ruleId"/> for this process, or null. Cheap when no exception names
    /// the rule; otherwise it describes the process as the exception sees it (<see cref="SubjectOf"/>).
    /// </summary>
    private DetectionException? ExceptionFor(ThreatProfile p, string ruleId)
    {
        if (ruleId.Length == 0 || _deps.CurrentExceptions() is not { Count: > 0 } list || !list.Names(ruleId)) return null;
        return list.Find(ruleId, SubjectOf(p));
    }

    /// <summary>The exception that lets this program read the credential stores below a folder <paramref name="filePath"/> is in, or null.</summary>
    private DetectionException? StoreExceptionFor(ThreatProfile p, string? filePath)
        => string.IsNullOrEmpty(filePath) || _deps.CurrentExceptions() is not { NamesFolders: true } list ? null : list.FindForStore(SubjectOf(p), filePath);

    /// <summary>One 0-point line per rule and process: the rule was not counted, and whose exception stopped it.</summary>
    private static void NoteExcepted(ThreatProfile p, DetectionException e, DateTime nowUtc)
    {
        if (!p.FiredOnce.Add(ExceptedKey + e.RuleId)) return;
        p.Add(0, $"Not counted: your exception for {e.RuleId} on this program{BelowOf(e)}{NoteOf(e)}", e.RuleId, Array.Empty<string>(), nowUtc);
    }

    /// <summary>
    /// The process as an exception sees it: the image only by its full path, the program that started it from the tree, its
    /// hash and signature read only if an exception names them.
    /// </summary>
    private ExceptionSubject SubjectOf(ThreatProfile p)
    {
        if (!Path.IsPathFullyQualified(p.ImagePath)) StandingOf(p);   // a live lookup can name the file
        return new ExceptionSubject
        {
            ProcessName = p.ProcessName,
            ImagePath = Path.IsPathFullyQualified(p.ImagePath) ? p.ImagePath : "",
            ParentImagePath = ParentImageOf(p),
            CommandLine = p.CommandLine,
            Sha256 = () => ConfirmedSha256(p),
            Signature = () => FreshSignatureOf(p),
            ParentSignature = () => ParentProfileOf(p) is { } parent ? FreshSignatureOf(parent) : (false, ""),
        };
    }

    /// <summary>The full path of the program that started this one, as the process tree knows it, or "".</summary>
    private string ParentImageOf(ThreatProfile p)
    {
        if (p.ParentPid <= 0 || _deps.Tree is not { } tree || !OwnsPid(p) || tree.Get(p.Pid) is null) return "";
        var parent = tree.Ancestors(p.Pid, 1).FirstOrDefault();
        return parent is null ? "" : FullImageOf(parent);
    }

    /// <summary>
    /// The program that started <paramref name="p"/> as a live profile: the one the process tree's start- and exit-checked lineage
    /// names, still running under the pid it had. Null when that cannot honestly be told (no tree, a parent the tree never saw, a
    /// parent that has exited, whose file can no longer be asked, a pid that now holds another process). The parent fields of a
    /// rule (<c>parentSigned</c>, <c>parentInstalled</c>) read its signature and place; a fact that cannot be told is false, so an
    /// exception written on one never covers a parent nobody could name.
    /// </summary>
    private ThreatProfile? ParentProfileOf(ThreatProfile p)
    {
        if (p.ParentPid <= 0 || _deps.Tree is not { } tree || !OwnsPid(p) || tree.Get(p.Pid) is null) return null;
        var parent = tree.Ancestors(p.Pid, 1).FirstOrDefault();
        return parent is null ? null : NodeProfile(parent);
    }

    /// <summary>
    /// The image's SHA-256 through the host's cached hasher, or null when it cannot be read. Asked once per process and path, and
    /// after a failed read twice more and then every 30 seconds: this runs for every signal while the watchlist holds a hash.
    /// Only for a full path. A bare name would be looked up in the service's own folder, System32, which gave a false svchost.exe
    /// the hash of the genuine one.
    /// </summary>
    private string? ImageSha256(ThreatProfile p)
    {
        if (p.Sha256.Length > 0) return p.Sha256;
        return ReadHash(p, _deps.ImageHash);
    }

    /// <summary>
    /// The same for deciding that a program is let off: read from the file once for this process, never answered from the cache.
    /// Null when that read fails, so an entry that names a hash does not match.
    /// </summary>
    private string? ConfirmedSha256(ThreatProfile p)
    {
        if (_deps.FreshImageHash is not { } fresh) return ImageSha256(p);
        if (p.HashConfirmed) return p.Sha256;
        if (ReadHash(p, fresh) is not { } sha) return null;
        p.HashConfirmed = true;
        return sha;
    }

    private string? ReadHash(ThreatProfile p, Func<string, string?>? hasher)
    {
        if (hasher is null) return null;
        var now = _clock.UtcNow;
        // Not asked again for every signal: ApplyLateHashes does it when the hash is there. The pause covers a call that got lost.
        if (p.HashComing && (now - p.HashTriedUtc).Duration() < HashRetryAfter) return null;
        if (p.HashAttempts >= 3 && (now - p.HashTriedUtc).Duration() < HashRetryAfter) return null;
        string? sha;
        try { sha = FromItsFile(p, file => Path.IsPathFullyQualified(file) ? hasher(file) : null); } catch { sha = null; }
        p.HashComing = sha == EngineDependencies.HashIsComing;
        if (p.HashComing)
        {
            p.HashTriedUtc = now;
            return null;
        }
        if (string.IsNullOrEmpty(sha))
        {
            p.HashAttempts++;
            p.HashTriedUtc = now;
            return null;
        }
        p.HashAttempts = 0;
        p.Sha256 = sha;
        return sha;
    }

    private static readonly TimeSpan HashRetryAfter = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The hash of a large program file has arrived: whatever names a program by its hash is asked again for each process that was waiting,
    /// so a program contained on sight is contained although it does nothing more, an allowed one leaves the list, and what an excepted
    /// rule gave meanwhile is taken back. Owner thread only.
    /// </summary>
    internal IReadOnlyList<DetectionResult> ApplyLateHashes()
    {
        var results = new List<DetectionResult>();
        var now = _clock.UtcNow;
        foreach (var p in _profiles.Values.Where(p => p.HashComing).ToList())
        {
            p.HashComing = false;
            EvaluateWatchlist(p, now);
            if (p.Allowed) continue;
            if (_deps.CurrentExceptions() is { Count: > 0 } exceptions) TakeBackExcepted(p, exceptions, now);
            if (_deps.CurrentIntel() is { Count: > 0 } feed && !ReferenceEquals(p.HashComparedWith, feed)) CompareHash(p, feed, now);
            if (Decide(p, "ImageHash", now) is { } r) results.Add(r);
        }
        return results;
    }

    // Keep the verdict latch so the next signal does not immediately contain the process again.
    /// <remarks>
    /// A skipped containment froze nothing, so in monitor mode there is nothing to record. In enforce mode its playbook may have
    /// blocked the program's network: once a release has removed that block it is recorded, or the row counted as held for good.
    /// A <paramref name="generation"/> other than 0 keeps the release off a later process that took over the pid.
    /// </remarks>
    internal void MarkReleased(int pid, bool enforcing = false, long generation = 0)
    {
        if (_profiles.TryGetValue(pid, out var p) && (generation == 0 || p.Generation == generation) && (!p.ContainmentSkipped || enforcing))
            p.ReleasedByAnalyst = true;
    }

    public bool SetSuspendedByAnalyst(int pid, bool value)
    {
        if (!_profiles.TryGetValue(pid, out var p)) return false;
        p.SuspendedByAnalyst = value;
        if (value) p.ReleasedByAnalyst = false;
        return true;
    }

    /// <summary>
    /// Clears the Contained flag after containment was attempted and FAILED.
    ///
    /// Contained is set the moment a Quarantine verdict is emitted, because it is what stops
    /// the same verdict firing on every subsequent signal. But if the suspend then fails --
    /// access denied, a protected process, a PID that already exited -- leaving the flag set
    /// permanently downgrades that process to log-only: every later Quarantine is swallowed
    /// and it is never contained again. BruceHost calls this so a later signal can re-escalate.
    /// </summary>
    public bool MarkContainmentFailed(int pid)
    {
        if (!_profiles.TryGetValue(pid, out var p)) return false;
        if (!p.Contained) return false;
        p.Contained = false;
        // Re-arm the reporting gate too, otherwise the retry is suppressed as a duplicate.
        p.ReportedTechniques = 0;
        return true;
    }

    /// <summary>
    /// Records that a Quarantine verdict was only reported (response.mode = monitor). Contained
    /// stays set, because it is what stops the verdict repeating on every signal, but snapshots
    /// now say containment was skipped, and <see cref="RearmSkippedContainment"/> can hand the
    /// process back to enforcement. <paramref name="wouldNotContain"/> is the monitor-mode host saying why enforce mode
    /// would not have frozen the process either ("" when it would have).
    /// </summary>
    public bool MarkContainmentSkipped(int pid, string wouldNotContain = "")
    {
        if (!_profiles.TryGetValue(pid, out var p) || !p.Contained) return false;
        p.ContainmentSkipped = true;
        p.WouldNotContain = wouldNotContain ?? "";
        return true;
    }

    /// <summary>
    /// Enforcement was switched on. Every live process whose containment monitor mode skipped
    /// is re-armed, so its next signal escalates through the playbook instead of being treated
    /// as an update to an incident that was never contained. Exited rows keep the flag so the
    /// pruner can drop them. Returns how many processes were re-armed.
    /// </summary>
    public int RearmSkippedContainment()
    {
        int rearmed = 0;
        foreach (var p in _profiles.Values)
        {
            if (!p.ContainmentSkipped || p.Exited || p.Terminated) continue;
            p.ContainmentSkipped = false;
            p.WouldNotContain = "";
            p.Contained = false;
            p.ReportedTechniques = 0;
            rearmed++;
        }
        return rearmed;
    }

    // A profile is kept past pruning while it holds real containment state. A process that
    // has exited after monitor mode merely reported it holds none, and keeping it would grow
    // the store with every short-lived process a monitor-mode workstation flags.
    private static bool HoldsContainment(ThreatProfile p)
        => (p.Contained && !p.Terminated && !(p.Exited && p.ContainmentSkipped)) || HeldByAnalyst(p);

    /// <summary>
    /// A program an analyst froze from the Dashboard (Suspend) that is still there to be released. It is held like a contained
    /// one: not pruned, not evicted at the profile cap, not decayed and not dropped from the list, whatever its score, because the
    /// row is where Release is offered and a process the agent forgot stays frozen. A process that has gone cannot be frozen, and
    /// one the analyst ended is not suspended any more, so neither is held.
    /// </summary>
    private static bool HeldByAnalyst(ThreatProfile p) => p.SuspendedByAnalyst && !p.Terminated && !p.Exited;

    public bool SetTerminated(int pid)
    {
        if (!_profiles.TryGetValue(pid, out var p)) return false;
        p.Terminated = true;
        p.SuspendedByAnalyst = false;
        return true;
    }

    /// <summary>
    /// Every tracked pid mapped to its current score, including processes below the warn
    /// threshold. Used by the replay harness, which must assert on scores that never
    /// produced a verdict (the false-positive scenarios depend on exactly that).
    /// </summary>
    public IReadOnlyDictionary<int, int> AllScores()
    {
        var d = new Dictionary<int, int>(_profiles.Count);
        foreach (var kv in _profiles) d[kv.Key] = kv.Value.Score;
        return d;
    }

    /// <summary>
    /// Every tracked pid mapped to how many reasons it has been scored for so far. A replay that shows each reason as it
    /// is added compares this before and after a signal and snapshots only the processes that changed, instead of every
    /// process on every signal, which a recording with thousands of events and hundreds of processes cannot afford.
    /// </summary>
    public IReadOnlyDictionary<int, int> ReasonCounts()
    {
        var d = new Dictionary<int, int>(_profiles.Count);
        foreach (var kv in _profiles) d[kv.Key] = kv.Value.ReasonLog.Count;
        return d;
    }

    /// <summary>Distinct ATT&amp;CK technique ids seen across every tracked process.</summary>
    public IReadOnlyDictionary<string, int> ObservedTechniques()
    {
        var d = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in _profiles.Values)
            foreach (var t in p.Techniques)
                d[t] = d.TryGetValue(t, out var n) ? n + 1 : 1;
        return d;
    }

    // ------------------------------------------------------- builtin rules (v1)

    private void RuleProcessStart(ThreatProfile p, Signal s)
    {
        string name = s.ProcessName.ToLowerInvariant();
        string cmd = s.CommandLine.ToLowerInvariant();
        bool childIsLolBin = IocDatabase.LolBins.Contains(name);

        string parentName = ParentNameOf(p).ToLowerInvariant();
        if (childIsLolBin && IocDatabase.UnusualParents.Contains(parentName))
        {
            p.SuspiciousSpawnUtc = s.TimestampUtc;
            Observe(p, 45, $"Unusual parent/child: {parentName} -> {name}", "builtin-unusual-parent",
                    Tech("T1059", "T1204.002"), s.TimestampUtc);
        }

        // Windows puts a clicked link on the browser's command line, so a search for these words is not a command. Only the words: a
        // switch stands apart from the address, and only for a browser that verifiably is one, asked once a word was found.
        bool? browser = null;
        foreach (var ioc in IocDatabase.CommandLineIocs)
            if (CommandLineContains(cmd, ioc) && (ioc[0] is '-' or '/' || !(browser ??= IsBrowser(p) && !Security.ProgramHosts.StartsAnother(s.CommandLine))))
                Observe(p, 15, $"Command-line IOC '{ioc}'", "builtin-cmdline-ioc",
                        CommandLineTechniques(ioc), s.TimestampUtc);
    }

    private void RuleImageLoad(ThreatProfile p, Signal s)
    {
        string file = (s.FilePath ?? "").ToLowerInvariant();
        // Once per fragment: a program loading its own vnc*.dll five times is one remote-control module, not five. And once per
        // file, for the first name that fits, families first: "tightvnc" and "hvnc" both contain "vnc".
        foreach (var frag in IocDatabase.MalwareModuleFragments.Concat(IocDatabase.RemoteControlProductFragments))
        {
            if (!file.Contains(frag)) continue;
            // A VNC server or viewer IT installed loads modules named after itself. A product name does not score in a
            // signed program installed where only administrators write; a malware family's name always does.
            if (Array.IndexOf(IocDatabase.RemoteControlProductFragments, frag) >= 0 && InstalledProgram(p)) continue;
            if (Repeats(p, "builtin-rat-module", frag))
                Observe(p, 50, $"Loaded remote-control/injection module '{frag}'", "builtin-rat-module",
                        Tech("T1219", "T1055"), s.TimestampUtc);
            break;
        }
    }

    private void RuleFileCreate(ThreatProfile p, Signal s)
    {
        if (s.Detail == Monitoring.ShortNames.FloodDetail)
        {
            // Below the warn score on its own: an old tool can do this too. Beside anything else it did, it counts.
            if (p.FiredOnce.Add("builtin-short-name-flood"))
                Observe(p, 20, "Opened so many made-up or short (8.3) file names that some could not be looked up",
                        "builtin-short-name-flood", Tech("T1036"), s.TimestampUtc);
            return;
        }
        string file = (s.FilePath ?? "").ToLowerInvariant();
        if (file.Length == 0) return;

        // Match the SPECIFIC secret artifact, never the whole profile directory, skip the
        // application that owns the store, and score each distinct artifact at most once per
        // process. Without all three of these, a browser starting up on a clean machine
        // scored 35 per file under its own User Data folder and crossed the quarantine
        // threshold in milliseconds -- suspending and firewall-blocking the user's browser.
        string? artifact = CredentialArtifactIn(file);
        _touchedStore = artifact is not null && !OwnsStore(p, s.FilePath);
        if (_touchedStore && WaitsForItsSignature(p, s))
        {
            _touchedStore = false;
            _keptBack = true;
            return;
        }
        if (_touchedStore && StoreExceptionFor(p, s.FilePath) is { } allowedHere)
        {
            _touchedStore = false;
            NoteExcepted(p, allowedHere, s.TimestampUtc);
        }
        if (_touchedStore && p.FiredOnce.Add("credstore:" + artifact))
        {
            if (!(p.CredentialAccessUtc > s.TimestampUtc)) p.CredentialAccessUtc = s.TimestampUtc;   // one that was kept back comes late
            Observe(p, 35, $"Touched sensitive credential/secret store ({artifact})",
                    "builtin-credential-store", Tech("T1555.003", "T1539"), s.TimestampUtc);
        }

        // Gate the whole block on the de-dup insert so a repeated notification of the
        // SAME archive (e.g. two overlapping FileSystemWatchers, or ETW + watcher) can't
        // score the process twice. Read-only opens (ETW Detail == "open") of an existing
        // archive in Temp are not archive creation/staging. Every staged archive is recorded,
        // so containment can still vault them all, but only the first scores: an installer
        // unpacking six cabinets is staging once, not six times. A signed program that is not a
        // shell, script engine or proxy program scores half: installers and updaters unpack
        // into Temp and ProgramData all day.
        if (StagesArchive(s, file) && p.StagedArchives.Add(file))
        {
            p.ArchiveStagedUtc = s.TimestampUtc;
            if (p.FiredOnce.Add("builtin-archive-staged"))
            {
                if (SignedProgram(p))
                    Observe(p, 15, "A signed program created an archive in a staging directory (counted once per process)",
                            "builtin-archive-staged", Tech("T1560", "T1074.001"), s.TimestampUtc);
                else
                    Observe(p, 30, "Created archive in a staging directory", "builtin-archive-staged",
                            Tech("T1560", "T1074.001"), s.TimestampUtc);
            }

            if (p.CredentialAccessUtc is { } c && s.TimestampUtc - c <= _window
                && Repeats(p, "builtin-collect-then-stage", file))
                Score(p, 25, "Archive staged shortly after reading secrets", "builtin-collect-then-stage",
                      Tech("T1005", "T1074.001"), s.TimestampUtc);
        }

        if (BurstsApply(p))
            ScoreBurst(p, _bursts.OnCreate(p.Pid, BurstKey(p), s.FilePath,
                                           string.Equals(s.Detail, "create", StringComparison.Ordinal), s.TimestampUtc), s.TimestampUtc);
    }

    /// <summary>True when the signal is an archive being made in a staging folder; <paramref name="file"/> is its path in lower case.</summary>
    private static bool StagesArchive(Signal s, string file)
        => s.Kind == SignalKind.FileCreate && !string.Equals(s.Detail, "open", StringComparison.Ordinal) &&
           IocDatabase.ArchiveExtensions.Contains(Path.GetExtension(file)) && IocDatabase.StagingDirFragments.Any(file.Contains);

    // ------------------------------------------------------- ransomware: mass rename and recovery switched off

    /// <summary>Points for a burst of the user's documents renamed to a new extension, or with a note in many folders. A warning alone.</summary>
    private const int MassRenamePoints = 50;
    /// <summary>
    /// Added when the same program, or one it started, also switched off Windows recovery: with the burst it reaches the
    /// contain score under both profiles (80), as switching off recovery alone (50) and the burst alone (50) do not.
    /// </summary>
    private const int RansomwareChainPoints = 30;
    private const string MassRenameRuleId = "builtin-mass-rename";
    private const string RansomwareChainRuleId = "builtin-ransomware-chain";
    private const string InhibitRecovery = "T1490";

    /// <summary>
    /// The mass-rename check reads only a process that holds its pid now (its state is kept by pid) and never the System
    /// process, which renames on behalf of remote clients and whose file events are not scored.
    /// </summary>
    private bool BurstsApply(ThreatProfile p) => p.Pid != SystemPid && OwnsPid(p);

    /// <summary>
    /// Which process the mass-rename state belongs to: its start time when that was seen, so a profile the store pruned
    /// while the program sat quiet (an encryptor reading the disk for minutes scores nothing) and made again from the
    /// process tree keeps what was counted; otherwise the profile itself. A new process on the pid starts a new count.
    /// </summary>
    private static long BurstKey(ThreatProfile p) => p.StartSeen ? p.StartedUtc.Ticks : -p.Generation;

    private void RuleFileRename(ThreatProfile p, Signal s)
    {
        if (BurstsApply(p))
            ScoreBurst(p, _bursts.OnRename(p.Pid, BurstKey(p), s.FilePath, s.Detail, s.TimestampUtc), s.TimestampUtc);
    }

    private void RuleFileDelete(ThreatProfile p, Signal s)
    {
        if (BurstsApply(p))
            ScoreBurst(p, _bursts.OnDelete(p.Pid, BurstKey(p), s.FilePath, s.TimestampUtc), s.TimestampUtc);
    }

    /// <summary>
    /// A burst of the user's documents renamed or replaced crossed the line (<see cref="FileBurstAnalyzer"/>). Scored once
    /// per process; if this program, or one it started, switched off Windows recovery, the two are joined.
    /// </summary>
    private void ScoreBurst(ThreatProfile p, FileBurstFinding? f, DateTime at)
    {
        if (f is null || !p.FiredOnce.Add(MassRenameRuleId)) return;
        string seconds = Math.Max(1, (int)Math.Ceiling(f.Span.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
        string how = f.Extension.Length > 0
            ? $", {f.NewExtensionCount} of them to the new extension {f.Extension} ({Trim(f.Example, 80)})"
            : "";
        if (f.NoteName.Length > 0) how += $", and left the same note {Trim(f.NoteName, 60)} in {f.NoteFolders} folders";
        Score(p, MassRenamePoints, $"Renamed or replaced {f.Documents} of the user's documents in {seconds} s{how}",
              MassRenameRuleId, Tech("T1486"), at);
        ScoreChain(p, at);
    }

    /// <summary>
    /// The second half of the ransomware pattern: a process whose documents burst has been scored, and that (or a program
    /// it started) switched off Windows recovery within <see cref="EngineOptions.RecoveryInhibitedWindow"/>, in either
    /// order. Scored once. A verdict it raises on a process other than the one whose signal is being read is handed out
    /// with that signal's results.
    /// </summary>
    private void ScoreChain(ThreatProfile p, DateTime at)
    {
        if (p.FiredOnce.Contains(RansomwareChainRuleId) || !_bursts.Fired(p.Pid, BurstKey(p))) return;
        if (!_bursts.RecoveryInhibited(p.Pid, BurstKey(p), at, out string by, out var apart)) return;
        p.FiredOnce.Add(RansomwareChainRuleId);
        string gap = apart.TotalSeconds < 120
            ? ((int)apart.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture) + " s"
            : ((int)apart.TotalMinutes).ToString(System.Globalization.CultureInfo.InvariantCulture) + " min";
        Score(p, RansomwareChainPoints,
              $"Renamed the user's documents within {gap} of {by} switching off Windows recovery (shadow copies, backups or boot repair)",
              RansomwareChainRuleId, Tech("T1486", InhibitRecovery), at);
        if (_current is not null && !ReferenceEquals(_current, p))
        {
            var r = Decide(p, "RansomwareChain", at);
            if (r is not null) _sideResults.Add(r);
        }
    }

    /// <summary>
    /// The process whose signal Ingest is reading now, which Ingest decides itself; null outside Ingest, where a verdict
    /// on another process would reach nobody (it is then raised by that process's next signal).
    /// </summary>
    private ThreatProfile? _current;

    /// <summary>
    /// A reason citing Inhibit System Recovery (T1490) was counted for <paramref name="p"/>: a shipped rule matched vssadmin,
    /// wmic, wbadmin, bcdedit or PowerShell removing shadow copies, backups or boot repair, or a rule of the operator's
    /// with that technique. The process and the two above it (the program that ran <c>cmd /c vssadmin ...</c>) are marked,
    /// and any of them whose documents burst was already scored is joined now.
    /// </summary>
    private void RecoveryInhibited(ThreatProfile p, DateTime at)
    {
        if (!OwnsPid(p)) return;   // a tombstone: its pid, and the state kept by pid, belong to another process now
        string by = $"{(p.ProcessName.Length > 0 ? p.ProcessName : "a program")} (pid {p.Pid})";
        _bursts.MarkRecoveryInhibited(p.Pid, BurstKey(p), at, by);
        ScoreChain(p, at);
        if (_deps.Tree is not { } tree || tree.Get(p.Pid) is null) return;
        foreach (var node in tree.Ancestors(p.Pid, maxDepth: 2))
        {
            if (!_profiles.TryGetValue(node.Pid, out var up) || up.Exited || up.Pid == SystemPid) continue;
            // The profile holding that pid must be the process the tree names, not a later one that got the pid.
            if (up.StartSeen && (up.StartedUtc - node.StartUtc).Duration() > CreationSlack) continue;
            _bursts.MarkRecoveryInhibited(up.Pid, BurstKey(up), at, by);
            ScoreChain(up, at);
        }
    }

    /// <summary>
    /// The kernel judged this process by its image path and refused it a guarded store, so there
    /// is no owner-by-name exemption here: a copy of chrome.exe in a user folder is refused and
    /// scored. Once per process and store, so a sweep that is refused a thousand times scores as
    /// one refusal. Nothing was read, hence a little less than a file access the rule packs score
    /// at 45. A refusal for a name the driver could not resolve names no store: it scores low and
    /// does not start the collect-then-stage window.
    /// </summary>
    private void RuleKernelRefusal(ThreatProfile p, Signal s)
    {
        var (operation, store) = KernelRefusalDetail.Parse(s.Detail);
        store = Trim(store.Trim(), 40);
        string what = operation switch
        {
            "rename" => "rename",
            "link" => "hard link",
            "reopen" => "open by id",
            _ => "open"
        };
        if (store.Length == 0)
        {
            if (p.FiredOnce.Add("kernel-refusal:unresolved"))
                Score(p, 10, $"Kernel refused {what} of a name it could not resolve",
                      "builtin-kernel-refusal", Tech("T1555"), s.TimestampUtc);
            return;
        }
        if (!p.FiredOnce.Add("kernel-refusal:" + store)) return;

        p.CredentialAccessUtc = s.TimestampUtc;
        string[] techniques = store.ToLowerInvariant() switch
        {
            "chrome" or "edge" or "firefox" => Tech("T1555.003", "T1539"),
            "electrum" or "exodus" => Tech("T1555", "T1005"),
            "discord" or "discordptb" or "discordcanary" => Tech("T1539", "T1552.001"),
            _ => Tech("T1555")
        };
        Score(p, 40, $"Kernel refused {what} of the {store} credential store",
              "builtin-kernel-refusal", techniques, s.TimestampUtc);
    }

    private void RuleNetwork(ThreatProfile p, Signal s)
    {
        if (!NetworkUtil.IsRoutableRemote(s.RemoteAddress)) return;

        string endpoint = $"{s.RemoteAddress}:{s.RemotePort}";
        if (p.RemoteEndpoints.Count < ThreatProfile.MaxKeptDestinations) p.RemoteEndpoints.Add(endpoint);
        else if (!p.RemoteEndpoints.Contains(endpoint)) p.RemoteEndpointsNotKept++;

        if (p.ArchiveStagedUtc is { } t && s.TimestampUtc - t <= _window)
        {
            // Collect, stage, send: only a process that collected something first. Every installer, package manager and
            // curl -o writes an archive into Temp and then connects, and each of them scored 45 for it.
            // Once per address and for a few addresses: every connection in the window used to add 45.
            if (Collected(p) && Repeats(p, "builtin-exfil-chain", s.RemoteAddress ?? ""))
                Score(p, 45, $"Outbound to {endpoint} shortly after staging an archive of what it collected (collect, stage, send)",
                      "builtin-exfil-chain", Tech("T1041", "T1567"), s.TimestampUtc);
        }
        // Once per address and for a few addresses only. Scored per connection, a browser that one false
        // positive had flagged climbed 15 points with every page it loaded, into the thousands. It adds
        // context to an incident, it does not make one: at 15 an address, any program that had reached warn
        // on one event crossed contain on its next three connections, which every networked program makes
        // (Discord and VS Code on the first-install VM). 5 an address, 15 at most.
        else if (p.Score >= _warn && p.FlaggedEgressScored < MaxFlaggedEgress &&
                 p.FiredOnce.Add("flagged-egress:" + s.RemoteAddress))
        {
            p.FlaggedEgressScored++;
            Score(p, FlaggedEgressPoints, $"Outbound to {endpoint} from a flagged process",
                  "builtin-flagged-egress", Tech("T1071.001"), s.TimestampUtc);
        }

        AnalyzeBeacon(p, endpoint, s.TimestampUtc);
    }

    /// <summary>
    /// The process collected something before it staged an archive and connected: it read a credential or secret store, or
    /// a reason that counted for it names a collection technique (data from the local system, automated collection,
    /// archiving with a utility, credentials from stores, files or memory, web session cookies).
    /// </summary>
    private static bool Collected(ThreatProfile p)
    {
        if (p.CredentialAccessUtc is not null) return true;
        foreach (var r in p.ReasonLog)
            if (r.Points > 0 && r.Techniques.Any(IsCollectionTechnique)) return true;
        return false;
    }

    private static bool IsCollectionTechnique(string t)
        => t.Equals("T1005", StringComparison.OrdinalIgnoreCase) || t.Equals("T1119", StringComparison.OrdinalIgnoreCase) ||
           t.Equals("T1560.001", StringComparison.OrdinalIgnoreCase) || t.Equals("T1539", StringComparison.OrdinalIgnoreCase) ||
           InFamily(t, "T1555") || InFamily(t, "T1552") || InFamily(t, "T1003");

    /// <summary>Credentials from password stores, web session cookies, unsecured credentials in files and the registry.</summary>
    private static bool IsCredentialStoreTechnique(string t) => DetectionExceptionList.IsStoreTechnique(t);

    private const string CredentialStoresCountedKey = "credential-stores-counted";

    /// <summary>The technique, or one of its sub-techniques: "T1555" and "T1555.003" are both in the T1555 family.</summary>
    private static bool InFamily(string technique, string family)
        => technique.Equals(family, StringComparison.OrdinalIgnoreCase) ||
           technique.StartsWith(family + ".", StringComparison.OrdinalIgnoreCase);

    // ------------------------------------------------------- builtin rules (v2)

    /// <summary>
    /// The value that says where Windows looks for the Startup folder: whoever writes it chooses what starts at the next logon. Group
    /// Policy writes it through the services host when it redirects folders, so the verified svchost.exe is left out, as in the pack rule.
    /// </summary>
    private bool MovesStartupFolder(ThreatProfile p, string key, string? value)
    {
        const string folders = @"\explorer\user shell folders";
        string name = (value ?? "").Trim();
        bool startup = key.EndsWith(folders + @"\startup", StringComparison.Ordinal) || key.EndsWith(folders + @"\common startup", StringComparison.Ordinal) ||
                       (key.EndsWith(folders, StringComparison.Ordinal) && (name.Equals("Startup", StringComparison.OrdinalIgnoreCase) || name.Equals("Common Startup", StringComparison.OrdinalIgnoreCase)));
        return startup && PlatformOf(p) != "svchost.exe";
    }

    private void RuleRegistry(ThreatProfile p, Signal s)
    {
        string key = (s.RegistryKey ?? "").ToLowerInvariant();
        if (key.Length == 0) return;

        // ETW gives KCB-relative names that can be partial, so these are substring tests
        // rather than exact paths. See Monitoring/MonitorSupport.IsPersistenceKey. Each one scores once
        // per key and value, for a few of them: a program rewriting its own Run value at every start
        // persisted once.
        string target = key + "|" + (s.RegistryValue ?? "").ToLowerInvariant();
        if (Monitoring.MonitorSupport.IsRunKeyPath(key) || key.Contains(@"\explorer\shell folders\startup") || MovesStartupFolder(p, key, s.RegistryValue))
        {
            // Opening or deleting the key is not persistence; a value written into it is. Every per-user app that starts
            // with Windows writes its own Run value, so a signed program that is not a shell, script engine or proxy program
            // scores as the pack rule does (25); a shell or reg.exe doing it is the pack's run-key-write-from-lolbin (50).
            // Windows servicing registers the autostart entries of the components it installs: a verified instance of it is the
            // system doing that, as the pack rule says (the platform field).
            if (!Monitoring.MonitorSupport.IsKeyLevelRegistryAction(s.Detail) && !WindowsWrites(p, Security.RegistryAreas.Autostart) &&
                Repeats(p, "builtin-run-key", target))
                Observe(p, SignedProgram(p) ? 25 : 40, $"Wrote an autostart registry key: {Trim(s.RegistryKey)}",
                        "builtin-run-key", Tech("T1547.001"), s.TimestampUtc);
        }
        else if (key.Contains(@"\image file execution options\"))
        {
            // The values that make Windows start or load something else, as the pack rule names them. Exploit protection settings
            // (MitigationOptions) and the key itself are stored in the same place. A write whose value is not known is scored.
            string value = (s.RegistryValue ?? "").Trim();
            if (!Monitoring.MonitorSupport.IsKeyLevelRegistryAction(s.Detail) &&
                (value.Length == 0 || IfeoHookValues.Contains(value)) && Repeats(p, "builtin-ifeo", target))
                Observe(p, 45, $"Wrote an IFEO debugger hook: {Trim(s.RegistryKey)}",
                        "builtin-ifeo", Tech("T1546.012"), s.TimestampUtc);
        }
        else if (key.Contains(@"\services\") && key.Contains(@"\imagepath"))
        {
            // The service control manager writes the key for whoever created the service, and servicing for the services it
            // installs: verified, they are not the program that asked. Any other program that writes it is, an installer included.
            if (!WindowsWrites(p, Security.RegistryAreas.Services) && Repeats(p, "builtin-service-persistence", target))
                Observe(p, 40, $"Created or repointed a service image path: {Trim(s.RegistryKey)}",
                        "builtin-service-persistence", Tech("T1543.003"), s.TimestampUtc);
        }
        else if (key.Contains(@"\windows\currentversion\policies\system") ||
                 key.Contains(@"\windows defender\") || key.Contains(@"\policies\microsoft\windows defender"))
        {
            // Group Policy and device management apply these values, servicing sets Defender's defaults, Defender keeps its own state
            // (and updates its signatures through MpCmdRun): a verified instance of one of them is the system at work. Never for the
            // exclusions: a path added there is scored whoever writes it, because Defender writes it for whoever asked it to.
            bool exclusions = key.Contains(@"\windows defender\exclusions\");
            if ((exclusions || !WindowsWrites(p, Security.RegistryAreas.Settings)) && Repeats(p, "builtin-impair-defenses", target))
                Observe(p, 35, $"Modified a security policy key: {Trim(s.RegistryKey)}",
                        "builtin-impair-defenses", Tech("T1562.001"), s.TimestampUtc);
        }
    }

    /// <summary>
    /// A verified Windows component, writing a part of the registry as part of its ordinary work (<see cref="Security.PlatformImages.Writes"/>):
    /// the genuine file at its own place, started the way Windows starts it. Never a process name, and never a program that
    /// runs whatever it is handed (those are not in the table), so a copy of a Windows file and a shell writing the same value
    /// are scored as before.
    /// </summary>
    private bool WindowsWrites(ThreatProfile p, Security.RegistryAreas area)
        => !IsHost(p) && Security.PlatformImages.Writes(PlatformOf(p), area);

    private static readonly HashSet<string> IfeoHookValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "Debugger", "GlobalFlag", "MonitorProcess", "ReportingMode", "VerifierDlls"
    };

    private static readonly HashSet<string> BrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "firefox.exe", "chrome.exe", "msedge.exe", "brave.exe", "opera.exe",
        "vivaldi.exe", "waterfox.exe", "librewolf.exe", "arc.exe", "zen.exe",
        "iexplore.exe", "msedgewebview2.exe"
    };

    /// <summary>
    /// A web browser at work (the <c>browser</c> rule field): a known browser program that is an installed program, or
    /// whose valid signature names that browser's vendor, as a per-user Chrome's does. A program that only has the name is
    /// not one.
    /// </summary>
    /// <summary>
    /// The program's full path for a rule that judges where it runs from. A live process start names only the file
    /// ("svchost.exe"), so the path is read from the process itself the first time a rule asks (the live lookup that names the
    /// file promotes it onto the profile). A process that has exited, or whose pid passed to another, has none: "" then, and a
    /// rule must not read a bare name as a wrong folder.
    /// </summary>
    private string FullImagePathOf(ThreatProfile p)
    {
        if (Path.IsPathFullyQualified(p.ImagePath)) return p.ImagePath;
        if (p.Exited || !OwnsPid(p)) return "";
        StandingOf(p);
        return Path.IsPathFullyQualified(p.ImagePath) ? p.ImagePath : "";
    }

    /// <summary>
    /// Who signed the file at the profile's path, read now. The cached standing answers by path for ten minutes, and the
    /// folder of a per-user program is one a standard user can write: an allow entry that names a signer would match whatever
    /// file had been put there since. Read once per process. A signature that cannot be read is no signature (fail closed).
    /// </summary>
    private (bool Signed, string Publisher) FreshSignatureOf(ThreatProfile p)
    {
        if (_deps.FileSignature is { } read && Path.IsPathFullyQualified(p.ImagePath))
        {
            // Read once for this process (the file a process runs does not change while it runs), and from that file. An answer that did
            // not come in time is not kept.
            if (p.FreshSignature is { } known) return known;
            (bool, string) answer;
            try
            {
                var (signed, publisher) = FromItsFile(p, read);
                answer = (signed, publisher ?? "");
            }
            catch (TimeoutException) { _signatureLate = true; return (false, ""); }
            catch { answer = (false, ""); }
            p.FreshSignature = answer;
            return answer;
        }
        var standing = StandingOf(p);
        return (standing.Signed, standing.Publisher);
    }

    // Set when a signature an entry of the watchlist names could not be read in time, so the process is matched again.
    private bool _signatureLate;

    private bool IsBrowser(ThreatProfile p)
    {
        string name = p.ProcessName.Length > 0 ? p.ProcessName : Path.GetFileName(p.ImagePath);
        if (!BrowserProcessNames.Contains(name)) return false;
        var standing = StandingOf(p);
        return standing.Installed || (standing.Signed && OwnStores.IsBrowserVendor(name, standing.Publisher));
    }

    private void RuleDns(ThreatProfile p, Signal s)
    {
        string domain = (s.Domain ?? "").Trim().ToLowerInvariant();
        if (domain.Length == 0) return;
        // Score each distinct name once per process. Past the limit a name is looked at each time it is asked for, and each rule still
        // counts it once, for three names at most (Repeats).
        if (p.Domains.Count < ThreatProfile.MaxKeptDestinations) { if (!p.Domains.Add(domain)) return; }
        else if (p.Domains.Contains(domain)) return;
        else p.DomainsNotKept++;

        if (!_opt.EnableDomainAnalysis) return;

        // A genuine browser (installed where only administrators write, or signed by its own vendor, as a
        // per-user Chrome is) resolves whatever third-party CDNs, ad networks and developer links appear on
        // ordinary web pages. Recording p.Domains above preserves full surface inventory, timeline and IOC
        // feed matching (MatchIndicators runs separately), while avoiding heuristic DGA/tunnel convictions on
        // everyday browsing. Unsigned or otherwise-signed look-alike "firefox.exe" copies still score. The
        // rule packs' DNS branches ask the same question through the browser field.
        if (IsBrowser(p)) return;

        var verdict = DomainAnalysis.Analyze(domain);

        if (verdict.IsDynamicDns && Repeats(p, "builtin-dyndns", domain))
            Observe(p, 20, $"Resolved a dynamic-DNS host '{domain}'", "builtin-dyndns",
                    Tech("T1568"), s.TimestampUtc);

        if (verdict.LikelyDga && Repeats(p, "builtin-dga", domain))
            Observe(p, _opt.DgaScore,
                    $"Resolved a likely algorithmically generated domain '{domain}' (score {verdict.DgaScore:F2})",
                    "builtin-dga", Tech("T1568.002"), s.TimestampUtc);

        // A tunnel carries new data in every query. One fixed id in front of several names of the same service is one id.
        int dot = domain.IndexOf('.');
        string payload = dot >= 20 ? domain[..dot] : domain;
        if (verdict.LooksLikeDnsTunnel && Repeats(p, "builtin-dns-tunnel", payload))
            Observe(p, 40, $"DNS name '{Trim(domain)}' has the shape of DNS tunnelling",
                    "builtin-dns-tunnel", Tech("T1071.004", "T1572"), s.TimestampUtc);
    }

    private void RuleProcessAccess(ThreatProfile p, Signal s, string targetName)
    {
        if (s.TargetPid <= 0) return;

        // The monitor already filtered on the same predicate; using it here too means
        // MAXIMUM_ALLOWED and GENERIC_* -- the documented way to open LSASS without ever
        // putting PROCESS_VM_READ in the mask -- are scored instead of silently dropped.
        if (!Monitoring.MonitorSupport.IsSensitiveProcessAccess(s.DesiredAccess)) return;

        // Prefer the resolved target name; fall back to whatever the signal said (replay
        // traces write the name straight into Detail).
        string target = (targetName.Length > 0 ? targetName : s.Detail ?? "").ToLowerInvariant();
        bool changesTarget = Monitoring.MonitorSupport.IsInjectionCapableAccess(s.DesiredAccess);
        if (target.Contains("lsass"))
        {
            // The Windows Installer's own service instance opens every process, LSASS included, with full rights to see which files
            // are in use (#96): any mask, but only that instance and only LSASS. The msiexec a user starts, msiexec run as SYSTEM
            // by anything but the service control manager and a copy of it are scored like any other program.
            if (IsInstallerService(p)) return;
            // WMI and the Defender engine read LSASS as part of their work (0x410, GENERIC_READ), and
            // the access mask is the same one a dumper asks for. What tells them apart is whose code
            // asks: a read from the genuine component, at its own location in a folder no standard user
            // can write, is the system working. The removal tool's scan also asks for VM_OPERATION (0x418), which
            // lets it query and protect pages but neither write into LSASS nor start a thread there. Any other right
            // that changes LSASS is scored whoever asks.
            bool writesTarget = Monitoring.MonitorSupport.IsInjectionCapableAccess(s.DesiredAccess & ~ProcessVmOperation);
            if (!writesTarget && Security.PlatformImages.ReadsLsass(PlatformOf(p))) return;
            // Once for reading it and once for rights that change it, however many handles are opened.
            if (Repeats(p, "builtin-lsass-access", changesTarget ? "change" : "read"))
                Observe(p, 60, $"Opened LSASS with memory-access rights (mask 0x{s.DesiredAccess:X})",
                        "builtin-lsass-access", Tech("T1003.001"), s.TimestampUtc);
        }
        // Any other target counts only for rights that put code or data into it. Read masks scored here
        // put WMI, Defrag and VMware Tools at quarantine on a clean lab VM within minutes, and handle
        // duplication alone (how browsers and Electron apps run their helpers) did the same on a workstation.
        else if (Monitoring.MonitorSupport.CanChangeProcess(s.DesiredAccess))
        {
            // csrss opens every new process with full rights, conhost asks for MAXIMUM_ALLOWED on its
            // console clients: the system's own plumbing. Only a verified component is let off, not a
            // name; a process injected into the component is scored on the injector.
            if (PlatformOf(p).Length > 0) return;
            // A multi-process program setting up a copy of itself (chrome.exe and its renderers), or a
            // program managing a child of another file its own publisher signed (an updater, a compiler a
            // build starts, a test host). A parent writing into a child another publisher signed, or none,
            // is how hollowing starts, and still scores.
            if (IsOwnHelper(p, s.TargetPid)) return;
            // Security, monitoring and overlay software opens other processes for a living. Signed and
            // installed where only administrators write, or run protected: not scored for it. Not a shell,
            // script engine or proxy program: PowerShell and rundll32 sit in System32 too, and injecting
            // from one scored nothing.
            if (InstalledProgram(p)) return;
            // Once per target and for a few targets. Per event, an antivirus or a network monitor
            // that opens every process with full rights reached thousands of points in minutes.
            if (p.ChangedTargets.Count >= MaxChangedTargets || p.ChangedTargets.Contains(s.TargetPid)) return;
            p.ChangedTargets.Add(s.TargetPid);
            // This handle scores as injection: the target's own parent can no longer call its handles to it the
            // management of its helper. Only scored handles count, so one tool that opens everything voids the
            // excuse for its few scored targets, not for every process on the machine.
            MarkChangedBy(s.TargetPid, p);
            Score(p, 25, $"Opened pid {s.TargetPid} with injection-capable rights (mask 0x{s.DesiredAccess:X})",
                  "builtin-cross-process-access", Tech("T1055"), s.TimestampUtc);
        }
    }

    private const int MaxChangedTargets = 3;
    private const int FlaggedEgressPoints = 5;
    private const int SystemPid = 4;
    private const uint ProcessVmOperation = 0x0008;
    private const int MaxFlaggedEgress = 3;

    /// <summary>
    /// True when <paramref name="targetPid"/> is a process this one started (or one of their children)
    /// running the same image: a browser, an Electron app or any multi-process program and its helpers;
    /// or a child this one started directly whose file the same publisher signed, with a valid signature on
    /// both (an updater, the compiler a build starts, a test host). The opener must have been running when the
    /// helper started, or the pid is a later tenant's. A process another program has since opened with rights
    /// that change it (<see cref="MarkChangedBy"/>) is nobody's own helper any more.
    /// </summary>
    private bool IsOwnHelper(ThreatProfile p, int targetPid)
    {
        var tree = _deps.Tree;
        if (tree is null || targetPid == p.Pid || !OwnsPid(p)) return false;
        var target = tree.Get(targetPid);
        if (target is null) return false;
        if (ChangedByAnother(target, p.Pid)) return false;
        if (!SameImage(p, target)) return IsOwnSignedChild(p, target) || IsLaunchedProgram(p, target);
        var chain = new List<ProcessNode>(8) { target };
        chain.AddRange(tree.Ancestors(targetPid, maxDepth: 8));
        foreach (var node in chain)
        {
            if (node.ParentPid != p.Pid) continue;
            return !p.StartSeen || p.StartedUtc <= node.StartUtc;
        }
        return IsSiblingHelper(p, target);
    }

    /// <summary>
    /// A child this process started itself (the tree's parent, started after it) whose image carries a valid signature
    /// from the same publisher as its own. Not by name: an unsigned child, or one another publisher signed (cmd.exe,
    /// svchost.exe under a per-user program), is not excused.
    /// </summary>
    private bool IsOwnSignedChild(ThreatProfile p, ProcessNode child)
    {
        if (child.ParentPid != p.Pid || child.Exited) return false;
        if (p.StartSeen && p.StartedUtc > child.StartUtc) return false;
        if (NodeProfile(child) is not { } c) return false;
        var mine = StandingOf(p);
        var its = StandingOf(c);
        return mine.Signed && its.Signed && mine.Publisher.Length > 0 &&
               string.Equals(mine.Publisher, its.Publisher, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The owner's decision D1: a signed launcher (Steam, a game launcher) opening a program it started itself, for its
    /// overlay or to watch it, is its own business. The opener is a signed program that is not a shell, script engine or
    /// proxy program; the child is its own (the tree's parent, started after it, still running) and not a Windows program:
    /// not under the Windows folder, not one of the Windows apps installed under WindowsApps, not a host and not a Windows
    /// component. Writing into svchost, Notepad, RegAsm or any host it started still scores, and so does a child whose
    /// file is not known by its full path.
    /// </summary>
    private bool IsLaunchedProgram(ThreatProfile p, ProcessNode child)
    {
        if (child.ParentPid != p.Pid || child.Exited) return false;
        if (p.StartSeen && p.StartedUtc > child.StartUtc) return false;
        if (!SignedProgram(p)) return false;
        if (NodeProfile(child) is not { } c || IsHost(c)) return false;
        string image = FullImageOf(child);
        if (image.Length == 0 || IsWindowsProgramPath(image) || Security.ProgramHosts.IsHost(image)) return false;
        return PlatformOf(c).Length == 0;
    }

    /// <summary>The Windows folder, judged once: a program under it is a Windows program.</summary>
    private static readonly string WindowsFolder = WindowsFolderOf();

    private static string WindowsFolderOf()
    {
        string w = "";
        try { w = Environment.GetFolderPath(Environment.SpecialFolder.Windows); } catch { }
        if (string.IsNullOrEmpty(w)) w = Environment.GetEnvironmentVariable("SystemRoot") ?? "";
        if (string.IsNullOrEmpty(w)) w = @"C:\Windows";
        return w.TrimEnd('\\') + "\\";
    }

    /// <summary>A file under the Windows folder, or one of the Windows apps Microsoft installs under Program Files\WindowsApps.</summary>
    private static bool IsWindowsProgramPath(string fullPath)
        => fullPath.StartsWith(WindowsFolder, StringComparison.OrdinalIgnoreCase) || IsPackagedMicrosoftPath(fullPath);

    /// <summary>The live profile of the process a tree node describes, or null when the pid now holds another process.</summary>
    private ThreatProfile? NodeProfile(ProcessNode node)
    {
        if (!_profiles.TryGetValue(node.Pid, out var c) || c.Exited) return null;
        if (c.StartSeen && (c.StartedUtc - node.StartUtc).Duration() > CreationSlack) return null;
        return c;
    }

    private const string ChangedByKey = "changed-by:";

    /// <summary>
    /// <paramref name="opener"/> was just scored for opening <paramref name="targetPid"/> with rights that write into it
    /// or start a thread in it (it is not a Windows component, not installed security software, not the target's own
    /// parent managing it, and within its cap of targets). Remembered on the target, so that the target's parent cannot
    /// excuse its own handles to it as managing its helper from now on.
    /// </summary>
    private void MarkChangedBy(int targetPid, ThreatProfile opener)
    {
        if (_deps.Tree?.Get(targetPid) is not { } node || NodeProfile(node) is not { } target) return;
        target.FiredOnce.Add(ChangedByKey + opener.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>True when a program other than <paramref name="openerPid"/> has opened the node's process with rights that change it.</summary>
    private bool ChangedByAnother(ProcessNode node, int openerPid)
    {
        if (NodeProfile(node) is not { } target) return false;
        string self = ChangedByKey + openerPid.ToString(System.Globalization.CultureInfo.InvariantCulture);
        foreach (var key in target.FiredOnce)
            if (key.StartsWith(ChangedByKey, StringComparison.Ordinal) && !string.Equals(key, self, StringComparison.Ordinal))
                return true;
        return false;
    }

    /// <summary>
    /// A helper of a multi-process program opening its siblings. Chromium's and Electron's crash handler (crashpad) is
    /// started by the main process and opens every other process the main process starts, with full rights, so it can
    /// write a dump if one crashes: Discord's scored 25 three times per launch on the first-install VM. The opener, the
    /// target and their common parent must all run the very same file, by full path, the parent must have started before
    /// both (so the link is not a recycled pid), and that file must carry a valid signature: an unsigned program cannot
    /// excuse itself by starting copies of itself. The crash handler, and no other helper, also opens the parent itself, which is
    /// the process it is there to watch: allowed on the same facts when its command line says that it is one. Opening anything
    /// else is still scored.
    /// </summary>
    private bool IsSiblingHelper(ThreatProfile p, ProcessNode target)
    {
        var tree = _deps.Tree;
        var me = tree?.Get(p.Pid);
        if (me is null || me.ParentPid <= 0) return false;
        bool watchesParent = me.ParentPid == target.Pid && CommandLineContains(p.CommandLine, "--type=crashpad-handler");
        if (!watchesParent && (me.ParentPid != target.ParentPid || me.ParentPid == target.Pid)) return false;
        var parent = tree!.Get(me.ParentPid);
        if (parent is null || parent.Exited || parent.StartUtc > me.StartUtc || parent.StartUtc > target.StartUtc) return false;
        if (!Path.IsPathFullyQualified(p.ImagePath)) StandingOf(p);   // the opener's own full path, as for the others
        if (!SameFile(p.ImagePath, FullImageOf(target)) || !SameFile(p.ImagePath, FullImageOf(parent))) return false;
        return StandingOf(p).Signed;
    }

    /// <summary>
    /// The full path of the file a tree node runs. The kernel's process start names only the file ("Discord.exe"), so on a
    /// live machine the tree holds names; the full path is the one the process's own profile learned (from its main image
    /// load, or from the signature lookup). "" when it is not known: then nothing is the same file.
    /// </summary>
    private string FullImageOf(ProcessNode node)
    {
        if (Path.IsPathFullyQualified(node.ImagePath)) return node.ImagePath;
        if (NodeProfile(node) is not { } profile) return "";
        if (!Path.IsPathFullyQualified(profile.ImagePath)) StandingOf(profile);
        return Path.IsPathFullyQualified(profile.ImagePath) ? profile.ImagePath : "";
    }

    private bool SignedByTrustedPublisher(ThreatProfile p)
    {
        var standing = StandingOf(p);
        if (!standing.Signed || standing.Publisher.Length == 0 || _deps.TrustedPublisher is not { } trusted) return false;
        try { return trusted(standing.Publisher); }
        catch { return false; }
    }

    private static bool SameFile(string a, string b)
        => Path.IsPathFullyQualified(a) && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether both run the same file. The kernel's process start names only the file, so for two processes of one name the full
    /// paths are asked of their profiles: a chrome.exe in Temp that starts the real one is another program. When a path cannot be
    /// learned, the name decides.
    /// </summary>
    private bool SameImage(ThreatProfile p, ProcessNode target)
    {
        string its = target.ImagePath;
        if (!Path.IsPathFullyQualified(p.ImagePath) || !Path.IsPathFullyQualified(its))
        {
            if (p.ProcessName.Length == 0 || !string.Equals(p.ProcessName, target.Name, StringComparison.OrdinalIgnoreCase)) return false;
            if (!Path.IsPathFullyQualified(p.ImagePath)) StandingOf(p);
            its = FullImageOf(target);
            if (!Path.IsPathFullyQualified(p.ImagePath) || its.Length == 0) return true;
        }

        if (string.Equals(p.ImagePath, its, StringComparison.OrdinalIgnoreCase))
            return true;

        // Windows 11 inbox MSIX apps (Notepad, Terminal, Paint, SnippingTool) launch through a stub or
        // AppExecutionAlias in System32 or %LOCALAPPDATA%\Microsoft\WindowsApps that hands off to the
        // packaged binary under C:\Program Files\WindowsApps\Microsoft.* with the same executable name.
        string leafA = Path.GetFileName(p.ImagePath);
        string leafB = Path.GetFileName(its);
        if (leafA.Length > 0 && string.Equals(leafA, leafB, StringComparison.OrdinalIgnoreCase))
        {
            return (IsInboxAliasPath(p.ImagePath) && IsPackagedMicrosoftPath(its))
                || (IsPackagedMicrosoftPath(p.ImagePath) && IsInboxAliasPath(its));
        }
        return false;
    }

    private static bool IsInboxAliasPath(string path)
        => path.Contains(@"\windows\system32\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\microsoft\windowsapps\", StringComparison.OrdinalIgnoreCase);

    private static bool IsPackagedMicrosoftPath(string path)
        => path.Contains(@"\program files\windowsapps\microsoft.", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The image's signature, location and protection, looked up once per process, the first time a rule
    /// or a verdict needs it, because it reads the file's signature and permissions. An exited process is
    /// judged by the path its own events gave, never by its pid, which may be another program's by now.
    /// </summary>
    private Security.ImageStanding StandingOf(ThreatProfile p)
    {
        // One that is pending is asked for again after a second, not by every rule of every event the program cares to make.
        if (p.Standing is { } known && (!known.Pending || Environment.TickCount64 - p.StandingTick < 1000)) return known;
        // A running process is judged by the file the kernel says it runs, not by whatever lies at the path its events named.
        string named = _deps.RunningImage is null ? p.ImagePath : "";
        Security.ImageStanding standing;
        bool byPath = false;
        try
        {
            bool live = !p.Exited && OwnsPid(p) && LiveIsThisProcess(p.Pid, p.StartedUtc);
            byPath = !live;
            standing = _deps.Standing is null ? Security.ImageStanding.Unknown
                : _deps.Standing(live ? p.Pid : 0, live ? named : p.ImagePath);
            // Read on the handle the answer came from: a process created after this one started is another process. Without a
            // creation time and a file there was no process to ask any more: the file its own events named is what is left.
            if (live && _deps.Standing is not null &&
                (standing.ProcessCreatedUtc is { } created ? created > p.StartedUtc + CreationSlack
                                                           : named.Length == 0 && standing.ImagePath.Length == 0))
            {
                byPath = true;
                standing = _deps.Standing(0, p.ImagePath);
            }
        }
        catch { standing = Security.ImageStanding.Unknown; }
        // The process has gone, and what lies at its path now need not be what ran: a stealer called chrome.exe left the genuine file
        // behind, and its alert with it. Only where nobody but an administrator can put a file does the signature still speak for it.
        if (byPath && standing.Signed && !standing.AdminOnly) standing = standing with { Signed = false, SignatureUnverified = true };
        p.Standing = standing;
        p.StandingTick = Environment.TickCount64;
        // A process that started before the agent never sent the image load that names its file; the
        // lookup just did. Without it, a path entry in the watchlist could never match the process.
        if (standing.ImagePath.Length > 0) PromoteImagePath(p, standing.ImagePath);
        return standing;
    }

    /// <summary>
    /// The file to read when <paramref name="p"/> is judged by its contents: the one the kernel says it runs, while it runs. The path its
    /// own events gave is all there is for one that has ended. "" when it runs and Windows cannot name its file: then nothing is read.
    /// </summary>
    private string FileOf(ThreatProfile p)
    {
        if (_deps.RunningImage is not { } running || p.Exited || !OwnsPid(p)) return p.ImagePath;
        return running(p.Pid) is { } live && live.CreatedUtc <= p.StartedUtc + CreationSlack ? live.ImagePath ?? "" : p.ImagePath;
    }

    /// <summary>
    /// What <paramref name="read"/> says of the file <paramref name="p"/> runs, or the default when it has none, or when the file was
    /// renamed meanwhile and another may have been read in its place.
    /// </summary>
    private T? FromItsFile<T>(ThreatProfile p, Func<string, T?> read)
    {
        string file = FileOf(p);
        if (file.Length == 0) return default;
        var answer = Security.BoundedRead.For(p.Pid, p.StartedUtc, () => read(file));
        return string.Equals(FileOf(p), file, StringComparison.OrdinalIgnoreCase) ? answer : default;
    }

    /// <summary>
    /// A shell, script engine, interpreter or proxy program (Security/ProgramHosts), by the name it was started under or
    /// its image's file name. It runs whatever it is handed, so the relief a signed or installed program gets never
    /// covers it.
    /// </summary>
    private static bool IsHost(ThreatProfile p)
        => Security.ProgramHosts.IsHost(p.ProcessName) || Security.ProgramHosts.IsHost(p.ImagePath);

    /// <summary>A valid signature covers the image and it is not a host (the <c>signedProgram</c> rule field).</summary>
    private bool SignedProgram(ThreatProfile p) => !IsHost(p) && StandingOf(p).Signed;

    /// <summary>
    /// Signed and installed where only administrators write, or run protected, and not a host (the <c>installedProgram</c>
    /// rule field). Security, monitoring and overlay software is this; PowerShell and rundll32 are signed and sit in
    /// System32 too, but they run whatever they are given, so they are never relieved as one.
    /// </summary>
    private bool InstalledProgram(ThreatProfile p) => !IsHost(p) && StandingOf(p).Installed;

    /// <summary>
    /// The Windows component this process verifiably is, or "". Resolved once per process, the first
    /// time a rule would score it, because the check reads the image's permissions from disk. An exited
    /// process is never identified by its pid, which may belong to something else by now; one of the
    /// user's own shell programs can still be named from the path its own events gave. Starts and stops
    /// are handled ahead of other telemetry, so a console host that lived for one command was always
    /// exited by the time its events were scored, and each one was scored 25 a target.
    /// </summary>
    private string PlatformOf(ThreatProfile p)
    {
        if (!p.PlatformChecked)
        {
            p.PlatformChecked = true;
            try
            {
                p.PlatformName = !p.Exited && OwnsPid(p) && LiveIsThisProcess(p.Pid, p.StartedUtc) ? _deps.IdentifyPlatform?.Invoke(p.Pid) : null;
                if (p.PlatformName is null && Path.IsPathFullyQualified(p.ImagePath))
                    p.PlatformName = _deps.IdentifyPlatformImage?.Invoke(p.ImagePath);
            }
            catch (TimeoutException) { p.PlatformName = null; p.PlatformChecked = false; }   // its file is locked: ask again
            catch { p.PlatformName = null; }
        }
        return p.PlatformName ?? "";
    }

    /// <summary>
    /// The Windows Installer's own service instance: msiexec.exe started by the real services.exe under a service account with
    /// exactly the command line <c>msiexec.exe /V</c> (#96). Two kinds of fact: what the process was started with, which only its
    /// own start event carries (a process-access signal names neither folder nor command line), and what Windows says about the
    /// process now (the genuine file at its own place, the account, the parent), read once, while the process exists and holds
    /// its pid. Anything that cannot be read, a process that has gone and a missing lookup all say no.
    /// </summary>
    private bool IsInstallerService(ThreatProfile p)
    {
        if (!Security.PlatformImages.IsInstallerServiceCommandLine(p.CommandLine)) return false;
        if (p.InstallerService is { } known) return known;
        bool yes;
        try
        {
            yes = _deps.IdentifyInstallerService is { } lookup && !p.Exited && OwnsPid(p) &&
                  LiveIsThisProcess(p.Pid, p.StartedUtc) && lookup(p.Pid);
        }
        catch { yes = false; }
        p.InstallerService = yes;
        return yes;
    }

    /// <summary>
    /// What a rule's <c>platform</c> field reads: the Windows component the process verifiably is, or, for the Windows
    /// Installer's service instance only, the name <see cref="Security.PlatformImages.InstallerServiceName"/>. It is not
    /// <see cref="PlatformOf"/>, which the built-in checks read: a platform name there excuses a process for every kind of
    /// target, and this instance is let off for LSASS only.
    /// </summary>
    private string PlatformTokenOf(ThreatProfile p)
    {
        string platform = PlatformOf(p);
        if (platform.Length > 0) return platform;
        return IsInstallerService(p) ? Security.PlatformImages.InstallerServiceName : "";
    }

    /// <summary>
    /// The text of a file BruceEDR's own antivirus bridge was asked to scan, coming back through AMSI: <c>--scan suspicious.ps1</c>
    /// used to charge the bridge with everything in that script, up to contain. The program decides, by the file the kernel says it runs,
    /// or, for a scan that has ended, by the file its own events named when they were seen from its start. The name the scan was
    /// made under only narrows it further: script run inside that process under another AMSI name is still scored.
    /// </summary>
    private bool IsOwnScan(ThreatProfile p, Signal s)
    {
        if (_deps.IsInstalledScanner is not { } installed) return false;
        string detail = s.Detail ?? "";
        const string own = "amsi;app=BruceEDR";
        if (!detail.StartsWith(own, StringComparison.Ordinal) || (detail.Length > own.Length && detail[own.Length] != ';')) return false;
        try
        {
            string path = p.ImagePath;
            if (!p.Exited && OwnsPid(p) && _deps.RunningImage?.Invoke(p.Pid) is { } live && live.CreatedUtc <= p.StartedUtc + CreationSlack)
                path = live.ImagePath ?? "";
            else if (!p.StartSeen) return false;
            return Path.IsPathFullyQualified(path) && installed(path);
        }
        catch { return false; }
    }

    private const string ScriptDownloadRuleId = "builtin-script-download";

    /// <summary>
    /// What an administrator's or developer's own PowerShell window holds on an ordinary day: a download, an archive, the
    /// clipboard, Base64, a service or a scheduled task being set up. Attack scripts do these things too, so each is noted, but
    /// each says little and none says more because another one came before it.
    /// </summary>
    private static readonly HashSet<string> EverydayScriptRules = new(StringComparer.OrdinalIgnoreCase)
    {
        ScriptDownloadRuleId, "amsi-obfuscation-markers", "powershell-compress-collected-data", "screen-and-clipboard-capture",
        "service-create-from-command-line", "scheduled-task-create-from-lolbin",
    };

    /// <summary>
    /// A Run key written, as the pack and the built-in check say it. For a signed program that is no shell or script host they count once:
    /// OneDrive's own updater leaves two RunOnce entries that tidy up after it, and was warned about at every update. The second entry
    /// stays in the reasons. Any other program is scored for each entry, three at most.
    /// </summary>
    private static readonly HashSet<string> AutostartRules = new(StringComparer.OrdinalIgnoreCase) { "run-key-write", "builtin-run-key" };

    /// <summary>
    /// The most <see cref="EverydayScriptRules"/> add to one process when they were read in script text: about what one of them
    /// is worth. A window with a relaxed execution policy (15) in which a tool was installed with "irm ... | iex" (55, never
    /// discounted) then stays below the contain line whatever else of this kind is typed into it. Rules for explicit abuse, and
    /// everything seen outside the script text, are not on the list and add up in full.
    /// </summary>
    private const int EverydayScriptPoints = 35;

    /// <summary>
    /// The points left for one of <see cref="EverydayScriptRules"/> read in script text. What they already gave this process is
    /// read from its reasons, so points an exception took back are free again, and a rule that already counted on the command
    /// line is not counted a second time when the same line arrives as script text.
    /// </summary>
    private static int LeftForEverydayScript(ThreatProfile p, int points)
        => Math.Clamp(EverydayScriptPoints - p.ReasonLog.Where(r => EverydayScriptRules.Contains(r.RuleId)).Sum(r => r.Points), 0, points);

    private void RuleScript(ThreatProfile p, Signal s)
    {
        string script = s.ScriptText ?? "";
        if (script.Length == 0) return;

        string body = TargetOf(s);
        if (Monitoring.MonitorSupport.LooksObfuscatedOpening(script) && Repeats(p, "builtin-obfuscated-script", body))
            Observe(p, 35, "AMSI surfaced obfuscated script content", "builtin-obfuscated-script",
                    Tech("T1027.010", "T1059.001"), s.TimestampUtc);

        string lower = script.ToLowerInvariant();
        if ((lower.Contains("downloadstring") || lower.Contains("invoke-webrequest") ||
             lower.Contains("net.webclient") || lower.Contains("start-bitstransfer"))
            && p.FiredOnce.Add(ScriptDownloadRuleId))   // the second file fetched in the same window says nothing the first did not
            Observe(p, 30, "Script content downloads from the network", ScriptDownloadRuleId,
                    Tech("T1105", "T1059.001"), s.TimestampUtc);
    }

    private void RuleNamedPipe(ThreatProfile p, Signal s)
    {
        string pipe = (s.PipeName ?? "").ToLowerInvariant();
        if (pipe.Length == 0) return;

        // Pipe names used by well-known post-exploitation frameworks' default profiles.
        // Operators change these trivially, so this catches the lazy case only -- which is
        // still worth catching, but it is not a reliable detection on its own.
        string[] known = { "msagent_", "postex_", "status_", "mojo_shared", "atctl", "interprocess" };
        if (known.Any(pipe.Contains) && Repeats(p, "builtin-c2-pipe", pipe))
            Observe(p, 35, $"Created a named pipe matching a known C2 default: {Trim(pipe)}",
                    "builtin-c2-pipe", Tech("T1071", "T1021"), s.TimestampUtc);
    }

    // ------------------------------------------------------- optional analytics

    /// <summary>
    /// Scores the built-in rules' points held for this signal and the rule packs' matches, counting one observation once.
    ///
    /// A built-in heuristic and a pack rule that read the same signal and name a common ATT&amp;CK technique describe one
    /// observation (a Run value, a browser store, an archive in Temp, a PowerShell command line): 3.4.6 added both, so
    /// a Run value scored 40 + 25 and a stealer's first command line 190. Each such group now scores once, with its
    /// heaviest member, a pack rule winning a tie because its explanation quotes the evidence. If a rule in the group
    /// already counted this behaviour for this process (a once-per-process rule that fired before, or a repeating rule
    /// past its cap), the group adds nothing. Correlations across signals and built-ins no rule describes score as
    /// before, and with no rule packs loaded every built-in does.
    ///
    /// A rule that may fire more than once per process scores once per target (the file, registry value, name, address,
    /// process or script body it matched) and for a few targets, as the built-ins do.
    ///
    /// Only a built-in observation joins rules into a group. Two rules that share a technique with no built-in observation
    /// between them (a pack rule and a Sigma copy of it, say) are separate groups, and both score.
    /// </summary>
    private void EvaluateDeclarativeRules(ThreatProfile p, Signal s)
    {
        var matches = MatchRules(p, s);
        string? file = s.Kind == SignalKind.FileCreate ? s.FilePath : null, ownProfile = null;
        bool readsStore = file is not null && matches.Any(m => m.Rule.Score > 0 && m.Rule.Techniques.Any(IsCredentialStoreTechnique));
        // Nothing of this signal is used up yet: it comes back whole, when the signature is known.
        if (_keptBack || (readsStore && _held.Count == 0 && WaitsForItsSignature(p, s))) return;
        if (readsStore && StoreExceptionFor(p, file) is { } allowedHere)
        {
            // Left out before a rule counts as spent: the same rule still counts for a store in any other folder.
            matches = matches.Where(m => m.Rule.Score <= 0 || !m.Rule.Techniques.Any(IsCredentialStoreTechnique)).ToList();
            NoteExcepted(p, allowedHere, s.TimestampUtc);
        }
        else if (readsStore || _touchedStore) ownProfile = OwnProfileRead(p, file!, s.TimestampUtc);
        int h = _held.Count, n = h + matches.Count;

        // Whether each rule may score for this signal (once per process, or once per target and a few targets).
        var fresh = new bool[matches.Count];
        for (int j = 0; j < matches.Count; j++)
            fresh[j] = matches[j].Rule.OncePerProcess ? p.FiredOnce.Add(matches[j].Rule.Id)
                                                      : Repeats(p, matches[j].Rule.Id, TargetOf(s));
        _spentStoreRules = !readsStore ? Array.Empty<string>()
            : matches.Where((m, j) => fresh[j] && m.Rule.Techniques.Any(IsCredentialStoreTechnique)).Select(m => m.Rule.Id).ToArray();

        // Group each built-in observation with the rules that share a technique with it.
        var root = new int[n];
        for (int i = 0; i < n; i++) root[i] = i;
        int Find(int x) { while (root[x] != x) x = root[x] = root[root[x]]; return x; }
        for (int i = 0; i < h; i++)
        {
            if (!_held[i].Observation) continue;
            for (int j = 0; j < matches.Count; j++)
                // A rule that takes points away describes no observation: it stands alone, or it would lose to every rule that adds.
                if (matches[j].Rule.Score > 0 && SharesTechnique(matches[j].Rule.Techniques, _held[i].Techniques)) root[Find(i)] = Find(h + j);
        }

        // Per group: nothing if a rule in it already counted the behaviour, else its heaviest member.
        var keep = new bool[n];
        var best = new Dictionary<int, int>();
        var spent = new HashSet<int>();
        for (int k = 0; k < n; k++)
        {
            int g = Find(k);
            if (k >= h && !fresh[k - h]) spent.Add(g);
            int points = k < h ? _held[k].Points : matches[k - h].Rule.Score;
            if (!best.TryGetValue(g, out int b)) { best[g] = k; continue; }
            int bp = b < h ? _held[b].Points : matches[b - h].Rule.Score;
            if (points > bp || (points == bp && k >= h && b < h)) best[g] = k;
        }
        foreach (var (g, k) in best)
        {
            if (spent.Contains(g)) continue;
            // The operator excepted the rule that would count for this observation, for this program: the observation is
            // not counted at all, rather than by the next-heaviest rule that describes it.
            string id = k < h ? _held[k].RuleId : matches[k - h].Rule.Id;
            int points = k < h ? _held[k].Points : matches[k - h].Rule.Score;
            if (points > 0 && ExceptionFor(p, id) is { } exception)
            {
                NoteExcepted(p, exception, s.TimestampUtc);
                continue;
            }
            keep[k] = true;
        }

        for (int i = 0; i < h; i++)
        {
            if (!keep[i]) continue;
            var held = _held[i];
            ScoreNow(p, held.Points, held.Reason, held.RuleId, held.Techniques, held.TimeUtc, scriptText: s.Kind == SignalKind.ScriptContent,
                     file: file, ownProfile: ownProfile);
        }
        _held.Clear();

        for (int j = 0; j < matches.Count; j++)
        {
            if (!keep[h + j]) continue;
            var m = matches[j];
            ScoreNow(p, m.Rule.Score, m.Explanation, m.Rule.Id, m.Rule.Techniques, s.TimestampUtc, m.Rule.Undiscounted,
                     scriptText: s.Kind == SignalKind.ScriptContent, file: file, ownProfile: ownProfile);
        }
    }

    // ------------------------------------------------------- a program whose signature is still being read

    /// <summary>
    /// How long the opens of a program's own stores wait for its signature. This thread waits 3 s at most for one, and Discord's program
    /// (234 MB) takes longer from a cold disk: at sign-in it was scored as a stranger in its own profile, up to the contain score. A read
    /// that takes longer than this is given up (<see cref="Security.BoundedRead"/>), so waiting on would bring nothing.
    /// </summary>
    internal static readonly TimeSpan SignatureWait = TimeSpan.FromSeconds(20);
    private readonly HashSet<ThreatProfile> _waiting = new();
    /// <summary>The signal being read was put aside.</summary>
    private bool _keptBack;

    /// <summary>
    /// True when <paramref name="s"/> was put aside: it opens a store that is this program's own if its signature is valid, and the
    /// signature is still being read. Any other store, and everything else the program does, is scored at once as before. The wait is over
    /// early when the program ends, makes an archive in a staging folder or reaches the warn score for something else; then, and when no
    /// valid signature came in time, everything it opened is scored in full.
    /// What this costs: a program made big or locked on purpose, put into the folder of the program it robs, that sends what it read
    /// without an archive and ends within the wait, is reported in full but no longer frozen before it is done.
    /// </summary>
    private bool WaitsForItsSignature(ThreatProfile p, Signal s)
    {
        if (p.WaitOver || p.Exited || p.Score >= _warn || p.ArchiveStagedUtc is not null || IsHost(p) || s.FilePath is not { Length: > 0 } file) return false;
        var standing = StandingOf(p);
        if (!standing.Pending || !OwnStores.WouldBeImageOwn(standing.ImagePath.Length > 0 ? standing.ImagePath : p.ImagePath, file)) return false;
        // No room: this one is scored now, and the others when their time comes.
        if (p.WaitingReads.Count >= ThreatProfile.MaxWaitingReads && !p.WaitingReads.ContainsKey(file)) return false;
        if (_waiting.Add(p)) p.WaitingSince = _clock.UtcNow;
        p.WaitingReads.TryAdd(file, s);
        return true;
    }

    /// <param name="next">The signal that is about to be read. An archive is judged after what went into it.</param>
    /// <param name="results">Takes the verdicts.</param>
    private void JudgeWaitingReads(Signal next, List<DetectionResult> results)
    {
        foreach (var p in _waiting.ToList())
        {
            bool packs = next.Pid == p.Pid && StagesArchive(next, (next.FilePath ?? "").ToLowerInvariant());
            if (!packs && !p.Exited && p.Score < _warn && _clock.UtcNow - p.WaitingSince < SignatureWait && StandingOf(p).Pending) continue;
            _waiting.Remove(p);
            p.WaitOver = true;
            var reads = p.WaitingReads.Values.OrderBy(r => r.TimestampUtc).ToArray();
            p.WaitingReads.Clear();
            if (p.Allowed) continue;
            foreach (var s in reads)
            {
                _held.Clear();
                _holding = _current = p;
                _signalKind = s.Kind;
                _touchedStore = _keptBack = false;
                try
                {
                    RuleFileCreate(p, s);
                    _holding = null;
                    EvaluateDeclarativeRules(p, s);
                }
                finally { _holding = null; _current = null; _signalKind = null; }
            }
            if (Decide(p, nameof(SignalKind.FileCreate), _clock.UtcNow) is { } verdict) results.Add(verdict);
        }
        if (_sideResults.Count == 0) return;
        results.AddRange(_sideResults);
        _sideResults.Clear();
    }

    // ------------------------------------------------------- a browser nobody signed, reading its own profile

    /// <summary>The kind of the signal being read, for <see cref="SaysLittleOfABrowser"/>.</summary>
    private SignalKind? _signalKind;
    /// <summary>The signal being read opened a credential store this program does not own, whether or not that scores again.</summary>
    private bool _touchedStore;
    /// <summary>The rules about credential stores that the signal being read has used up, whichever of them counted.</summary>
    private string[] _spentStoreRules = Array.Empty<string>();

    /// <summary>The most that reading its own profile adds to such a program: it warns, alone, and does not contain.</summary>
    private int OwnProfileLimit => _warn;

    private const string OwnProfileRuleId = "builtin-own-profile";

    /// <summary>
    /// The profile tree <paramref name="file"/> is in, when it looks like the program's own and is the only one it has read
    /// (<see cref="OwnStores.OwnProfileTree"/>). A store anywhere else ends that for good, although the rules for it may be spent already:
    /// what was left out of the score is added then.
    /// </summary>
    private string? OwnProfileRead(ThreatProfile p, string file, DateTime now)
    {
        if (p.OtherEvidence) return null;
        string? tree = IsHost(p) ? null : OwnStores.OwnProfileTree(FullImagePathOf(p), p.CommandLine, file);
        if (tree is not null && string.Equals(p.OwnProfile ??= tree, tree, StringComparison.Ordinal)) return tree;
        if (p.OwnProfile is not null) CountOwnProfileInFull(p, "it also read another program's store", now);
        return null;
    }

    /// <summary>
    /// What a browser does all day (names it looks up, connections, polling, a document in Temp) and what its program file looks like. These
    /// add their points, but they do not turn its own profile into evidence. Everything else does. So do, among names and connections, a
    /// match on an indicator feed, an upload after staging, Telegram's bot service and an .onion name: nobody browses to those.
    /// </summary>
    private bool SaysLittleOfABrowser(string ruleId) => ruleId switch
    {
        "builtin-exfil-chain" or "webhook-messaging-c2" or "tor-onion-resolution" => false,
        "builtin-pe-packed" or "builtin-pe-imports" or GuessedArchiveRuleId or "bulk-document-copy-to-staging" => true,
        _ => _signalKind is SignalKind.DnsQuery or SignalKind.NetworkConnect && !ruleId.StartsWith("intel-", StringComparison.OrdinalIgnoreCase)
    };

    private void CountOwnProfileInFull(ThreatProfile p, string why, DateTime now)
    {
        p.OtherEvidence = true;
        foreach (var r in p.StoreReasons)
        {
            int missing = r.OwnProfile ? r.Points - r.Counted : 0;
            r.OwnProfile = false;
            if (missing <= 0 || ExceptionFor(p, r.RuleId) is not null) continue;
            r.Counted = r.Points;
            p.Add(missing, $"Counted in full now, because {why}: {r.Reason}", r.RuleId, r.Techniques, now);
        }
    }

    /// <summary>An exception took points of the program's own profile back: what the limit had left out of the other reasons has room now.</summary>
    private void FillOwnProfile(ThreatProfile p, DateTime now)
    {
        int room = OwnProfileLimit - p.StoreReasons.Where(r => r.OwnProfile).Sum(r => r.Counted);
        foreach (var r in p.StoreReasons)
        {
            int more = r.OwnProfile ? Math.Min(room, r.Points - r.Counted) : 0;
            if (more <= 0 || ExceptionFor(p, r.RuleId) is not null) continue;
            r.Counted += more;
            room -= more;
            p.Add(more, r.Reason, r.RuleId, r.Techniques, now);
        }
    }

    /// <summary>
    /// The program's own profile never is what takes it to contain: as many of those points as that needs are taken off again, as for an
    /// archive nobody was seen making (<see cref="WithdrawGuess"/>). A browser that polls a page on a schedule stays at a warning.
    /// </summary>
    private void WithdrawOwnProfile(ThreatProfile p, DateTime now)
    {
        if (p.OtherEvidence || p.OwnProfile is null || p.Contained) return;
        for (int i = p.StoreReasons.Count - 1; i >= 0 && p.Score >= _quarantine; i--)
        {
            var r = p.StoreReasons[i];
            int back = r.OwnProfile ? Math.Min(r.Counted, p.Score - _quarantine + 1) : 0;
            if (back <= 0) continue;
            r.Counted -= back;
            p.Add(-back, "Taken back: reading its own profile does not count towards contain", r.RuleId, Array.Empty<string>(), now);
        }
    }

    private static bool SharesTechnique(IReadOnlyList<string> a, IReadOnlyList<string> b)
    {
        foreach (var x in a)
            foreach (var y in b)
                if (string.Equals(x, y, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    /// <summary>
    /// The name of the process that started <paramref name="p"/>, or "" when it cannot honestly be told. The profile now
    /// holding the parent pid can be a later process that got that pid: when the process tree knows the parent pid, its
    /// start- and exit-checked lineage decides. A parent the tree never saw start (it ran before monitoring) is taken
    /// from its profile, unless that was seen to start after the child or to exit before it.
    /// </summary>
    private string ParentNameOf(ThreatProfile p)
    {
        if (p.ParentPid <= 0) return "";
        var tree = _deps.Tree;
        if (tree is not null && tree.Get(p.ParentPid) is not null)
            return OwnsPid(p) && tree.Get(p.Pid) is not null ? tree.Ancestors(p.Pid, 1).FirstOrDefault()?.Name ?? "" : "";
        if (!_profiles.TryGetValue(p.ParentPid, out var parent)) return "";
        if (parent.StartSeen && parent.StartedUtc > p.StartedUtc) return "";
        if (parent.ExitUtc is { } exit && exit < p.StartedUtc - StartSlack) return "";
        return parent.ProcessName;
    }

    private IReadOnlyList<RuleMatch> MatchRules(ThreatProfile p, Signal s)
    {
        var engine = _deps.CurrentRules();
        if (engine is null) return Array.Empty<RuleMatch>();

        int heldPoints = 0;
        foreach (var held in _held) heldPoints += held.Points;

        var ctx = new RuleContext
        {
            // Carried from the profile because most signal kinds have no process name of
            // their own; without it every processName exclusion in a rule pack is inert.
            ProcessName = p.ProcessName,
            ImagePath = p.ImagePath,
            CommandLine = p.CommandLine,
            ParentName = ParentNameOf(p),
            Ancestry = _deps.Tree is null || !OwnsPid(p)
                ? Array.Empty<string>()
                : _deps.Tree.Ancestors(p.Pid).Select(a => a.Name).ToArray(),
            // As before the built-ins' points were held: what this signal's built-in rules give it.
            Score = p.Score + heldPoints,
            Trusted = p.Trusted,
            OwnStoreExemption = _deps.OwnStoreExemption?.Invoke() == true,
            OwnStoreLookup = path => OwnsStore(p, path),
            PlatformLookup = () => PlatformTokenOf(p),
            // A browser told to start another program with its command line is let off for the domains it visits, not for that line.
            BrowserLookup = () => IsBrowser(p) && (s.Kind == SignalKind.DnsQuery || !Security.ProgramHosts.StartsAnother(p.CommandLine)),
            ImagePathLookup = () => FullImagePathOf(p),
            SignedProgramLookup = () => SignedProgram(p),
            InstalledProgramLookup = () => InstalledProgram(p),
            ParentPathLookup = () => ParentImageOf(p),
            ParentSignedLookup = () => ParentProfileOf(p) is { } parent && SignedProgram(parent),
            ParentInstalledLookup = () => ParentProfileOf(p) is { } parent && InstalledProgram(parent)
        };

        try { return engine.Evaluate(s, ctx); }
        catch { return Array.Empty<RuleMatch>(); }   // a rule pack must never be able to stop detection
    }

    /// <summary>What a repeating rule matched on this signal, so that it scores once for it.</summary>
    internal static string TargetOf(Signal s) => s.Kind switch
    {
        SignalKind.FileCreate or SignalKind.ImageLoad => (s.FilePath ?? "").ToLowerInvariant(),
        SignalKind.RegistryWrite => ((s.RegistryKey ?? "") + "|" + (s.RegistryValue ?? "")).ToLowerInvariant(),
        SignalKind.DnsQuery => (s.Domain ?? "").Trim().ToLowerInvariant(),
        SignalKind.NetworkConnect => s.RemoteAddress ?? "",
        SignalKind.ProcessAccess => s.TargetPid.ToString(System.Globalization.CultureInfo.InvariantCulture),
        SignalKind.NamedPipe => (s.PipeName ?? "").ToLowerInvariant(),
        // A script body can be megabytes; its length and hash name it well enough within one process's life.
        SignalKind.ScriptContent => (s.ScriptText ?? "").Length + ":" + (s.ScriptText ?? "").GetHashCode(),
        _ => s.Kind + ":" + (s.Detail ?? "")
    };

    /// <summary>
    /// True when a behaviour may score again: once per target, and for at most <see cref="MaxRepeats"/> targets
    /// per process, the way opening other processes and traffic from a flagged process are capped. A program
    /// that writes ten Run values, unpacks ten cabinets or resolves a paste site every minute has done each
    /// thing once as far as the score is concerned; the reasons it gave already say what it was.
    /// </summary>
    private static bool Repeats(ThreatProfile p, string ruleId, string target)
    {
        p.RepeatCounts.TryGetValue(ruleId, out int n);
        if (n >= MaxRepeats) return false;
        if (!p.FiredOnce.Add("repeat:" + ruleId + ":" + target)) return false;
        p.RepeatCounts[ruleId] = n + 1;
        return true;
    }

    private const int MaxRepeats = 3;

    private void MatchIndicators(ThreatProfile p, Signal s)
    {
        var feed = _deps.CurrentIntel();
        if (feed is null || feed.Count == 0) return;

        if (s.Kind == SignalKind.DnsQuery && !string.IsNullOrEmpty(s.Domain))
        {
            var hit = feed.MatchDomain(s.Domain);
            if (hit is not null && p.FiredOnce.Add("intel-domain:" + hit.Indicator))
                Score(p, _opt.IntelHitScore, $"Indicator feed match on domain '{hit.Indicator}' ({hit.Label})",
                      "intel-domain", Tech("T1071"), s.TimestampUtc);
        }

        if (s.Kind == SignalKind.NetworkConnect && !string.IsNullOrEmpty(s.RemoteAddress))
        {
            var hit = feed.MatchIp(s.RemoteAddress);
            if (hit is not null && p.FiredOnce.Add("intel-ip:" + hit.Indicator))
                Score(p, _opt.IntelHitScore, $"Indicator feed match on address '{hit.Indicator}' ({hit.Label})",
                      "intel-ip", Tech("T1071"), s.TimestampUtc);
        }

        // No monitor sees a URL on the wire, so a url: line is looked for where one is written down: the command line and the script.
        string? text = s.Kind switch { SignalKind.ProcessStart => s.CommandLine, SignalKind.ScriptContent => s.ScriptText, _ => null };
        if (feed.MatchUrl(text) is { } url && p.FiredOnce.Add("intel-url:" + url.Indicator))
            Score(p, _opt.IntelHitScore, $"Indicator feed match on '{url.Indicator}' in the {(s.Kind == SignalKind.ProcessStart ? "command line" : "script")} ({url.Label})",
                  "intel-url", Tech("T1071.001"), s.TimestampUtc);

        // Once per process and feed: a hash added while the program runs is compared at its next signal of any kind. The file is
        // read only when the process starts or loads something, which is when its path becomes known.
        if (!ReferenceEquals(p.HashComparedWith, feed) &&
            (p.Sha256.Length > 0 || s.Kind is SignalKind.ProcessStart or SignalKind.ImageLoad))
            CompareHash(p, feed, s.TimestampUtc);
    }

    private void CompareHash(ThreatProfile p, IocFeed feed, DateTime nowUtc)
    {
        if (ImageSha256(p) is not { } sha) return;
        p.HashComparedWith = feed;
        if ((feed.MatchHash(sha) ?? (feed.HasMd5 ? feed.MatchHash(Md5Of(p)) : null)) is { } hit && p.FiredOnce.Add("intel-hash"))
            Score(p, _opt.IntelHitScore, $"Indicator feed match on image hash ({hit.Label})",
                  "intel-hash", Tech("T1204.002"), nowUtc);
    }

    private string? Md5Of(ThreatProfile p)
    {
        try { return _deps.ImageMd5 is { } md5 ? FromItsFile(p, md5) : null; }
        catch { return null; }
    }

    private void AnalyzeBeacon(ThreatProfile p, string endpoint, DateTime whenUtc)
    {
        var beacons = _deps.Beacons;
        if (beacons is null || !OwnsPid(p)) return;

        beacons.Observe(p.Pid, endpoint, whenUtc);
        var verdict = beacons.AnalyzeEndpoint(p.Pid, endpoint);
        if (verdict is null || !verdict.IsBeaconing) return;
        // Every address polled on a schedule is marked on the network map, once.
        if (!p.FiredOnce.Add("beacon-marked:" + endpoint)) return;
        _deps.Surface?.MarkBeaconing(p.Pid, endpoint, verdict.Confidence);

        // One process polling on a schedule is one finding, scored for the first address. Ordinary pollers talk to several
        // (a DNS-over-HTTPS primary and secondary, a CDN pool), so counting each address scored Firefox, sync clients and
        // Windows services into "would contain" while an implant calling one address stayed at 35. Who runs the poller
        // decides the points: nothing for a Windows component or a signed program installed where only administrators
        // write, 15 for a signed program in a folder users can write, the full score for anything else. A shell, script
        // engine or proxy program always gets the full score: it polls for whatever script it is running.
        if (!p.FiredOnce.Add("builtin-beacon")) return;
        if (!IsHost(p) && (PlatformOf(p).Length > 0 || StandingOf(p).Installed))
            Score(p, 0, "Not counted: a Windows component or a signed program installed where only administrators write, " +
                        "polling on a schedule: " + verdict.Explanation, "builtin-beacon", Tech(), whenUtc);
        else if (SignedProgram(p))
            Score(p, SignedBeaconScore, "A signed program polling on a schedule: " + verdict.Explanation, "builtin-beacon",
                  Tech("T1071", "T1008"), whenUtc);
        else
            Score(p, _opt.BeaconScore, verdict.Explanation, "builtin-beacon", Tech("T1071", "T1008"), whenUtc);
    }

    /// <summary>What a signed program in a folder users can write scores for polling on a schedule.</summary>
    private const int SignedBeaconScore = 15;

    private static readonly int OwnPid = Environment.ProcessId;

    private bool IsOwnFile(string? path)
    {
        if (string.IsNullOrEmpty(path) || _opt.OwnFolders.Count == 0 || Security.SafePaths.OpensAnotherFile(path)) return false;
        // "..\" segments must not walk a path into, or out of, one of the folders by its spelling. By its spelling alone: the
        // usual Path.GetFullPath reads the disk for a name with a tilde in it (SafePaths.SpelledFullPath says how).
        try { path = Security.SafePaths.SpelledFullPath(path); } catch { return false; }
        foreach (var folder in _opt.OwnFolders)
        {
            string f = folder.EndsWith('\\') ? folder : folder + "\\";
            if (path.StartsWith(f, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private const string GuessedArchiveRuleId = "builtin-archive-correlation";

    /// <summary>
    /// The points for an archive nobody was seen making may add to a warning. As soon as they would be what takes the process to contain,
    /// as many of them as that needs are taken off again: contain is reached by what the process itself was seen doing.
    /// </summary>
    private void WithdrawGuess(ThreatProfile p, DateTime now)
    {
        if (p.Score < _quarantine || !p.FiredOnce.Contains(GuessedArchiveRuleId)) return;
        int guessed = 0;
        foreach (var r in p.ReasonLog)
            if (string.Equals(r.RuleId, GuessedArchiveRuleId, StringComparison.OrdinalIgnoreCase)) guessed += r.Points;
        int back = Math.Min(guessed, p.Score - _quarantine + 1);
        if (back > 0)
            p.Add(-back, "Taken back: nobody saw which program made the archive, so it does not count towards contain", GuessedArchiveRuleId, Array.Empty<string>(), now);
    }

    private void CorrelateUnattributedArchive(Signal s, List<DetectionResult> results)
    {
        var now = s.TimestampUtc;

        // One archive has one author. Charging every in-window flagged process for it
        // turned a single zip in Temp into +25 across the board, which is how unrelated
        // processes got pushed over a threshold together. Pick the likeliest author: the
        // flagged process that was most recently active.
        ThreatProfile? best = null;
        foreach (var p in _profiles.Values)
        {
            // An exited process cannot be contained, and acting on its PID risks hitting
            // whatever process Windows has since given that number to.
            if (p.Exited || p.Terminated) continue;
            if (p.Score <= 0 || p.Contained) continue;
            if (now - p.LastUpdatedUtc > _window) continue;
            if (best is null || p.LastUpdatedUtc > best.LastUpdatedUtc) best = p;
        }
        // Who made the archive is a guess: an installer's cabinets were charged to the chat program beside it, which was frozen for them,
        // and the vault took the installer's files. So it counts once per process, never up to contain (see WithdrawGuess), and the
        // archive is not recorded as this process's: it is not moved to the vault and is no step of a collect, stage and send chain.
        if (best is null || best.Score >= _quarantine || !best.FiredOnce.Add(GuessedArchiveRuleId)) return;
        Score(best, Math.Min(25, _quarantine - 1 - best.Score), $"Archive '{Path.GetFileName(s.FilePath)}' staged near flagged activity",
              GuessedArchiveRuleId, Tech("T1074.001"), now);

        var r = Decide(best, "ArchiveCorrelation", now);
        if (r is not null) results.Add(r);
    }

    /// <summary>
    /// Owner-thread only. Another security product reported a detection (<see cref="ExternalDetection"/>). Points go to
    /// the processes it is about, once per detection and process:
    /// a process it names by pid, when that pid still belongs to the process that had it then;
    /// every running process whose program is a file it detected;
    /// and the program it says was handling the file, but only when exactly one running process runs that program.
    /// Twenty browser processes share one program, and the report does not say which of them it was, so none is charged.
    /// A program that only opened or fetched detected files is charged once, however many detections there are: a file server or an
    /// archive program would otherwise reach contain for the files it was handed.
    /// A detection that matches no process scores nothing here; the host has already sent it to every sink.
    /// </summary>
    public IReadOnlyList<DetectionResult> ApplyExternalDetection(ExternalDetection d)
    {
        var results = new List<DetectionResult>();
        if (d.Points <= 0) return results;

        var hits = new List<(ThreatProfile Profile, string Why, bool Opened)>();
        var acting = new List<ThreatProfile>();
        bool actingKnown = IsFullPath(d.ActingImage);
        foreach (var p in _profiles.Values)
        {
            if (p.Exited || p.Terminated || p.Allowed || p.Pid == _deps.SelfPid) continue;
            bool itself = IsFullPath(p.ImagePath) && d.Files.Any(f => string.Equals(f, p.ImagePath, StringComparison.OrdinalIgnoreCase));
            if (d.Processes.Any(x => x.Pid == p.Pid && IsThatProcess(p, x.StartedUtc, d.TimeUtc)))
                hits.Add((p, "names this process", d.Openers.Contains(p.Pid) && !itself));
            else if (itself)
                hits.Add((p, "is about the program this process runs", false));
            else if (actingKnown && string.Equals(d.ActingImage, p.ImagePath, StringComparison.OrdinalIgnoreCase))
                acting.Add(p);
        }
        if (acting.Count == 1) hits.Add((acting[0], "was raised while this process handled the file", true));

        string once = "external:" + d.Source + ":" + (d.Id.Length > 0 ? d.Id : d.Threat + "|" + string.Join("|", d.Files));
        foreach (var (p, why, opened) in hits)
        {
            if (!p.FiredOnce.Add(opened ? "external:" + d.Source + ":opened" : once)) continue;
            Score(p, d.Points, $"{d.Source} detected {Trim(d.Threat.Length > 0 ? d.Threat : "a threat", 120)}: the detection {why}",
                  d.RuleId, Tech(), d.TimeUtc);
            var r = Decide(p, "SecurityProductDetection", d.TimeUtc);
            if (r is not null) results.Add(r);
        }
        return results;
    }

    private static bool IsFullPath(string? path)
        => !string.IsNullOrEmpty(path) && path.IndexOfAny(new[] { '\\', '/' }) >= 0 && Path.IsPathFullyQualified(path);

    /// <summary>
    /// True when the process a report named by pid is this profile's: it started when the report says (when it says),
    /// and in any case no later than the report itself. A pid passes to the next process soon after one exits.
    /// </summary>
    private static bool IsThatProcess(ThreatProfile p, DateTime? reportedStartUtc, DateTime reportUtc)
    {
        if (reportedStartUtc is { } started)
            return p.StartSeen ? (p.StartedUtc - started).Duration() <= CreationSlack : p.StartedUtc >= started - CreationSlack;
        return !p.StartSeen || p.StartedUtc <= reportUtc + CreationSlack;
    }

    /// <summary>
    /// Owner-thread only. Returns true at most once per process, when its score first
    /// crosses the scan threshold, and marks it claimed so the scan isn't scheduled
    /// twice. The caller (BruceHost) runs the actual scan off the detection thread.
    /// </summary>
    public bool TryClaimMemoryScan(int pid) => TryClaimMemoryScan(pid, out _);

    /// <summary>
    /// As <see cref="TryClaimMemoryScan(int)"/>, also returning the profile generation the
    /// claim was made under. Hand it back to <see cref="ApplyMemoryHits(int, IReadOnlyList{string}, long)"/>
    /// so a scan that finishes after the pid was recycled is discarded, not scored against
    /// the new occupant.
    /// </summary>
    public bool TryClaimMemoryScan(int pid, out long generation)
    {
        generation = 0;
        if (!_profiles.TryGetValue(pid, out var p)) return false;
        if (p.Exited || p.MemoryScanned || p.Score < _scanAt) return false;
        p.MemoryScanned = true;
        generation = p.Generation;
        return true;
    }

    /// <summary>Gives a claim back when the scan could not be queued: a process is scanned once, and this one was not.</summary>
    public void ReturnMemoryScan(int pid, long generation)
    {
        if (_profiles.TryGetValue(pid, out var p) && p.Generation == generation) p.MemoryScanned = false;
    }

    /// <summary>
    /// Owner-thread only. Returns true at most once per process, when its image is first
    /// known. The caller runs the (disk-bound) PE parse off the detection thread and folds
    /// the result back through <see cref="ApplyImageAnalysis"/>.
    /// </summary>
    public bool TryClaimImageAnalysis(int pid, out string imagePath) => TryClaimImageAnalysis(pid, out imagePath, out _);

    /// <summary>Generation-stamped form; see <see cref="TryClaimMemoryScan(int, out long)"/>.</summary>
    public bool TryClaimImageAnalysis(int pid, out string imagePath, out long generation)
    {
        imagePath = "";
        generation = 0;
        if (_deps.AnalyzeImage is null) return false;
        if (!_profiles.TryGetValue(pid, out var p)) return false;
        if (p.Exited || p.ImageAnalyzed || string.IsNullOrEmpty(p.ImagePath)) return false;
        // A bare basename (what the kernel ProcessStart carries) is not a path to analyse;
        // wait for the ImageLoad promotion to supply the real one.
        if (p.ImagePath.IndexOfAny(new[] { '\\', '/' }) < 0) return false;
        p.ImageAnalyzed = true;
        imagePath = FileOf(p);
        generation = p.Generation;
        return imagePath.Length > 0;
    }

    /// <summary>
    /// Owner-thread only. Scores static properties of the process image.
    ///
    /// Scored conservatively and deliberately below the quarantine threshold: packing is
    /// common in legitimate installers and protected commercial software, and an
    /// injection-capable import set describes debuggers and AV as accurately as it does
    /// malware. These are corroborating signals, not verdicts.
    /// </summary>
    public IReadOnlyList<DetectionResult> ApplyImageAnalysis(int pid, FileAnalysis analysis)
        => ApplyImageAnalysis(pid, analysis, generation: 0);

    /// <summary>
    /// Generation-checked form: a non-zero <paramref name="generation"/> that no longer
    /// matches the live profile means the pid was recycled while the analysis ran, and the
    /// result is dropped rather than scored against an unrelated process.
    /// </summary>
    public IReadOnlyList<DetectionResult> ApplyImageAnalysis(int pid, FileAnalysis analysis, long generation)
    {
        var results = new List<DetectionResult>();
        if (analysis is null || !analysis.Valid || !analysis.IsPeFile) return results;
        if (!_profiles.TryGetValue(pid, out var p)) return results;
        if (generation != 0 && p.Generation != generation) return results;
        if (p.Exited) return results;

        var now = _clock.UtcNow;

        // Commercial software is packed and protected as a matter of course, and imports the same APIs. The layout
        // of a file whose valid signature names a publisher the operator trusts is that publisher's own, wherever the
        // file was installed: Steam's web helper, in a folder Steam leaves writable to its users, scored 15 for its
        // imports. Unlike opening other processes or memory strings, this looks at nothing a DLL planted beside the
        // program could add, so a user-writable install keeps only this relief.
        bool wouldScore = analysis.PackerIndicators.Count > 0 || analysis.SuspiciousImports.Count >= 3;
        if (wouldScore && (StandingOf(p).Installed || SignedByTrustedPublisher(p))) return results;

        if (analysis.PackerIndicators.Count > 0 && p.FiredOnce.Add("pe-packed"))
            Score(p, 20, "Image looks packed or obfuscated: " +
                         string.Join(", ", analysis.PackerIndicators.Take(3)),
                  "builtin-pe-packed", Tech("T1027.002"), now);

        if (analysis.SuspiciousImports.Count >= 3 && p.FiredOnce.Add("pe-imports"))
            Score(p, 15, "Image imports an injection/credential-access API set: " +
                         string.Join(", ", analysis.SuspiciousImports.Take(4)),
                  "builtin-pe-imports", Tech("T1055"), now);

        var r = Decide(p, "ImageAnalysis", now);
        if (r is not null) results.Add(r);
        return results;
    }

    /// <summary>
    /// Owner-thread only. The installed antivirus calls the process's program file malicious (the second opinion of
    /// integrations.scan). Scored once per process, whatever the number of scanners that agree, and only against the
    /// profile the scan was asked for: a non-zero <paramref name="generation"/> that no longer matches means the pid
    /// passed to another process while the scan ran.
    /// </summary>
    public IReadOnlyList<DetectionResult> ApplyAntivirusDetection(int pid, long generation, string scanner, string threatName, int points)
    {
        var results = new List<DetectionResult>();
        if (points <= 0) return results;
        if (!_profiles.TryGetValue(pid, out var p)) return results;
        if (generation != 0 && p.Generation != generation) return results;
        if (p.Exited) return results;
        if (!p.FiredOnce.Add("av-second-opinion")) return results;

        var now = _clock.UtcNow;
        Score(p, points, $"Antivirus second opinion: {scanner} reports the program file as {threatName}",
              "builtin-av-second-opinion", Tech(), now);
        var r = Decide(p, "AntivirusScan", now);
        if (r is not null) results.Add(r);
        return results;
    }

    /// <summary>
    /// A scanned-for string written the way analysts defang an indicator, with one character in
    /// brackets ("s[t]ealer"). The reason line goes to the incident log, and the log is read: a
    /// log shipper, the GUI, an analyst's editor and VMware Tools copying it out of a guest all
    /// hold its text in memory, and the scanner flagged each of them for the very strings it had
    /// written there. A defanged string does not match itself, ASCII or UTF-16, so reading the log
    /// no longer scores the reader. Names that are not one of the builtin strings (YARA rule ids) are left alone.
    /// </summary>
    internal static string DefangMemoryHit(string hit)
    {
        if (hit.Length < 2 || !IocDatabase.MemoryStringIocs.Contains(hit, StringComparer.OrdinalIgnoreCase)) return hit;
        return hit[0] + "[" + hit[1] + "]" + hit[2..];
    }

    /// <summary>
    /// Owner-thread only. Folds memory-scan hits into the profile and re-decides, so a
    /// process that only crosses a threshold because of an in-memory IOC is still caught
    /// (a moment later than an inline scan would, which is the accepted trade-off).
    /// </summary>
    public IReadOnlyList<DetectionResult> ApplyMemoryHits(int pid, IReadOnlyList<string> hits)
        => ApplyMemoryHits(pid, hits, generation: 0);

    /// <summary>Generation-checked form; see <see cref="ApplyImageAnalysis(int, FileAnalysis, long)"/>.</summary>
    public IReadOnlyList<DetectionResult> ApplyMemoryHits(int pid, IReadOnlyList<string> hits, long generation)
    {
        var results = new List<DetectionResult>();
        if (hits.Count == 0) return results;
        if (!_profiles.TryGetValue(pid, out var p)) return results;
        if (generation != 0 && p.Generation != generation) return results;
        if (p.Exited) return results;

        var now = _clock.UtcNow;
        // The builtin scan looks for words any program that handles text can hold ("exfil", "keylog",
        // "stealer", a few API names), and found them in git, grep, a chat client and an AI coding tool
        // reading this repository. Those alone no longer score: a stealer-specific string or a YARA rule
        // has to be among the hits, or three of the common words at once.
        var distinct = hits.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var specific = distinct.Where(h => !IocDatabase.CommonMemoryStrings.Contains(h, StringComparer.OrdinalIgnoreCase)).ToList();
        // A shell, script engine or proxy program's memory holds whatever text it handled: its own command line, the script it
        // runs, a file it read (a flagged PowerShell in the lab held "exfil" and "getasynckeystate" though its scripts did not).
        // Common words never score for it, however many; it needs a stealer-specific string or a YARA rule, and only those
        // add to the points (#130). Another program is read as before.
        bool host = IsHost(p);
        // A browser nobody signed that has read its own profile and nothing else holds the name of its key and the names of the keyboard
        // functions because it is a browser. The words of a stealer (another browser's folder, its query) and YARA rules still count.
        if (!host && p.OwnProfile is not null && !p.OtherEvidence)
        {
            host = true;
            specific.RemoveAll(h => h.Equals("encrypted_key", StringComparison.OrdinalIgnoreCase));
        }
        if (specific.Count == 0 && (host || distinct.Count < 3)) return results;
        // A signed program installed where only administrators write is not scored for what its memory holds; a shell,
        // script engine or proxy program is: its memory holds whatever script it is running.
        if (InstalledProgram(p)) return results;
        int counted = host ? specific.Count : hits.Count;
        string line = host
            ? "Memory IOC(s): " + string.Join(", ", specific.Select(DefangMemoryHit)) +
              (distinct.Count > specific.Count
                  ? (IsHost(p) ? " (not counted in a script host's memory: " : " (not counted in a browser's memory: ") +
                    string.Join(", ", distinct.Except(specific, StringComparer.OrdinalIgnoreCase).Select(DefangMemoryHit)) + ")"
                  : "")
            : "Memory IOC(s): " + string.Join(", ", hits.Select(DefangMemoryHit));
        Score(p, 20 + 5 * Math.Min(counted, 6), line, "builtin-memory-ioc", Tech("T1055", "T1005"), now);
        var r = Decide(p, "MemoryScan", now);
        if (r is not null) results.Add(r);
        return results;
    }

    /// <summary>The process whose signal the built-in rules are reading now; their points are held for it until the packs have looked.</summary>
    private ThreatProfile? _holding;
    private readonly List<Held> _held = new();

    private readonly record struct Held(int Points, string Reason, string RuleId, IReadOnlyList<string> Techniques,
                                        DateTime TimeUtc, bool Observation);

    /// <summary>
    /// A built-in heuristic's reading of the signal itself (this file is a browser store, this value is a Run value). If a
    /// rule pack describes the same signal with the same technique, only the rule is counted. Correlations across signals
    /// (archive soon after a credential read, traffic soon after staging, a beacon) go through <see cref="Score"/>.
    /// </summary>
    private void Observe(ThreatProfile p, int points, string reason, string ruleId,
                         IReadOnlyList<string> techniques, DateTime nowUtc)
    {
        if (ReferenceEquals(_holding, p)) _held.Add(new Held(points, reason, ruleId, techniques, nowUtc, Observation: true));
        else ScoreNow(p, points, reason, ruleId, techniques, nowUtc);
    }

    private void Score(ThreatProfile p, int points, string reason, string ruleId,
                       IReadOnlyList<string> techniques, DateTime nowUtc)
    {
        // Held in order with the observations, so the reasons read in the order the rules ran.
        if (ReferenceEquals(_holding, p)) _held.Add(new Held(points, reason, ruleId, techniques, nowUtc, Observation: false));
        else ScoreNow(p, points, reason, ruleId, techniques, nowUtc);
    }

    private void ScoreNow(ThreatProfile p, int points, string reason, string ruleId,
                          IReadOnlyList<string> techniques, DateTime nowUtc, bool undiscounted = false, bool scriptText = false,
                          string? file = null, string? ownProfile = null)
    {
        // Nothing adds up for a program the operator allowed, or for a process Windows runs protected:
        // only Windows and signed security software can be one, and an antivirus writing into other
        // processes and its own scheduled tasks is its job. Containment refused them already.
        if (points > 0 && (p.Allowed || StandingOf(p).Protected)) return;
        // The operator's exception for this rule and this program: not counted, and said once.
        if (points > 0 && ExceptionFor(p, ruleId) is { } exception)
        {
            NoteExcepted(p, exception, nowUtc);
            return;
        }
        // The owner's decision D2: a signed program installed where only administrators write that reads credential stores
        // (a backup agent, a scanner not on the security-vendor list) is counted for it once per process, so it can warn
        // and cannot reach contain on that alone. A stealer is not installed there, and a shell or script engine never gets
        // this: they are counted in full.
        if (points > 0 && techniques.Any(IsCredentialStoreTechnique) && InstalledProgram(p) &&
            !p.FiredOnce.Add(CredentialStoresCountedKey))
        {
            // Kept with nothing counted, so an exception for the folder that did count can put this one in its place.
            if (file is not null && p.StoreReasons.Count < ThreatProfile.MaxStoreReasons)
                p.StoreReasons.Add(new StorePoints { RuleId = ruleId, Reason = reason, Techniques = techniques, Path = file, Points = points, Spent = _spentStoreRules });
            p.Add(0, "Counted once for a signed program installed where only administrators write, not again: " + reason,
                  ruleId, Array.Empty<string>(), nowUtc);
            return;
        }
        if (points > 0 && AutostartRules.Contains(ruleId) && p.ReasonLog.Any(r => r.Points > 0 && AutostartRules.Contains(r.RuleId)) && SignedProgram(p))
        {
            p.Add(0, "Noted, not added: one autostart entry of a signed program was counted already. " + reason, ruleId, Array.Empty<string>(), nowUtc);
            return;
        }
        if (points > 0 && scriptText && EverydayScriptRules.Contains(ruleId))
        {
            points = LeftForEverydayScript(p, points);
            if (points == 0)
            {
                p.Add(0, "Noted, not added: ordinary script work in one process counts about once. " + reason, ruleId, Array.Empty<string>(), nowUtc);
                return;
            }
        }
        int before = p.Score;
        bool limited = false;
        if (points > 0 && file is not null && techniques.Any(IsCredentialStoreTechnique) && p.StoreReasons.Count < ThreatProfile.MaxStoreReasons)
        {
            limited = ownProfile is not null;
            int counted = !limited ? points
                : Math.Clamp(OwnProfileLimit - p.StoreReasons.Where(r => r.OwnProfile).Sum(r => r.Counted), 0, points);
            p.StoreReasons.Add(new StorePoints
            {
                RuleId = ruleId, Reason = reason, Techniques = techniques, Path = file, Points = points, Counted = counted, OwnProfile = limited,
                Spent = _spentStoreRules
            });
            if (counted == 0) { reason = "Noted, not added: " + reason; techniques = Array.Empty<string>(); }
            points = counted;
        }
        p.Add(points, reason, ruleId, techniques, nowUtc);
        int added = Math.Max(0, p.Score - before);
        if (limited && p.FiredOnce.Add(OwnProfileRuleId))
            p.Add(0, $"This looks like the program's own profile, {file![..ownProfile!.Length].TrimEnd('\\')}. Reading only that adds at most {OwnProfileLimit} points and " +
                     "does not contain it. Ordinary browsing adds its own points and does not change that", OwnProfileRuleId, Array.Empty<string>(), nowUtc);
        else if (points > 0 && !limited && !p.OtherEvidence && !SaysLittleOfABrowser(ruleId))
            CountOwnProfileInFull(p, "it did something else that counts", nowUtc);
        // Switching off Windows recovery is remembered on the process and the two above it, for the mass-rename check. Its
        // points are not taken away again for a trusted signer: vssadmin, wbadmin and bcdedit are all signed by Microsoft.
        bool recovery = points > 0 && !string.Equals(ruleId, RansomwareChainRuleId, StringComparison.Ordinal) &&
                        techniques.Contains(InhibitRecovery, StringComparer.OrdinalIgnoreCase);
        // A rule marked undiscounted (#114, #129) is explicit abuse: a valid signature of the tool is no evidence that this use is
        // innocent, so its points are kept in the same way. Remembered by rule, so an exception that takes them back can say so.
        if (added > 0 && undiscounted) p.FiredOnce.Add(UndiscountedKey + ruleId);
        if (recovery || (added > 0 && undiscounted)) p.UndiscountedPoints += added;
        if (recovery) RecoveryInhibited(p, nowUtc);
    }

    private const string UndiscountedKey = "undiscounted:";

    /// <summary>
    /// Adopts the main image's full path from its ImageLoad when the profile only knows a
    /// basename. Only the process's OWN image qualifies (leaf name must match), so a DLL
    /// load can never rewrite the path.
    /// </summary>
    private static void PromoteImagePath(ThreatProfile p, string loadedPath)
    {
        if (p.ImagePath.Length > 0 && p.ImagePath.IndexOfAny(new[] { '\\', '/' }) >= 0) return;
        if (loadedPath.IndexOfAny(new[] { '\\', '/' }) < 0) return;

        string leaf = Path.GetFileName(loadedPath);
        string own = p.ProcessName.Length > 0 ? p.ProcessName : Path.GetFileName(p.ImagePath);
        if (own.Length == 0 || !string.Equals(leaf, own, StringComparison.OrdinalIgnoreCase)) return;

        p.ImagePath = loadedPath;
        // The PE analysis and image-hash check may have been skipped (or attempted against
        // the bare name and failed) before the real path was known; let them run once on the real path.
        p.ImageAnalyzed = false;
        p.HashComparedWith = null;
        // So may the signature and location, when they were judged with no file to read: look once more.
        if (p.Standing is { ImagePath.Length: 0 }) p.Standing = null;
        // The same for the platform check: its answer was "no" because there was no path to read. Ask again now there is one.
        if (p.PlatformChecked && p.PlatformName is null) p.PlatformChecked = false;
    }

    /// <summary>
    /// Names the target of a ProcessAccess event and writes it into <c>Detail</c> as
    /// <c>open-process:lsass.exe:PROCESS_VM_READ|...</c>, which is the shape the shipped
    /// JSON rules match on. Resolution order: the process tree (already-tracked children),
    /// then the injected resolver (live OS lookup for processes older than the agent).
    /// </summary>
    private Signal EnrichTargetName(Signal s, out string targetName)
    {
        targetName = ResolveTargetName(s.TargetPid);
        if (targetName.Length == 0) return s;

        string detail = s.Detail ?? "";
        if (detail.Contains(targetName, StringComparison.OrdinalIgnoreCase)) return s;

        int colon = detail.IndexOf(':');
        string enriched = colon > 0
            ? detail[..colon] + ":" + targetName + detail[colon..]
            : (detail.Length == 0 ? "open-process:" + targetName : detail + ":" + targetName);
        return s with { Detail = enriched };
    }

    /// <summary>The file name form of a process name: "svchost" becomes "svchost.exe". Names that carry an extension are untouched.</summary>
    internal static string NormaliseProcessName(string? name)
        => string.IsNullOrEmpty(name) || name.Contains('.') ? name ?? "" : name + ".exe";

    /// <param name="pid">The process asked about.</param>
    /// <param name="running">It is known to run, so a name the tree keeps for a process of that pid that has ended is not its.</param>
    private string ResolveTargetName(int pid, bool running = false)
    {
        var node = _deps.Tree?.Get(pid);
        bool another = running && node?.ExitUtc is not null;
        if (!another && _targetNames.TryGetValue(pid, out var cached)) return cached;

        string name = another ? "" : node?.Name ?? "";
        if (name.Length == 0)
        {
            try { name = _deps.ResolveProcessName?.Invoke(pid) ?? ""; } catch { name = ""; }
        }
        name = name.Trim().ToLowerInvariant();
        if (name.Length > 0 && !name.Contains('.')) name += ".exe";   // Process.ProcessName drops the extension

        if (_targetNames.Count >= MaxTargetNames) _targetNames.Clear();
        _targetNames[pid] = name;   // cache misses too, so an unresolvable pid is not re-queried per event
        return name;
    }

    // ------------------------------------------------------- operator watchlist

    /// <summary>
    /// Checks the process identity against the operator watchlist. Runs at most once per
    /// distinct identity: a process whose ImagePath or hash only becomes known after its
    /// ProcessStart is re-checked when that happens, but a steady-state process costs one
    /// string compare per signal, not a list scan.
    /// </summary>
    private void EvaluateWatchlist(ThreatProfile p, DateTime nowUtc)
    {
        var list = _deps.CurrentWatchlist();
        if (list is null) return;

        // A reload produces a NEW compiled list, so its version is what tells us the operator
        // changed something. Without this, the identity fingerprint below would short-circuit
        // every already-running process forever: a process that missed under the old list
        // would never be re-checked, and "add an entry for the thing I can see running" --
        // the whole point of the feature -- would silently do nothing until a restart.
        bool listChanged = p.WatchlistVersion != list.Version;
        if (listChanged)
        {
            p.WatchlistVersion = list.Version;
            p.WatchlistFingerprint = "";        // force a re-match against the new list
            p.HashAttempts = 0;                 // and a file that could not be read is worth another look
            // Disarm first. If the operator DELETED or disabled the entry that convicted this
            // process, the conviction must not survive the reload. Contained stays set (it is
            // a record of an action already taken); only the forward-looking floor is cleared.
            p.ForcedVerdict = null;
            p.WatchlistRuleId = "";
            p.Allowed = false;
        }

        if (list.Count == 0) return;

        // A live start names the file without its folder, and a program that was running before says nothing of its folder at all. An
        // entry by path would match too late, or never: a program the operator allowed was scored for its own start, and frozen.
        if (!p.WatchlistPathAsked && _deps.RunningImage is not null && p.ProcessName.Length > 0 && !Path.IsPathFullyQualified(p.ImagePath))
        {
            p.WatchlistPathAsked = true;
            PromoteImagePath(p, FileOf(p));
        }

        // Hashing touches disk, so only resolve it when an entry actually matches on hash.
        string? hash = list.NeedsHash ? ImageSha256(p) : null;

        string fingerprint = p.ProcessName + "|" + p.ImagePath + "|" + (hash ?? "") + "|" + p.CommandLine;
        if (string.Equals(fingerprint, p.WatchlistFingerprint, StringComparison.Ordinal)) return;
        p.WatchlistFingerprint = fingerprint;

        // Who signed the image is read only for an entry that names a signer (a per-user program allowed by path).
        _signatureLate = false;
        var hit = list.Match(p.ProcessName, p.ImagePath, p.CommandLine, hash, () => FreshSignatureOf(p));
        if (_signatureLate) p.WatchlistFingerprint = "";
        if (hit is { Action: WatchAction.Allow, Entry.Kind: WatchMatchKind.Hash })
        {
            // Letting a program off takes the file itself, not what the cache remembers of a file like it.
            hash = ConfirmedSha256(p);
            hit = list.Match(p.ProcessName, p.ImagePath, p.CommandLine, hash, () => FreshSignatureOf(p));
            // It could not be read now: ask again, unless another entry has already answered.
            if (hash is null && hit is null) p.WatchlistFingerprint = "";
        }
        if (hit is null) return;

        // Quarantine is terminal; nothing weaker may overwrite it.
        if (p.ForcedVerdict == Verdict.Quarantine) return;

        p.WatchlistRuleId = hit.Entry.RuleId;
        // The process is matched again whenever more is known of it (its full path, its hash, a signature that came late). The entry
        // counts, and is listed, once: a score entry used to count twice at every live start, and at every event while a file was locked.
        bool first = p.FiredOnce.Add($"watch-entry:{list.Version}:{hit.Entry.RuleId}");

        // Score means "weight of observed BEHAVIOUR". A watchlist hit is operator POLICY, so
        // only the explicit `score` action contributes points. warn/quarantine record their
        // reason at zero and let ForcedVerdict carry the outcome. Adding points here instead
        // would be invisible escalation: a `warn` entry's default 50 points could combine
        // with unrelated evidence and contain a process the operator only asked to be told about.
        switch (hit.Action)
        {
            case WatchAction.Allow:
                // Recorded at zero for the audit trail; from here on nothing is scored and no verdict is raised.
                if (first) p.Add(0, hit.Reason, hit.Entry.RuleId, Array.Empty<string>(), nowUtc);
                p.Allowed = true;
                p.ForcedVerdict = null;
                break;

            case WatchAction.Quarantine:
                if (first) Score(p, 0, hit.Reason, hit.Entry.RuleId, hit.Entry.Techniques, nowUtc);
                p.ForcedVerdict = Verdict.Quarantine;
                break;

            case WatchAction.Warn:
                if (first) Score(p, 0, hit.Reason, hit.Entry.RuleId, hit.Entry.Techniques, nowUtc);
                p.ForcedVerdict = Verdict.Warn;
                break;

            default:
                if (first) Score(p, hit.Entry.Score, hit.Reason, hit.Entry.RuleId, hit.Entry.Techniques, nowUtc);
                // A Score entry deliberately does NOT force a verdict: it feeds the normal
                // thresholds, unless the operator asked to hear about every hit. The policy is
                // read off the CURRENT list so that changing it reloads like everything else.
                if (list.AlertOnEveryHit) p.ForcedVerdict = Verdict.Warn;
                break;
        }
    }

    private DetectionResult? Decide(ThreatProfile p, string trigger, DateTime nowUtc)
    {
        // The operator allowed this program: no verdict, whatever was scored before the entry existed.
        if (p.Allowed) return null;
        WithdrawGuess(p, nowUtc);
        WithdrawOwnProfile(p, nowUtc);
        // Who signed it, for the analyst, once it is worth a look. Cached, so this costs one lookup.
        if (p.Score >= _warn) StandingOf(p);

        // Authenticode verification is deferred until the score could actually be changed
        // by it. WinVerifyTrust walks a certificate chain and touches the file, and the
        // check used to run on the FIRST signal of EVERY process -- including the vast
        // majority that never score at all -- on the single detection thread. Below the
        // warn threshold the verdict is Allow whether or not the image is trusted, so the
        // work cannot affect the outcome. Gating here keeps the result identical while
        // removing the check from the hot path for almost every process on the box.
        //
        // It stays INLINE rather than moving to the response worker on purpose: trust has
        // to be known at the moment a verdict is computed. Resolving it asynchronously
        // would let a trusted process be contained before its signature came back, which
        // trades a latency problem for a false positive.
        //
        // Never by pid for an exited process: that pid may belong to another binary by now, whose
        // signature must not discount this one. See CheckTrust.
        if (!p.SignatureChecked && p.Score >= _warn) CheckTrust(p, nowUtc);

        // The trust discount is a PERSISTENT offset applied at verdict time, not a
        // one-shot subtraction from Score. Subtracting once (at the first Decide) burned
        // the whole cushion on a process whose first signal scored 0 (the normal
        // ProcessStart-first case), leaving all later scoring undiscounted -> a trusted
        // app could be quarantined. Evaluating an effective score each time fixes that.
        int eff = VerdictScoreOf(p);

        Verdict v = eff >= _quarantine ? Verdict.Quarantine
                  : eff >= _warn ? Verdict.Warn
                  : Verdict.Allow;

        // An operator watchlist hit is a FLOOR on the verdict, applied after scoring. It has
        // to sit here rather than in the score so that a forced Quarantine survives the
        // trusted-publisher discount: when the operator has named the binary by hand, a
        // valid signature is not evidence of innocence.
        if (p.ForcedVerdict is { } forced && forced > v)
        {
            v = forced;
            trigger = "Watchlist";
        }

        if (v == Verdict.Allow) return null;

        // Warn is one-shot per escalation, like Quarantine. Previously EVERY signal from a
        // process already above the warn threshold emitted a fresh Warn, so one noisy
        // process produced thousands of duplicate alerts and drowned the event feed. A new
        // Warn is only interesting when fresh evidence (a new technique) has arrived.
        if (v == Verdict.Warn)
        {
            if (p.WarnRaised && p.Techniques.Count <= p.ReportedTechniques) return null;
            p.WarnRaised = true;
        }

        if (v == Verdict.Quarantine && p.Contained)
        {
            // Containment is a one-shot decision -- re-running suspend/firewall/quarantine
            // on every subsequent signal would be wrong and noisy. But an attack keeps
            // producing evidence after it is frozen, and v1 threw all of it away: nothing
            // observed after the first Quarantine ever reached the audit log, the SIEM or
            // the analyst. That is how an incident ends up recorded as "encoded PowerShell"
            // when it was actually credential theft followed by staging and exfil.
            //
            // So: emit an ENRICHMENT event, but only when a genuinely new ATT&CK technique
            // appears. The technique set is finite and monotonic, so this is bounded -- it
            // cannot degenerate into per-signal spam. It is raised as Warn because
            // BruceHost treats Warn as log-only, which is exactly the semantics wanted:
            // update the incident, do not contain again.
            if (p.Techniques.Count <= p.ReportedTechniques) return null;
            p.ReportedTechniques = p.Techniques.Count;
            return new DetectionResult
            {
                Verdict = Verdict.Warn,
                Trigger = trigger + " (incident update)",
                Snapshot = ToSnapshot(p)
            };
        }

        if (p.IncidentId.Length == 0) p.IncidentId = NewIncidentId(p, nowUtc);
        HashForVerdict(p);
        if (v == Verdict.Quarantine)
        {
            p.Contained = true;
            p.ReleasedByAnalyst = false;
        }
        // Nothing is left to contain: the verdict is a report, and the row stays prunable.
        if (v == Verdict.Quarantine && p.Exited) p.ContainmentSkipped = true;
        p.ReportedTechniques = p.Techniques.Count;
        return new DetectionResult { Verdict = v, Trigger = trigger, Snapshot = ToSnapshot(p) };
    }

    /// <summary>The discount line for a process judged by its file; it starts as the live one does.</summary>
    private const string TrustReasonByFile =
        "Signed by a trusted publisher (judged by its file, which only administrators can change: the process could not be read)";

    /// <summary>
    /// Whether a publisher the operator trusts signed this process's image, decided once (Decide asks when the score first
    /// reaches the warn threshold). A process that still holds its pid is asked live. One that cannot be read that way (it
    /// exited, its pid passed to a younger process, or access was denied) is judged by the file its own events named, by
    /// path, and only when that file sits where only administrators write: a short-lived schtasks or reg.exe was judged
    /// untrusted for good because it had exited before its events were scored. Never by pid for such a process.
    /// </summary>
    private void CheckTrust(ThreatProfile p, DateTime nowUtc)
    {
        bool? trusted = null;
        if (!p.Exited && LiveIsThisProcess(p.Pid, p.StartedUtc))
        {
            // An exception here (image still locked, transient access denied) used to be recorded as "checked:
            // untrusted" forever, so a signed process never got its discount. Leave it unchecked and try again on a
            // later signal, a few times.
            try { trusted = _deps.ProcessTrust is { } live ? live(p.Pid) : _isTrusted(p.Pid); }
            catch (TimeoutException) { return; }   // the file is locked or very large: not trusted for now, and asked again
            catch
            {
                if (++p.SignatureAttempts >= 3) p.SignatureChecked = true;
                return;
            }
        }
        bool byFile = trusted is null && Path.IsPathFullyQualified(p.ImagePath);
        if (byFile)
        {
            var standing = StandingOf(p);
            trusted = standing.Signed && standing.AdminOnly && SignedByTrustedPublisher(p);
        }
        if (trusted is not { } known)
        {
            // Nothing can be judged yet: the process cannot be read and only its name is known. The load of its main image
            // can still name the file, so a later signal asks again, a few times.
            if (++p.SignatureAttempts >= 3) p.SignatureChecked = true;
            return;
        }
        p.SignatureChecked = true;
        if (!known) return;
        p.Trusted = true;
        // The desktop app recognises the discount by this line's start, so the by-file wording keeps it.
        string text = byFile ? TrustReasonByFile : "Signed by a trusted publisher";
        if (byFile) p.Reasons.Add($"[-{_trustDiscount}] {TrustReasonByFile}");
        else p.Reasons.Add($"[-{_trustDiscount}] Signed by a trusted publisher");
        p.ReasonLog.Add(new ReasonEntry
        {
            Points = -_trustDiscount,
            Text = text,
            RuleId = "builtin-trust-discount",
            TimeUtc = nowUtc
        });
    }

    /// <summary>
    /// The image's SHA-256 for the alert, so a SOC can look the file up. Once per flagged process, and only for a
    /// full path: the host's hasher is cached, and reads a file over 64 MB only when an entry, exception or indicator names a hash.
    /// </summary>
    private void HashForVerdict(ThreatProfile p)
    {
        ImageSha256(p);
    }

    /// <summary>
    /// Incident ids are sortable, unique within a run, and carry the pid so an analyst can
    /// tie a SIEM row back to a process without a lookup.
    /// </summary>
    private string NewIncidentId(ThreatProfile p, DateTime nowUtc)
        => $"BR-{nowUtc:yyyyMMdd}-{++_incidentCounter:D5}-{p.Pid}";

    /// <summary>
    /// The score a verdict is decided on: a trusted signer's discount comes off, but never below what the recovery-inhibit rules
    /// gave (a valid signature is no evidence that deleting the shadow copies is innocent). A program that has set off the
    /// ransomware chain (it, or one it started, switched off recovery and it renamed the documents) gets no discount at all.
    /// </summary>
    private int VerdictScoreOf(ThreatProfile p)
        => !p.Trusted || p.FiredOnce.Contains(RansomwareChainRuleId) ? p.Score : Math.Max(Math.Max(0, p.Score - _trustDiscount), Math.Min(p.Score, p.UndiscountedPoints));

    private ProfileSnapshot ToSnapshot(ThreatProfile p) => new()
    {
        Pid = p.Pid,
        ProcessName = p.ProcessName,
        ImagePath = p.ImagePath,
        Score = p.Score,
        Trusted = p.Trusted,
        // The discount Decide takes off, so the number the verdict used travels with the snapshot (see VerdictScore).
        TrustDiscount = Math.Max(0, p.Score - VerdictScoreOf(p)),
        Contained = p.Contained && !p.ReleasedByAnalyst,
        ReleasedByAnalyst = p.ReleasedByAnalyst,
        SuspendedByAnalyst = p.SuspendedByAnalyst,
        Terminated = p.Terminated,
        Reasons = p.Reasons.ToArray(),
        StagedArchives = p.StagedArchives.ToArray(),
        FirstSeenUtc = p.FirstSeenUtc,
        LastUpdatedUtc = p.LastUpdatedUtc,
        ParentPid = p.ParentPid,
        CommandLine = p.CommandLine,
        Ancestry = _deps.Tree is null || !OwnsPid(p)
            ? Array.Empty<string>()
            : _deps.Tree.Ancestors(p.Pid).Select(a => $"{a.Name} ({a.Pid})").ToArray(),
        IncidentId = p.IncidentId,
        Techniques = p.Techniques.OrderBy(t => t, StringComparer.Ordinal).ToArray(),
        ReasonLog = p.ReasonLog.ToArray(),
        RemoteEndpoints = p.RemoteEndpoints.ToArray(),
        Domains = p.Domains.ToArray(),
        RemoteEndpointsNotKept = p.RemoteEndpointsNotKept,
        DomainsNotKept = p.DomainsNotKept,
        PeakScore = p.PeakScore,
        ContainmentRequired = p.ForcedVerdict == Verdict.Quarantine,
        ForcedBy = p.WatchlistRuleId,
        ContainmentSkipped = p.ContainmentSkipped,
        WouldNotContain = p.ContainmentSkipped ? p.WouldNotContain : "",
        Generation = p.Generation,
        StartedUtc = p.StartedUtc,
        StartSeen = p.StartSeen,
        Sha256 = p.Sha256,
        Exited = p.Exited,
        Signature = p.Standing is { } standing && !ReferenceEquals(standing, Security.ImageStanding.Unknown)
            ? standing.Describe() : ""
    };

    /// <summary>
    /// The exited process a telemetry signal belongs to, or null when it is the current
    /// tenant's. BruceHost applies lifecycle events ahead of queued telemetry, so a burst can
    /// deliver a process's last events after its stop, even after the pid's next tenant has
    /// started. Anything stamped at or before an applied stop is still the exited process's
    /// own evidence, unless the tenant holding the pid now had already started by then.
    /// <paramref name="predatesCurrent"/> is true when the signal is null's because it was stamped before the
    /// current tenant's seen start and no earlier process of the pid matches it: it belongs to nobody known.
    /// </summary>
    private ThreatProfile? ExitedOwner(Signal s, out bool predatesCurrent)
    {
        predatesCurrent = false;
        _profiles.TryGetValue(s.Pid, out var current);
        bool refusal = s.Kind == SignalKind.KernelRefusal;
        // A refusal names the image the driver refused; it can only be the process running that image.
        bool foreign = refusal && current is not null && !SameProgram(current.ProcessName, s.ProcessName);
        if (current is { Exited: true } && s.TimestampUtc <= current.ExitUtc && !foreign &&
            (!current.StartSeen || s.TimestampUtc >= current.StartedUtc - StartSlack)) return current;
        if (current is { Exited: false } && !foreign && (!current.StartSeen || s.TimestampUtc >= current.StartedUtc)) return null;

        // Stamped before the current tenant started, after an exited one stopped, or naming another image: an
        // earlier process of this pid, if one is kept. The one whose life covers the stamp, the earliest first.
        var lag = refusal ? RefusalLag : TimeSpan.Zero;
        if (_tombstones.TryGetValue(s.Pid, out var gone))
            foreach (var t in gone)
            {
                if (t.ExitUtc is not { } exit || s.TimestampUtc - lag > exit) continue;
                if (t.StartSeen && s.TimestampUtc < t.StartedUtc - StartSlack) continue;
                if (refusal && !SameProgram(t.ProcessName, s.ProcessName)) continue;
                return t;
            }

        // A receive-stamped refusal is never the current tenant's when that tenant started after it was received.
        if (current is { Exited: false } && !foreign && !refusal && s.TimestampUtc >= current.StartedUtc - StartSlack) return null;
        predatesCurrent = current is not null && (foreign || current.StartSeen && s.TimestampUtc < current.StartedUtc);
        return null;
    }

    /// <summary>
    /// False when the process running as <paramref name="pid"/> now was created after <paramref name="startedNoLaterThan"/>
    /// (the start of the process asked about, or an event it made): it got the pid after that one exited, and anything
    /// looked up by pid would describe it instead. True when nothing says otherwise.
    /// </summary>
    private bool LiveIsThisProcess(int pid, DateTime startedNoLaterThan)
    {
        if (_deps.ProcessCreated is not { } createdOf) return true;
        DateTime? created;
        try { created = createdOf(pid); } catch { created = null; }
        return created is not { } at || at <= startedNoLaterThan + CreationSlack;
    }

    /// <summary>How long after a process's first events its own start can still arrive and be taken as the same process (the process map uses the same).</summary>
    private static readonly TimeSpan LateStart = TimeSpan.FromSeconds(15);

    /// <summary>
    /// True when <paramref name="early"/> was built from this starting process's own events that arrived before its
    /// start: no start of its own, still running, every event stamped at or after this start and soon after it, and
    /// no other name. An event stamped before the start is a previous tenant's, and that profile is retired as before.
    /// </summary>
    private static bool IsOwnEarlyProfile(ThreatProfile early, Signal start)
        => !early.StartSeen && !early.Exited &&
           early.StartedUtc >= start.TimestampUtc &&
           early.StartedUtc - start.TimestampUtc <= LateStart &&
           (early.ProcessName.Length == 0 || early.NameFromLookup || SameProgram(early.ProcessName, start.ProcessName));

    /// <summary>
    /// Takes the profile off a pid that has a new tenant. An exited one becomes a tombstone,
    /// because its last telemetry can still be queued behind its stop.
    /// </summary>
    private void Retire(int pid)
    {
        if (!_profiles.Remove(pid, out var gone) || !gone.Exited) return;
        AddTombstone(gone);
    }

    private void AddTombstone(ThreatProfile gone)
    {
        int pid = gone.Pid;
        if (!_tombstones.TryGetValue(pid, out var list))
        {
            if (_tombstones.Count >= MaxTombstones)
                _tombstones.Remove(_tombstones.MinBy(kv => kv.Value[^1].ExitUtc).Key);
            _tombstones[pid] = list = new List<ThreatProfile>(1);
        }
        list.Add(gone);
        list.Sort((a, b) => Nullable.Compare(a.ExitUtc, b.ExitUtc));
        if (list.Count > MaxTombstonesPerPid) list.RemoveAt(0);
    }

    /// <summary>
    /// Records the stop of a process BruceEDR kept no profile for, so that its events still queued behind the stop
    /// land on it and not on the pid's next process. It starts after the last process known on that pid stopped.
    /// </summary>
    private void AddStopStub(Signal s)
    {
        if (_tombstones.TryGetValue(s.Pid, out var list) && list.Exists(t => t.ExitUtc == s.TimestampUtc)) return;
        var stub = new ThreatProfile(s.Pid, s.TimestampUtc) { ProcessName = s.ProcessName, ExitUtc = s.TimestampUtc };
        if (s.ProcessCreatedUtc is { } created) { stub.StartedUtc = created; stub.StartSeen = true; }
        else stub.StartedUtc = list is { Count: > 0 } && list[^1].ExitUtc is { } before && before < s.TimestampUtc ? before : DateTime.MinValue;
        AddTombstone(stub);
    }

    /// <summary>False when the signal reports a creation time that is not the start recorded for <paramref name="p"/>.</summary>
    private static bool SameCreation(ThreatProfile p, Signal s)
        => s.ProcessCreatedUtc is not { } created || !p.StartSeen || (created - p.StartedUtc).Duration() <= CreationSlack;

    /// <summary>
    /// True when two names or paths name the same program file: either is empty, the file names match, or one is the
    /// kernel's 15-character cut of the other's file name.
    /// </summary>
    internal static bool SameProgram(string? a, string? b)
    {
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return true;
        string x = Path.GetFileName(a), y = Path.GetFileName(b);
        if (string.Equals(x, y, StringComparison.OrdinalIgnoreCase)) return true;
        const int KernelNameLength = 14;
        string shorter = x.Length <= y.Length ? x : y, longer = x.Length <= y.Length ? y : x;
        return shorter.Length >= KernelNameLength && longer.StartsWith(shorter, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A path a signal carries may fill an empty one or turn the program's file name into its full path; one full path never replaces another.</summary>
    private static bool MayRefinePath(string current, string offered)
    {
        if (current.Length == 0) return true;
        if (current.IndexOfAny(new[] { '\\', '/' }) < 0) return SameProgram(current, offered);
        return string.Equals(current, offered, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Of two forms of one name or path, the one that says more: a full path over a file name, a whole name over a cut one.</summary>
    private static string Longer(string current, string offered)
    {
        if (current.Length == 0) return offered;
        bool currentHasDir = current.IndexOfAny(new[] { '\\', '/' }) >= 0;
        bool offeredHasDir = offered.IndexOfAny(new[] { '\\', '/' }) >= 0;
        if (currentHasDir != offeredHasDir) return currentHasDir ? current : offered;
        return offered.Length >= current.Length ? offered : current;
    }

    /// <summary>
    /// False for a tombstone. The beacon series, surface inventory and lineage kept under its
    /// pid belong to the next tenant now, and are neither fed nor read on its behalf.
    /// </summary>
    private bool OwnsPid(ThreatProfile p)
        => _profiles.TryGetValue(p.Pid, out var current) && ReferenceEquals(current, p);

    // A profile starts at the time of the event that made it, on the event clock: its start, stop and tombstone
    // windows are compared with other events' times, and the agent's processing clock runs behind those by
    // however long the queue is. Mixing the two made a pre-existing process's stop look older than its start.
    private ThreatProfile GetOrAdd(int pid, DateTime eventUtc)
    {
        if (!_profiles.TryGetValue(pid, out var p))
        {
            EnforceProfileCap();
            p = new ThreatProfile(pid, eventUtc);
            _profiles[pid] = p;
        }
        return p;
    }

    /// <summary>
    /// Keeps the profile store bounded. A signal storm against thousands of short-lived
    /// pids would otherwise grow the dictionary without limit between prunes. Contained
    /// processes, and processes an analyst froze, are never evicted -- losing one would
    /// silently release containment state.
    /// </summary>
    private void EnforceProfileCap()
    {
        if (_profiles.Count < _opt.MaxTrackedProcesses) return;

        int victim = 0;
        DateTime oldest = DateTime.MaxValue;
        foreach (var kv in _profiles)
        {
            if (HoldsContainment(kv.Value) || _waiting.Contains(kv.Value)) continue;
            if (kv.Value.LastUpdatedUtc >= oldest) continue;
            oldest = kv.Value.LastUpdatedUtc;
            victim = kv.Key;
        }
        if (victim != 0) _profiles.Remove(victim);
    }

    /// <summary>
    /// A running program that was scored for renaming the user's documents and renamed the last one no longer than the recovery window
    /// ago. Each further document adds no points, so its record would look idle, and be dropped with its warning while it goes on.
    /// </summary>
    private bool StillEncrypting(ThreatProfile p) => !p.Exited && _bursts.Fired(p.Pid, BurstKey(p));

    private void MaybePrune()
    {
        var now = _clock.UtcNow;
        if (now - _lastPrune < TimeSpan.FromMinutes(1)) return;
        _lastPrune = now;

        ApplyDecay(now);
        _deps.Beacons?.Prune(TimeSpan.FromHours(6));
        _bursts.Prune(now);
        _deps.Tree?.Prune(TimeSpan.FromMinutes(10));
        _deps.Surface?.Prune(TimeSpan.FromHours(12));

        foreach (var (pid, list) in _tombstones.ToList())
        {
            list.RemoveAll(t => t.ExitUtc < now - TombstoneTtl);
            if (list.Count == 0) _tombstones.Remove(pid);
        }

        var cutoff = now - TimeSpan.FromMinutes(10);
        List<int>? dead = null;
        foreach (var kv in _profiles)
        {
            if (HoldsContainment(kv.Value) || StillEncrypting(kv.Value) || _waiting.Contains(kv.Value)) continue;
            if (kv.Value.LastUpdatedUtc >= cutoff) continue;
            (dead ??= new List<int>()).Add(kv.Key);
        }
        if (dead is null) return;
        foreach (var pid in dead) _profiles.Remove(pid);
    }

    /// <summary>
    /// Cools off processes that have stopped doing anything interesting. Without this a
    /// long-lived, busy, benign process accrues points from low-value rules for weeks and
    /// eventually trips a threshold on accumulated noise alone. Contained processes never
    /// decay: containment is a decision an analyst releases, not something that expires.
    /// </summary>
    private void ApplyDecay(DateTime now)
    {
        if (!_opt.EnableScoreDecay || _opt.ScoreDecayPoints <= 0) return;
        var interval = _opt.ScoreDecayInterval;
        if (interval <= TimeSpan.Zero) return;

        foreach (var p in _profiles.Values)
        {
            if (p.Contained || HeldByAnalyst(p) || StillEncrypting(p) || p.Score <= 0) continue;
            var elapsed = now - p.LastDecayUtc;
            if (elapsed < interval) continue;

            // Only decay a process that has been quiet for at least one interval, so an
            // actively scoring process is never discounted mid-attack.
            if (now - p.LastUpdatedUtc < interval) { p.LastDecayUtc = now; continue; }

            long steps = (long)(elapsed.Ticks / interval.Ticks);
            int shed = (int)Math.Min(int.MaxValue, steps * _opt.ScoreDecayPoints);
            p.Score = Math.Max(0, p.Score - shed);
            p.UndiscountedPoints = Math.Min(p.UndiscountedPoints, p.Score);
            p.LastDecayUtc = now;
        }
    }

    /// <summary>
    /// Substring match for content IOCs, token match for switch-like ones.
    ///
    /// A bare <c>Contains</c> was wrong for the flag entries: <c>-nop</c> matched anywhere
    /// in a command line, so an ordinary path or argument containing those three characters
    /// scored a process 15 points for "hidden PowerShell". It also double-counted, because
    /// <c>-enc</c> is a prefix of <c>-encodedcommand</c> and both are in the table, so an
    /// encoded command scored twice for one flag. Requiring a token boundary fixes both:
    /// a switch has to start at the beginning or after whitespace, and end at the end or
    /// before whitespace.
    ///
    /// Content IOCs like <c>downloadstring</c> or <c>frombase64string</c> keep substring
    /// matching, because those legitimately appear glued to surrounding expression text.
    ///
    /// HONEST LIMIT: token matching still does not understand quoting, so an argument that
    /// embeds a switch inside a quoted string can still match. That is a far smaller surface
    /// than matching anywhere, and the alternative is a full command-line parser per
    /// shell dialect.
    /// </summary>
    internal static bool CommandLineContains(string commandLine, string ioc)
    {
        if (string.IsNullOrEmpty(commandLine) || string.IsNullOrEmpty(ioc)) return false;
        bool isSwitch = ioc[0] is '-' or '/';
        if (!isSwitch) return commandLine.Contains(ioc, StringComparison.Ordinal);

        int from = 0;
        while (true)
        {
            int at = commandLine.IndexOf(ioc, from, StringComparison.Ordinal);
            if (at < 0) return false;

            bool startOk = at == 0 || char.IsWhiteSpace(commandLine[at - 1]);
            int end = at + ioc.Length;
            bool endOk = end == commandLine.Length || char.IsWhiteSpace(commandLine[end]);
            if (startOk && endOk) return true;

            from = at + 1;
        }
    }

    private static string[] Tech(params string[] ids) => ids;

    /// <summary>
    /// The credential artifact an already-lowercased path names, or null. Returned so the alert can name what matched. An entry with
    /// a folder is looked for in the whole path; a file name only at the start of the last part and as a whole word, with the
    /// copies and side files browsers keep beside it ("login data-journal", "login data for account"), so that a folder called
    /// "Local Statements" is not Chrome's "Local State".
    /// </summary>
    internal static string? CredentialArtifactIn(string lowerPath)
    {
        string leaf = Path.GetFileName(lowerPath);
        foreach (var f in IocDatabase.CredentialArtifacts)
        {
            if (f.Contains('\\'))
            {
                if (lowerPath.Contains(f, StringComparison.Ordinal)) return f;
                continue;
            }
            if (!leaf.StartsWith(f, StringComparison.Ordinal)) continue;
            string rest = leaf[f.Length..];
            // ':' names a stream of the file, "::$DATA" being the file itself.
            if (rest.Length == 0 || rest[0] is '-' or '.' or ':' || rest.StartsWith(" for account", StringComparison.Ordinal)) return f;
        }
        return null;
    }

    /// <summary>
    /// True when the store this process touched is its own: Chrome reading Chrome's Login Data, Discord its cookies,
    /// Steam's web helper its htmlcache. Asked by the built-in credential-store check and, as the <c>ownStore</c> field,
    /// by the store rules. Under both profiles it starts from the image that is running, not from a name: the image must
    /// carry a valid signature, and the store must belong to it where it is installed (<see cref="OwnStores.IsImageOwn"/>;
    /// Chrome, Edge, Firefox, Thunderbird and Discord stores also need that vendor's signature). An unsigned chrome.exe in
    /// Temp reading Chrome's Login Data is not the owner. The genuine WebView2 runtime owns the EBWebView stores of the
    /// Windows pages it hosts. Under the neutral profile, a folder named after the process is its own as well, by name.
    /// </summary>
    private bool OwnsStore(ThreatProfile p, string? filePath)
    {
        if (string.IsNullOrEmpty(filePath) || IsHost(p)) return false;
        if (OwnsWebViewStore(p, filePath.ToLowerInvariant())) return true;
        var standing = StandingOf(p);
        if (standing.Signed &&
            OwnStores.IsImageOwn(standing.ImagePath.Length > 0 ? standing.ImagePath : p.ImagePath, standing.Publisher, filePath))
            return true;
        return _deps.OwnStoreExemption?.Invoke() == true && OwnStores.IsOwn(p.ProcessName, p.ImagePath, filePath);
    }

    /// <summary>
    /// True when this is the genuine WebView2 runtime touching a store under an EBWebView folder, which is
    /// where it keeps its host's cookies and Local State (Widgets, Search and the Start menu on Windows 11).
    /// The image has to be verified, not named: a program called msedgewebview2.exe in a user folder gets
    /// nothing, and neither does the genuine runtime reading a store outside EBWebView, such as Chrome's.
    /// </summary>
    private bool OwnsWebViewStore(ThreatProfile p, string lowerFilePath)
        => lowerFilePath.Contains(@"\ebwebview\", StringComparison.Ordinal) && PlatformOf(p) == "msedgewebview2.exe";

    private static string[] CommandLineTechniques(string ioc) => ioc switch
    {
        "-enc" or "-encodedcommand" or "frombase64string" => new[] { "T1027.010", "T1140", "T1059.001" },
        "-w hidden" or "-windowstyle hidden" or "-nop" => new[] { "T1564", "T1059.001" },
        "downloadstring" or "downloadfile" or "net.webclient" or "invoke-webrequest" => new[] { "T1105" },
        "invoke-expression" or "iex(" => new[] { "T1059.001" },
        "-urlcache" => new[] { "T1105", "T1218" },
        "/transfer" => new[] { "T1197", "T1105" },
        "-executionpolicy bypass" => new[] { "T1059.001", "T1562.001" },
        _ => new[] { "T1059" }
    };

    private static string Trim(string? s, int max = 120)
        => s is null ? "" : s.Length <= max ? s : s[..max] + "...";
}
