using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using BruceEDR.Core;

namespace BruceEDR.Monitoring;

/// <summary>
/// Watches registry writes for persistence and defence-evasion changes, using the
/// kernel Registry keyword in its own real-time session. On system logger exhaustion, a standard
/// session consumes the manifest provider and reconstructs paths from key opens and closes.
///
/// Why a separate session from <c>EtwMonitor</c>: the Registry keyword is one of the
/// loudest sources on Windows -- tens of thousands of events per second on a busy
/// desktop. Sharing the primary kernel session would put that volume on the same
/// buffer pool and the same pump thread as process starts and network connects, and
/// a burst would drop the events that matter most. Windows 8 and later allow several
/// independently named kernel sessions, which is what makes this split possible; on
/// older builds only the singleton "NT Kernel Logger" exists and this monitor cannot
/// start at all.
///
/// Two honest limitations:
/// <list type="bullet">
/// <item><description>A value write names its key only by the handle of the key's control
/// block. TraceEvent resolves that handle for a log file but not for a live session (its
/// parser switches the table off there), so the monitor keeps the names itself
/// (<see cref="RegistryKeyNames"/>): the kernel lists the keys already open when the session
/// begins and announces each key it creates after. A key the system never named is not
/// placed, and a write into it is not scored, however it was written: the monitor counts
/// those writes and says so in the log, and never guesses the key. A key operation (create,
/// delete) carries the name it was given, which can be the tail of a path; that is why the
/// filter matches substrings.</description></item>
/// <item><description>Events are reported AFTER the fact. This monitor observes; it
/// cannot block a write. Blocking needs the kernel minifilter.</description></item>
/// </list>
///
/// Hardening follows the same discipline as <c>EtwMonitor</c>: clear a leaked session
/// from a prior crash, dispose the session if wiring fails so the host can run without
/// registry telemetry, guard every handler, and log if the pump stops.
/// </summary>
public sealed class RegistryMonitor : IDisposable, IMonitorHealth
{
    private const string SessionName = "BruceEDR-Registry";

    /// <summary>
    /// Installers and even Explorer rewrite the same value repeatedly. Five seconds of
    /// suppression per (pid, action, path) keeps a single benign burst from inflating a
    /// process score while still letting genuinely repeated persistence re-surface.
    /// </summary>
    private static readonly TimeSpan DedupeWindow = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Non-persistence keys that are still worth an alert because writing them weakens
    /// the machine's defences. Matched as case-insensitive substrings for the same
    /// partial-name reason as the persistence list.
    /// </summary>
    private static readonly string[] DefenceEvasionFragments =
    {
        @"\windows defender\exclusions\",                    // exclusion added before the drop
        @"\windows defender\real-time protection\",          // realtime monitoring toggles
        @"\policies\microsoft\windows defender",             // policy-level disable
        @"\control\safeboot\",                               // safe-mode service planting
        @"\sharedaccess\parameters\firewallpolicy\",         // firewall profile changes
        @"\policies\system\enablelua",                       // UAC off
        @"\policies\system\consentpromptbehavioradmin",      // silent elevation
        @"\control\terminal server\fdenytsconnections",      // enabling RDP
        @"\services\eventlog\"                               // event log tampering
    };

    private readonly Action<Signal> _emit;
    private readonly Logger _log;
    private readonly SignalDeduplicator _dedupe;
    private TraceEventSession? _session;
    private Thread? _pump;
    private volatile bool _disposed;
    private readonly EtwPump _pumpState;

    private readonly IClock _clock;

    // What the kernel said about registry keys (handle to name) and what became of it. The pump thread writes; the
    // summary line and the tests read.
    private readonly RegistryKeyNames _names = new();
    private long _namesListed, _namesCreated, _namesTail, _valueWrites, _valueWritesWithoutKey;
    private DateTime _summaryAt = DateTime.MaxValue;   // a kernel session arms it; the manifest provider has no names to report
    private RegistryNameStats? _summarised;
    private static readonly TimeSpan FirstSummaryAfter = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan SummaryEvery = TimeSpan.FromMinutes(10);

    private readonly object _gate = new();
    private readonly CancellationTokenSource _stop = new();
    private volatile MonitorHealth? _startup;
    private static readonly Guid RegistryProvider = new("70eb4f03-c1de-4f73-a051-33d13d5413bd");
    private static readonly int[] RetrySeconds = { 5, 15, 30 };
    public MonitorHealth Health => _startup ?? _pumpState.Health;

    /// <param name="emit">Sink for produced signals. Called on the ETW pump thread.</param>
    /// <param name="log">Diagnostics.</param>
    /// <param name="clock">
    /// Time source for duplicate suppression. Defaults to the wall clock; injected in
    /// tests and replay so the window is exercised without sleeping.
    /// </param>
    public RegistryMonitor(Action<Signal> emit, Logger log, IClock? clock = null)
    {
        _emit = emit;
        _log = log;
        _clock = clock ?? SystemClock.Instance;
        _summaryAt = _clock.UtcNow + FirstSummaryAfter;
        _dedupe = new SignalDeduplicator(_clock, DedupeWindow);
        _pumpState = new EtwPump($"Registry event session '{SessionName}'", log);
    }

    /// <summary>
    /// Starts the session and the pump. Transient resource failures are retried and reported through
    /// Health. Other failures throw when registry telemetry genuinely
    /// cannot be collected (not elevated, pre-Win8, session slots exhausted, keyword
    /// unavailable) so the host can log the degradation and carry on without it.
    /// </summary>
    public void Start()
    {
        if (TraceEventSession.IsElevated() != true)
            throw new UnauthorizedAccessException("registry ETW requires Administrator");

        EtwSessionSupport.ClearStaleSession(SessionName, _log);
        StartWithRetry(StartSession);
    }

    internal static bool ResourceLimit(Exception error) =>
        error.HResult is unchecked((int)0x800705AA) or unchecked((int)0xC000009A)
        || error is System.ComponentModel.Win32Exception { NativeErrorCode: 1450 };

    internal void StartWithRetry(Action<bool> open, int attempt = 0)
    {
        lock (_gate)
        {
            if (_disposed) return;
            try
            {
                try { open(false); }
                catch (Exception ex) when (ResourceLimit(ex))
                {
                    // A normal manifest session does not need another kernel system logger.
                    open(true);
                    _log.Info("Registry: Windows could not allocate a system logger. Using the Windows registry event provider instead.");
                }
                _startup = null;
                if (attempt > 0) _log.Info("Registry monitoring recovered.");
            }
            catch (Exception ex) when (ResourceLimit(ex) || attempt > 0)
            {
                bool retry = ResourceLimit(ex) && attempt < RetrySeconds.Length;
                string reason = ResourceLimit(ex) ? "Windows has insufficient tracing resources (0x800705AA)." : ex.Message;
                string next = retry ? $"Retrying in {RetrySeconds[attempt]} seconds."
                    : "Check for other tracing tools and restart monitoring when resources are available.";
                string problem = $"Registry writes are not monitored. {reason} {next}";
                _startup = new MonitorHealth(SessionName, retry ? MonitorState.Restarting : MonitorState.Down, problem, DateTime.UtcNow, false);
                _log.Warn(problem);
                if (retry) _ = RetryAsync(open, attempt, _stop.Token);
            }
        }
    }

    private async Task RetryAsync(Action<bool> open, int attempt, CancellationToken token)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(RetrySeconds[attempt]), token).ConfigureAwait(false);
            StartWithRetry(open, attempt + 1);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    private void StartSession(bool manifest)
    {
        TraceEventSession? session = null;
        try
        {
            // A larger buffer pool than the default: registry bursts are the one place
            // where the default quantum reliably loses events.
            session = new TraceEventSession(SessionName) { StopOnDispose = true, BufferSizeMB = 64 };
            if (manifest)
            {
                // The manifest normally omits KeyName. Track open and close as well as the four
                // mutations. The cache belongs to this pump only, never to the next session.
                _summaryAt = DateTime.MaxValue;
                var keys = new RegistryPaths();
                session.EnableProvider(RegistryProvider, TraceEventLevel.Verbose, 0x7301);
                session.Source.Dynamic.All += d => Guard(() => OnManifest(d, keys));
            }
            else
            {
                session.EnableKernelProvider(KernelTraceEventParser.Keywords.Registry);
                var k = session.Source.Kernel;
                // A new session starts from what the kernel tells it now: the old session's handles may name other keys.
                _names.Clear();
                _summaryAt = _clock.UtcNow + FirstSummaryAfter;
                k.RegistrySetValue += d => Guard(() => OnKernelEvent(KernelEvent(RegistryEventKind.SetValue, d)));
                k.RegistryCreate += d => Guard(() => OnKernelEvent(KernelEvent(RegistryEventKind.CreateKey, d)));
                k.RegistryDeleteValue += d => Guard(() => OnKernelEvent(KernelEvent(RegistryEventKind.DeleteValue, d)));
                k.RegistryDelete += d => Guard(() => OnKernelEvent(KernelEvent(RegistryEventKind.DeleteKey, d)));
                // The names. Microsoft documents the begin and end events as the list of keys open at the beginning and at the
                // end of a session; a key created after the start is announced as it is created, and again when it goes.
                k.RegistryKCBRundownBegin += d => Guard(() => OnKernelEvent(KernelKeyName(RegistryEventKind.KeyListed, d)));
                k.RegistryKCBRundownEnd += d => Guard(() => OnKernelEvent(KernelKeyName(RegistryEventKind.KeyListed, d)));
                k.RegistryKCBCreate += d => Guard(() => OnKernelEvent(KernelKeyName(RegistryEventKind.KeyCreated, d)));
                k.RegistryKCBDelete += d => Guard(() => OnKernelEvent(KernelKeyName(RegistryEventKind.KeyGone, d)));
            }

            _session = session;
            _pump = new Thread(PumpEvents) { IsBackground = true, Name = "BruceEDR-ETW-Registry" };
            _pump.Start();
        }
        catch
        {
            try { session?.Dispose(); } catch { }
            throw;   // let the host continue without registry telemetry
        }
    }

    internal sealed class RegistryPaths
    {
        private readonly Dictionary<ulong, string> _paths = new();
        public string? Get(ulong handle) => _paths.GetValueOrDefault(handle);
        public void Close(ulong handle) => _paths.Remove(handle);
        public string Open(ulong handle, ulong parent, string? root, string? part)
        {
            string prefix = string.IsNullOrEmpty(root) ? Get(parent) ?? "" : root;
            string path = part?.StartsWith('\\') == true ? part : prefix + "\\" + part;
            if (handle != 0)
            {
                if (_paths.Count >= 16384) _paths.Clear();
                if (path.Length <= 4096) _paths[handle] = path;
                else Close(handle);
            }
            return path;
        }
    }

    private void OnManifest(TraceEvent d, RegistryPaths keys)
    {
        if (d.ProviderGuid != RegistryProvider || d.ProcessID == Environment.ProcessId) return;
        int id = (int)d.ID;
        if (id is not (1 or 2 or 3 or 5 or 6 or 13)) return;
        ulong handle = d.PayloadByName("KeyObject") is ulong h ? h : 0;
        if (id == 13) { keys.Close(handle); return; }
        if (EtwSessionSupport.GetUInt32(d, 1, "Status") != 0) return;
        string? key;
        if (id is 1 or 2)
        {
            key = keys.Open(handle, d.PayloadByName("BaseObject") is ulong p ? p : 0,
                d.PayloadByName("BaseName") as string, d.PayloadByName("RelativeName") as string);
            if (id == 2 || EtwSessionSupport.GetUInt32(d, 0, "Disposition") != 1) return;
        }
        else key = EtwSessionSupport.GetString(d, "KeyName") ?? keys.Get(handle);
        if (string.IsNullOrEmpty(key)) return;
        string? value = id is 5 or 6 ? EtwSessionSupport.GetString(d, "ValueName") : null;
        Record(d.ProcessID, d.ProcessName, d.TimeStamp, key, value,
            id switch { 1 => "create-key", 3 => "delete-key", 5 => "set-value", _ => "delete-value" });
    }

    private static RegistryEvent KernelEvent(RegistryEventKind kind, RegistryTraceData d)
        => new(kind, d.ProcessID, d.ProcessName, d.TimeStamp, d.KeyHandle, d.KeyName, d.ValueName);

    private static RegistryEvent KernelKeyName(RegistryEventKind kind, RegistryTraceData d)
        => RegistryEvent.Named(kind, d.KeyHandle, d.KeyName);

    /// <summary>
    /// One kernel registry event, read from TraceEvent into plain values: this is where the live session and the tests meet.
    /// A name event teaches the monitor what a key handle means; a key or value event is placed by its own name when it has
    /// one and by its key's handle when it does not (a value event never has one, in a live session), then filtered and
    /// emitted as before.
    /// </summary>
    internal void OnKernelEvent(in RegistryEvent e)
    {
        switch (e.Kind)
        {
            case RegistryEventKind.KeyListed: LearnName(e.Handle, e.Key, listed: true); break;
            case RegistryEventKind.KeyCreated: LearnName(e.Handle, e.Key, listed: false); break;
            case RegistryEventKind.KeyGone: _names.Forget(e.Handle); break;
            case RegistryEventKind.CreateKey:
                Record(e.Pid, e.Process, e.Time, e.Key, e.Value, "create-key");
                break;
            case RegistryEventKind.DeleteKey:
                Record(e.Pid, e.Process, e.Time, KeyOf(e, countMissing: false), e.Value, "delete-key");
                break;
            case RegistryEventKind.SetValue:
                Record(e.Pid, e.Process, e.Time, KeyOf(e, countMissing: true), e.Value, "set-value");
                break;
            case RegistryEventKind.DeleteValue:
                Record(e.Pid, e.Process, e.Time, KeyOf(e, countMissing: true), e.Value, "delete-value");
                break;
        }
        SummariseWhenDue();
    }

    /// <summary>
    /// The key an operation on an open key was made on: the name the event carried, else the name the system gave that
    /// handle, else nothing (and a value write is counted as one with no key). Never a guess from the value's name.
    /// </summary>
    private string? KeyOf(in RegistryEvent e, bool countMissing)
    {
        if (countMissing) Interlocked.Increment(ref _valueWrites);
        if (!string.IsNullOrWhiteSpace(e.Key)) return e.Key;
        if (_names.TryGet(e.Handle, out string name)) return name;
        if (countMissing) Interlocked.Increment(ref _valueWritesWithoutKey);
        return null;
    }

    private void LearnName(ulong handle, string? name, bool listed)
    {
        if (handle == 0 || string.IsNullOrWhiteSpace(name)) return;
        _names.Learn(handle, name);
        if (listed) Interlocked.Increment(ref _namesListed);
        else Interlocked.Increment(ref _namesCreated);
        // A full name begins at the registry root. Anything else is the end of a path, and is counted so the log shows it.
        if (!name.AsSpan().Trim().TrimStart('\\').StartsWith(@"REGISTRY\", StringComparison.OrdinalIgnoreCase)) Interlocked.Increment(ref _namesTail);
    }

    /// <summary>What the monitor has been told about key names and what it did with value writes, for the log and for tests.</summary>
    internal RegistryNameStats NameStats => new(
        Interlocked.Read(ref _namesListed), Interlocked.Read(ref _namesCreated), Interlocked.Read(ref _namesTail),
        Interlocked.Read(ref _valueWrites), Interlocked.Read(ref _valueWritesWithoutKey));

    /// <summary>
    /// One line in the log 30 seconds after a kernel session starts (the lab reads it to see whether the system listed the
    /// keys already open), then one every ten minutes while value writes keep arriving. Read on the pump thread, which
    /// sees events all the time, so it needs no timer of its own.
    /// </summary>
    private void SummariseWhenDue()
    {
        if (_summaryAt == DateTime.MaxValue) return;
        DateTime now = _clock.UtcNow;
        if (now < _summaryAt) return;
        _summaryAt = now + SummaryEvery;
        var stats = NameStats;
        if (_summarised is { } before && before.ValueWrites == stats.ValueWrites) return;
        bool first = _summarised is null;
        _summarised = stats;
        string line = $"Registry: Windows named {stats.Listed + stats.Created} registry keys ({stats.Listed} already open when " +
                      $"monitoring began, {stats.Created} opened since); {stats.ValueWrites} value writes seen, " +
                      $"{stats.ValueWritesWithoutKey} with no key name (not scored).";
        if (first && stats.Listed == 0)
            line += " Windows did not list the keys already open, so a write into one of them is placed only after that key " +
                    "has been closed and opened again.";
        if (stats.Tails > 0) line += $" {stats.Tails} of the names were only the end of a key's path.";
        _log.Info(line);
    }

    internal void Record(int pid, string? name, DateTime time, string? key, string? value, string action)
    {
        string path = MonitorSupport.NormalizeRegistryKey(key, value);
        if (path.Length == 0) return;
        if (!IsInteresting(path)) return;
        path = MonitorSupport.AnchorPartialRegistryPath(path);

        // Our own writes (config, quarantine bookkeeping) would otherwise feed back
        // into the engine as evidence against the agent itself.
        if (pid == Environment.ProcessId) return;

        if (!_dedupe.ShouldEmit($"{pid}|{action}|{path}")) return;

        _emit(new Signal
        {
            Kind = SignalKind.RegistryWrite,
            Pid = pid,
            ProcessName = name ?? "",
            RegistryKey = path,
            RegistryValue = string.IsNullOrEmpty(value) ? null : value,
            Detail = action,
            // The event's own timestamp beats reading the clock here: it is the time the
            // kernel recorded the operation, not the time our pump got round to it.
            TimestampUtc = time.ToUniversalTime()
        });
    }

    private static bool IsInteresting(string path)
    {
        if (MonitorSupport.IsPersistenceKey(path)) return true;
        foreach (string fragment in DefenceEvasionFragments)
            if (MonitorSupport.HasFragment(path, fragment)) return true;
        return false;
    }

    // A pump that returns while the monitor is live was stopped from outside: restart it (EtwPump).
    private void PumpEvents()
        => _pumpState.Run(() => _session?.Source.Process(), () => _disposed, Restart);

    private void Restart()
    {
        var old = _session;
        _session = null;
        try { old?.Dispose(); } catch { }
        Start();
        if (_disposed) Dispose();
    }

    private void Guard(Action action)
    {
        try { action(); }
        catch (Exception ex) { _log.Error("registry ETW event handler", ex); }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _stop.Cancel();
            _stop.Dispose();
            try { _session?.Dispose(); } catch { }
            _session = null;
        }
    }
}

/// <summary>What a kernel registry event says. A key or value event is something a process did; a name event is the system
/// saying what a key handle is (<c>KeyListed</c> at the start, <c>KeyCreated</c> as keys appear) or that it is no more.</summary>
internal enum RegistryEventKind { CreateKey, DeleteKey, SetValue, DeleteValue, KeyListed, KeyCreated, KeyGone }

/// <summary>A kernel registry event read into plain values, so that the monitor's decisions can be shown without a live session.</summary>
internal readonly record struct RegistryEvent(
    RegistryEventKind Kind, int Pid, string? Process, DateTime Time, ulong Handle, string? Key, string? Value)
{
    /// <summary>A name event: the handle and the name the system gave it.</summary>
    public static RegistryEvent Named(RegistryEventKind kind, ulong handle, string? name)
        => new(kind, 0, null, default, handle, name, null);
}

/// <summary>Names the monitor was told and value writes it saw: listed at the start, announced since, names that were only the end
/// of a path, value writes, and value writes whose key it could not place.</summary>
internal readonly record struct RegistryNameStats(long Listed, long Created, long Tails, long ValueWrites, long ValueWritesWithoutKey);
