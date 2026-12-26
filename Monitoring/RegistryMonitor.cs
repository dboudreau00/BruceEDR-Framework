using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using BruceEDR.Core;

namespace BruceEDR.Monitoring;

/// <summary>
/// Watches registry writes for persistence and defence-evasion changes, in a real-time session of its own. The source is the
/// Windows registry event provider (Microsoft-Windows-Kernel-Registry): it names the key object of every open, create, write and
/// close, so a write is placed by the open that made its handle (<see cref="RegistryPaths"/>). Where that session cannot start, the
/// kernel Registry keyword in a system logger of its own is the fallback, and names keys as <see cref="RegistryKeyNames"/> says.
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
/// <item><description>A value write names no key: it carries the object of its key and the name of the value. The key is the
/// one that object was opened or created as, in an event of the same session, so a program that opens the key itself and writes to
/// it is placed, and the path is whole when it opened its hive itself after monitoring began (every program started after it). A
/// key the monitor never saw opened (a program that opened it before monitoring began and writes through that handle) is not
/// placed, and a write into it is not scored: the monitor counts those writes and says so in the log, and never guesses the key.
/// Windows has no list of the keys already open to offer a live session (a request for one is refused), and the kernel session's
/// writes carry only the handle of a key control block, which TraceEvent resolves for a log file and not for a live session.
/// A name can begin at the first label the monitor saw, which is why the filter matches substrings.</description></item>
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
    private DateTime _summaryAt = DateTime.MaxValue;   // armed by the session that starts, not before
    private volatile bool _viaProvider;                // the source is the registry event provider, not the kernel session

    /// <summary>True while the monitor's source is the Windows registry event provider, false for the kernel session's fallback.</summary>
    internal bool ViaProvider => _viaProvider;

    private volatile bool _onFallback;
    private const string FallbackGap = "the Windows registry event provider could not be used, so most writes into a registry key that " +
                                       "already exists, such as the Run key, are NOT seen";

    /// <summary>
    /// Said while the kernel session stands in for the provider. It names no key on a write and does not list the keys that are open,
    /// so the monitor runs and sees very little.
    /// </summary>
    public string? CoverageGap => _onFallback ? FallbackGap : null;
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
                _onFallback = false;
                _viaProvider = true;   // before the session starts, so that no event of it is read as the other kind
                try { open(true); }
                catch (Exception ex) when (ex is not UnauthorizedAccessException)
                {
                    // The provider's own session did not start: the kernel session names keys another way, and is still better than none.
                    _viaProvider = false;
                    open(false);
                    _onFallback = true;
                    _log.Warn("Registry: the Windows registry event provider could not be used (" + ex.Message +
                              "). Using the kernel registry events instead: a write is placed only when Windows announced its key since " +
                              "monitoring began, so most writes into a key that already exists, such as the Run key, are not seen.");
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
                // The events omit the key's name on a write: track opens and closes as well as the mutations, and place
                // a write by the key object its handle was opened as. The table belongs to this pump only, never to the next session.
                _summaryAt = _clock.UtcNow + FirstSummaryAfter;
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
        internal const int DefaultGenerationSize = 65536;
        private const int MaxPathLength = 4096;

        private readonly int _generation;
        private Dictionary<ulong, string> _current = new();
        private Dictionary<ulong, string> _previous = new();

        // Keys the monitor watches, taken out of a generation that is about to be forgotten. Without a place of their own any program
        // could open enough other keys to make BruceEDR forget who holds the Run key open, and then write to it unseen. Looked at only
        // then, not at every open. When this one is full too, the keys already in it stay: they were open before the flood.
        private readonly Dictionary<ulong, string> _watched = new();

        public RegistryPaths(int generationSize = DefaultGenerationSize)
        {
            if (generationSize <= 0) throw new ArgumentOutOfRangeException(nameof(generationSize), generationSize, "must be positive");
            _generation = generationSize;
        }

        public string? Get(ulong handle)
        {
            if (_current.TryGetValue(handle, out string? found)) return found;
            if (_previous.Remove(handle, out found))
            {
                Store(handle, found);
                return found;
            }
            return _watched.GetValueOrDefault(handle);
        }

        public void Close(ulong handle)
        {
            _current.Remove(handle);
            _previous.Remove(handle);
            _watched.Remove(handle);
        }

        public string Open(ulong handle, ulong parent, string? root, string? part)
        {
            string prefix = string.IsNullOrEmpty(root) ? Get(parent) ?? "" : root;
            string path;
            if (part?.StartsWith('\\') == true) path = part;
            else if (prefix.Length == 0 && string.IsNullOrEmpty(part)) path = "";
            else path = prefix + "\\" + part;
            if (handle != 0)
            {
                if (path.Length > 0 && path.Length <= MaxPathLength) Store(handle, path);
                else Close(handle);
            }
            return path;
        }

        private void Store(ulong handle, string path)
        {
            _previous.Remove(handle);
            _watched.Remove(handle);
            if (!_current.ContainsKey(handle) && _current.Count >= _generation)
            {
                foreach (var (old, name) in _previous)
                {
                    if (_watched.Count >= _generation) break;
                    if (HoldsWatchedValues(name)) _watched[old] = name;
                }
                _previous = _current;
                _current = new Dictionary<ulong, string>();
            }
            _current[handle] = path;
        }
    }

    private void OnManifest(TraceEvent d, RegistryPaths keys)
    {
        if (d.ProviderGuid != RegistryProvider || d.ProcessID == Environment.ProcessId) return;
        int id = (int)d.ID;
        if (id is not (1 or 2 or 3 or 5 or 6 or 13)) return;
        // An open and a close are by far the most frequent events and only keep the table: the process's name is read for the others.
        OnProviderEvent(new ProviderRegistryEvent(
            id, d.ProcessID, id is 2 or 13 ? null : d.ProcessName, d.TimeStamp,
            d.PayloadByName("KeyObject") is ulong h ? h : 0, d.PayloadByName("BaseObject") is ulong p ? p : 0,
            d.PayloadByName("BaseName") as string, d.PayloadByName("RelativeName") as string,
            EtwSessionSupport.GetString(d, "KeyName"), EtwSessionSupport.GetString(d, "ValueName"),
            EtwSessionSupport.GetUInt32(d, 1, "Status"), EtwSessionSupport.GetUInt32(d, 0, "Disposition")), keys);
    }

    /// <summary>
    /// One event of the registry event provider, read into plain values: this is where the live session and the tests meet. An open
    /// or a create teaches <paramref name="keys"/> what its key object is (under the key it was opened relative to, when that one
    /// was seen), a close forgets it, and a write is placed by the key object of its handle. A write whose key was never seen
    /// opened is counted and dropped, never guessed.
    /// </summary>
    internal void OnProviderEvent(in ProviderRegistryEvent e, RegistryPaths keys)
    {
        SummariseWhenDue();
        if (e.Id == 13) { keys.Close(e.KeyObject); return; }
        if (e.Status != 0) return;
        bool valueOperation = e.Id is 5 or 6;
        if (valueOperation) Interlocked.Increment(ref _valueWrites);
        string? key;
        if (e.Id is 1 or 2)
        {
            key = keys.Open(e.KeyObject, e.BaseObject, e.BaseName, e.RelativeName);
            if (e.Id == 2 || e.Disposition != 1) return;
        }
        else key = e.KeyName ?? keys.Get(e.KeyObject);
        if (string.IsNullOrEmpty(key))
        {
            if (valueOperation) Interlocked.Increment(ref _valueWritesWithoutKey);
            return;
        }
        Record(e.Pid, e.Process, e.Time, key, valueOperation ? e.ValueName : null,
            e.Id switch { 1 => "create-key", 3 => "delete-key", 5 => "set-value", _ => "delete-value" });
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
        if (_viaProvider)
        {
            _log.Info($"Registry: {stats.ValueWrites} value writes seen, {stats.ValueWritesWithoutKey} with no key name (not scored)" +
                      (stats.ValueWritesWithoutKey > 0
                          ? ": the key is not known. It was opened before monitoring began, or forgotten because very many keys were open." : "."));
            return;
        }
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

    // Keys that hold one watched value among others (UAC's, remote desktop's, the logon script): the value's name is part of what is watched.
    private static readonly string[] KeysWithAWatchedValue =
    {
        @"\currentversion\windows", @"\policies\system", @"\control\terminal server", @"\control\session manager", @"\environment"
    };

    /// <summary>True for a key into which a write can be a signal: its own path is watched, or one of its values is.</summary>
    internal static bool HoldsWatchedValues(string key)
    {
        string path = MonitorSupport.NormalizeRegistryKey(key, null).TrimEnd('\\');
        if (path.Length == 0) return false;
        foreach (string parent in KeysWithAWatchedValue)
            if (path.EndsWith(parent, StringComparison.OrdinalIgnoreCase)) return true;
        return IsInteresting(path + "\\");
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

    public void CheckLostEvents() => _pumpState.CheckLost(() => _session?.EventsLost, () => _session is null ? null : EtwSessionSupport.BuffersLost(SessionName));

    private void Restart()
    {
        var old = _session;
        _session = null;
        try { old?.Dispose(); } catch { }
        Start();
        if (_disposed) Dispose();
    }

    private readonly EventClock _eventClock = new();

    private void Guard(Action action)
    {
        try
        {
            EtwSessionSupport.KeepInStep(_eventClock, _session);
            action();
        }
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

/// <summary>One event of the Windows registry event provider (1 create, 2 open, 3 delete key, 5 set value, 6 delete value, 13 close) in plain
/// values. <c>KeyObject</c> is the key the event is about and <c>BaseObject</c> the key a relative open was made under; a write has the
/// first and its value's name only.</summary>
internal readonly record struct ProviderRegistryEvent(
    int Id, int Pid, string? Process, DateTime Time, ulong KeyObject, ulong BaseObject, string? BaseName, string? RelativeName,
    string? KeyName, string? ValueName, uint Status, uint Disposition);

/// <summary>Names the monitor was told and value writes it saw: listed at the start, announced since, names that were only the end
/// of a path, value writes, and value writes whose key it could not place.</summary>
internal readonly record struct RegistryNameStats(long Listed, long Created, long Tails, long ValueWrites, long ValueWritesWithoutKey);
