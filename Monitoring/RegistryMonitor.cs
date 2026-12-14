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
/// <item><description>Names are frequently PARTIAL. The provider reports a Key Control
/// Block handle plus a KCB-relative name, and the parent path is only recoverable when
/// the session observed the matching KCB creation. Keys that were already open when we
/// started resolve to a fragment. That is why the filter matches substrings -- and why
/// a write whose reported name is only a leaf is missed entirely.</description></item>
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
        _dedupe = new SignalDeduplicator(clock ?? SystemClock.Instance, DedupeWindow);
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
                var keys = new RegistryPaths();
                session.EnableProvider(RegistryProvider, TraceEventLevel.Verbose, 0x7301);
                session.Source.Dynamic.All += d => Guard(() => OnManifest(d, keys));
            }
            else
            {
                session.EnableKernelProvider(KernelTraceEventParser.Keywords.Registry);
                var k = session.Source.Kernel;
                k.RegistrySetValue += d => Guard(() => OnRegistry(d, "set-value"));
                k.RegistryCreate += d => Guard(() => OnRegistry(d, "create-key"));
                k.RegistryDeleteValue += d => Guard(() => OnRegistry(d, "delete-value"));
                k.RegistryDelete += d => Guard(() => OnRegistry(d, "delete-key"));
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

    private void OnRegistry(RegistryTraceData d, string action)
        => Record(d.ProcessID, d.ProcessName, d.TimeStamp, d.KeyName, d.ValueName, action);

    internal void Record(int pid, string? name, DateTime time, string? key, string? value, string action)
    {
        string path = MonitorSupport.NormalizeRegistryKey(key, value);
        if (path.Length == 0) return;
        if (!IsInteresting(path)) return;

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
            if (path.Contains(fragment, StringComparison.OrdinalIgnoreCase)) return true;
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
