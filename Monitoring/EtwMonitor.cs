using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using BruceEDR.Core;

namespace BruceEDR.Monitoring;

/// <summary>
/// Primary telemetry source: one real-time kernel session yielding PID-attributed
/// process starts (with command line), image loads, file creates, and outbound TCP
/// connects. Requires Administrator and x64 Win8+.
///
/// Hardening: clears a leaked session from a prior crash before starting (only ever
/// under the host's one-engine guard, so it can never be another live engine's session),
/// disposes the session if wiring fails (so the host can fall back to WMI), guards every
/// event handler so one malformed event cannot tear down the pump, and restarts the
/// pump, a bounded number of times, when it stops (see EtwPump). If FileName is ever empty on your build, also enable
/// KernelTraceEventParser.Keywords.FileIO so name-rundown events are captured.
/// </summary>
public sealed class EtwMonitor : IDisposable, IMonitorHealth
{
    /// <summary>The session name of the engine's own monitor.</summary>
    public const string DefaultSessionName = "BruceEDR-Kernel";

    private readonly string SessionName;
    private readonly bool _processOnly;
    private readonly Action<Signal> _emit;
    private readonly Logger _log;
    private TraceEventSession? _session;
    private Thread? _pump;
    private volatile bool _disposed;
    private readonly EtwPump _pumpState;
    private readonly FileNameCache _fileNames = new();
    private readonly ShortNames _shortNames;

    // The event library reads the drive letters once per session, so a drive that came later keeps its device path in the events.
    // No file can be opened by such a path here: the program would never be hashed, analysed or matched by the watchlist.
    private readonly Hosting.DevicePaths _devices = new();
    private string DosPath(string? path) => string.IsNullOrEmpty(path) ? "" : _devices.ToDos(path);

    public EtwMonitor(Action<Signal> emit, Logger log) : this(emit, log, DefaultSessionName, processOnly: false) { }

    /// <summary>
    /// A monitor with its own session name, for a program that is not the engine (the Scout companion's process-start watcher uses
    /// <c>BruceEDR-Scout</c> and <paramref name="processOnly"/>, so it neither shares nor competes with the engine's session). With
    /// <paramref name="processOnly"/> only process starts, their rundown at start and stops are asked of the kernel.
    /// </summary>
    public EtwMonitor(Action<Signal> emit, Logger log, string sessionName, bool processOnly)
    {
        _emit = emit;
        _log = log;
        SessionName = sessionName;
        _processOnly = processOnly;
        _shortNames = new ShortNames(emit, log);
        _pumpState = new EtwPump(processOnly
            ? $"Kernel event session '{SessionName}' (process starts)"
            : $"Kernel event session '{SessionName}' (process, image, file, network)", log, core: true);
    }

    public MonitorHealth Health => _pumpState.Health;

    public void Start()
    {
        CleanupStaleSession();

        TraceEventSession? session = null;
        try
        {
            session = new TraceEventSession(SessionName) { StopOnDispose = true };
            session.EnableKernelProvider(_processOnly
                ? KernelTraceEventParser.Keywords.Process
                : KernelTraceEventParser.Keywords.Process |
                  KernelTraceEventParser.Keywords.ImageLoad |
                  KernelTraceEventParser.Keywords.FileIOInit |
                  KernelTraceEventParser.Keywords.NetworkTCPIP);

            var k = session.Source.Kernel;

            k.ProcessStart += d => Guard(() => _emit(new Signal
            {
                Kind = SignalKind.ProcessStart,
                Pid = d.ProcessID,
                ParentPid = d.ParentID,
                ProcessName = Path.GetFileName(d.ImageFileName),
                ImagePath = d.ImageFileName,
                CommandLine = d.CommandLine ?? "",
                TimestampUtc = d.TimeStamp.ToUniversalTime()
            }));

            // At start the session lists every process already running (its rundown). Without it the whole desktop on a
            // fresh install had no parent, command line or start time, and was named later by a live lookup of its pid.
            // The event's own time is when the list was made, so the creation time is read from the process itself.
            k.ProcessDCStart += d => Guard(() =>
            {
                var created = BruceEDR.Response.ContainmentGuard.CreatedUtc(d.ProcessID);
                _emit(new Signal
                {
                    Kind = SignalKind.ProcessStart,
                    Detail = ProcessRundown.Detail,
                    Pid = d.ProcessID,
                    ParentPid = d.ParentID,
                    ProcessName = Path.GetFileName(d.ImageFileName),
                    ImagePath = d.ImageFileName,
                    CommandLine = d.CommandLine ?? "",
                    TimestampUtc = created ?? d.TimeStamp.ToUniversalTime(),
                    ProcessCreatedUtc = created
                });
            });

            // The other half of pid lifecycle. Without it the engine's PID-reuse handling
            // (replace the profile on start, ignore signals for an exited pid) only ever
            // ran in replay, never on a live host.
            k.ProcessStop += d => Guard(() => _emit(new Signal
            {
                Kind = SignalKind.ProcessStop,
                Pid = d.ProcessID,
                ProcessName = Path.GetFileName(d.ImageFileName),
                TimestampUtc = d.TimeStamp.ToUniversalTime()
            }));

            k.ImageLoad += d => Guard(() =>
            {
                string file = DosPath(d.FileName);
                _emit(new Signal
                {
                    Kind = SignalKind.ImageLoad,
                    Pid = d.ProcessID,
                    FilePath = file,
                    Detail = file,
                    TimestampUtc = d.TimeStamp.ToUniversalTime()
                });
            });

            k.FileIOCreate += d => Guard(() =>
            {
                var at = d.TimeStamp.ToUniversalTime();
                string file = DosPath(d.FileName);
                _fileNames.Put(d.FileObject, file);
                var opened = new Signal
                {
                    Kind = SignalKind.FileCreate,
                    Pid = d.ProcessID,
                    FilePath = file,
                    Detail = FileEvents.CreateDetail((int)d.CreateDisposition, (uint)d.CreateOptions),
                    TimestampUtc = at
                };
                if (!_shortNames.Take(opened)) _emit(opened);
                // A program that removes itself opens its own file delete-on-close, so the removal
                // is known at the open, before any delete event exists.
                if (FileEvents.IsDeleteOnClose((uint)d.CreateOptions))
                    _emit(new Signal
                    {
                        Kind = SignalKind.FileDelete,
                        Pid = d.ProcessID,
                        FilePath = file,
                        Detail = "on-close",
                        TimestampUtc = at
                    });
            });

            // The delete and rename events name the file object; the name is what the open said, and
            // TraceEvent's own lookup is empty for a file it never saw opened.
            k.FileIODelete += d => Guard(() => EmitFileChange(SignalKind.FileDelete, d.ProcessID,
                string.IsNullOrEmpty(d.FileName) ? _fileNames.Get(d.FileObject) : DosPath(d.FileName), "delete", d.TimeStamp));

            // The kernel's rename event carries no new name, so only the old one is known here.
            k.FileIORename += d => Guard(() => EmitFileChange(SignalKind.FileRename, d.ProcessID,
                string.IsNullOrEmpty(d.FileName) ? _fileNames.Get(d.FileObject) : DosPath(d.FileName), null, d.TimeStamp));

            k.TcpIpConnect += d => Guard(() => _emit(new Signal
            {
                Kind = SignalKind.NetworkConnect,
                Pid = d.ProcessID,
                RemoteAddress = d.daddr?.ToString(),
                RemotePort = d.dport,
                TimestampUtc = d.TimeStamp.ToUniversalTime()
            }));

            // IPv6 outbound connects fire a separate event; without this, IPv6 C2/exfil
            // traffic produces no NetworkConnect signal and evades the network rules.
            k.TcpIpConnectIPV6 += d => Guard(() => _emit(new Signal
            {
                Kind = SignalKind.NetworkConnect,
                Pid = d.ProcessID,
                RemoteAddress = d.daddr?.ToString(),
                RemotePort = d.dport,
                TimestampUtc = d.TimeStamp.ToUniversalTime()
            }));

            _session = session;
            _pump = new Thread(PumpEvents) { IsBackground = true, Name = "BruceEDR-ETW" };
            _pump.Start();
        }
        catch
        {
            try { session?.Dispose(); } catch { }
            throw;   // let the host fall back to WMI
        }
    }

    private void EmitFileChange(SignalKind kind, int pid, string? path, string? detail, DateTime stamp)
    {
        if (string.IsNullOrEmpty(path)) return;   // nothing to show for a file nobody named
        _emit(new Signal
        {
            Kind = kind,
            Pid = pid,
            FilePath = path,
            Detail = detail,
            TimestampUtc = stamp.ToUniversalTime()
        });
    }

    // A pump that returns while the monitor is live means the session was stopped from outside;
    // it is a failure and restarted, the same as one that throws (see EtwPump).
    private void PumpEvents()
        => _pumpState.Run(() => _session?.Source.Process(), () => _disposed, Restart);

    public void CheckLostEvents() => _pumpState.CheckLost(() => _session?.EventsLost, () => _session is null ? null : EtwSessionSupport.BuffersLost(SessionName));

    private void Restart()
    {
        var old = _session;
        _session = null;
        try { old?.Dispose(); } catch { }
        Start();
        if (_disposed) Dispose();   // stopped while restarting: do not leave the new session behind
    }

    private readonly EventClock _eventClock = new();

    private void Guard(Action action)
    {
        try
        {
            EtwSessionSupport.KeepInStep(_eventClock, _session);
            action();
        }
        catch (Exception ex) { _log.Error("ETW event handler", ex); }
    }

    private void CleanupStaleSession()
    {
        try
        {
            foreach (var name in TraceEventSession.GetActiveSessionNames())
            {
                if (!string.Equals(name, SessionName, StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    new TraceEventSession(SessionName).Stop();
                    _log.Info("cleared a leaked ETW session from a prior run");
                }
                catch (Exception ex) { _log.Error("clear stale ETW session", ex); }
            }
        }
        catch (Exception ex)
        {
            _log.Error("enumerate ETW sessions", ex);
        }
    }

    public void Dispose()
    {
        _disposed = true;
        _shortNames.Dispose();
        try { _session?.Dispose(); } catch { }
        _session = null;
    }
}
