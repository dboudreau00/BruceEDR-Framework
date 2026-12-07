using System.Management;
using BruceEDR.Core;

namespace BruceEDR.Monitoring;

/// <summary>
/// Dependency-free fallback used when the ETW kernel session cannot start. Reports
/// process starts (command line + parent PID) via WMI. No file or network events,
/// so the exfil-chain correlation is limited. Every callback is guarded.
/// </summary>
public sealed class WmiProcessMonitor : IDisposable, IMonitorHealth
{
    private const string Name = "WMI process watcher (fallback for the kernel session)";

    private readonly Action<Signal> _emit;
    private readonly Logger _log;
    private ManagementEventWatcher? _watcher;
    private volatile bool _disposed;
    private volatile MonitorHealth _health = new(Name, MonitorState.Running, "", null, Core: true);

    public WmiProcessMonitor(Action<Signal> emit, Logger log)
    {
        _emit = emit;
        _log = log;
    }

    public MonitorHealth Health => _health;

    public void Start()
    {
        var query = new WqlEventQuery(
            "__InstanceCreationEvent",
            TimeSpan.FromMilliseconds(500),
            "TargetInstance ISA 'Win32_Process'");

        _watcher = new ManagementEventWatcher(query);
        _watcher.EventArrived += OnArrived;
        // A WMI service restart ends the subscription; without this the fallback source went
        // silent with nothing said.
        _watcher.Stopped += OnWatcherStopped;
        _watcher.Start();

        // Deletions too, so the fallback source also drives pid lifecycle.
        var stopQuery = new WqlEventQuery(
            "__InstanceDeletionEvent",
            TimeSpan.FromMilliseconds(500),
            "TargetInstance ISA 'Win32_Process'");
        _stopWatcher = new ManagementEventWatcher(stopQuery);
        _stopWatcher.EventArrived += OnStopped;
        _stopWatcher.Start();
    }

    private ManagementEventWatcher? _stopWatcher;

    private void OnWatcherStopped(object sender, StoppedEventArgs e)
    {
        if (_disposed || _health.State == MonitorState.Down) return;
        var at = DateTime.UtcNow;
        _health = new MonitorHealth(Name, MonitorState.Down,
            $"{Name} stopped at {at.ToLocalTime():HH:mm} ({e.Status}); process starts are no longer seen", at, Core: true);
        _log.Error($"{Name} stopped ({e.Status}); process starts are no longer seen until BruceEDR is stopped and started again");
    }

    private void OnStopped(object sender, EventArrivedEventArgs e)
    {
        try
        {
            using var ev = e.NewEvent;
            using var target = (ManagementBaseObject)ev["TargetInstance"];
            // Stamped with when WMI saw it go, and carrying its creation time, so a stop that arrives after the
            // pid's next process was reported is matched to the process it belongs to, not to the newer one.
            _emit(new Signal
            {
                Kind = SignalKind.ProcessStop,
                Pid = ToInt(target["ProcessId"]),
                ProcessName = target["Name"] as string ?? "",
                TimestampUtc = EventTime(ev),
                ProcessCreatedUtc = CreationOf(target)
            });
        }
        catch (Exception ex)
        {
            _log.Error("WMI stop event", ex);
        }
    }

    private void OnArrived(object sender, EventArrivedEventArgs e)
    {
        try
        {
            // Dispose BOTH the outer event and the embedded instance -- each wraps an
            // IWbemClassObject COM object that leaks otherwise, once per process start.
            using var ev = e.NewEvent;
            using var target = (ManagementBaseObject)ev["TargetInstance"];
            // The poll runs every 500 ms, so the arrival time is not when the process started; its own creation
            // time is, and it is what the analyst can check against Task Manager or Get-Process.
            var created = CreationOf(target);
            _emit(new Signal
            {
                Kind = SignalKind.ProcessStart,
                TimestampUtc = created ?? EventTime(ev),
                ProcessCreatedUtc = created,
                Pid = ToInt(target["ProcessId"]),
                ParentPid = ToInt(target["ParentProcessId"]),
                ProcessName = target["Name"] as string ?? "",
                ImagePath = target["ExecutablePath"] as string ?? "",
                CommandLine = target["CommandLine"] as string ?? ""
            });
        }
        catch (Exception ex)
        {
            _log.Error("WMI event", ex);
        }
    }

    /// <summary>Win32_Process.CreationDate as UTC, or null when it is missing or unreadable.</summary>
    internal static DateTime? CreationOf(ManagementBaseObject target)
    {
        try
        {
            return target["CreationDate"] is string cim && cim.Length > 0
                ? ManagementDateTimeConverter.ToDateTime(cim).ToUniversalTime()
                : null;
        }
        catch { return null; }
    }

    /// <summary>When WMI raised the event (TIME_CREATED, a FILETIME), else now.</summary>
    private static DateTime EventTime(ManagementBaseObject ev)
    {
        try { return ev["TIME_CREATED"] is ulong filetime and > 0 ? DateTime.FromFileTimeUtc((long)filetime) : DateTime.UtcNow; }
        catch { return DateTime.UtcNow; }
    }

    private static int ToInt(object? o)
    {
        try { return o is null ? 0 : Convert.ToInt32(o); }
        catch { return 0; }
    }

    public void Dispose()
    {
        _disposed = true;
        if (_stopWatcher is not null)
        {
            try { _stopWatcher.EventArrived -= OnStopped; _stopWatcher.Stop(); } catch { }
            try { _stopWatcher.Dispose(); } catch { }
            _stopWatcher = null;
        }
        if (_watcher is null) return;
        try { _watcher.EventArrived -= OnArrived; _watcher.Stop(); } catch { }
        try { _watcher.Dispose(); } catch { }
        _watcher = null;
    }
}
