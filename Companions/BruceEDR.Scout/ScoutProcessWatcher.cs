using BruceEDR.Core;
using BruceEDR.Monitoring;

namespace BruceEDR.Scout;

/// <summary>
/// Where Scout hears about a program starting. Scout watches by itself so that a core that is stopped, busy or in monitor mode never
/// leaves it blind. A test hands the companion a fake that raises <see cref="Signal"/>s by hand.
/// </summary>
public interface IScoutProcessSource : IDisposable
{
    /// <summary>One line naming what is watching ("the kernel session BruceEDR-Scout"), for the status and the log.</summary>
    string Description { get; }
    /// <summary>False when the source stopped on its own; <see cref="Problem"/> then says why.</summary>
    bool Alive { get; }
    string? Problem { get; }
}

/// <summary>
/// The real process-start watcher: the core's own ETW monitor code with a session of Scout's own (<c>BruceEDR-Scout</c>, process
/// events only, never the engine's <c>BruceEDR-Kernel</c>), and the core's WMI watcher as the fallback when the kernel session
/// cannot start. Every signal goes to the engine's matcher, which only looks the name up in a frozen set and queues a match.
/// </summary>
public sealed class ScoutProcessWatcher : IScoutProcessSource
{
    public const string SessionName = "BruceEDR-Scout";

    private EtwMonitor? _etw;
    private WmiProcessMonitor? _wmi;

    public ScoutProcessWatcher(Action<Signal> observe, Logger log)
    {
        try
        {
            _etw = new EtwMonitor(observe, log, SessionName, processOnly: true);
            _etw.Start();
            Description = $"the kernel event session {SessionName} (process starts)";
        }
        catch (Exception ex)
        {
            log.Error("Scout: the kernel event session could not start; trying WMI", ex);
            try { _etw?.Dispose(); } catch { }
            _etw = null;
            try
            {
                _wmi = new WmiProcessMonitor(observe, log);
                _wmi.Start();
                Description = "WMI (polled twice a second, so a program that lives less than half a second can be missed, and programs already running are not listed)";
            }
            catch (Exception ex2)
            {
                try { _wmi?.Dispose(); } catch { }
                _wmi = null;
                throw new InvalidOperationException($"no process source could start (kernel session: {ex.Message}; WMI: {ex2.Message})", ex2);
            }
        }
    }

    public string Description { get; } = "";

    private MonitorHealth? Health => _etw?.Health ?? _wmi?.Health;

    public bool Alive => Health is { Alive: true };

    public string? Problem => Health is { Alive: false } h ? (h.Problem.Length > 0 ? h.Problem : $"{h.Name} is {h.State}") : null;

    public void Dispose()
    {
        try { _etw?.Dispose(); } catch { }
        try { _wmi?.Dispose(); } catch { }
        _etw = null;
        _wmi = null;
    }
}
