using System.Diagnostics;
using BruceEDR.Core;

namespace BruceEDR.Monitoring;

/// <summary>Whether a telemetry source is delivering events.</summary>
public enum MonitorState { Running, Restarting, Down }

/// <summary>
/// One monitor's health as the host, the desktop app, the console and the service heartbeat see
/// it. <see cref="Core"/> marks the process source (the kernel session, or its WMI fallback):
/// without it nothing is seen at all, so it alone decides whether the agent is monitoring.
/// </summary>
public sealed record MonitorHealth(string Name, MonitorState State, string Problem, DateTime? SinceUtc, bool Core)
{
    public bool Alive => State == MonitorState.Running;
}

/// <summary>Implemented by every monitor that can stop on its own after a successful start.</summary>
public interface IMonitorHealth
{
    MonitorHealth Health { get; }
}

/// <summary>
/// Runs one ETW session's event pump and watches it. <c>Source.Process()</c> RETURNS normally
/// when another program stops the session (<c>logman stop</c>, a second tool reusing the name),
/// and the monitors used to treat that as nothing: the pump thread ended with no log line and
/// the dashboard kept saying "All clear" over a source that saw nothing. Here any end of the
/// pump while the monitor is still meant to run is a failure: it is logged as an ERROR, the
/// health turns Restarting, and the session is restarted, a bounded number of times, with a
/// growing pause. Past the bound the health stays Down with the reason, for the host to show.
/// </summary>
public sealed class EtwPump
{
    /// <summary>A run this long counts as healthy, so one stop a day never exhausts the restarts.</summary>
    internal static readonly TimeSpan HealthyRun = TimeSpan.FromMinutes(10);

    private readonly string _name;
    private readonly bool _core;
    private readonly Logger _log;
    private readonly int _maxRestarts;
    private readonly Func<int, TimeSpan> _delay;
    private readonly Action<TimeSpan> _sleep;
    private readonly Func<DateTime> _now;
    private int _restarts;
    private volatile MonitorHealth _health;

    public EtwPump(string name, Logger log, bool core = false, int maxRestarts = 5,
        Func<int, TimeSpan>? delay = null, Action<TimeSpan>? sleep = null, Func<DateTime>? now = null)
    {
        _name = name;
        _core = core;
        _log = log;
        _maxRestarts = maxRestarts;
        _delay = delay ?? (n => TimeSpan.FromSeconds(Math.Min(30, 5 * n)));
        _sleep = sleep ?? Thread.Sleep;
        _now = now ?? (() => DateTime.UtcNow);
        _health = new MonitorHealth(name, MonitorState.Running, "", null, core);
    }

    public MonitorHealth Health => _health;

    /// <summary>Restarts attempted since the last healthy run.</summary>
    internal int Restarts => Volatile.Read(ref _restarts);

    /// <summary>Marks the source down for a reason found outside the pump (events it cannot read).</summary>
    public void MarkDown(string problem)
    {
        if (_health.State == MonitorState.Down) return;
        _health = new MonitorHealth(_name, MonitorState.Down, problem, _now(), _core);
    }

    /// <summary>
    /// The pump thread's body. <paramref name="process"/> blocks while events flow;
    /// <paramref name="restart"/> builds a new session and a new pump thread that calls this again.
    /// </summary>
    public void Run(Action process, Func<bool> disposed, Action restart)
    {
        var ran = Stopwatch.StartNew();
        string why;
        try
        {
            process();
            why = "the event session ended; another program may have stopped it (for example 'logman stop')";
        }
        catch (Exception ex)
        {
            why = $"{ex.GetType().Name}: {ex.Message}";
        }
        if (disposed()) return;

        if (ran.Elapsed >= HealthyRun) Volatile.Write(ref _restarts, 0);
        int attempt = Interlocked.Increment(ref _restarts);
        DateTime at = _now();
        string when = at.ToLocalTime().ToString("HH:mm");

        if (attempt > _maxRestarts)
        {
            _health = new MonitorHealth(_name, MonitorState.Down,
                $"{_name} stopped at {when} and was not restarted after {_maxRestarts} attempts ({why})", at, _core);
            _log.Error($"{_name} stopped and will NOT be restarted ({_maxRestarts} attempts used): {why}. " +
                       "It sees nothing until BruceEDR is stopped and started again.");
            return;
        }

        TimeSpan pause = _delay(attempt);
        _health = new MonitorHealth(_name, MonitorState.Restarting,
            $"{_name} stopped at {when} ({why}); restarting (attempt {attempt} of {_maxRestarts})", at, _core);
        _log.Error($"{_name} stopped: {why}. Restarting in {pause.TotalSeconds:0} s (attempt {attempt} of {_maxRestarts}).");
        _sleep(pause);
        if (disposed()) return;

        try
        {
            // Running first: restart() starts the next pump thread last, and if that one fails at
            // once its own report must not be overwritten by this one.
            _health = new MonitorHealth(_name, MonitorState.Running, "", null, _core);
            restart();
            _log.Info($"{_name} restarted");
        }
        catch (Exception ex)
        {
            _health = new MonitorHealth(_name, MonitorState.Down,
                $"{_name} stopped at {when} and could not be restarted ({ex.Message})", at, _core);
            _log.Error($"{_name} could not be restarted: {ex.GetType().Name}: {ex.Message}. It sees nothing until " +
                       "BruceEDR is stopped and started again.");
        }
    }
}
