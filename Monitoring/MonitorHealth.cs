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

    /// <summary>Events Windows threw away before this source could read them, since it was started: what they said was never scored.</summary>
    public long EventsLost { get; init; }

    /// <summary>
    /// Whole buffers Windows threw away because this source read too slowly. Each held many events and Windows does not say how many, so
    /// they are counted apart from <see cref="EventsLost"/>.
    /// </summary>
    public long BuffersLost { get; init; }
}

/// <summary>Implemented by every monitor that can stop on its own after a successful start.</summary>
public interface IMonitorHealth
{
    MonitorHealth Health { get; }

    /// <summary>What this source does not see although it runs (its weaker fallback is in use), in one sentence; null when nothing is missing.</summary>
    string? CoverageGap => null;

    /// <summary>Asks Windows how many events were thrown away. The host calls it on a timer, never for an event.</summary>
    void CheckLostEvents() { }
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

    /// <summary>After this many checks without a new loss the next one is a new episode and is said again.</summary>
    internal const int QuietChecks = 10;

    private long _lost, _lostSeen;      // all sessions of this pump, and what the present session said last
    private long _buffers, _buffersSeen;
    private int _lossyFor;              // checks left until the episode counts as over; 0 when none is open
    private int _checkingLost;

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

    public MonitorHealth Health
    {
        get
        {
            long lost = Interlocked.Read(ref _lost), buffers = Interlocked.Read(ref _buffers);
            return lost > 0 || buffers > 0 ? _health with { EventsLost = lost, BuffersLost = buffers } : _health;
        }
    }

    /// <summary>Restarts attempted since the last healthy run.</summary>
    internal int Restarts => Volatile.Read(ref _restarts);

    /// <summary>Marks the source down for a reason found outside the pump (events it cannot read).</summary>
    public void MarkDown(string problem)
    {
        if (_health.State == MonitorState.Down) return;
        _health = new MonitorHealth(_name, MonitorState.Down, problem, _now(), _core);
    }

    /// <summary>
    /// Adds what Windows threw away since the last check to the count, and warns once for each episode. A session's buffers fill when
    /// events come faster than they are read, which a flood made on purpose does too, and until now the source read as healthy while
    /// process starts or Run key writes were missing. <paramref name="read"/> gives the session's own total, which begins again at 0
    /// with a new session. <paramref name="readBuffers"/> gives the same for whole buffers that were full and never read: a different
    /// count, because nobody knows how many events were in them.
    /// </summary>
    public void CheckLost(Func<long?> read, Func<long?>? readBuffers = null)
    {
        if (Interlocked.Exchange(ref _checkingLost, 1) == 1) return;   // the last check still waits for Windows
        try
        {
            long? events, buffers = null;
            try { events = read(); }
            catch { return; }   // the session is ending or restarting: the pump reports that
            try { buffers = readBuffers?.Invoke(); } catch { }
            if (events is null && buffers is null) return;
            long more = Grown(events, ref _lostSeen), moreBuffers = Grown(buffers, ref _buffersSeen);
            if (more <= 0 && moreBuffers <= 0)
            {
                if (_lossyFor > 0) _lossyFor--;
                return;
            }
            long all = Interlocked.Add(ref _lost, more), allBuffers = Interlocked.Add(ref _buffers, moreBuffers);
            bool said = _lossyFor > 0;
            _lossyFor = QuietChecks;
            if (!said)
                _log.Warn($"{_name}: Windows threw away " +
                          (more > 0 ? $"{more} event(s) that came faster than they could be read ({all} since monitoring began)" : "") +
                          (more > 0 && moreBuffers > 0 ? " and " : "") +
                          (moreBuffers > 0 ? $"{moreBuffers} whole buffer(s) that were not read in time ({allBuffers} since monitoring began); each held " +
                                             "many events, and Windows does not say how many" : "") +
                          ". What happened in that time may be missing. The status shows the count as it grows.");
        }
        finally { Volatile.Write(ref _checkingLost, 0); }
    }

    private static long Grown(long? now, ref long seen)
    {
        if (now is not { } total) return 0;
        long more = total >= seen ? total - seen : total;
        seen = total;
        return more;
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
