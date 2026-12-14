namespace BruceEDR.Security.Samples;

/// <summary>
/// The per-minute and per-day caps of one service, enforced on BruceEDR's side before a request leaves the PC. A
/// request that would break the minute cap waits for a free slot (and says so); one that would break the day cap is
/// dropped (and says so). Every request counts: a lookup, an upload, and each poll of an upload's analysis.
/// <para>
/// The honest limits of it: the count lives in this process, so the agent, the desktop app and a command line run each
/// keep their own; and the day is the UTC day. The service's own quota is the one that finally decides, and a refusal
/// from it is reported as such.
/// </para>
/// </summary>
public sealed class SampleRateLimiter
{
    private readonly object _gate = new();
    private readonly Func<DateTime> _now;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly Queue<DateTime> _lastMinute = new();
    private DateTime _day = DateTime.MinValue;
    private int _usedToday;

    /// <param name="now">UTC now. A test clock in tests.</param>
    /// <param name="delay">Waits; a test advances its clock instead of sleeping.</param>
    public SampleRateLimiter(Func<DateTime>? now = null, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _now = now ?? (() => DateTime.UtcNow);
        _delay = delay ?? ((t, ct) => Task.Delay(t, ct));
    }

    /// <summary>Requests counted today (UTC).</summary>
    public int UsedToday
    {
        get { lock (_gate) { Roll(_now()); return _usedToday; } }
    }

    /// <summary>
    /// Takes one slot. Waits while the minute is full, telling <paramref name="say"/> how long; returns why not when the
    /// day is full (nothing is sent then), or when <paramref name="maxWait"/> would be passed. Null means "go".
    /// </summary>
    public async Task<string?> AcquireAsync(string service, int perMinute, int perDay, TimeSpan maxWait,
        Action<string>? say, CancellationToken ct)
    {
        TimeSpan waited = TimeSpan.Zero;
        while (true)
        {
            TimeSpan wait;
            lock (_gate)
            {
                var now = _now();
                Roll(now);
                if (_usedToday >= perDay)
                    return $"the {service} limit of {perDay} requests a day (UTC) that BruceEDR keeps to is reached, so this request " +
                           "was not sent. It can be made again tomorrow, or raise dailyLimit for a paid key";
                while (_lastMinute.Count > 0 && now - _lastMinute.Peek() >= TimeSpan.FromMinutes(1)) _lastMinute.Dequeue();
                if (_lastMinute.Count < perMinute)
                {
                    _lastMinute.Enqueue(now);
                    _usedToday++;
                    return null;
                }
                wait = _lastMinute.Peek() + TimeSpan.FromMinutes(1) - now;
                if (wait <= TimeSpan.Zero) wait = TimeSpan.FromMilliseconds(1);
            }
            if (waited + wait > maxWait)
                return $"the {service} limit of {perMinute} requests a minute is in use, and waiting for a free slot would take longer " +
                       $"than {(int)maxWait.TotalSeconds} s, so this request was not sent";
            say?.Invoke($"Waiting {Math.Ceiling(wait.TotalSeconds):0} s for a free slot: BruceEDR keeps to {perMinute} {service} requests a minute.");
            await _delay(wait, ct).ConfigureAwait(false);
            waited += wait;
        }
    }

    private void Roll(DateTime now)
    {
        if (now.Date == _day) return;
        _day = now.Date;
        _usedToday = 0;
    }
}
