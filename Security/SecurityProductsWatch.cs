namespace BruceEDR.Security;

/// <summary>
/// Keeps the running agent's picture of the installed security products: one look when monitoring starts, then one
/// every few minutes, each on a background thread so the status the desktop app and the control API read never waits
/// on WMI. The first look is written to the log, and so is every change after it (a product switched off, definitions
/// gone stale), because that is when an operator needs to hear about it.
/// </summary>
public sealed class SecurityProductWatch : IDisposable
{
    internal static readonly TimeSpan DefaultInterval = TimeSpan.FromMinutes(5);
    /// <summary>
    /// How long after the start "nothing protects this PC" is held back while the look is repeated: at boot the antivirus reports to the
    /// Windows Security Center some seconds after services start, and every restart of the PC logged a warning that was not true.
    /// </summary>
    internal static readonly TimeSpan FirstAnswerWait = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan FirstAnswerRetry = TimeSpan.FromSeconds(5);

    private readonly ISecurityProductProbe _probe;
    private readonly Action<string> _info;
    private readonly Action<string> _warn;
    private readonly TimeSpan _interval;
    private readonly object _gate = new();
    private readonly Func<DateTime> _utcNow;
    private DateTime? _startedUtc;
    private Timer? _timer;
    private volatile SecurityProductReport _latest = SecurityProductReport.NotChecked;
    private string _lastSaid = "";
    private bool _disposed;

    public SecurityProductWatch(ISecurityProductProbe probe, Action<string> info, Action<string> warn, TimeSpan? interval = null,
        Func<DateTime>? utcNow = null)
    {
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        _probe = probe;
        _info = info;
        _warn = warn;
        _interval = interval ?? DefaultInterval;
    }

    /// <summary>The last look, without asking Windows again. <see cref="SecurityProductReport.NotChecked"/> before the first.</summary>
    public SecurityProductReport Latest => _latest;

    /// <summary>Starts looking in the background. Safe to call more than once.</summary>
    public void Start()
    {
        lock (_gate)
        {
            if (_disposed || _timer is not null) return;
            _startedUtc = _utcNow();
            _timer = new Timer(_ => Refresh(), null, TimeSpan.Zero, _interval);
        }
    }

    /// <summary>One look, now, on the caller's thread. Logs the first result and any change since the last one.</summary>
    internal void Refresh()
    {
        SecurityProductReport report;
        try { report = _probe.Detect(); }
        catch (Exception ex)
        {
            report = new SecurityProductReport(Array.Empty<SecurityProductInfo>(),
                $"the security products could not be read ({ex.GetType().Name}: {ex.Message})", DateTime.UtcNow);
        }

        lock (_gate)
        {
            if (_disposed) return;
            _latest = report;
            // Nothing said yet, nothing protecting, and only just started: look again shortly before saying so.
            if (_lastSaid.Length == 0 && !report.AnyEnabled && _startedUtc is { } started && _utcNow() - started < FirstAnswerWait)
            {
                _timer?.Change(FirstAnswerRetry, _interval);
                return;
            }
            string said = string.Join("\n", Describe(report));
            if (said == _lastSaid) return;
            bool first = _lastSaid.Length == 0;
            _lastSaid = said;
            foreach (var line in Describe(report))
            {
                string text = "security products: " + (first ? "" : "changed: ") + line.Text;
                if (line.Warning) _warn(text); else _info(text);
            }
        }
    }

    /// <summary>The lines a report is told in: one per product, a warning for one that is not protecting, then the note.</summary>
    internal static IReadOnlyList<(string Text, bool Warning)> Describe(SecurityProductReport report)
    {
        var lines = new List<(string, bool)>();
        foreach (var p in report.Products)
            lines.Add((p.Summary + $" (from {p.Source})", false));
        if (report.Products.Count == 0)
            lines.Add((report.Note.Length > 0 ? report.Note : "no antivirus product was found", true));
        else
        {
            if (!report.AnyEnabled)
                lines.Add(("none of the products found says it is protecting this PC. BruceEDR watches behaviour; it is not " +
                           "an antivirus and does not scan files for known malware", true));
            if (report.Note.Length > 0) lines.Add((report.Note, false));
        }
        return lines;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            try { _timer?.Dispose(); } catch { }
            _timer = null;
        }
    }
}
