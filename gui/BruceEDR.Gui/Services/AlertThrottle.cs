namespace BruceEDR.Gui.Services;

// Plain C#, no WPF or WinForms types: the test project compiles this file itself (see BruceEDR.Tests.csproj) and runs it on a manual
// clock. MainWindow.OnAlert is the one caller; the tray icon only shows what this returns.

/// <summary>What an alert is about, which decides how it is limited.</summary>
public enum AlertKind
{
    /// <summary>About BruceEDR itself (monitoring stopped, events are lost): always shown while the window is hidden.</summary>
    Health,
    /// <summary>A verdict on a program.</summary>
    Detection,
    /// <summary>What the response did to that program (contained, or failed to): news the verdict balloon could not carry.</summary>
    Response,
}

/// <summary>One alert the window was asked to raise.</summary>
public sealed record TrayAlert(string Title, string Message, int Pid, string Program, AlertKind Kind);

/// <summary>One balloon to show. <see cref="Pid"/> is what a click on it opens (0: only bring the window forward).</summary>
public sealed record TrayBalloon(string Title, string Message, int Pid);

/// <summary>
/// Decides which alerts become a tray balloon. A false positive that starts every few minutes, or the burst of verdicts right after
/// Start, used to raise one balloon per process whenever the window was merely unfocused. Now:
///  - nothing while the window is on screen: only when it is hidden in the tray or minimized;
///  - at most one balloon per program (its image path) every <see cref="PerProgram"/>; a later balloon for the same program is shown
///    only when it says more (the response after the verdict);
///  - after a balloon, detections of other programs within <see cref="Burst"/> are held and summed up once ("3 more detections");
///  - <see cref="Enabled"/> off (Settings, "Show a notification for new detections") stops detection balloons, never health ones.
/// The Dashboard and Live events still list everything; this only decides what interrupts.
/// </summary>
public sealed class AlertThrottle
{
    public static readonly TimeSpan PerProgram = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan Burst = TimeSpan.FromSeconds(30);
    private const int Remember = 512;

    private readonly Func<DateTime> _clock;
    private readonly Dictionary<string, (DateTime At, AlertKind Told)> _programs = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _held = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _lastShown = DateTime.MinValue;

    public AlertThrottle(Func<DateTime>? clock = null) => _clock = clock ?? (() => DateTime.UtcNow);

    /// <summary>Detection balloons on or off. Health balloons are not affected.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Detections held back since the last balloon, still to be summed up.</summary>
    public int Held => _held.Count;

    /// <summary>The balloon to show for <paramref name="alert"/> now, or null.</summary>
    public TrayBalloon? Offer(TrayAlert alert, bool windowHidden)
    {
        if (!windowHidden) return null;
        if (alert.Kind == AlertKind.Health) return new TrayBalloon(alert.Title, alert.Message, 0);
        if (!Enabled) return null;

        var now = _clock();
        string key = KeyOf(alert);
        if (_programs.TryGetValue(key, out var seen) && now - seen.At < PerProgram)
        {
            // Told about this program already. Only what the response did is news worth a second balloon, and only once.
            if (alert.Kind <= seen.Told || _held.Contains(key)) return null;
            _programs[key] = (seen.At, alert.Kind);
            _lastShown = now;
            return new TrayBalloon(alert.Title, alert.Message, alert.Pid);
        }

        _programs[key] = (now, alert.Kind);
        Forget(now);
        if (now - _lastShown < Burst)
        {
            _held.Add(key);
            return null;
        }
        _lastShown = now;
        if (_held.Count == 0) return new TrayBalloon(alert.Title, alert.Message, alert.Pid);
        string more = MoreText(_held.Count);
        _held.Clear();
        return new TrayBalloon(alert.Title, alert.Message + " And " + more + " since the last notification.", alert.Pid);
    }

    /// <summary>
    /// Called on the window's timer: once the burst has passed, the held detections become one balloon. Nothing while the window is
    /// on screen (the Dashboard shows them), and the held ones are then dropped.
    /// </summary>
    public TrayBalloon? Flush(bool windowHidden)
    {
        if (_held.Count == 0) return null;
        if (!windowHidden || !Enabled)
        {
            _held.Clear();
            return null;
        }
        var now = _clock();
        if (now - _lastShown < Burst) return null;
        int count = _held.Count;
        _held.Clear();
        _lastShown = now;
        string title = MoreText(count);
        return new TrayBalloon(char.ToUpperInvariant(title[0]) + title[1..],
            $"BruceEDR flagged {count} more program{(count == 1 ? "" : "s")} while the window was hidden. Open it to see them on the Dashboard.", 0);
    }

    private static string MoreText(int count) => count == 1 ? "1 more detection" : $"{count} more detections";

    private static string KeyOf(TrayAlert a)
        => !string.IsNullOrWhiteSpace(a.Program) ? a.Program.Trim()
         : a.Pid > 0 ? "pid " + a.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture)
         : a.Title;

    /// <summary>Keeps the memory bounded: programs not heard from for longer than the limit are forgotten.</summary>
    private void Forget(DateTime now)
    {
        if (_programs.Count <= Remember) return;
        foreach (var old in _programs.Where(kv => now - kv.Value.At >= PerProgram).Select(kv => kv.Key).ToList())
            _programs.Remove(old);
    }
}
