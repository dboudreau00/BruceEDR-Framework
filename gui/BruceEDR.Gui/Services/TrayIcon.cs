using System.Windows;

namespace BruceEDR.Gui.Services;

/// <summary>
/// Tray icon so the agent can keep monitoring with the window out of the way.
/// Wraps a WinForms <see cref="System.Windows.Forms.NotifyIcon"/> (WPF has no native
/// tray support). All WinForms types are fully qualified: the project removes the
/// implicit <c>System.Windows.Forms</c> using so WPF's MessageBox/Application/Clipboard
/// stay unambiguous everywhere else.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    private readonly System.Windows.Forms.NotifyIcon _icon;
    private readonly Window _window;
    private readonly Func<bool> _isLive;
    private readonly Func<ViewModels.ServiceWatchState>? _service;
    private bool _hiddenBalloonShown;   // educate once, then stay quiet
    private bool _disposed;
    private int _balloonPid;             // the process the balloon on screen is about, 0 when it is about BruceEDR itself

    /// <summary>Raised when the balloon is clicked, with the pid it was about (0 for none). The window has already been brought forward.</summary>
    public event Action<int>? BalloonClicked;

    /// <param name="isLive">Whether an engine is running. The tray must never claim to be
    /// watching while the app sits on its set-up screen or after Stop.</param>
    /// <param name="service">What the BruceEDR service is doing, for the balloon shown when the window hides with no engine
    /// in this app: "nothing is being watched" is untrue while the service monitors the PC.</param>
    public TrayIcon(Window window, Func<bool> isLive, Func<ViewModels.ServiceWatchState>? service = null)
    {
        _window = window;
        _isLive = isLive;
        _service = service;

        var menu = new System.Windows.Forms.ContextMenuStrip();
        menu.Items.Add("Open BruceEDR", null, (_, _) => Restore());
        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => _window.Close());

        _icon = new System.Windows.Forms.NotifyIcon
        {
            Text = ViewModels.TrayTooltip.Starting,   // no claim until the window has read the state (MainWindow.UpdateTrayStatus)
            ContextMenuStrip = menu,
            Visible = true,
        };
        _icon.DoubleClick += (_, _) => Restore();
        _icon.BalloonTipClicked += (_, _) =>
        {
            Restore();
            try { BalloonClicked?.Invoke(_balloonPid); }
            catch (Exception ex) { AppLog.Error("tray balloon click", ex); }
        };

        try
        {
            var uri = new Uri("pack://application:,,,/BruceEDR.Gui;component/Assets/bruce.ico");
            using var stream = System.Windows.Application.GetResourceStream(uri)?.Stream;
            if (stream is not null) _icon.Icon = new System.Drawing.Icon(stream, System.Windows.Forms.SystemInformation.SmallIconSize);   // the frame that fits this screen's scaling, not always the 16 px one
        }
        catch (Exception ex) { AppLog.Error("tray icon load", ex); }
    }

    /// <summary>Hide the window to the tray (called on minimize when the pref is on).</summary>
    public void HideToTray()
    {
        try
        {
            _window.Hide();
            if (!_isLive())
            {
                var service = _service?.Invoke();
                if (service is { EngineElsewhere: true })
                    Notify(service.Short, service.Headline + " This app is in the tray and runs no engine of its own. Double-click the tray icon to reopen it.");
                else
                    Notify("Not monitoring", "BruceEDR is in the tray but nothing is being watched. Double-click the tray icon to set it up and start it.");
            }
            else if (!_hiddenBalloonShown)
            {
                _hiddenBalloonShown = true;
                Notify("Still monitoring", "BruceEDR keeps watching from the tray. Double-click the tray icon to reopen.");
            }
        }
        catch (Exception ex) { AppLog.Error("hide to tray", ex); }
    }

    /// <summary>Balloon notification (containments, monitor loss). Best-effort. A click brings the window forward and reports <paramref name="pid"/>.</summary>
    public void Notify(string title, string message, int pid = 0)
    {
        if (_disposed) return;
        _balloonPid = pid;
        try { _icon.ShowBalloonTip(4000, title, message, System.Windows.Forms.ToolTipIcon.Warning); }
        catch (Exception ex) { AppLog.Error("tray notify", ex); }
    }

    /// <summary>Tooltip text; NotifyIcon caps it at 127 characters, so keep it short. One sentence (ViewModels/Shell/TrayTooltip.cs).</summary>
    public void SetStatus(string text)
    {
        if (_disposed) return;
        try { _icon.Text = text.Length > 120 ? text[..120] : text; }
        catch (Exception ex) { AppLog.Error("tray status", ex); }
    }

    public bool WindowIsHidden => !_window.IsVisible;

    private void Restore()
    {
        try
        {
            _window.Show();
            if (_window.WindowState == WindowState.Minimized)
                _window.WindowState = WindowState.Normal;
            _window.Activate();
        }
        catch (Exception ex) { AppLog.Error("tray restore", ex); }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _icon.Visible = false; _icon.Dispose(); } catch { }
    }
}
