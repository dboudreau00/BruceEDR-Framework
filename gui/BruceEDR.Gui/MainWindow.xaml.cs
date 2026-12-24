using System.IO;
using System.Windows;
using BruceEDR.Gui.Services;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly UiState _ui;
    private TrayIcon? _tray;
    private bool _closeAnswered;    // "Stop monitoring and close" was chosen: the next Close goes through
    private bool _askingToClose;
    // Which alerts become a balloon (one per program every few minutes, one summary for a burst, only while hidden), and the timer
    // that turns a held burst into its summary.
    private readonly AlertThrottle _alerts = new();
    private System.Windows.Threading.DispatcherTimer? _alertTimer;

    private void CanFindPage(object sender, System.Windows.Input.CanExecuteRoutedEventArgs e)
        => e.CanExecute = Pages is { IsVisible: true, IsEnabled: true } && !Dialogs.IsOpen;

    private async void FindPage(object sender, System.Windows.Input.ExecutedRoutedEventArgs e)
    {
        // The Learn modules, lessons, rule challenges and incidents are listed after the tabs once the Learn pages have been read.
        if (!_vm.Learn.IsLoaded) _ = _vm.Learn.EnsureLoadedAsync();
        var finder = new Views.PageFinder(Pages, _vm.Learn.FinderEntries);
        bool chosen = await Dialogs.ShowAsync(finder, finder.InitialFocus) && Pages.IsEnabled;
        if (chosen && finder.Target.Length > 0)
            _ = OpenLearnTargetAsync(finder.Target);
        else if (chosen && finder.Destination is { IsEnabled: true } page)
        {
            Pages.SetCurrentValue(System.Windows.Controls.Primitives.Selector.SelectedItemProperty, page);
            page.Focus();
        }
    }

    /// <summary>Opens the Learn line the finder chose (the view model shows the Learn tab); if it cannot be opened, the Learn tab says why.</summary>
    private async Task OpenLearnTargetAsync(string target)
    {
        if (!await _vm.Learn.OpenTargetAsync(target)) _vm.SelectedTabIndex = MainViewModel.LearnTabIndex;
    }

    /// <summary>Below 1080 DIP of window width the rail is an icon column. Everything inside the window reads the flag (Nav.Compact).</summary>
    private void OnShellSizeChanged(object sender, SizeChangedEventArgs e)
        => SetValue(Views.Nav.CompactProperty, RailLayout.IsCompact(e.NewSize.Width));

    public MainWindow()
    {
        InitializeComponent();
        Views.Nav.ApplyRail(Pages);   // the rail's order and groups; the TabItems keep their positions
        TitleBar.UseAppColours(this);
        string configPath = ResolveConfigPath(Environment.GetCommandLineArgs());
        _ui = UiState.Load();
        _vm = new MainViewModel(configPath, _ui);
        DataContext = _vm;
        // The Learn pages ask their questions and pick a rule file through this window, so a dialog opens over it. Opening a page
        // from a link or the finder selects the Learn tab (Learn.ShowRequested, wired in MainViewModel).
        _vm.Learn.Confirmer = question => Task.FromResult(Views.LearnDialogs.Ask(this, question));
        _vm.Learn.RuleFilePicker = () => Views.LearnDialogs.PickRuleFile(this);

        RestorePlacement();
        // A position saved by 3.9.3 (layout 5) names the same page here; one from an older layout is not read (TabLayouts).
        _vm.SelectedTabIndex = TabLayouts.Restore(_ui.TabLayout, _ui.LastTabIndex, MainViewModel.TabLayoutVersion,
            MainViewModel.TabCount, MainViewModel.DashboardTabIndex);
        _vm.Settings.AttachUiState(_ui);

        Loaded += (_, _) =>
        {
            try
            {
                // A replay is live in the window and watches nothing on this PC, so the tray is told about the engine, not the replay.
                _tray = new TrayIcon(this, () => _vm.EngineLiveHere, () => _vm.ServiceWatch);
                UpdateTrayStatus();
                _vm.PropertyChanged += (_, e) =>
                {
                    if (e.PropertyName is nameof(MainViewModel.IsLive) or nameof(MainViewModel.IsMonitorOnly) or nameof(MainViewModel.ServiceWatch))
                        UpdateTrayStatus();
                };
                _vm.Scout.PropertyChanged += (_, e) =>
                {
                    if (e.PropertyName is nameof(ScoutViewModel.TrayLine)) UpdateTrayStatus();
                };
                _vm.AlertRaised += OnAlert;
                _alertTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
                _alertTimer.Tick += (_, _) => FlushAlerts();
                _alertTimer.Start();
                // The balloon says "pid N name: ..."; a click on it opens that process on the Dashboard.
                _tray.BalloonClicked += pid => { if (pid > 0) _vm.ShowProcessOnDashboard(pid); };
                // Deliberately no Start here: the window opens on the set-up stage and
                // nothing is monitored until the operator presses Start.
            }
            catch (Exception ex) { AppLog.Error("window start", ex); }
        };
        StateChanged += (_, _) =>
        {
            // Minimize keeps monitoring from the tray instead of cluttering the taskbar.
            if (WindowState == WindowState.Minimized && _ui.MinimizeToTray && _tray is not null)
                _tray.HideToTray();
        };
        Closing += (_, e) =>
        {
            // Closing stops this app's engine (usage review U6): ask first, in a card, and keep monitoring unless told otherwise.
            if (ClosePrompt.ShouldAsk(_vm.EngineLiveHere, _vm.IsReplay, _closeAnswered))
            {
                e.Cancel = true;
                // After this event: a window that is closing may not be shown (the tray's Exit closes a hidden one) or closed again.
                Dispatcher.BeginInvoke(new Action(() => _ = AskBeforeClosingAsync()));
                return;
            }
            // Closing stops the engine, which never resumes what it suspended. (Answered "stop and close": asked already.)
            if (!_closeAnswered && !_vm.IsReplay && !_vm.ConfirmLeavingFrozen("Close BruceEDR")) { e.Cancel = true; return; }
            SavePlacement();
        };
        Closed += (_, _) =>
        {
            try { _vm.AlertRaised -= OnAlert; _alertTimer?.Stop(); _tray?.Dispose(); }
            catch (Exception ex) { AppLog.Error("tray dispose", ex); }
            try { _vm.Dispose(); }
            catch (Exception ex) { AppLog.Error("window close", ex); }
        };
    }

    /// <summary>
    /// bruce.config.json beside the exe, or the path after --config. BruceEDR.exe forwards an
    /// explicit --config when a bare launch opens this app, so an old shortcut keeps its config.
    /// </summary>
    private static string ResolveConfigPath(string[] args)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (string.Equals(args[i], "--config", StringComparison.OrdinalIgnoreCase))
                return Path.GetFullPath(args[i + 1]);
        return Path.Combine(AppContext.BaseDirectory, "bruce.config.json");
    }

    private void UpdateTrayStatus()
    {
        // One sentence from the real state (TrayTooltip): with no engine in this app it says what the service is doing, not "not
        // monitoring" while it monitors the PC, and Scout's own switch follows after a semicolon.
        _tray?.SetStatus(TrayTooltip.Compose(_vm.EngineLiveHere, _vm.IsMonitorOnly, _vm.ServiceWatch.TrayLine, _vm.Scout.TrayLine));
    }

    /// <summary>The unlock box in the lockdown banner: the password goes to the service and is never kept, logged or shown.</summary>
    private void OnUnlockClick(object sender, RoutedEventArgs e)
    {
        string password = UnlockBox.Password;
        UnlockBox.Clear();
        _vm.Scout.Unlock(password);
    }

    private void OnUnlockBoxKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key != System.Windows.Input.Key.Enter) return;
        OnUnlockClick(sender, e);
        e.Handled = true;
    }

    /// <summary>
    /// Closing while this app's engine monitors: keep monitoring in the tray (the default), stop monitoring and close, or cancel. The
    /// check for processes BruceEDR suspended runs once "stop and close" is chosen, before anything stops, so keeping monitoring
    /// never resumes anything. The window is brought back first when it was in the tray (the tray's Exit).
    /// </summary>
    private async Task AskBeforeClosingAsync()
    {
        if (_askingToClose) return;
        _askingToClose = true;
        try
        {
            if (!IsVisible) Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            Activate();
            int? pressed = await Views.ChoiceCard.AskAsync(this, ClosePrompt.Title, ClosePrompt.Message, ClosePrompt.Labels,
                ClosePrompt.DefaultIndex, ClosePrompt.CancelIndex);
            switch (ClosePrompt.Choice(pressed))
            {
                case CloseChoice.KeepInTray:
                    KeepMonitoringInTray();
                    break;
                case CloseChoice.StopAndClose:
                    if (!_vm.ConfirmLeavingFrozen("Close BruceEDR")) return;   // its Cancel keeps monitoring
                    _closeAnswered = true;
                    Close();
                    break;
            }
        }
        catch (Exception ex) { AppLog.Error("close prompt", ex); }
        finally { _askingToClose = false; }
    }

    private void KeepMonitoringInTray()
    {
        // Without a tray icon there is no way back from a hidden window, so it is minimized instead.
        if (_tray is not null) _tray.HideToTray();
        else WindowState = WindowState.Minimized;
    }

    /// <summary>
    /// The one place that decides whether an alert interrupts (AlertThrottle): only while the window is hidden in the tray or
    /// minimized, not merely behind another window; one balloon per program every few minutes; one summary for a burst; and the
    /// Settings switch for detections. The Dashboard and Live events still list everything.
    /// </summary>
    private void OnAlert(string title, string message)
    {
        if (_tray is null) return;
        _alerts.Enabled = _vm.Settings.ShowDetectionNotifications;
        var balloon = _alerts.Offer(new TrayAlert(title, message, _vm.LastAlertPid, _vm.LastAlertProgram, _vm.LastAlertKind), WindowIsHidden);
        if (balloon is not null) _tray.Notify(balloon.Title, balloon.Message, balloon.Pid);
    }

    private void FlushAlerts()
    {
        if (_tray is null) return;
        _alerts.Enabled = _vm.Settings.ShowDetectionNotifications;
        if (_alerts.Flush(WindowIsHidden) is { } summary) _tray.Notify(summary.Title, summary.Message, summary.Pid);
    }

    private bool WindowIsHidden => !IsVisible || WindowState == WindowState.Minimized;

    private void RestorePlacement()
    {
        try
        {
            if (_ui.WindowWidth >= 400 && _ui.WindowHeight >= 300)
            {
                Width = _ui.WindowWidth;
                Height = _ui.WindowHeight;
            }
            if (!double.IsNaN(_ui.WindowLeft) && !double.IsNaN(_ui.WindowTop))
            {
                // Only restore a position that is still on a connected screen, so an
                // unplugged monitor can never strand the window off-screen.
                var vs = new Rect(SystemParameters.VirtualScreenLeft, SystemParameters.VirtualScreenTop,
                                  SystemParameters.VirtualScreenWidth, SystemParameters.VirtualScreenHeight);
                var candidate = new Rect(_ui.WindowLeft, _ui.WindowTop, Math.Max(Width, 200), Math.Max(Height, 120));
                if (vs.IntersectsWith(candidate))
                {
                    WindowStartupLocation = WindowStartupLocation.Manual;
                    Left = _ui.WindowLeft;
                    Top = _ui.WindowTop;
                }
            }
            if (_ui.WindowMaximized) WindowState = WindowState.Maximized;
        }
        catch (Exception ex) { AppLog.Error("restore placement", ex); }
    }

    private void SavePlacement()
    {
        try
        {
            var b = RestoreBounds;   // normal-state bounds even when currently maximized
            if (b.Width >= 400 && b.Height >= 300)
            {
                _ui.WindowLeft = b.Left;
                _ui.WindowTop = b.Top;
                _ui.WindowWidth = b.Width;
                _ui.WindowHeight = b.Height;
            }
            _ui.WindowMaximized = WindowState == WindowState.Maximized;
            _ui.LastTabIndex = _vm.SelectedTabIndex;
            _ui.TabLayout = MainViewModel.TabLayoutVersion;
            _ui.Save();
        }
        catch (Exception ex) { AppLog.Error("save placement", ex); }
    }
}
