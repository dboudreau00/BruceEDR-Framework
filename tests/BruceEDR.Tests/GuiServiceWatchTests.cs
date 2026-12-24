using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Issue 67: with the BruceEDR service running and the desktop app open without its own engine, the dashboard said
/// "Not monitoring. Nothing is being checked." while the service was watching every process. What the window says with no engine
/// of its own is decided in ViewModels/Status/ServiceWatch.cs (compiled into this project, see the csproj); these run it with a
/// fake service and a heartbeat file in a temp folder, and then pin the wiring of the window to it.
/// </summary>
public class GuiServiceWatchTests
{
    private sealed class FakeProbe : IServiceProbe
    {
        public bool Running;
        public bool Throws;
        public string? Asked;
        public bool IsRunning(string serviceName)
        {
            Asked = serviceName;
            if (Throws) throw new InvalidOperationException("the service manager did not answer");
            return Running;
        }
    }

    private sealed class Temp : IDisposable
    {
        public readonly string Dir = Path.Combine(Path.GetTempPath(), "svc-watch-" + Guid.NewGuid().ToString("N"));
        public Temp() => Directory.CreateDirectory(Dir);
        public string File(string name) => Path.Combine(Dir, name);
        public void Dispose() { try { Directory.Delete(Dir, true); } catch { /* a temp folder */ } }
    }

    private static readonly DateTimeOffset Now = new(2026, 12, 12, 9, 0, 0, TimeSpan.Zero);

    private static ServiceWatchSettings Settings(Temp t, int stale = 30)
        => new("BruceEDR", t.File("heartbeat"), t.File(Path.Combine("state", "heartbeat")), stale, t.File("incidents.jsonl"));

    private static void Beat(string path, DateTimeOffset at)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, at.ToUnixTimeSeconds().ToString());
    }

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    // -------------------------------------------------------------- what is said
    [Fact]
    public void With_No_Service_Running_Nothing_Is_Being_Checked()
    {
        using var t = new Temp();
        Beat(t.File("heartbeat"), Now);                                  // a file a stopped service left behind proves nothing
        var state = ServiceWatch.Read(Settings(t), new FakeProbe { Running = false }, Now);

        Assert.Equal(ServiceWatchKind.NotRunning, state.Kind);
        Assert.Equal("Not monitoring. Nothing is being checked.", state.Headline);
        Assert.Equal("Not monitoring", state.Short);
        Assert.Equal("Nothing is being monitored.", state.IdleSentence);
        Assert.Equal("BruceEDR: not monitoring", state.TrayLine);
        Assert.False(state.HasDetail);
        Assert.False(state.CanShowEvents);
    }

    [Fact]
    public void A_Running_Service_With_A_Fresh_Heartbeat_Is_Monitoring_And_The_Window_Says_Where_Its_Events_Are()
    {
        using var t = new Temp();
        Beat(t.File("heartbeat"), Now.AddSeconds(-4));
        var probe = new FakeProbe { Running = true };
        var state = ServiceWatch.Read(Settings(t), probe, Now);

        Assert.Equal("BruceEDR", probe.Asked);
        Assert.Equal(ServiceWatchKind.Monitoring, state.Kind);
        Assert.Equal("The BruceEDR service is monitoring this PC.", state.Headline);
        Assert.DoesNotContain("Not monitoring", state.Headline + state.Detail + state.Short + state.IdleSentence, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Nothing is being", state.Headline + state.Detail + state.IdleSentence, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("runs no engine of its own", state.Detail);
        Assert.Contains("follows the service's event log", state.Detail);   // what the service finds reaches this window (U5)
        Assert.DoesNotContain("stay empty", state.Detail);
        Assert.Contains(t.File("incidents.jsonl"), state.Detail);        // where the service's events are
        Assert.Contains("Scout tab", state.Detail);
        Assert.Equal("Service is monitoring", state.Short);
        Assert.Equal("BruceEDR: the service is monitoring", state.TrayLine);
        Assert.Equal(t.File("incidents.jsonl"), state.EventsPath);
        Assert.True(state.CanShowEvents);
    }

    [Fact]
    public void A_Running_Service_With_A_Stale_Heartbeat_Is_Not_Called_Monitoring()
    {
        using var t = new Temp();
        Beat(t.File("heartbeat"), Now.AddMinutes(-5));
        var state = ServiceWatch.Read(Settings(t), new FakeProbe { Running = true }, Now);

        Assert.Equal(ServiceWatchKind.Unconfirmed, state.Kind);
        Assert.Equal("The BruceEDR service is running, but this app cannot confirm that it is monitoring.", state.Headline);
        Assert.Contains("5 minutes old", state.Detail);
        Assert.Contains(t.File("incidents.jsonl"), state.Detail);
        Assert.Equal("Service running, monitoring not confirmed", state.Short);
        Assert.True(state.CanShowEvents);
    }

    [Fact]
    public void A_Running_Service_With_No_Heartbeat_File_Is_Not_Called_Monitoring_And_The_Path_Is_Named()
    {
        using var t = new Temp();
        var state = ServiceWatch.Read(Settings(t), new FakeProbe { Running = true }, Now);

        Assert.Equal(ServiceWatchKind.Unconfirmed, state.Kind);
        Assert.Contains("could not be read (" + t.File("heartbeat") + ")", state.Detail);
    }

    [Fact]
    public void The_Stale_Limit_Is_The_Watchdogs_Own()
    {
        using var t = new Temp();
        Beat(t.File("heartbeat"), Now.AddSeconds(-30));
        Assert.Equal(ServiceWatchKind.Monitoring, ServiceWatch.Read(Settings(t, stale: 30), new FakeProbe { Running = true }, Now).Kind);
        Beat(t.File("heartbeat"), Now.AddSeconds(-31));
        Assert.Equal(ServiceWatchKind.Unconfirmed, ServiceWatch.Read(Settings(t, stale: 30), new FakeProbe { Running = true }, Now).Kind);
    }

    [Fact]
    public void The_Heartbeat_In_The_Fallback_Folder_Counts_And_The_Newer_File_Wins()
    {
        using var t = new Temp();
        // The service refused the configured folder and writes beside the agent; an old file still lies in the configured one.
        Beat(t.File("heartbeat"), Now.AddHours(-3));
        Beat(t.File(Path.Combine("state", "heartbeat")), Now.AddSeconds(-2));
        Assert.Equal(ServiceWatchKind.Monitoring, ServiceWatch.Read(Settings(t), new FakeProbe { Running = true }, Now).Kind);
    }

    [Fact]
    public void A_Service_Manager_That_Does_Not_Answer_Is_Not_A_Running_Service()
    {
        using var t = new Temp();
        Beat(t.File("heartbeat"), Now);
        Assert.Equal(ServiceWatchKind.NotRunning, ServiceWatch.Read(Settings(t), new FakeProbe { Throws = true }, Now).Kind);
    }

    [Fact]
    public void A_Heartbeat_Caught_In_The_Middle_Of_A_Write_Falls_Back_To_The_Files_Own_Time()
    {
        using var t = new Temp();
        File.WriteAllText(t.File("heartbeat"), "");                      // the service rewrites the file in place
        var age = ServiceWatch.HeartbeatAge(t.File("heartbeat"), DateTimeOffset.UtcNow);
        Assert.NotNull(age);
        Assert.True(age!.Value < TimeSpan.FromMinutes(1));
        Assert.Null(ServiceWatch.HeartbeatAge(t.File("missing"), Now));
        Assert.Null(ServiceWatch.HeartbeatAge("", Now));
        Beat(t.File("future"), Now.AddSeconds(20));                      // a clock that went back is not a negative age
        Assert.Equal(TimeSpan.Zero, ServiceWatch.HeartbeatAge(t.File("future"), Now));
    }

    [Fact]
    public void Reading_The_Service_Creates_And_Changes_Nothing()
    {
        using var t = new Temp();
        ServiceWatch.Read(Settings(t), new FakeProbe { Running = true }, Now);
        Assert.Empty(Directory.GetFileSystemEntries(t.Dir));             // no heartbeat folder is made just to look for one
    }

    // -------------------------------------------------------------- issue 88: the Dashboard's health row while the service is the engine
    [Fact]
    public void A_Running_Service_Brings_The_Suspension_Record_And_The_Scan_Queue_To_The_Dashboard()
    {
        using var t = new Temp();
        Beat(t.File("heartbeat"), Now.AddSeconds(-3));
        int asked = 0;
        var state = ServiceWatch.Read(Settings(t) with { ScansOnVerdict = true }, new FakeProbe { Running = true }, Now,
            () => { asked++; return ServiceWatch.ServiceHealth((3, 1), (2, 0L), automatic: true); });

        Assert.Equal(1, asked);
        var row = Assert.IsType<DashboardHealth>(state.Health);
        Assert.Equal("3 suspensions on record", row.RecoveryText);
        Assert.Contains("1 interrupted release(s) need manual review", row.RecoveryTip);
        Assert.True(row.NeedsAttention);                                   // the row turns amber
        Assert.Contains("2 queued", row.ScanText);

        // The same reading twice is the same state, so a poll every few seconds does not repaint the window.
        var again = ServiceWatch.Read(Settings(t) with { ScansOnVerdict = true }, new FakeProbe { Running = true }, Now,
            () => ServiceWatch.ServiceHealth((3, 1), (2, 0L), automatic: true));
        Assert.Equal(state, again);
    }

    [Fact]
    public void A_Stale_Heartbeat_Still_Shows_The_Record_And_No_Service_Shows_No_Row()
    {
        using var t = new Temp();
        Beat(t.File("heartbeat"), Now.AddMinutes(-10));
        var unconfirmed = ServiceWatch.Read(Settings(t), new FakeProbe { Running = true }, Now, () => ServiceWatch.ServiceHealth((0, 0), null, false));
        Assert.Equal(ServiceWatchKind.Unconfirmed, unconfirmed.Kind);
        Assert.Equal("0 suspensions on record", unconfirmed.Health!.RecoveryText);
        Assert.Equal("Antivirus queue unavailable", unconfirmed.Health.ScanText);

        bool asked = false;
        var stopped = ServiceWatch.Read(Settings(t), new FakeProbe { Running = false }, Now, () => { asked = true; return ServiceWatch.ServiceHealth((5, 0), null, false); });
        Assert.Null(stopped.Health);
        Assert.False(asked);                                                // nothing is read for a service that does not run
        Assert.Null(ServiceWatchState.NotRunning.Health);
    }

    [Fact]
    public void A_Record_That_Cannot_Be_Read_Is_Said_On_The_Row_Not_Shown_As_None()
    {
        using var t = new Temp();
        Beat(t.File("heartbeat"), Now);
        var unread = ServiceWatch.ServiceHealth(null, (0, 0L), automatic: false);
        Assert.Equal("Check recovery records", unread.RecoveryText);
        Assert.Contains(ServiceWatch.UnreadableRecord, unread.RecoveryWarning);
        Assert.True(unread.NeedsAttention);
        Assert.Contains("Automatic scans off", unread.ScanText);

        // A reader that throws fails closed the same way, with the scan switch from the config.
        var state = ServiceWatch.Read(Settings(t) with { ScansOnVerdict = true }, new FakeProbe { Running = true }, Now,
            () => throw new IOException("sharing violation"));
        Assert.Equal("Check recovery records", state.Health!.RecoveryText);
        Assert.True(state.Health.Automatic);
        Assert.True(ServiceWatchSettings.From(new BruceConfig { Integrations = { Scan = { SecondOpinion = SecondOpinionModes.OnVerdict } } }, t.Dir).ScansOnVerdict);
        Assert.False(ServiceWatchSettings.From(new BruceConfig { Integrations = { Scan = { SecondOpinion = SecondOpinionModes.Off } } }, t.Dir).ScansOnVerdict);
    }

    [Fact]
    public void The_Dashboard_Row_Reads_The_Service_While_This_App_Runs_No_Engine()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("get => _isLive ? _dashboardHealth : _serviceWatch.Health;", vm);
        int setter = vm.IndexOf("public ServiceWatchState ServiceWatch", StringComparison.Ordinal);
        Assert.Contains("OnPropertyChanged(nameof(DashboardHealth));", vm[setter..vm.IndexOf("public string EmptyListNote", setter, StringComparison.Ordinal)]);
        int live = vm.IndexOf("public bool IsLive", StringComparison.Ordinal);
        Assert.Contains("OnPropertyChanged(nameof(DashboardHealth));", vm[live..vm.IndexOf("private bool _isSetupOpen", live, StringComparison.Ordinal)]);

        // Read off the UI thread with the rest of the service state, from the files only.
        string watcher = Gui("Services", "ServiceWatcher.cs");
        Assert.Contains("ServiceWatch.ServiceHealth(BruceEDR.Response.SuspendLedger.Peek(), BruceEDR.Security.AvBridgeNotice.Queue(), s.ScansOnVerdict,", watcher);
        Assert.Contains("BridgeCommand.Installed));", watcher);   // the queue is left off the row when the bridge is not installed (U14)

        string dash = Gui("Views", "DashboardView.xaml");
        Assert.Contains("<DataTrigger Binding=\"{Binding DashboardHealth}\" Value=\"{x:Null}\">", dash);
        Assert.Contains("ToolTip=\"{Binding DashboardHealth.RecoveryTip}\"", dash);
    }

    // -------------------------------------------------------------- the settings come from the config
    [Fact]
    public void The_Settings_Follow_The_Config_And_Resolve_Paths_Like_The_Service()
    {
        using var t = new Temp();
        var cfg = new BruceConfig();
        cfg.Service.ServiceName = "Guard";
        cfg.Service.HeartbeatPath = t.File(Path.Combine("hb", "beat"));
        cfg.Service.HeartbeatIntervalSeconds = 5;
        cfg.Service.WatchdogStaleSeconds = 45;
        cfg.Telemetry.JsonlPath = "incidents.jsonl";                     // relative, as shipped
        var s = ServiceWatchSettings.From(cfg, t.Dir);

        Assert.Equal("Guard", s.ServiceName);
        Assert.Equal(t.File(Path.Combine("hb", "beat")), s.HeartbeatPath);
        Assert.Equal(t.File(Path.Combine("state", "beat")), s.FallbackHeartbeatPath);
        Assert.Equal(45, s.StaleSeconds);
        Assert.Equal(t.File("incidents.jsonl"), s.EventsPath);           // beside the agent, where the service writes it

        Assert.Contains("The Guard service is monitoring this PC.", ServiceWatch.Describe(true, TimeSpan.FromSeconds(1), s).Headline);

        cfg.Service.ServiceName = " ";
        cfg.Service.WatchdogStaleSeconds = 1;                            // never under three heartbeats
        cfg.Telemetry.JsonlPath = "";
        var odd = ServiceWatchSettings.From(cfg, t.Dir);
        Assert.Equal("BruceEDR", odd.ServiceName);
        Assert.Equal(15, odd.StaleSeconds);
        Assert.Equal("", odd.EventsPath);
        var state = ServiceWatch.Describe(true, TimeSpan.FromSeconds(1), odd);
        Assert.False(state.CanShowEvents);
        Assert.Contains("telemetry.jsonlPath", state.Detail);
    }

    // -------------------------------------------------------------- the window reads it everywhere it used to say "not monitoring"
    [Fact]
    public void The_Dashboard_The_Status_Word_The_Tray_And_The_Line_After_Stop_All_Read_The_Service_State()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("_scoutTimer.Tick += (_, _) => { _ = Scout.RefreshStatusAsync(); _ = RefreshServiceWatchAsync(); };", vm);
        Assert.Contains("ServiceWatch = await Task.Run(_serviceWatcher.Read);", vm);            // off the UI thread
        Assert.Contains(": _serviceWatch.Short;", vm[vm.IndexOf("public string RailStatus", StringComparison.Ordinal)..]);
        Assert.Contains("if (!_isLive) StatusText = value.Short;", vm);
        Assert.Contains("StatusText = _isLive ? \"Not monitoring\" : _serviceWatch.Short;", vm);
        Assert.Contains("(wasReplay ? \"Replay ended. \" : \"Stopped. \") + _serviceWatch.IdleSentence", vm);
        Assert.DoesNotContain("Nothing is being monitored.\"", vm);                             // no screen claims it on its own any more

        string dash = Gui("Views", "DashboardView.xaml");
        Assert.DoesNotContain("Value=\"Not monitoring. Nothing is being checked.\"", dash);
        Assert.Contains("Text=\"{Binding ServiceWatch.Detail}\"", dash);
        Assert.Contains("Command=\"{Binding OpenServiceEventsCommand}\"", dash);

        string window = Gui("MainWindow.xaml.cs");
        Assert.Contains("TrayTooltip.Compose(_vm.EngineLiveHere, _vm.IsMonitorOnly, _vm.ServiceWatch.TrayLine, _vm.Scout.TrayLine)", window);   // with no engine here, the service's own line
        Assert.Contains("nameof(MainViewModel.ServiceWatch)", window);
        Assert.Contains("if (service is { EngineElsewhere: true })", Gui("Services", "TrayIcon.cs"));
    }

    [Fact]
    public void The_Real_Probe_Only_Asks_The_Service_Manager()
    {
        string watcher = Gui("Services", "ServiceWatcher.cs");
        Assert.Contains("sc.Status == System.ServiceProcess.ServiceControllerStatus.Running", watcher);
        foreach (var forbidden in new[] { ".Start(", ".Stop(", "Process.Start", "System.Diagnostics", "EnsurePrivateDirectory", "File.Write", "Directory.Create" })
            Assert.DoesNotContain(forbidden, watcher);
    }

    // -------------------------------------------------------------- a first-time user's pass over the screens
    [Fact]
    public void An_Empty_List_Says_Why_It_Is_Empty_While_No_Engine_Runs_Here()
    {
        using var t = new Temp();
        Assert.Equal("Nothing is being monitored, so nothing will appear here. Set up and start, or replay a recorded attack.",
            ServiceWatchState.NotRunning.EmptyListNote);
        var monitoring = ServiceWatch.Describe(true, TimeSpan.FromSeconds(2), Settings(t));
        Assert.Equal("The BruceEDR service is monitoring this PC. What it writes from now on appears on the Dashboard and on Live events; the " +
                     "network endpoints it sees are not shown in this window. Its earlier events are in " + t.File("incidents.jsonl") + ".",
            monitoring.EmptyListNote);

        // "No events yet", "Nothing observed yet" and "Nothing plotted yet" promised something that cannot come without an engine.
        foreach (var view in new[] { "EventsView.xaml", "SurfaceView.xaml", "MapView.xaml" })
        {
            string xaml = Gui("Views", view);
            Assert.Contains("Text=\"{Binding EmptyListNote}\"", xaml);
            Assert.Contains("Visibility=\"{Binding EmptyListNote, Converter={StaticResource NonEmptyToVis}}\"", xaml);
        }
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("public string EmptyListNote => _isLive ? \"\" : _serviceWatch.EmptyListNote;", vm);
    }

    [Fact]
    public void Go_To_Set_Up_Is_Not_Offered_Where_It_Cannot_Be_Pressed()
    {
        // The command is off while an engine or a replay runs, and the button stayed on the empty maps, grey, with no reason given.
        foreach (var view in new[] { "ProcessMapView.xaml", "FileMapView.xaml", "InsightsView.xaml", "TriageView.xaml" })
        {
            string xaml = Gui("Views", view);
            int at = xaml.IndexOf("Content=\"Go to set-up\"", StringComparison.Ordinal);
            Assert.True(at > 0, view + " has no Go to set-up button");
            string button = xaml[at..xaml.IndexOf("/>", at, StringComparison.Ordinal)];
            Assert.Contains("OpenSetupCommand", button);
            Assert.Contains("Visibility=\"{Binding DataContext.ShowStartPrompt, RelativeSource={RelativeSource AncestorType=Window}, Converter={StaticResource BoolToVis}}\"", button);
        }
    }

    [Fact]
    public void A_Greyed_Out_Action_Button_Says_Why_And_Release_Describes_What_It_Really_Releases()
    {
        string dash = Gui("Views", "DashboardView.xaml");
        foreach (var (command, tip) in new[] { ("SuspendCommand", "SuspendTip"), ("ReleaseCommand", "ReleaseTip"), ("EndCommand", "EndTip") })
        {
            int at = dash.IndexOf("Command=\"{Binding DataContext." + command + ",", StringComparison.Ordinal);
            Assert.True(at > 0, command);
            string before = dash[(at - 420)..at];
            Assert.Contains("ToolTipService.ShowOnDisabled=\"True\"", before);
            // The words are the view model's: why the button is off with this app's engine, and with the service's rows.
            Assert.Contains("ToolTip=\"{Binding DataContext." + tip + ", RelativeSource={RelativeSource AncestorType=UserControl}}\"", before);
        }
        foreach (var words in new[] { ServiceControls.SuspendLive, ServiceControls.ReleaseLive, ServiceControls.EndLive })
            Assert.Contains("Off ", words);
        // Release is also offered for Contained, Not contained and ended rows (a firewall block may be left), not only suspended ones.
        Assert.DoesNotContain("Only a suspended process can be released", dash);
    }

    [Fact]
    public void The_Set_Up_Screen_Follows_The_Service_When_It_Starts_Or_Stops()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("if (wasRunning != value.ServiceRunning && !_isLive) Setup.RefreshServiceState();", vm);
        Assert.Contains("public void RefreshServiceState() => ReadServiceState(_serviceNameRead, _serviceEnforceRead);", Gui("ViewModels", "SetupViewModel.cs"));
    }

    [Fact]
    public void The_Dashboard_Does_Not_Show_This_Apps_Mode_While_It_Runs_No_Engine()
    {
        // "Service is monitoring" beside "MONITOR ONLY" read as the service's mode; the service may be enforcing.
        // Every place the Dashboard writes the mode sits inside an element that is shown only while this app's engine is live.
        var dash = System.Xml.Linq.XDocument.Parse(Gui("Views", "DashboardView.xaml"));
        var modes = dash.Descendants().Where(e => e.Name.LocalName == "TextBlock" && ((string?)e.Attribute("Text") ?? "").Contains("ModeText")).ToList();
        Assert.NotEmpty(modes);
        foreach (var mode in modes)
            Assert.Contains(mode.AncestorsAndSelf(), e =>
            {
                string visibility = (string?)e.Attribute("Visibility") ?? "";
                return visibility.Contains("IsLive") && visibility.Contains("BoolToVis") && !visibility.Contains("NotToVis");
            });
    }
}
