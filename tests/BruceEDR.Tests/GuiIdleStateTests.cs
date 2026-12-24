using BruceEDR.Core;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The window while another engine monitors this PC: the service (the recommended installation), another window of the app or the
/// console agent. It opened on a set-up page that greyed out every page, showed "not started" and 0 signals/s beside "Service is
/// monitoring", and a second window said nothing was being monitored.
/// </summary>
public class GuiIdleStateTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 9, 0, 0, TimeSpan.Zero);

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    private sealed class Probe : IServiceProbe
    {
        public bool Running;
        public bool IsRunning(string serviceName) => Running;
    }

    private static ServiceWatchSettings Settings() => new("BruceEDR", "no-heartbeat", "no-heartbeat", 30, "incidents.jsonl");

    [Fact]
    public void The_Window_Opens_On_SetUp_Only_When_The_Service_Does_Not_Monitor()
    {
        Assert.True(SetupChoices.OpensOnSetup(serviceRuns: false, configUnreadable: false));
        Assert.False(SetupChoices.OpensOnSetup(serviceRuns: true, configUnreadable: false));
        Assert.True(SetupChoices.OpensOnSetup(serviceRuns: true, configUnreadable: true));

        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("OpenDashboardIfMonitored();", vm);
        Assert.Contains("SetupChoices.OpensOnSetup(_serviceWatch.ServiceRunning, Setup.HasLoadError)", vm);
        Assert.Contains("Command=\"{Binding ShowDashboardCommand}\"", Gui("Views", "SetupView.xaml"));
    }

    [Fact]
    public void With_Nothing_Monitoring_The_Numbers_Are_This_Windows_Own()
    {
        var idle = IdleReadout.For(ServiceWatchState.NotRunning);

        Assert.Equal("0/s", idle.Rate);
        Assert.Equal("not started", idle.Sources);
        Assert.Equal("Set up and start", idle.SetUpLabel);
    }

    [Fact]
    public void While_The_Service_Monitors_No_Number_Reads_As_It_Doing_Nothing()
    {
        var state = ServiceWatch.Read(Settings(), new Probe { Running = true }, Now);
        var idle = IdleReadout.For(state);

        Assert.Equal(new[] { "n/a", "n/a", "n/a", "n/a", "n/a" }, new[] { idle.Rate, idle.Processed, idle.Latency, idle.Uptime, idle.Indicators });
        Assert.Equal("the BruceEDR service", idle.Sources);
        Assert.Equal("Set up", idle.SetUpLabel);
        Assert.Contains("telemetry.saveSessions is off", state.ActivityNote);
        var saved = ServiceWatch.Read(Settings() with { SessionsDirectory = "sessions-folder" }, new Probe { Running = true }, Now);
        Assert.Contains("sessions-folder", saved.ActivityNote);

        Assert.Contains("ApplyIdleReadout();", Gui("ViewModels", "MainViewModel.cs"));
        foreach (var view in new[] { "ProcessMapView.xaml", "FileMapView.xaml", "InsightsView.xaml" })
            Assert.Contains("DataContext.ActivityNote", Gui("Views", view));
    }

    [Theory]
    [InlineData(EngineHolder.DesktopApp, "Another BruceEDR window is monitoring this PC.")]
    [InlineData(EngineHolder.Console, "The BruceEDR console agent is monitoring this PC.")]
    public void Another_Engine_On_This_PC_Is_Named(EngineHolder holder, string headline)
    {
        var state = ServiceWatch.Read(Settings(), new Probe(), Now, otherEngine: () => holder);

        Assert.Equal(ServiceWatchKind.OtherEngine, state.Kind);
        Assert.Equal(headline, state.Headline);
        Assert.True(state.EngineElsewhere);
        Assert.False(state.ServiceRunning);          // nothing of the service's is followed or shown
        Assert.False(state.CanShowEvents);
        Assert.Equal("n/a", IdleReadout.For(state).Rate);
    }

    [Fact]
    public void A_CleanUp_Or_No_Holder_Is_Not_Called_Monitoring()
    {
        foreach (EngineHolder holder in Enum.GetValues<EngineHolder>())
            if (holder is not (EngineHolder.DesktopApp or EngineHolder.Console))
                Assert.Equal(ServiceWatchKind.NotRunning, ServiceWatch.OtherEngine(holder).Kind);
        Assert.Equal(ServiceWatchKind.NotRunning, ServiceWatch.OtherEngine(null).Kind);
        Assert.Contains("() => RunsEngineHere() ? null : EngineGuard.CurrentHolder()", Gui("Services", "ServiceWatcher.cs"));
    }

    [Fact]
    public void A_Replay_Is_Not_Monitoring_To_The_Tray()
    {
        string window = Gui("MainWindow.xaml.cs");

        Assert.Contains("new TrayIcon(this, () => _vm.EngineLiveHere", window);
        Assert.Contains("TrayTooltip.Compose(_vm.EngineLiveHere,", window);
    }

    [Fact]
    public void A_Notification_Opens_Its_Process_Over_The_SetUp_Page()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int method = vm.IndexOf("public void ShowProcessOnDashboard(int pid)", StringComparison.Ordinal);
        int row = vm.IndexOf("var row = Threats.FirstOrDefault(t => t.Pid == pid);", method, StringComparison.Ordinal);

        Assert.Contains("IsSetupOpen = false;", vm[method..row]);
    }
}
