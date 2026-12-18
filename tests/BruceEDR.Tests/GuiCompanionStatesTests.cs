using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Since 3.9 the antivirus bridge does the second opinion and reads Microsoft Defender's detections, and the Forwarder sends syslog
/// and the webhook. A switch that was on without its companion did nothing and the screens said "switched off" or "unavailable"
/// (usage review U3, U11, U14). The words are in ViewModels/Status (compiled into this project) and run here against fakes.
/// </summary>
public class GuiCompanionStatesTests
{
    private sealed class Source : IIntegrationsSource
    {
        public IntegrationsFacts Facts = new();
        public int Sends;
        public IntegrationsFacts Read() => Facts;
        public FileScanReport Scan(string filePath, CancellationToken cancel) => new();
        public OutputTestRun SendTestEvent() { Sends++; return new OutputTestRun("bruce-output-test-00000000", Array.Empty<OutputTestResult>()); }
        public string? SaveScanSwitches(ScanSwitches switches) => null;
    }

    private static IntegrationsFacts Facts(bool bridge, bool forwarder, bool scannersOff = false)
    {
        var integrations = new IntegrationsConfig();
        integrations.DefenderEvents.Enabled = true;
        var telemetry = new TelemetryConfig();
        telemetry.Syslog.Enabled = true;
        telemetry.Webhook.Enabled = true;
        telemetry.Webhook.Url = "https://siem.example.test/collector";
        return new IntegrationsFacts
        {
            Integrations = integrations,
            Telemetry = telemetry,
            BridgeInstalled = bridge,
            ForwarderInstalled = forwarder,
            Scanners = !bridge ? Array.Empty<ScannerInfo>()
                : new[] { new ScannerInfo { Name = "AMSI", Kind = ScannerKinds.Amsi, Enabled = !scannersOff, Available = true } },
        };
    }

    private static async Task<(IntegrationsViewModel Vm, Source Source)> Loaded(IntegrationsFacts facts)
    {
        var source = new Source { Facts = facts };
        var vm = new IntegrationsViewModel(source);
        await vm.RefreshAsync();
        return (vm, source);
    }

    [Fact]
    public async Task Without_The_Bridge_Defender_And_Scan_A_File_Say_They_Need_It_And_How_To_Add_It()
    {
        var (vm, _) = await Loaded(Facts(bridge: false, forwarder: true));

        Assert.Equal("watch", vm.DefenderEventsLevel);
        Assert.Contains("needs the AvBridge companion, which is not installed", vm.DefenderEvents);
        Assert.Contains("Apps > BruceEDR > Modify", vm.DefenderEvents);
        Assert.Contains("needs the AvBridge companion, which is not installed", vm.ScanFileHint);
        Assert.Contains("Apps > BruceEDR > Modify", vm.ScanFileHint);
        Assert.DoesNotContain("Every scanner is switched off", vm.ScanFileHint);   // a missing bridge is not "all scanners off"
        Assert.False(vm.CanScanFile);
    }

    [Fact]
    public async Task With_The_Bridge_Every_Scanner_Off_Is_Still_Said_As_Before()
    {
        var (vm, _) = await Loaded(Facts(bridge: true, forwarder: true, scannersOff: true));
        Assert.StartsWith("Every scanner is switched off", vm.ScanFileHint);
        Assert.DoesNotContain("AvBridge", vm.DefenderEvents);
        var (on, _) = await Loaded(Facts(bridge: true, forwarder: true));
        Assert.StartsWith("Asks each scanner that is switched on", on.ScanFileHint);
    }

    [Fact]
    public async Task Without_The_Forwarder_Syslog_And_The_Webhook_Say_Not_Sent_And_Send_Test_Is_Off_With_The_Reason()
    {
        var (vm, source) = await Loaded(Facts(bridge: true, forwarder: false));
        foreach (var name in new[] { "Syslog", "Webhook" })
        {
            var row = vm.Outputs.Single(o => o.Name == name);
            Assert.Equal("Not sent", row.State);
            Assert.Equal("watch", row.Level);
            Assert.Contains("Forwarder companion, which is not installed", row.Detail);
        }
        Assert.Equal("On", vm.Outputs.Single(o => o.Name == "Event log").State);       // written on this PC, needs nothing
        Assert.False(vm.CanSendTestEvent);
        Assert.False(vm.SendTestEventCommand.CanExecute(null));
        Assert.Contains("needs the Forwarder companion", vm.SendTestHint);
        await vm.SendTestEventAsync();
        Assert.Equal(0, source.Sends);

        var (sent, _) = await Loaded(Facts(bridge: true, forwarder: true));
        Assert.Equal("On", sent.Outputs.Single(o => o.Name == "Syslog").State);
        Assert.True(sent.CanSendTestEvent);
        Assert.Equal("", sent.SendTestHint);
    }

    [Theory]
    [InlineData(false, false, CompanionState.NotInstalled, "info", "is not installed")]
    [InlineData(true, false, CompanionState.NotRunning, "watch", "installed but not running")]
    [InlineData(true, true, CompanionState.Running, "safe", "is running")]
    public void The_Forwarder_State_In_Settings_Says_What_It_Means(bool installed, bool running, CompanionState state, string level, string title)
    {
        var states = new CompanionStatesViewModel(_ => installed, _ => running);
        Assert.Equal(state, states.Forwarder);
        Assert.Equal(level, states.ForwarderLevel);
        Assert.Contains(title, states.ForwarderTitle);
        if (!installed)
        {
            Assert.Contains("Apps > BruceEDR > Modify", states.ForwarderText);
            Assert.Contains("Send test event", states.ForwarderText);
        }
        Assert.DoesNotContain("—", states.ForwarderTitle + states.ForwarderText);
    }

    [Fact]
    public void A_State_That_Cannot_Be_Read_Is_Never_Running_And_The_Bridge_State_Is_Told_Apart()
    {
        var unknown = new CompanionStatesViewModel(_ => true, _ => throw new IOException("denied"));
        Assert.Equal(CompanionState.NotRunning, unknown.Forwarder);
        var onlyBridge = new CompanionStatesViewModel(name => name == CompanionStatesViewModel.BridgeName, _ => false);
        Assert.True(onlyBridge.BridgeInstalled);
        Assert.Equal(CompanionState.NotInstalled, onlyBridge.Forwarder);
        Assert.Equal("forwarder", CompanionStatesViewModel.ForwarderName);   // the companions' own names (CompanionNames)
        Assert.Equal("avbridge", CompanionStatesViewModel.BridgeName);
    }

    [Fact]
    public void Without_The_Bridge_The_Dashboard_Health_Row_Leaves_The_Antivirus_Queue_Out()
    {
        var withBridge = ServiceWatch.ServiceHealth((0, 0), null, automatic: true);
        Assert.True(withBridge.BridgeInstalled);
        Assert.Equal("Antivirus queue unavailable", withBridge.ScanText);         // installed but not answering: still said
        Assert.False(ServiceWatch.ServiceHealth((0, 0), null, automatic: true, bridgeInstalled: false).BridgeInstalled);
        Assert.True(new DashboardHealth(new BruceEDR.Response.RecoveryHealth(0, 0, null), null, false).BridgeInstalled);

        string dash = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Views", "DashboardView.xaml"));
        int scan = dash.IndexOf("Text=\"{Binding DashboardHealth.ScanText}\"", StringComparison.Ordinal);
        Assert.Contains("Visibility=\"{Binding DashboardHealth.BridgeInstalled, Converter={StaticResource BoolToVis}}\"", dash[scan..(scan + 400)]);
        Assert.Equal(2, System.Text.RegularExpressions.Regex.Matches(dash, @"DashboardHealth\.BridgeInstalled").Count);   // the icon and the words
    }

    [Fact]
    public void The_Window_Reads_The_Companions_From_Their_Files_And_Shows_Their_States_Where_They_Matter()
    {
        string Gui(params string[] parts) => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

        string source = Gui("Services", "IntegrationsSource.cs");
        Assert.Contains("BridgeInstalled = BridgeCommand.Installed,", source);
        Assert.Contains("ForwarderInstalled = CompanionPassThrough.Find(CompanionNames.Forwarder, AppContext.BaseDirectory) is not null,", source);
        Assert.Contains("ServiceWatch.ServiceHealth(BruceEDR.Response.SuspendLedger.Peek(), BruceEDR.Security.AvBridgeNotice.Queue(), s.ScansOnVerdict,", Gui("Services", "ServiceWatcher.cs"));
        Assert.Contains("{ BridgeInstalled = BridgeCommand.Installed }", Gui("ViewModels", "MainViewModel.cs"));

        string service = Gui("ViewModels", "MainViewModel.Service.cs");
        Assert.Contains("BruceEDR.Companions.CompanionPassThrough.Find(name, AppContext.BaseDirectory) is not null", service);
        Assert.Contains("BruceEDR.Companions.CompanionStatusFile.Read(name).Running", service);

        Assert.Contains("<v:ForwarderStateNotice/>", Gui("Views", "SettingsView.xaml"));
        Assert.Contains("if (Window.GetWindow(this)?.DataContext is MainViewModel vm) DataContext = vm.Companions;", Gui("Views", "ForwarderStateNotice.xaml.cs"));
        string notice = Gui("Views", "ForwarderStateNotice.xaml");
        Assert.Contains("Text=\"{Binding ForwarderTitle}\"", notice);
        Assert.Contains("Text=\"{Binding ForwarderText}\"", notice);
        string integrations = Gui("Views", "IntegrationsView.xaml");
        Assert.Contains("Text=\"{Binding SendTestHint}\"", integrations);
    }
}
