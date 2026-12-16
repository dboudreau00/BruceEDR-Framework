using BruceEDR.Core;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// 3.7.0 changed two things the desktop app still described the old way: <c>--cleanup</c> now resumes the processes
/// BruceEDR suspended (so nobody has to be sent to Resource Monitor), and the default playbook no longer cuts script
/// hosts off the network. The wording lives in ViewModels/Status/CleanupWording.cs (compiled into this project); the
/// rest pins the screens and the Settings button to it.
/// </summary>
public class GuiCleanupWordingTests
{
    [Fact]
    public void Dashboard_shows_recovery_and_scan_queue_health_independently()
    {
        var health = new DashboardHealth(new BruceEDR.Response.RecoveryHealth(2, 0, null), (3, 0L), true);
        Assert.False(health.NeedsAttention);
        Assert.Contains("3 queued", health.ScanText);
        Assert.Contains("2 suspensions on record", health.RecoveryText);
        Assert.True((health with { Queue = (0, 7L) }).NeedsAttention);
        Assert.Contains("manual review", (health with { Recovery = new(2, 1, null) }).RecoveryWarning);
        Assert.Contains("disk full", (health with { Recovery = new(2, 0, "disk full") }).RecoveryWarning);
        Assert.Contains("unavailable", (health with { Queue = null }).ScanText);
        Assert.Contains("off", (health with { Automatic = false }).ScanText);
        Assert.Contains("DashboardHealth.ScanText", Gui("Views", "DashboardView.xaml"));
    }

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_Result_Line_Carries_Both_Halves_And_Is_Not_Finished_When_Either_Failed()
    {
        string done = CleanupWording.Result(ActionResult.Success("removed 3 BruceEDR firewall rule(s)"),
                                            ActionResult.Success("resumed 1 process(es) BruceEDR had suspended (ping.exe)"));
        Assert.Equal("Firewall · Done: Removed 3 BruceEDR firewall rule(s).\nProcesses · Done: Resumed 1 process(es) BruceEDR had suspended (ping.exe).", done);
        var partial = CleanupWording.Result(ActionResult.Success("no rules"), ActionResult.Fail("access denied"));
        Assert.Equal("Firewall · Done: No rules.\nProcesses · Incomplete: Access denied.", partial);
        Assert.StartsWith("Firewall · Incomplete", CleanupWording.Result(ActionResult.Fail("netsh failed"), ActionResult.Success("no process needed resuming")));

        Assert.Contains("FirewallFailed = !firewall.Ok || !resumed.Ok;", Gui("ViewModels", "SettingsViewModel.cs"));
    }

    [Fact]
    public void Busy_feedback_names_the_current_activity_before_asking_for_confirmation()
    {
        Assert.Contains("already running", CleanupWording.Busy(EngineHolder.Cleanup));
        Assert.Contains("Dashboard", CleanupWording.Busy(EngineHolder.DesktopApp));
        Assert.Contains("service", CleanupWording.Busy(EngineHolder.Service));
        Assert.Contains("console", CleanupWording.Busy(EngineHolder.Console));
        string vm = Gui("ViewModels", "SettingsViewModel.cs");
        int busy = vm.IndexOf("CleanupWording.Busy(", StringComparison.Ordinal);
        Assert.True(busy >= 0 && busy < vm.IndexOf("MessageBox.Show(CleanupWording.Confirm", StringComparison.Ordinal));
    }

    [Fact]
    public void The_Busy_Line_Goes_When_The_Engine_That_Blocked_Clean_Up_Stops()
    {
        // Issue 89: "the service is monitoring" stayed red in Settings after the service had stopped.
        string service = CleanupWording.Busy(EngineHolder.Service);
        Assert.Null(CleanupWording.BusyNow(service, heldNow: true, EngineHolder.Service));            // still true: left alone
        Assert.Equal("", CleanupWording.BusyNow(service, heldNow: false, null));                      // stopped: the line goes
        Assert.Equal(CleanupWording.Busy(EngineHolder.DesktopApp),
                     CleanupWording.BusyNow(service, heldNow: true, EngineHolder.DesktopApp));          // another engine took over
        string unknown = CleanupWording.Busy(null);
        Assert.Null(CleanupWording.BusyNow(unknown, heldNow: true, null));                            // held, holder not told
        Assert.Equal("", CleanupWording.BusyNow(CleanupWording.Busy(EngineHolder.DesktopApp), heldNow: false, null));

        // The window asks again every few seconds while the line is on screen, and only then.
        string vm = Gui("ViewModels", "SettingsViewModel.cs");
        Assert.Contains("FirewallMessage = _busyShown = CleanupWording.Busy(EngineGuard.CurrentHolder());", vm);
        int refresh = vm.IndexOf("public void RefreshCleanupBusy()", StringComparison.Ordinal);
        Assert.True(refresh > 0);
        string body = vm[refresh..vm.IndexOf("\n    }", refresh, StringComparison.Ordinal)];
        Assert.Contains("if (_busyShown.Length == 0) return;", body);                                 // nothing to do: no lock lookup
        Assert.Contains("CleanupWording.BusyNow(_busyShown, holder is not null || EngineGuard.IsHeld(), holder)", body);
        Assert.Contains("FirewallMessage != _busyShown", body);                                       // a result is never replaced
        Assert.Contains("_scoutTimer.Tick += (_, _) => Settings.RefreshCleanupBusy();", Gui("ViewModels", "MainViewModel.cs"));
    }

    [Fact]
    public void The_Settings_Button_Removes_The_Blocks_And_Resumes_What_BruceEDR_Suspended_And_Says_So_First()
    {
        string vm = Gui("ViewModels", "SettingsViewModel.cs");
        Assert.Contains("Task.Run(SuspendLedger.Cleanup)", vm);
        Assert.Contains("MessageBox.Show(CleanupWording.Confirmation(preview), CleanupWording.ActionName,", vm);
        Assert.Contains("FirewallMessage = CleanupWording.Result(firewall, resumed);", vm);

        Assert.Contains("removes BruceEDR firewall blocks", CleanupWording.Confirm);
        Assert.Contains("releases recorded suspensions", CleanupWording.Confirm);
        Assert.Contains("While monitoring is active, cleanup makes no changes", CleanupWording.Confirm);
        Assert.Contains("may run again", CleanupWording.Confirm);

        string xaml = Gui("Views", "SettingsView.xaml");
        Assert.Contains("Text=\"" + CleanupWording.ActionName + "\"", xaml);
        Assert.Contains("releases recorded suspensions", xaml);
        Assert.Contains("The same as BruceEDR.exe --cleanup.", xaml);
        Assert.Contains("<TextBlock Text=\"Clean up\"/>", xaml);
        Assert.DoesNotContain("Text=\"Remove rules\"", xaml);            // it no longer only removes rules
        Assert.Contains("Command=\"{Binding RemoveFirewallRulesCommand}\"", xaml);
    }

    [Fact]
    public void A_Crash_Or_A_Stop_Points_At_Cleanup_And_No_Longer_Sends_People_To_Resource_Monitor()
    {
        Assert.Equal("", CleanupWording.SuspensionReminder(0));
        Assert.Contains("1 process was left suspended", CleanupWording.SuspensionReminder(1));
        Assert.Contains("2 processes were left suspended", CleanupWording.SuspensionReminder(2));
        Assert.Contains("may still be suspended", CleanupWording.SuspensionReminder(null));
        Assert.Contains(CleanupWording.AfterStop, CleanupWording.SuspensionReminder(2));
        Assert.Contains("BruceEDR.exe --cleanup", CleanupWording.AfterStop);
        Assert.Contains("Settings, \"" + CleanupWording.ActionName + "\"", CleanupWording.AfterStop);
        Assert.Contains("once BruceEDR has stopped", CleanupWording.AfterStop);      // cleanup resumes nothing while an engine runs

        string app = Gui("App.xaml.cs");
        Assert.DoesNotContain("resmon", app);
        Assert.DoesNotContain("Resource Monitor", app);
        Assert.Equal(2, System.Text.RegularExpressions.Regex.Matches(app, @"CleanupWording\.AfterStop").Count);

        // The stop dialog shown when the engine did not answer gives the same advice.
        string main = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("\"Any process it suspended stays suspended after it stops. \" + CleanupWording.AfterStop", main);
    }

    [Fact]
    public void The_Set_Up_Screen_No_Longer_Says_Script_Hosts_Are_Cut_Off_The_Network()
    {
        string setup = Gui("Views", "SetupView.xaml");
        Assert.DoesNotContain("lose network access", setup);
        Assert.Contains("its network access is never blocked", setup);

        // What the caption now says is what the default playbook does: the rule that names a script host on its own only logs.
        string playbook = File.ReadAllText(TeachingFixtures.RepoFile("Response", "Playbook.cs"));
        Assert.Contains("\"script-host-credential-theft\"", playbook);
        Assert.Contains("\"scripting-host-suspicious\"", playbook);
    }
}
