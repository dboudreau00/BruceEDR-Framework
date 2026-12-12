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
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_Result_Line_Carries_Both_Halves_And_Is_Not_Finished_When_Either_Failed()
    {
        string done = CleanupWording.Result(ActionResult.Success("removed 3 BruceEDR firewall rule(s)"),
                                            ActionResult.Success("resumed 1 process(es) BruceEDR had suspended (ping.exe)"));
        Assert.Equal("Done: Removed 3 BruceEDR firewall rule(s). Resumed 1 process(es) BruceEDR had suspended (ping.exe).", done);

        string tracked = CleanupWording.Result(ActionResult.Success("no BruceEDR firewall rules were present"),
            ActionResult.Fail("1 process(es) BruceEDR suspended were left suspended (ping.exe), because BruceEDR is monitoring this PC and still tracks them."));
        Assert.StartsWith("Not finished: No BruceEDR firewall rules were present. 1 process(es) BruceEDR suspended were left suspended", tracked);
        Assert.EndsWith("still tracks them.", tracked);                  // one full stop, not two

        Assert.StartsWith("Not finished: ", CleanupWording.Result(ActionResult.Fail("netsh failed"), ActionResult.Success("no process needed resuming")));

        // The page turns the line red on exactly this prefix.
        Assert.Contains("public bool FirewallFailed => _firewallMessage.StartsWith(\"Not finished:\", StringComparison.Ordinal);", Gui("ViewModels", "SettingsViewModel.cs"));
    }

    [Fact]
    public void The_Settings_Button_Removes_The_Blocks_And_Resumes_What_BruceEDR_Suspended_And_Says_So_First()
    {
        string vm = Gui("ViewModels", "SettingsViewModel.cs");
        int remove = vm.IndexOf("var firewall = FirewallCleanup.RemoveAll(new Logger());", StringComparison.Ordinal);
        int resume = vm.IndexOf("var resumed = SuspendLedger.ResumeAll();", StringComparison.Ordinal);
        Assert.True(remove > 0 && resume > remove, "the button must do both steps of --cleanup, in its order");
        Assert.Contains("MessageBox.Show(CleanupWording.Confirm, CleanupWording.ActionName,", vm);
        Assert.Contains("FirewallMessage = CleanupWording.Result(firewall, resumed);", vm);

        Assert.Contains("Every outbound firewall block BruceEDR added is deleted", CleanupWording.Confirm);
        Assert.Contains("Every process BruceEDR suspended is resumed", CleanupWording.Confirm);
        Assert.Contains("While BruceEDR is monitoring, none is", CleanupWording.Confirm);
        Assert.Contains("runs again", CleanupWording.Confirm);

        string xaml = Gui("Views", "SettingsView.xaml");
        Assert.Contains("Text=\"" + CleanupWording.ActionName + "\"", xaml);
        Assert.Contains("resumes the processes BruceEDR suspended", xaml);
        Assert.Contains("The same as BruceEDR.exe --cleanup.", xaml);
        Assert.Contains("<TextBlock Text=\"Clean up\"/>", xaml);
        Assert.DoesNotContain("Text=\"Remove rules\"", xaml);            // it no longer only removes rules
        Assert.Contains("Command=\"{Binding RemoveFirewallRulesCommand}\"", xaml);
    }

    [Fact]
    public void A_Crash_Or_A_Stop_Points_At_Cleanup_And_No_Longer_Sends_People_To_Resource_Monitor()
    {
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
