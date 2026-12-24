using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Smaller faults of the window from the 3.11.2 audit; what is not compiled into this project is pinned in the source.</summary>
public class GuiSmallFixesTests
{
    private static string Vm(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui", "ViewModels" }.Concat(parts).ToArray()));

    [Fact]
    public void A_Choice_Not_Saved_Yet_Survives_A_ReRead_And_A_Saved_One_Follows_The_File()
    {
        Assert.Equal(60, SetupChoices.AfterRead(shown: 60, lastRead: 40, file: 45));
        Assert.Equal(45, SetupChoices.AfterRead(shown: 40, lastRead: 40, file: 45));
        string setup = Vm("SetupViewModel.cs");
        Assert.Contains("SetupChoices.AfterRead(Enforce, _loadedEnforce", setup);
        Assert.Contains("if (unsaved) item.Choice = shown;", setup);
    }

    [Fact]
    public void Saving_The_Session_Keeps_As_Many_As_The_Config_Says()
    {
        Assert.Contains("keep: Math.Max(1, SessionsKept)", Vm("ActivityHub.cs"));
        Assert.Contains("Activity.SessionsKept = ", Vm("MainViewModel.cs"));
    }

    [Fact]
    public void Nothing_Slow_Is_Done_On_The_Windows_Thread()
    {
        Assert.Contains("await Task.Run(read)", Vm("ActivityHub.cs"));
        Assert.Contains("await Task.Run(host.ObservedTechniques)", Vm("MainViewModel.cs"));
    }

    [Fact]
    public void The_Same_Message_Shows_Again_And_Closing_Waits_For_A_Start()
    {
        string main = Vm("MainViewModel.cs");

        Assert.DoesNotContain("!Set(ref _lastMessage, value)", main);
        Assert.Contains("_startTask?.Wait(", main);
    }

    [Fact]
    public void Settings_Does_Not_Ask_For_A_Restart_That_Forwarding_Does_Not_Need()
    {
        Assert.DoesNotContain("telemetry take effect on restart", Vm("SettingsViewModel.cs"));
        Assert.DoesNotContain("after monitoring restarts", Vm("Status", "OutputsEditor.cs"));
    }
}
