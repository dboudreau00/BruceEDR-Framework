using BruceEDR.Response;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Smaller error paths: messages that left out what happened. Nothing here runs netsh.</summary>
public class SmallErrorPathTests
{
    private static string GuiSource(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 10 && dir is not null; i++, dir = dir.Parent)
        {
            var probe = Path.Combine(new[] { dir.FullName, "gui", "BruceEDR.Gui" }.Concat(parts).ToArray());
            if (File.Exists(probe)) return File.ReadAllText(probe);
        }
        throw new FileNotFoundException(string.Join("/", parts));
    }

    [Fact]
    public void An_Isolation_That_Fails_After_Turning_The_Firewall_On_Says_It_Was_Left_On()
    {
        var commands = NetworkIsolation.BuildIsolateCommands(new[] { "10.0.0.1" });
        int stateOn = commands.ToList().FindIndex(c => c.Contains("state") && c.Contains("on"));
        Assert.True(stateOn >= 0);

        string afterStateOn = NetworkIsolation.AbortMessage(commands, stateOn + 1, "access denied");
        string atFirst = NetworkIsolation.AbortMessage(commands, 0, "access denied");

        Assert.Contains("switched on before the failure and was left on", afterStateOn);
        Assert.DoesNotContain("left on", atFirst);
        Assert.Contains("Network access was NOT blocked", atFirst);
    }

    [Fact]
    public void Set_Up_Does_Not_Report_Rule_Packs_As_Found_When_They_Failed_To_Load()
    {
        string setup = GuiSource("ViewModels", "SetupViewModel.cs");
        Assert.DoesNotContain("catch { Rules = null; }", setup);
        Assert.Contains("found, but they could not be loaded", setup);
        Assert.Contains("is not valid JSON", setup);
    }

    [Fact]
    public void A_Refused_Key_Or_Incident_Folder_Is_Said_Not_Silently_Replaced()
    {
        string vm = GuiSource("ViewModels", "MainViewModel.cs");
        Assert.Contains("_keyStoreProblem = ex.Message;", vm);
        Assert.Contains("_triageStoreProblem = ex.Message;", vm);
        Assert.Contains("nothing saved there survives a restart", vm);
    }
}
