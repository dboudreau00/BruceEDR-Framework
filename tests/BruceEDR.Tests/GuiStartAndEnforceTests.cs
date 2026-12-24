using BruceEDR.Core;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Start, replay and enforce mode while another engine monitors this PC, and what the other pages show after set-up saved. The view
/// models are not compiled into this project, so the wiring is pinned in their source; the words and rules they use are run.
/// </summary>
public class GuiStartAndEnforceTests
{
    private static string Vm(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui", "ViewModels" }.Concat(parts).ToArray()));

    private static string Between(string text, string from, string to)
    {
        int i = text.IndexOf(from, StringComparison.Ordinal);
        int j = text.IndexOf(to, i + from.Length, StringComparison.Ordinal);
        Assert.True(i >= 0 && j > i, from);
        return text[i..j];
    }

    [Fact]
    public void A_Start_That_Would_Be_Refused_Saves_Nothing()
    {
        string start = Between(Vm("MainViewModel.cs"), "private async void StartFromSetup()", "await StartAsync();");

        int held = start.IndexOf("EngineGuard.IsHeld()", StringComparison.Ordinal);
        Assert.True(held > 0 && held < start.IndexOf("Setup.Save()", StringComparison.Ordinal));
        Assert.True(held < start.IndexOf("ConfirmEnforceMode", StringComparison.Ordinal));
        Assert.Contains("already monitoring this PC", EngineGuard.HeldMessage(EngineHolder.Service));
    }

    [Fact]
    public void A_Refused_Start_And_A_Replay_Leave_The_Service_Followed()
    {
        string vm = Vm("MainViewModel.cs");

        Assert.Contains("FollowServiceIfItRuns();", Between(vm, "private void AbandonStart(", "private bool _starting;"));
        string replay = Between(vm, "private async void StartReplay()", "private void AbandonStart(");
        Assert.Contains("PauseFollowingService();", replay);
        Assert.DoesNotContain("StopFollowingService", replay);
        Assert.Contains("if (_isReplay && !_isLive) return;", Vm("MainViewModel.Service.cs"));
    }

    [Fact]
    public void A_Feed_That_Was_Not_Read_For_A_While_Hands_Over_What_Was_Written_And_Keeps_Its_Place()
    {
        string path = Path.Combine(Path.GetTempPath(), "svc-pause-" + Guid.NewGuid().ToString("N") + ".jsonl");
        try
        {
            File.WriteAllText(path, "");
            var seen = new List<string>();
            using var feed = new ServiceFeed(path, e => seen.Add(e.Message));
            feed.Start();
            var written = new BruceEvent { Level = "INFO", Message = "written while the replay played" };
            File.AppendAllText(path, System.Text.Json.JsonSerializer.Serialize(written) + "\n");

            feed.Poll();

            Assert.Equal(new[] { written.Message }, seen);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Enforce_While_The_Service_Monitors_Names_What_It_Would_Contain_And_Only_A_Yes_Turns_It_On()
    {
        string question = EnforcePrompt.ByService(new[] { "tool.exe (pid 42)" });

        Assert.Contains("tool.exe (pid 42)", question);
        Assert.Contains("also one it reported before this window was opened", question);
        Assert.Contains("reported before", EnforcePrompt.ByService(Array.Empty<string>()));
        Assert.Equal(EnforceChoice.ContainIfTheyAct, EnforcePrompt.MapByService(PromptAnswer.Yes));
        Assert.Equal(EnforceChoice.AllowFirst, EnforcePrompt.MapByService(PromptAnswer.No));
        Assert.Equal(EnforceChoice.AllowFirst, EnforcePrompt.MapByService(PromptAnswer.Cancel));
        Assert.Contains("ConfirmEnforceByService", Vm("SettingsViewModel.cs"));
        Assert.Contains("ByService: !_isLive", Vm("MainViewModel.cs"));
    }

    [Fact]
    public void Every_Save_Of_The_SetUp_Page_Is_Read_Back_By_Settings_And_The_Watchlist()
    {
        string setup = Vm("SetupViewModel.cs");

        Assert.Contains("Saved?.Invoke();", Between(setup, "public bool Save()", "private void SetUpAgain()"));
        Assert.Contains("Saved?.Invoke();", Between(setup, "private void SetUpAgain()", "private void DescribeRules("));
        Assert.Contains("Setup.Saved += ReloadEditors;", Vm("MainViewModel.cs"));
    }
}
