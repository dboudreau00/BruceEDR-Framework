using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Closing the window stopped monitoring without a word (usage review U6). While this app's own engine monitors, closing now asks in a
/// dialog card: keep monitoring in the tray (the default), stop monitoring and close, or cancel. The decision and the words are in
/// ViewModels/Status/ClosePrompt.cs (compiled into this project); the window's wiring is read from its source.
/// </summary>
public class GuiClosePromptTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Theory]
    [InlineData(true, false, false, true)]     // this app's engine monitors: ask
    [InlineData(false, false, false, false)]   // nothing monitors here (the service may): close as before
    [InlineData(true, true, false, false)]     // a replay watches nothing on this PC
    [InlineData(true, false, true, false)]     // answered "stop and close": the close goes through
    public void Closing_Asks_Only_While_This_Apps_Own_Engine_Monitors(bool engineLiveHere, bool replay, bool answered, bool asks)
        => Assert.Equal(asks, ClosePrompt.ShouldAsk(engineLiveHere, replay, answered));

    [Fact]
    public void The_Three_Answers_Say_What_They_Do_And_The_Default_Keeps_Monitoring()
    {
        Assert.Equal(new[] { "Keep monitoring in the tray", "Stop monitoring and close", "Cancel" }, ClosePrompt.Labels);
        Assert.Equal(ClosePrompt.Keep, ClosePrompt.Labels[ClosePrompt.DefaultIndex]);
        Assert.Equal(ClosePrompt.Cancel, ClosePrompt.Labels[ClosePrompt.CancelIndex]);

        Assert.Equal(CloseChoice.KeepInTray, ClosePrompt.Choice(0));
        Assert.Equal(CloseChoice.StopAndClose, ClosePrompt.Choice(1));
        Assert.Equal(CloseChoice.Cancel, ClosePrompt.Choice(2));
        Assert.Equal(CloseChoice.Cancel, ClosePrompt.Choice(null));             // Escape, a click beside the card, or no card
        Assert.Equal(CloseChoice.Cancel, ClosePrompt.Choice(7));

        Assert.Contains("only while the app is open", ClosePrompt.Message);
        Assert.Contains("Monitor even when this app is closed", ClosePrompt.Message);   // the way to monitor without the window
        foreach (var words in ClosePrompt.Labels.Append(ClosePrompt.Message).Append(ClosePrompt.Title))
        {
            Assert.DoesNotContain("—", words);
            Assert.DoesNotContain("–", words);
        }
    }

    [Fact]
    public void The_Window_Asks_In_A_Card_Keeps_Monitoring_By_Default_And_Checks_Suspended_Processes_Before_Stopping()
    {
        string window = Gui("MainWindow.xaml.cs");
        string closing = window[window.IndexOf("Closing += (_, e) =>", StringComparison.Ordinal)..window.IndexOf("Closed += (_, _) =>", StringComparison.Ordinal)];
        Assert.Contains("if (ClosePrompt.ShouldAsk(_vm.EngineLiveHere, _vm.IsReplay, _closeAnswered))", closing);
        Assert.Contains("e.Cancel = true;", closing);
        // Asked after the Closing event: a closing window may not be shown again (the tray's Exit closes a hidden one).
        Assert.Contains("Dispatcher.BeginInvoke(new Action(() => _ = AskBeforeClosingAsync()));", closing);
        Assert.Contains("_vm.ConfirmLeavingFrozen(\"Close BruceEDR\")", closing);   // closing with no question still offers to resume

        string ask = window[window.IndexOf("private async Task AskBeforeClosingAsync()", StringComparison.Ordinal)..window.IndexOf("private void OnAlert", StringComparison.Ordinal)];
        Assert.Contains("Views.ChoiceCard.AskAsync(this, ClosePrompt.Title, ClosePrompt.Message, ClosePrompt.Labels,", ask);
        Assert.Contains("ClosePrompt.DefaultIndex, ClosePrompt.CancelIndex", ask);
        Assert.Contains("if (!IsVisible) Show();", ask);                         // the tray's Exit asks over a window that is back
        int keep = ask.IndexOf("case CloseChoice.KeepInTray:", StringComparison.Ordinal);
        int stop = ask.IndexOf("case CloseChoice.StopAndClose:", StringComparison.Ordinal);
        Assert.Contains("KeepMonitoringInTray();", ask[keep..stop]);
        string stopping = ask[stop..];
        int frozen = stopping.IndexOf("ConfirmLeavingFrozen", StringComparison.Ordinal);
        int close = stopping.IndexOf("Close();", StringComparison.Ordinal);
        Assert.True(frozen > 0 && close > frozen, "the suspended-process check runs before anything stops");
        Assert.Contains("_tray.HideToTray()", window);

        // The card: the default answer is the primary button and has the focus, so Enter keeps monitoring; Escape answers nothing.
        string card = Gui("Views", "ChoiceCard.cs");
        Assert.Contains("IsDefault = i == defaultIndex,", card);
        Assert.Contains("i == defaultIndex ? \"Btn.Primary\" : \"Btn.Secondary\"", card);
        Assert.Contains("await host.ShowAsync(page, focus);", card);
        Assert.Contains("if (host is null || host.IsOpen || labels.Count == 0) return null;", card);   // no place to ask: nothing closes

        // "Engine live here" is this app's engine only: a replay and a stop after repeated failures (which drops it) are not asked about.
        Assert.Contains("public bool EngineLiveHere => _composition is not null;", Gui("ViewModels", "MainViewModel.Service.cs"));
        string vm = Gui("ViewModels", "MainViewModel.cs");
        string failure = vm[vm.IndexOf("public IReadOnlyList<string> StopAfterFailure()", StringComparison.Ordinal)..vm.IndexOf("public void Dispose()", StringComparison.Ordinal)];
        Assert.Contains("_composition = null;", failure);
    }
}
