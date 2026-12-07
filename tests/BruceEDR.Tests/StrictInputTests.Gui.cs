using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The desktop app cannot be referenced from this project (it would pull WPF in), so what it must do with a bad
/// input is pinned the way <see cref="GuiResourceTests"/> pins its bindings: by reading its sources.
/// </summary>
public sealed partial class StrictInputTests
{
    private static string GuiSource(params string[] relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 12 && dir is not null; i++, dir = dir.Parent)
        {
            string gui = Path.Combine(dir.FullName, "gui", "BruceEDR.Gui");
            if (Directory.Exists(gui)) return File.ReadAllText(Path.Combine(new[] { gui }.Concat(relative).ToArray()));
        }
        throw new DirectoryNotFoundException("gui/BruceEDR.Gui was not found above " + AppContext.BaseDirectory);
    }

    [Fact]
    public void The_watchlist_editor_does_not_show_an_entry_with_no_action_as_contain_on_sight()
    {
        string source = GuiSource("ViewModels", "WatchlistViewModel.cs");

        Assert.DoesNotContain("c.Action ?? \"quarantine\"", source);
        Assert.Contains("_action = (c.Action ?? \"\")", source);
    }

    [Fact]
    public void The_set_up_screen_lists_what_the_loader_changed_or_ignored_and_the_dashboard_counts_rejected_rules()
    {
        Assert.Contains("ConfigNotes = string.Join(", GuiSource("ViewModels", "SetupViewModel.cs"));
        Assert.Contains("{Binding Setup.ConfigNotes}", GuiSource("Views", "SetupView.xaml"));
        Assert.Contains("RejectedRuleCount = rules?.RejectedRules ?? 0;", GuiSource("ViewModels", "MainViewModel.cs"));
        Assert.Contains("{Binding RejectedRuleCount}", GuiSource("MainWindow.xaml"));
    }

    [Fact]
    public void A_ui_state_file_with_a_null_model_table_loads_with_an_empty_one()
        => Assert.Contains("state.AssistantModels ??= new(", GuiSource("Services", "UiState.cs"));
}
