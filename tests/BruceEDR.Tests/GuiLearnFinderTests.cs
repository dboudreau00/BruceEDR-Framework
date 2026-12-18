using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Ctrl+K lists the Learn modules, lessons, rule challenges and incidents after the tabs (the lines come from LearnViewModel.FinderEntries)
/// and opens the one chosen through the view model, which selects the Learn tab. The GUI is not referenced from the test project, so the
/// window's code is read as text; what the entries are is tested in GuiLearnTests.
/// </summary>
public sealed class GuiLearnFinderTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_page_finder_lists_the_learn_pages_after_the_tabs_and_opens_them_through_the_view_model()
    {
        string finder = Gui("Views", "PageFinder.xaml.cs");
        Assert.Contains("public PageFinder(TabControl pages, IEnumerable<LearnFinderEntry>? learn = null)", finder);
        Assert.Contains(".Concat((learn ?? Array.Empty<LearnFinderEntry>()).Where(l => l.Kind != \"Page\")", finder);   // the Learn tab itself is already in the list
        Assert.Contains("new Entry(null, l.Title, LearnIcon(l.Kind), l.Kind, l.Target)", finder);   // not a tab: a Target, and the kind in the shortcut column
        Assert.Contains("public string Target =>", finder);
        Assert.Contains("if (Results.SelectedItem is Entry) Done(true);", finder);     // Enter opens a Learn line as well as a tab

        string main = Gui("MainWindow.xaml.cs");
        Assert.Contains("new Views.PageFinder(Pages, _vm.Learn.FinderEntries)", main);
        Assert.Contains("if (chosen && finder.Target.Length > 0)", main);
        Assert.Contains("_ = OpenLearnTargetAsync(finder.Target);", main);
        Assert.Contains("if (!await _vm.Learn.OpenTargetAsync(target)) _vm.SelectedTabIndex = MainViewModel.LearnTabIndex;", main);   // a line that cannot open still shows Learn, where the notice is
        Assert.Contains("if (!_vm.Learn.IsLoaded) _ = _vm.Learn.EnsureLoadedAsync();", main);
        // The finder still opens only while the pages can be used (not during set-up).
        Assert.Contains("bool chosen = await Dialogs.ShowAsync(finder, finder.InitialFocus) && Pages.IsEnabled;", main);
    }
}
