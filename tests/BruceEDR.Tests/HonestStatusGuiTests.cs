using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The desktop app's status must come from what the engine reports, not from what it was told
/// at start. The GUI project is not referenced by the tests (see the csproj), so these read its
/// sources as text, as <see cref="GuiResourceTests"/> does, and pin the wiring the host-level
/// tests cannot reach.
/// </summary>
public class HonestStatusGuiTests
{
    private static string Source(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 10 && dir is not null; i++, dir = dir.Parent)
        {
            var probe = Path.Combine(new[] { dir.FullName, "gui", "BruceEDR.Gui" }.Concat(parts).ToArray());
            if (File.Exists(probe)) return File.ReadAllText(probe);
        }
        throw new FileNotFoundException("GUI source not found: " + string.Join("/", parts));
    }

    private static string MainViewModel => Source("ViewModels", "MainViewModel.cs");

    [Fact]
    public void Start_Takes_The_One_Engine_Lock_Like_The_Service_And_The_Console()
    {
        Assert.Contains("Composition.BuildForMonitoring(_configPath, EngineHolder.DesktopApp", MainViewModel);
        Assert.DoesNotContain("Composition.Build(_configPath", MainViewModel);
    }

    [Fact]
    public void An_Engine_That_Does_Not_Answer_Is_Not_Rendered_As_All_Clear()
    {
        string vm = MainViewModel;
        Assert.Contains("host.TryListProfiles(onlyContained: false, out var list)", vm);
        Assert.Contains("\"Engine not responding\"", vm);
    }

    [Fact]
    public void Closing_Does_Not_Skip_The_Resume_Question_When_The_Engine_Is_Silent()
    {
        string vm = MainViewModel;
        int start = vm.IndexOf("public bool ConfirmLeavingFrozen", StringComparison.Ordinal);
        Assert.True(start > 0);
        string method = vm[start..vm.IndexOf("private void ResetLiveViews", start, StringComparison.Ordinal)];
        Assert.Contains("TryListProfiles", method);
        Assert.Contains("could not check for suspended processes", method);
        Assert.Contains("could not be resumed and stay suspended", method);
    }

    [Fact]
    public void A_Dead_Or_Partial_Source_Changes_The_Status()
    {
        string vm = MainViewModel;
        Assert.Contains("\"Not monitoring: a telemetry source stopped\"", vm);
        Assert.Contains("\"Monitoring partly down\"", vm);
        Assert.Contains("_host.CoverageGaps", vm);
    }
}
