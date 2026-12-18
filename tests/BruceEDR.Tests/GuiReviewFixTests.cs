using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The 3.10.0 desktop review: text that was cut off, a stale rail line and a clipped status dot.</summary>
public class GuiReviewFixTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_Enforce_Warning_Wraps_In_A_Grid_Not_A_Horizontal_Stack()
    {
        string xaml = Gui("Views", "SetupView.xaml");
        int at = xaml.IndexOf("Watch monitor mode on this machine first.", StringComparison.Ordinal);
        Assert.True(at > 0);
        string before = xaml[Math.Max(0, at - 1200)..at];
        Assert.DoesNotContain("<StackPanel Orientation=\"Horizontal\" Margin=\"0,8,0,0\">", before);
        Assert.Contains("<Grid Margin=\"0,8,0,0\">", before);
    }

    [Fact]
    public void The_Insights_Empty_Message_Wraps()
        => Assert.Contains("MaxWidth=\"460\" TextWrapping=\"Wrap\" TextAlignment=\"Center\"", Gui("Views", "InsightsView.xaml"));

    [Fact]
    public void The_Api_Surface_Captions_Fit_Their_Cards()
    {
        string xaml = Gui("Views", "SurfaceView.xaml");
        Assert.Contains("Text=\"Beacon check matches\"", xaml);
        Assert.Contains("Text=\"Based on port number\"", xaml);
    }

    [Theory]
    [InlineData(1600 - 219 - 60, 335, false)]
    [InlineData(446 + 18 + 335, 335, true)]
    [InlineData(600 + 18 + 335, 335, false)]
    [InlineData(600 + 18 + 280, 280, false)]
    [InlineData(600 + 18 + 279, 280, true)]
    public void The_Inspector_Goes_Under_The_Table_Only_When_The_Table_Cannot_Fit(double row, double inspector, bool stacked)
        => Assert.Equal(stacked, DashboardSplit.ShouldStack(row, inspector, 18));

    [Fact]
    public void The_First_Seen_Column_Has_Room_For_Its_Time()
        => Assert.Contains("Header=\"FIRST SEEN\" Width=\"104\"", Gui("Views", "DashboardView.xaml"));

    [Fact]
    public void An_Unconfirmed_Service_Has_A_Short_Rail_Line_And_Keeps_The_Full_Words_Elsewhere()
    {
        var s = new ServiceWatchState(ServiceWatchKind.Unconfirmed, "BruceEDR", "h", "d",
            "Service running, monitoring not confirmed", "i", "t", "");
        Assert.Equal("Monitoring unconfirmed", s.RailShort);
        Assert.Equal("Service running, monitoring not confirmed", s.Short);
        Assert.Equal("Not monitoring", ServiceWatchState.NotRunning.RailShort);

        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains(": _serviceWatch.RailShort;", vm);
        Assert.Contains("public string RailStatusTip => _isReplay || _isLive ? RailStatus : _serviceWatch.Short;", vm);
        Assert.Contains("ToolTip=\"{Binding RailStatusTip}\"", Gui("Themes", "Controls.xaml"));
    }

    [Fact]
    public void The_Rail_Says_Set_Up_Open_Only_While_Set_Up_Is_Open()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains(": ShowSetup ? \"set-up open\" : \"\";", vm);
        int setter = vm.IndexOf("if (!Set(ref _isSetupOpen, value)) return;", StringComparison.Ordinal);
        Assert.True(setter > 0);
        Assert.Contains("OnPropertyChanged(nameof(RailDetail));", vm[setter..(setter + 300)]);
    }

    [Fact]
    public void The_Health_Chip_Wraps_Under_The_Heading_Instead_Of_Squeezing_It()
    {
        string xaml = Gui("Views", "DashboardView.xaml");
        int at = xaml.IndexOf("Text=\"Monitor health\"", StringComparison.Ordinal);
        Assert.Contains("<WrapPanel", xaml[(at - 300)..at]);
    }

    [Fact]
    public void The_Compact_Rail_Keeps_The_Status_Dot_Inside_The_Tile()
        => Assert.Contains("<Setter TargetName=\"machineDot\" Property=\"Margin\" Value=\"0,0,2,2\"/>", Gui("Themes", "Controls.xaml"));
}
