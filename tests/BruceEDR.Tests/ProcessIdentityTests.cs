using BruceEDR.Api;
using BruceEDR.Core;
using BruceEDR.Detection;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A pid names a process only while it runs: Windows hands the number to the next process soon after.
/// These pin what BruceEDR knows, shows and acts on when that happens. Engine and model tests use odd pids
/// that are never a real Windows pid; nothing here touches a process of this machine.
/// </summary>
public sealed class ProcessIdentityTests
{
    private static readonly DateTime T0 = new(2026, 12, 7, 10, 0, 0, DateTimeKind.Utc);

    private static string GuiSource(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 10 && dir is not null; i++, dir = dir.Parent)
        {
            var probe = Path.Combine(new[] { dir.FullName, "gui", "BruceEDR.Gui" }.Concat(parts).ToArray());
            if (File.Exists(probe)) return File.ReadAllText(probe);
        }
        throw new FileNotFoundException("GUI source not found: " + string.Join("/", parts));
    }

    // ------------------------------------------------------------ finding 1: actions carry the generation

    [Fact]
    public void The_Control_Api_Passes_The_Generation_A_Caller_Took_From_Profiles()
    {
        var backend = new ApiControlFakeBackend();
        var (status, _, _) = ControlServer.Route("POST", "/api/v1/actions/kill/100", "?generation=77", backend, allowActions: true);

        Assert.Equal(200, status);
        Assert.Equal(100, backend.LastActionPid);
        Assert.Equal(77, backend.LastActionGeneration);
    }

    [Fact]
    public void The_Control_Api_Sends_Generation_Zero_For_A_Bare_Pid()
    {
        var backend = new ApiControlFakeBackend();
        ControlServer.Route("POST", "/api/v1/actions/suspend/100", null, backend, allowActions: true);
        Assert.Equal(0, backend.LastActionGeneration);
    }

    [Theory]
    [InlineData("?generation=abc")]
    [InlineData("?generation=-3")]
    [InlineData("?generation=0")]
    public void The_Control_Api_Refuses_A_Generation_It_Cannot_Read(string query)
    {
        var backend = new ApiControlFakeBackend();
        var (status, _, body) = ControlServer.Route("POST", "/api/v1/actions/kill/100", query, backend, allowActions: true);

        Assert.Equal(400, status);
        Assert.Contains("generation", body);
        Assert.Null(backend.LastActionVerb);
    }

    [Fact]
    public void Dashboard_Rows_Are_Matched_And_Acted_On_By_Generation_And_An_Ended_Row_Cannot_Be_Suspended_Or_Ended()
    {
        string vm = GuiSource("ViewModels", "MainViewModel.cs");
        string rows = GuiSource("ViewModels", "Rows.cs");

        Assert.Contains("Threats.FirstOrDefault(r => r.Generation == s.Generation)", vm);
        Assert.DoesNotContain("Threats.FirstOrDefault(r => r.Pid == s.Pid)", vm);
        Assert.Contains("long generation = row.Generation;", vm);
        Assert.Contains("r = action(pid, generation);", vm);
        Assert.Contains("Act((p, g) => _host!.Kill(p, g))", vm);
        Assert.Contains("SelectedThreat?.CanSuspendOrEnd == true", vm);
        Assert.Contains("host.Resume(pid, generation)", vm);

        Assert.Contains(": s.Exited ? \"Ended\"", rows);
        Assert.Contains("Ended = s.Terminated || s.Exited;", rows);
        Assert.Contains("Generation = s.Generation;", rows);
    }

    [Fact]
    public void The_Console_Listing_Keeps_The_Generation_Of_Each_Entry()
    {
        string console = File.ReadAllText(RepoFile("ConsoleUi", "AnalystConsole.cs"));
        Assert.Contains("_listing = snaps.Select(s => (s.Pid, s.Generation)).ToList();", console);
        Assert.Contains("Report(_host.Kill(pid, generation));", console);
        Assert.Contains("return (rawPid, 0);", console);
    }

    internal static string RepoFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 10 && dir is not null; i++, dir = dir.Parent)
        {
            var probe = Path.Combine(new[] { dir.FullName }.Concat(parts).ToArray());
            if (File.Exists(probe)) return probe;
        }
        throw new FileNotFoundException("repo file not found: " + string.Join("/", parts));
    }
}
