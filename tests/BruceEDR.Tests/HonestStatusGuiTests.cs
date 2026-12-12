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
    public void The_Threat_Contained_Balloon_Comes_From_The_Response_Not_The_Verdict()
    {
        string vm = MainViewModel;
        Assert.DoesNotContain("IsMonitorOnly ? \"Threat detected (monitor only)\" : \"Threat contained\"", vm);
        Assert.Contains("e.Trigger == BruceEDR.Response.ResponseManager.ContainedTrigger", vm);
        Assert.Contains("AlertRaised?.Invoke(\"Threat contained\", e.Message)", vm);
    }

    [Fact]
    public void A_Skipped_Containment_In_Enforce_Mode_Is_Not_Labelled_Would_Contain()
    {
        // The row takes the one word every screen uses, and that word is "Not contained" in enforce mode (ContainmentWordTests).
        string rows = Source("ViewModels", "Rows.cs");
        Assert.Contains("State = VerdictDisplay.State(s, monitorOnly);", rows);
        Assert.Contains(": s.Contained ? ContainmentWord.Of(s, monitorOnly)", Source("ViewModels", "Status", "VerdictDisplay.cs"));
        Assert.Contains("new ThreatRow(s, ContainAt, IsMonitorOnly, _explainer, _trustDiscount)", MainViewModel);
    }

    [Fact]
    public void A_Window_Failing_The_Same_Way_Stops_Monitoring_Cleanly_Instead_Of_Looping()
    {
        // A live run swallowed one UI-thread exception 597 times, then died of a stack overflow.
        string app = Source("App.xaml.cs");
        Assert.Contains("internal const int RepeatedFailureLimit = 5;", app);
        Assert.Contains("StopAfterRepeatedFailure(e.Exception);", app);
        Assert.Contains("vm.StopAfterFailure()", app);
        Assert.Contains("WriteLastCrash(text);", app);
        Assert.Contains("ShowLastCrashOnce();", app);
        Assert.Contains("if (_inDialog) return;", app);
        Assert.DoesNotContain("A background error occurred", app);
        Assert.Contains("public IReadOnlyList<string> StopAfterFailure()", MainViewModel);
    }

    [Fact]
    public void A_Fatal_Crash_Is_Told_Now_And_At_The_Next_Start()
    {
        string app = Source("App.xaml.cs");
        int start = app.IndexOf("private void OnDomainException", StringComparison.Ordinal);
        string handler = app[start..app.IndexOf("private void OnTaskException", start, StringComparison.Ordinal)];
        Assert.Contains("e.IsTerminating", handler);
        Assert.Contains("MessageBox.Show", handler);
        Assert.Contains("WriteLastCrash", handler);
    }

    [Fact]
    public void A_Run_That_Was_Not_Saved_Is_Said_After_Stop()
        => Assert.Contains("This run was not saved", MainViewModel);

    [Fact]
    public void Lost_Telemetry_Is_In_The_Banner()
        => Assert.Contains("foreach (var p in stats.SinkProblems) lines.Add(\"Events are being lost: \"", MainViewModel);

    [Fact]
    public void A_Dead_Or_Partial_Source_Changes_The_Status()
    {
        string vm = MainViewModel;
        Assert.Contains("\"Not monitoring: a telemetry source stopped\"", vm);
        Assert.Contains("\"Monitoring partly down\"", vm);
        Assert.Contains("_host.CoverageGaps", vm);
    }
}
