using BruceEDR.Gui.Services;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Which alerts become a tray balloon (Services/AlertThrottle.cs, compiled into this project), on a manual clock. A false positive
/// that started every few minutes, or the burst of verdicts after Start, raised one balloon per process whenever the window was only
/// unfocused, with no way to turn them off.
/// </summary>
public class GuiAlertThrottleTests
{
    private DateTime _now = new(2026, 12, 18, 10, 0, 0, DateTimeKind.Utc);
    private readonly AlertThrottle _throttle;

    public GuiAlertThrottleTests() => _throttle = new AlertThrottle(() => _now);

    private const string Spotify = @"C:\Users\alex\AppData\Roaming\Spotify\Spotify.exe";
    private const string Firefox = @"C:\Program Files\Mozilla Firefox\firefox.exe";

    private static TrayAlert Verdict(string program, int pid = 4242)
        => new("Threat detected (monitor only)", $"pid {pid} {Path.GetFileName(program)}: Regular outbound beacon", pid, program, AlertKind.Detection);

    private static TrayAlert Contained(string program, int pid = 4242)
        => new("Threat contained", $"pid {pid} {Path.GetFileName(program)}: frozen (suspended)", pid, program, AlertKind.Response);

    private static readonly TrayAlert Health = new("BruceEDR is not monitoring", "Monitoring stopped: the ETW session ended.", 0, "", AlertKind.Health);

    private void After(TimeSpan t) => _now += t;

    [Fact]
    public void Nothing_interrupts_while_the_window_is_on_screen_even_unfocused()
    {
        Assert.Null(_throttle.Offer(Verdict(Spotify), windowHidden: false));
        Assert.Null(_throttle.Offer(Health, windowHidden: false));
        Assert.Equal(0, _throttle.Held);
        // Hidden later: the program has not been named yet, so its next verdict does show.
        Assert.NotNull(_throttle.Offer(Verdict(Spotify), windowHidden: true));
    }

    [Fact]
    public void One_balloon_per_program_every_ten_minutes()
    {
        var first = _throttle.Offer(Verdict(Spotify), windowHidden: true);
        Assert.NotNull(first);
        Assert.Equal(4242, first!.Pid);
        After(TimeSpan.FromMinutes(3));
        Assert.Null(_throttle.Offer(Verdict(Spotify, pid: 5150), windowHidden: true));   // it started again: same program
        After(TimeSpan.FromMinutes(6));
        Assert.Null(_throttle.Offer(Verdict(Spotify, pid: 6160), windowHidden: true));
        After(TimeSpan.FromMinutes(2));
        Assert.NotNull(_throttle.Offer(Verdict(Spotify, pid: 7170), windowHidden: true));
        Assert.Equal(0, _throttle.Held);   // repeats are not counted into the summary either
    }

    [Fact]
    public void A_burst_is_one_balloon_and_then_one_summary()
    {
        Assert.NotNull(_throttle.Offer(Verdict(Spotify), windowHidden: true));
        After(TimeSpan.FromSeconds(1));
        Assert.Null(_throttle.Offer(Verdict(Firefox, 11), windowHidden: true));
        Assert.Null(_throttle.Offer(Verdict(@"C:\Tools\a.exe", 12), windowHidden: true));
        Assert.Null(_throttle.Offer(Verdict(@"C:\Tools\b.exe", 13), windowHidden: true));
        Assert.Equal(3, _throttle.Held);

        Assert.Null(_throttle.Flush(windowHidden: true));          // the burst is not over yet
        After(AlertThrottle.Burst);
        var summary = _throttle.Flush(windowHidden: true);
        Assert.NotNull(summary);
        Assert.Equal("3 more detections", summary!.Title);
        Assert.Contains("3 more programs", summary.Message);
        Assert.Equal(0, summary.Pid);                              // a click only brings the window forward
        Assert.Equal(0, _throttle.Held);
        Assert.Null(_throttle.Flush(windowHidden: true));
    }

    [Fact]
    public void The_next_balloon_after_a_burst_carries_the_count_when_no_summary_went_out()
    {
        Assert.NotNull(_throttle.Offer(Verdict(Spotify), windowHidden: true));
        Assert.Null(_throttle.Offer(Verdict(Firefox, 11), windowHidden: true));
        After(TimeSpan.FromMinutes(1));
        var next = _throttle.Offer(Verdict(@"C:\Tools\new.exe", 20), windowHidden: true);
        Assert.NotNull(next);
        Assert.EndsWith("And 1 more detection since the last notification.", next!.Message);
        Assert.Equal(0, _throttle.Held);
    }

    [Fact]
    public void What_the_response_did_is_told_once_after_the_verdict()
    {
        Assert.NotNull(_throttle.Offer(Verdict(Spotify), windowHidden: true));
        var contained = _throttle.Offer(Contained(Spotify), windowHidden: true);
        Assert.NotNull(contained);
        Assert.Equal("Threat contained", contained!.Title);
        Assert.Null(_throttle.Offer(Contained(Spotify), windowHidden: true));
        Assert.Null(_throttle.Offer(Verdict(Spotify), windowHidden: true));
    }

    [Fact]
    public void A_held_program_gets_no_balloon_of_its_own_for_its_response()
    {
        Assert.NotNull(_throttle.Offer(Verdict(Spotify), windowHidden: true));
        Assert.Null(_throttle.Offer(Verdict(Firefox, 11), windowHidden: true));
        Assert.Null(_throttle.Offer(Contained(Firefox, 11), windowHidden: true));
        Assert.Equal(1, _throttle.Held);
    }

    [Fact]
    public void The_switch_stops_detection_balloons_but_never_a_health_one()
    {
        _throttle.Enabled = false;
        Assert.Null(_throttle.Offer(Verdict(Spotify), windowHidden: true));
        Assert.Null(_throttle.Offer(Contained(Spotify), windowHidden: true));
        var health = _throttle.Offer(Health, windowHidden: true);
        Assert.NotNull(health);
        Assert.Equal(0, health!.Pid);

        _throttle.Enabled = true;
        Assert.NotNull(_throttle.Offer(Verdict(Spotify), windowHidden: true));   // nothing was recorded while it was off
    }

    [Fact]
    public void A_health_balloon_is_never_held_by_a_burst()
    {
        Assert.NotNull(_throttle.Offer(Verdict(Spotify), windowHidden: true));
        Assert.NotNull(_throttle.Offer(Health, windowHidden: true));
        Assert.NotNull(_throttle.Offer(Health, windowHidden: true));
    }

    [Fact]
    public void Held_detections_are_dropped_when_the_window_comes_back()
    {
        Assert.NotNull(_throttle.Offer(Verdict(Spotify), windowHidden: true));
        Assert.Null(_throttle.Offer(Verdict(Firefox, 11), windowHidden: true));
        After(TimeSpan.FromMinutes(1));
        Assert.Null(_throttle.Flush(windowHidden: false));   // the Dashboard shows them
        Assert.Equal(0, _throttle.Held);
    }

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_window_asks_the_throttle_only_while_hidden_or_minimized_and_the_switch_is_in_settings()
    {
        string window = Gui("MainWindow.xaml.cs");
        Assert.Contains("private bool WindowIsHidden => !IsVisible || WindowState == WindowState.Minimized;", window);
        Assert.DoesNotContain("|| !IsActive", window);
        Assert.Contains("_alerts.Enabled = _vm.Settings.ShowDetectionNotifications;", window);
        Assert.Contains("_alerts.Flush(WindowIsHidden)", window);

        string settings = Gui("Views", "SettingsView.xaml");
        Assert.Contains("IsChecked=\"{Binding ShowDetectionNotifications}\" AutomationProperties.Name=\"Show a notification for new detections\"", settings);
        Assert.DoesNotContain("Containments raise a notification while the window is hidden", settings);
        // On by default, and kept where only administrators can write (GuiReviewStoreTests): a program must not be able to turn it off.
        Assert.Contains("public bool ShowDetectionNotifications { get; private set; } = true;", Gui("ViewModels", "Exceptions", "ReviewStore.cs"));

        // Every alert says what it is about, so the throttle can count programs.
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("LastAlertProgram = !string.IsNullOrWhiteSpace(e.Image) ? e.Image : e.Process ?? \"\";", vm);
        Assert.Contains("LastAlertKind = AlertKind.Health;", vm);
    }
}
