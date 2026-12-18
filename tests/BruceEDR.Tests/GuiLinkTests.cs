using BruceEDR.Activity;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The screens are joined by pid. A Live events row, a triage scene, the process map's detail and a tray balloon
/// each used to end where they started; now each one opens the process on the Dashboard (or, for a process nobody
/// flagged, on the process map). The GUI is not referenced from the test project, so the wiring is read as text and
/// the logic that picks the words and the pid lives in the core library and is tested directly.
/// </summary>
public class GuiLinkTests
{
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    // ------------------------------------------------------------ E1: a row says why, not which signal

    [Fact]
    public void A_Verdict_Row_Leads_With_The_Reason_That_Added_The_Most_Points()
    {
        var reasons = new[]
        {
            "[+45] LOLBin launched by an Office application [processName=powershell.exe] {T1059}",
            "[+40] PowerShell invoked with a base64 -EncodedCommand payload {T1059.001}",
        };

        Assert.Equal("LOLBin launched by an Office application [processName=powershell.exe] (+45)", EventReason.Top(reasons, isUpdate: false));
    }

    [Fact]
    public void An_Update_Row_Leads_With_The_Newest_Reason_Because_That_Is_What_Changed()
    {
        var reasons = new[] { "[+45] First thing {T1059}", "[+40] Second thing", "[+5] Newest thing" };

        Assert.Equal("Newest thing (+5)", EventReason.Top(reasons, isUpdate: true));
        Assert.Equal("First thing (+45)", EventReason.Top(reasons, isUpdate: false));
    }

    [Fact]
    public void A_Tie_Goes_To_The_Later_Reason_And_A_Line_That_Is_Not_A_Reason_Is_Ignored()
    {
        Assert.Equal("Later (+30)", EventReason.Top(new[] { "[+30] Earlier", "[+30] Later" }, isUpdate: false));
        Assert.Equal("Real one (+10)", EventReason.Top(new[] { "no brackets here", "[+x] not a number", "[+10] Real one" }, isUpdate: false));
        Assert.Equal("", EventReason.Top(Array.Empty<string>(), isUpdate: false));
        Assert.Equal("", EventReason.Top(null, isUpdate: true));
        Assert.Equal("Signed by a trusted publisher (-30)", EventReason.Top(new[] { "[-30] Signed by a trusted publisher" }, isUpdate: false));
    }

    [Fact]
    public void Every_Verdict_The_Infostealer_Replay_Raises_Has_A_Reason_To_Show_And_Shows_One_That_Is_Really_In_Its_Reasons()
    {
        // The row's reason comes from the verdict's own reason lines, as the real engine writes them.
        var run = TeachingFixtures.Replay(TeachingFixtures.RepoFile("Replay", "scenarios", "infostealer-chain.jsonl"), TeachingFixtures.ShippedRules());
        Assert.NotEmpty(run.Verdicts);

        foreach (var v in run.Verdicts)
        {
            bool update = v.Trigger.EndsWith("(incident update)", StringComparison.Ordinal);
            string top = EventReason.Top(v.Snapshot.Reasons, update);
            Assert.NotEqual("", top);
            Assert.DoesNotContain("{T", top);       // the technique id is on the process, not in the row
            Assert.False(top.StartsWith('['));      // and the brackets are gone
            string text = top[..top.LastIndexOf(" (", StringComparison.Ordinal)];
            Assert.Contains(v.Snapshot.Reasons, r => r.Contains(text, StringComparison.Ordinal));
        }
    }

    [Theory]
    [InlineData(4816, "anything", 4816)]
    [InlineData(0, "pid 4816: monitor mode, nothing done; enforce would run 'x' -> Log", 4816)]
    [InlineData(0, "pid 12 suspended", 12)]
    [InlineData(0, "no process named here", 0)]
    [InlineData(0, "pid 12abc is not a pid", 0)]
    [InlineData(0, "pid 0: nothing", 0)]
    [InlineData(0, "pid 99999999999: too long", 0)]
    [InlineData(0, "a pid 4816 in the middle", 0)]
    public void An_Action_Line_That_Starts_With_A_Pid_Is_About_That_Process(int eventPid, string message, int expected)
        => Assert.Equal(expected, EventReason.PidOf(eventPid, message));

    [Fact]
    public void The_Event_Row_Is_A_Link_And_The_Raw_Signal_Moves_To_The_Hover_Text()
    {
        string rows = Gui("ViewModels", "Rows.cs");
        Assert.Contains("LinkedPid = EventReason.PidOf(e.Pid, e.Message);", rows);
        Assert.Contains("EventReason.Top(e.Reasons", rows);
        Assert.Contains("\"Signal: \"", rows);
        Assert.Contains("Click the process to open it on the Dashboard.", rows);

        string xaml = Gui("Views", "EventsView.xaml");
        Assert.Contains("Style=\"{StaticResource Btn.ProcessLink}\"", xaml);
        Assert.Contains("DataContext.ShowProcessCommand", xaml);
        Assert.Contains("PlacementTarget.Tag.ShowProcessCommand", xaml);   // and from the right-click menu
        // An action line without a process name shows its pid as the link, not "system".
        Assert.Contains("Binding PidText", xaml);
    }

    [Fact]
    public void The_Pid_In_An_Events_Row_Is_Drawn_In_Mist_And_The_Header_Explains_It()
    {
        string xaml = Gui("Views", "EventsView.xaml");
        int pid = xaml.IndexOf("Text=\"{Binding PidText}\"", StringComparison.Ordinal);
        Assert.True(pid > 0);
        string cell = xaml[pid..xaml.IndexOf("/>", pid, StringComparison.Ordinal)];
        Assert.Contains("Brush.Mist", cell);
        Assert.DoesNotContain("Brush.Faint", cell);

        // The glossary's sentence, word for word, where the pid column starts.
        string sentence = "It names a process only while it runs, so a pid in a log needs a time beside it.";
        Assert.Contains(sentence, File.ReadAllText(TeachingFixtures.RepoFile("docs", "GLOSSARY.md")));
        Assert.Contains(sentence, xaml);
        Assert.Contains(sentence, Gui("Views", "DashboardView.xaml"));
    }

    // ------------------------------------------------------------ the four dead ends

    [Fact]
    public void One_Method_Takes_A_Pid_To_The_Dashboard_And_Falls_Back_To_The_Map_For_A_Process_Nobody_Flagged()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        int start = vm.IndexOf("public void ShowProcessOnDashboard(int pid)", StringComparison.Ordinal);
        Assert.True(start > 0);
        string method = vm[start..vm.IndexOf("// ----", start, StringComparison.Ordinal)];

        Assert.Contains("Threats.FirstOrDefault(t => t.Pid == pid)", method);
        Assert.Contains("ShowPidOnMapAsync(pid)", method);                 // not flagged: the map lists every process
        Assert.Contains("ThreatSearch = \"\"", method);                    // a typed filter must not hide the row
        Assert.Contains("SelectedTabIndex = DashboardTabIndex", method);
        Assert.Contains("SelectedThreat = row", method);
        // The chosen row may be below the visible part of the list.
        Assert.Contains("SelectionChanged=\"Threats_SelectionChanged\"", Gui("Views", "DashboardView.xaml"));
        Assert.Contains("grid.ScrollIntoView(item)", Gui("Views", "DashboardView.xaml.cs"));
    }

    [Fact]
    public void The_Triage_Scene_The_Process_Map_And_The_Tray_Balloon_All_End_At_That_Method()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("Activity.ShowOnDashboard = ShowProcessOnDashboard;", vm);
        Assert.Contains("Triage.ShowOnDashboard = ShowProcessOnDashboard;", vm);
        Assert.Contains("ShowProcessCommand = new RelayCommandP(", vm);

        // Triage: two buttons beside Back, and the pid in the title.
        string triage = Gui("Views", "TriageView.xaml");
        Assert.Contains("Binding ShowOnDashboardCommand", triage);
        Assert.Contains("Binding ShowOnMapCommand", triage);
        Assert.Contains("StringFormat='PID {0}'", triage);
        string tvm = Gui("ViewModels", "TriageViewModel.cs");
        Assert.Contains("IsInShowingRun?.Invoke(i)", tvm);   // off for a detection whose process is gone

        // Process map: the pid, the signer and the link to the row.
        string map = Gui("Views", "ProcessMapView.xaml");
        Assert.Contains("Content=\"Show on Dashboard\"", map);
        Assert.Contains("DataContext.ShowOnDashboardCommand", map);
        Assert.Contains("Text=\"SIGNATURE\"", map);
        string mvm = Gui("ViewModels", "ProcessMapViewModel.cs");
        Assert.Contains("Pid = p.Pid,", mvm);
        Assert.Contains("_hub.ShowOnDashboard?.Invoke(s.Pid)", mvm);
        Assert.Contains("Signature = p.Signature", File.ReadAllText(TeachingFixtures.RepoFile("Activity", "ActivityModel.cs")));

        // Tray: a click on the balloon brings the window forward and opens the process the balloon named.
        string tray = Gui("Services", "TrayIcon.cs");
        Assert.Contains("_icon.BalloonTipClicked +=", tray);
        Assert.Contains("BalloonClicked?.Invoke(_balloonPid)", tray);
        string window = Gui("MainWindow.xaml.cs");
        Assert.Contains("_tray.BalloonClicked += pid =>", window);
        Assert.Contains("_vm.ShowProcessOnDashboard(pid)", window);
        // The pid rides through the balloon throttle (3.11) to the balloon it lets through.
        Assert.Contains("new TrayAlert(title, message, _vm.LastAlertPid,", window);
        Assert.Contains("_tray.Notify(balloon.Title, balloon.Message, balloon.Pid)", window);
    }

    [Fact]
    public void The_Balloon_Says_Why_Not_Which_Signal()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("EventReason.Top(e.Reasons, isUpdate: false)", vm);
        // The monitor-loss balloon is about BruceEDR itself, so a click only brings the window forward.
        Assert.Contains("LastAlertPid = 0;", vm);
    }

    [Fact]
    public void The_Process_Map_Link_Is_Off_For_A_Saved_Run()
    {
        // A saved run's pids belong to processes that are gone; the Dashboard only has the run on screen.
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("Activity.CanShowOnDashboard = pid => IsLive && !Activity.IsViewing", vm);
        Assert.Contains("Triage.IsInShowingRun = item => IsLive && !Activity.IsViewing", vm);
    }

    [Fact]
    public void The_Network_Maps_Destination_List_Names_The_Pid_Beside_The_Process()
    {
        string xaml = Gui("Views", "MapView.xaml");
        int run = xaml.IndexOf("<Run Text=\"{Binding Pid, Mode=OneWay}\"", StringComparison.Ordinal);
        Assert.True(run > 0);
        string block = xaml[Math.Max(0, run - 400)..(run + 200)];
        Assert.Contains("Binding Process, Mode=OneWay", block);
        Assert.Contains("Brush.Mist", block);
        Assert.DoesNotContain("Brush.Faint", block);
    }
}
