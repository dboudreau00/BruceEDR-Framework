using System.Text;
using System.Text.Json;
using BruceEDR.Activity;
using BruceEDR.Core;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Response;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// With the BruceEDR service installed the window showed nothing it found (usage review U5): no rows, no Live events, no balloon,
/// no Allow. The window now follows the service's incident log (ViewModels/Status/ServiceFollow.cs and ServiceIncidents.cs, compiled
/// into this project): these write a log in a temp folder the way the service's JSONL sink does, rotate and cut it the way the ops
/// unit does, and check what the window is handed. Nothing here starts a process.
/// </summary>
public class GuiServiceFollowTests
{
    private sealed class Temp : IDisposable
    {
        public readonly string Dir = Path.Combine(Path.GetTempPath(), "svc-follow-" + Guid.NewGuid().ToString("N"));
        public Temp() => Directory.CreateDirectory(Dir);
        public string File(string name) => Path.Combine(Dir, name);
        public void Dispose() { try { Directory.Delete(Dir, true); } catch { /* a temp folder */ } }
    }

    private static readonly DateTime T0 = new(2026, 12, 18, 9, 0, 0, DateTimeKind.Utc);

    // What the service's sink writes: one compact JSON object per line, CRLF, appended (Telemetry/Telemetry.cs JsonlSink).
    private static string Line(BruceEvent e) => JsonSerializer.Serialize(e) + "\r\n";
    private static void Append(string path, params BruceEvent[] events)
        => System.IO.File.AppendAllText(path, string.Concat(events.Select(Line)));
    private static BruceEvent Info(string message) => new() { Level = "INFO", Category = "system", TimeUtc = T0, Message = message };

    private static BruceEvent Verdict(string level, int pid, string incident, int score, params string[] reasons) => new()
    {
        Level = level, Category = "detection", TimeUtc = T0, Pid = pid, Process = "tool.exe", Image = @"C:\Tools\tool.exe",
        Score = score, Trigger = "FileRead", IncidentId = incident, Reasons = reasons,
        Techniques = new[] { "T1555.003" }, RuleIds = new[] { "cred-browser-store" }, ParentPid = 4100,
        CommandLine = "tool.exe --dump", Ancestry = new[] { "explorer.exe (4100)" }, ProcessStartUtc = T0.AddMinutes(-1),
    };

    // -------------------------------------------------------------- the follower: new lines only
    [Fact]
    public void The_Follower_Starts_At_The_End_And_Hands_Over_Only_What_Is_Written_Afterwards()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        Append(log, Info("written before the window looked"), Info("and this too"));
        using var follower = new ServiceEventFollower(log);
        follower.Start();
        Assert.Empty(follower.ReadNew());                                      // history is not news

        Append(log, Info("one"), Info("two"));
        Assert.Equal(new[] { "one", "two" }, follower.ReadNew().Select(e => e.Message));
        Assert.Empty(follower.ReadNew());                                      // never handed over twice
    }

    [Theory]
    [InlineData("native", "incidents.jsonl")]
    [InlineData("ecs", "audit.log")]
    [InlineData("ocsf", "audit.log")]
    [InlineData("cef", "audit.log")]
    public void The_window_gets_the_services_events_whatever_format_the_siem_wants(string format, string followed)
    {
        using var t = new Temp();
        var cfg = new BruceEDR.Configuration.BruceConfig();
        cfg.Telemetry.Format = format;
        string path = ServiceWatchSettings.From(cfg, t.Dir).EventsPath;
        Assert.Equal(t.File(followed), path);

        var rotation = new LogRotation(1500, 3);
        using IEventSink sink = format == "native" ? new JsonlSink(path, rotation) : new AuditLogSink(path, null, rotation);
        using var follower = new ServiceEventFollower(path);
        follower.Start();
        var got = new List<BruceEvent>();
        for (int i = 0; i < 6; i++) { sink.Emit(Verdict("QUARANTINE", 100 + i, "BR-1", 90, "reason")); got.AddRange(follower.ReadNew()); }

        Assert.Equal(new[] { 100, 101, 102, 103, 104, 105 }, got.Select(e => e.Pid));   // over several roll-overs, and no record about a file
        Assert.All(got, e => Assert.Equal("QUARANTINE", e.Level));
        Assert.Equal(0, follower.Skipped);
    }

    [Fact]
    public void A_Line_Still_Being_Written_Waits_Until_It_Is_Whole()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        System.IO.File.WriteAllText(log, "");
        using var follower = new ServiceEventFollower(log);
        follower.Start();

        string whole = Line(Info("half now, half later"));
        System.IO.File.AppendAllText(log, whole[..20]);
        Assert.Empty(follower.ReadNew());
        Assert.Equal(0, follower.Skipped);                                     // a torn line is not a bad line
        System.IO.File.AppendAllText(log, whole[20..]);
        Assert.Equal("half now, half later", Assert.Single(follower.ReadNew()).Message);
    }

    [Fact]
    public void A_Line_That_Does_Not_Parse_Is_Skipped_And_Counted_And_The_Next_One_Still_Arrives()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        System.IO.File.WriteAllText(log, "");
        using var follower = new ServiceEventFollower(log);
        follower.Start();

        System.IO.File.AppendAllText(log, "{\"Level\":\"INFO\", this is not json\r\nnull\r\n\r\n");
        Append(log, Info("after the damage"));
        var read = follower.ReadNew();

        Assert.Equal("after the damage", Assert.Single(read).Message);
        Assert.Equal(2, follower.Skipped);                                     // the broken object and the JSON null; a blank line is nothing
    }

    [Fact]
    public void A_Rotation_Finishes_The_Old_File_Then_Follows_The_New_One_From_Its_First_Line()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        Append(log, Info("old history"));
        using var follower = new ServiceEventFollower(log);
        follower.Start();

        // The service writes one more line, then rotates (ops: rename to incidents.1.jsonl, start a new file) and writes on.
        Append(log, Info("last line of the old file"));
        System.IO.File.Move(log, t.File("incidents.1.jsonl"));
        Append(log, Info("first line of the new file"));

        Assert.Equal(new[] { "last line of the old file", "first line of the new file" }, follower.ReadNew().Select(e => e.Message));
        Append(log, Info("second line of the new file"));
        Assert.Equal("second line of the new file", Assert.Single(follower.ReadNew()).Message);
        Assert.Empty(follower.ReadNew());
        Assert.DoesNotContain("old history", System.IO.File.ReadAllText(log));
    }

    [Fact]
    public void A_Rotated_File_With_No_New_One_Yet_Is_Waited_For()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        Append(log, Info("before"));
        using var follower = new ServiceEventFollower(log);
        follower.Start();
        System.IO.File.Move(log, t.File("incidents.1.jsonl"));
        Assert.Empty(follower.ReadNew());
        Assert.Empty(follower.ReadNew());

        Append(log, Info("the service wrote again"));
        Assert.Equal("the service wrote again", Assert.Single(follower.ReadNew()).Message);
    }

    [Fact]
    public void A_File_Cut_Short_Or_Rewritten_In_Place_Is_Read_From_Its_Start_And_Old_Lines_Never_Come_Back()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        Append(log, Info("old one"), Info("old two"), Info("old three"));
        using var follower = new ServiceEventFollower(log);
        follower.Start();

        // Cut to nothing, then one new line: shorter than where the follower was.
        using (var fs = new FileStream(log, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete)) fs.SetLength(0);
        Append(log, Info("new after the cut"));
        Assert.Equal("new after the cut", Assert.Single(follower.ReadNew()).Message);

        // Rewritten in place with MORE bytes than the follower had read: its first line is not the one it saw, so all of it is new.
        var fresh = Enumerable.Range(1, 6).Select(i => Info("rewritten " + i)).ToArray();
        using (var fs = new FileStream(log, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
        {
            fs.SetLength(0);
            byte[] bytes = Encoding.UTF8.GetBytes(string.Concat(fresh.Select(Line)));
            fs.Write(bytes, 0, bytes.Length);
        }
        Assert.Equal(fresh.Select(e => e.Message), follower.ReadNew().Select(e => e.Message));
        Assert.Empty(follower.ReadNew());
    }

    [Fact]
    public void A_Log_That_Does_Not_Exist_Yet_Is_Followed_From_Its_First_Line_Once_It_Appears()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        using var follower = new ServiceEventFollower(log);
        follower.Start();
        Assert.Empty(follower.ReadNew());
        Assert.False(follower.Following);

        Append(log, Info("the service's first line"));
        Assert.Equal("the service's first line", Assert.Single(follower.ReadNew()).Message);
        Assert.True(follower.Following);
    }

    [Fact]
    public void Following_Never_Stops_The_Service_From_Writing_Renaming_Or_Deleting_Its_Log()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        Append(log, Info("x"));
        using var follower = new ServiceEventFollower(log);
        follower.Start();
        Assert.True(follower.Following);

        // The sink opens for append on every event; the rotation renames; the oldest rotation is deleted. None may fail.
        Append(log, Info("appended while held"));
        System.IO.File.Move(log, t.File("incidents.1.jsonl"));
        System.IO.File.Delete(t.File("incidents.1.jsonl"));
        Assert.False(System.IO.File.Exists(t.File("incidents.1.jsonl")));
        Assert.Equal("appended while held", Assert.Single(follower.ReadNew()).Message);
    }

    [Fact]
    public void A_Burst_Is_Handed_Over_In_Bounded_Batches_And_Nothing_Is_Lost()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        System.IO.File.WriteAllText(log, "");
        using var follower = new ServiceEventFollower(log);
        follower.Start();
        int n = ServiceEventFollower.MaxEventsPerRead + 25;
        Append(log, Enumerable.Range(0, n).Select(i => Info("e" + i)).ToArray());

        var first = follower.ReadNew();
        Assert.Equal(ServiceEventFollower.MaxEventsPerRead, first.Count);
        var second = follower.ReadNew();
        Assert.Equal(25, second.Count);
        Assert.Equal(Enumerable.Range(0, n).Select(i => "e" + i), first.Concat(second).Select(e => e.Message));
    }

    // -------------------------------------------------------------- the feed: the window's handler, and the rows
    [Fact]
    public void Every_Event_Reaches_The_Windows_Handler_And_Verdicts_Become_Rows()
    {
        using var t = new Temp();
        string log = t.File("incidents.jsonl");
        System.IO.File.WriteAllText(log, "");
        var handled = new List<BruceEvent>();
        using var feed = new ServiceFeed(log, handled.Add);
        feed.Start();

        Append(log, Info("service started"),
            Verdict("QUARANTINE", 5120, "inc-1", 85, "[+60] Read a browser credential store {T1555.003}", "[+25] Unsigned program"));
        Assert.Equal(2, feed.Poll());

        // The same handler the in-process engine's sink feeds: Live events, the balloon (AlertRaised) and the counters.
        Assert.Equal(new[] { "INFO", "QUARANTINE" }, handled.Select(e => e.Level));
        var row = Assert.Single(feed.Book.Snapshots());
        Assert.Equal(5120, row.Pid);
        Assert.Equal("tool.exe", row.ProcessName);
        Assert.Equal(@"C:\Tools\tool.exe", row.ImagePath);
        Assert.Equal(85, row.Score);
        Assert.Equal("inc-1", row.IncidentId);
        Assert.True(row.Contained);
        Assert.Equal(new[] { "T1555.003" }, row.Techniques);
        Assert.Equal(2, row.Reasons.Count);
        Assert.Equal("explorer.exe (4100)", row.Ancestry[0]);
        Assert.True(row.StartSeen);
        Assert.Equal(T0.AddMinutes(-1), row.StartedUtc);
    }

    [Fact]
    public void The_Row_Is_The_Latest_Line_Of_Its_Incident_And_A_Contain_Verdict_Stays()
    {
        var book = new ServiceIncidentBook();
        book.Observe(Verdict("WARN", 5120, "inc-1", 45, "[+45] Read a browser credential store"));
        book.Observe(Verdict("QUARANTINE", 5120, "inc-1", 80, "[+45] Read a browser credential store", "[+35] Archive staged"));
        book.Observe(Verdict("WARN", 5120, "inc-1", 95, "[+45] Read a browser credential store", "[+35] Archive staged", "[+15] Beacon") with { Trigger = "Beacon " + EventLabels.IncidentUpdateSuffix });
        book.Observe(Verdict("WARN", 7000, "inc-2", 41, "[+41] Run key written") with { Process = "other.exe", Image = @"C:\Other\other.exe" });

        var rows = book.Snapshots();
        Assert.Equal(2, rows.Count);
        var first = rows.Single(r => r.IncidentId == "inc-1");
        Assert.Equal(95, first.Score);                                         // the latest line
        Assert.Equal(95, first.PeakScore);
        Assert.Equal(3, first.Reasons.Count);
        Assert.True(first.Contained);                                          // the update after the verdict does not undo it
        Assert.False(rows.Single(r => r.IncidentId == "inc-2").Contained);     // a warning is "Flagged"
        Assert.NotEqual(first.Generation, rows.Single(r => r.IncidentId == "inc-2").Generation);
        Assert.Equal(first.Generation, book.Snapshots().Single(r => r.IncidentId == "inc-1").Generation);   // stable across reads
        Assert.Equal("Flagged", VerdictDisplay.State(rows.Single(r => r.IncidentId == "inc-2"), monitorOnly: true));
    }

    [Fact]
    public void Lines_That_Are_Not_The_Engines_Verdicts_Make_No_Row()
    {
        var book = new ServiceIncidentBook();
        Assert.False(book.Observe(Info("monitor started")));
        Assert.False(book.Observe(Verdict("WARN", 5120, "", 45, "[+45] x")));                        // no incident: not a verdict
        Assert.False(book.Observe(Verdict("WARN", 0, "inc-1", 45, "[+45] x")));                      // about no process
        Assert.False(book.Observe(Verdict("WARN", 5120, "inc-1", 45, "[+45] x") with { Source = "scout" }));   // a companion's own event
        Assert.False(book.Observe(Verdict("WARN", 5120, "inc-1", 45, "[+45] x") with { Category = "system" }));
        Assert.Empty(book.Snapshots());
    }

    [Fact]
    public void Monitor_Mode_Says_Would_Contain_Or_Would_Not_Contain_From_The_Services_Own_Line()
    {
        var book = new ServiceIncidentBook();
        book.Observe(Verdict("QUARANTINE", 5120, "inc-1", 85, "[+85] x"));
        book.Observe(new BruceEvent { Level = "ACTION", Category = "response", TimeUtc = T0,
            Message = "pid 5120: monitor mode, nothing done; enforce would run 'high-score-untrusted' -> Suspend, FirewallBlock, QuarantineFiles" });
        book.Observe(Verdict("QUARANTINE", 6000, "inc-2", 75, "[+75] y") with { Process = "powershell.exe" });
        book.Observe(new BruceEvent { Level = "ACTION", Category = "response", TimeUtc = T0,
            Message = "pid 6000: monitor mode, nothing done; enforce would run 'script-host' -> Log" });
        book.Observe(Verdict("QUARANTINE", 6100, "inc-3", 75, "[+75] z") with { Process = "svchost.exe" });
        book.Observe(new BruceEvent { Level = "ACTION", Category = "response", TimeUtc = T0,
            Message = "pid 6100: monitor mode, nothing done; enforce would refuse 'high-score-untrusted' because it keeps Windows running" });

        var rows = book.Snapshots();
        Assert.Equal("Would contain", VerdictDisplay.State(rows.Single(r => r.Pid == 5120), monitorOnly: true));
        var log = rows.Single(r => r.Pid == 6000);
        Assert.Equal(ContainmentWord.WouldNotContain, VerdictDisplay.State(log, monitorOnly: true));
        Assert.Contains("would only run Log", VerdictDisplay.StateNote(log, monitorOnly: true));
        var refused = rows.Single(r => r.Pid == 6100);
        Assert.Equal(ContainmentWord.WouldNotContain, VerdictDisplay.State(refused, monitorOnly: true));
        Assert.Contains("guard would refuse: it keeps Windows running", VerdictDisplay.StateNote(refused, monitorOnly: true));
        Assert.Equal(1, VerdictDisplay.WouldContainCount(rows));
    }

    [Fact]
    public void Enforce_Mode_Rows_Follow_The_Closing_Line_Of_The_Containment()
    {
        var book = new ServiceIncidentBook();
        book.Observe(Verdict("QUARANTINE", 5120, "inc-1", 85, "[+85] x"));
        book.Observe(new BruceEvent { Level = "ACTION", Category = "response", TimeUtc = T0, Pid = 5120, IncidentId = "inc-1",
            Trigger = ResponseManager.ContainedTrigger, Message = "pid 5120 tool.exe: frozen (suspended); outbound network blocked; awaiting an analyst" });
        book.Observe(Verdict("QUARANTINE", 6000, "inc-2", 85, "[+85] y") with { Process = "b.exe" });
        book.Observe(new BruceEvent { Level = "ACTION", Category = "response", TimeUtc = T0, Pid = 6000, IncidentId = "inc-2",
            Trigger = ResponseManager.NotContainedTrigger, Message = "pid 6000 b.exe: NOT frozen, still running; outbound network blocked" });
        book.Observe(Verdict("QUARANTINE", 6100, "inc-3", 95, "[+95] z") with { Process = "c.exe" });
        book.Observe(new BruceEvent { Level = "ACTION", Category = "response", TimeUtc = T0, Pid = 6100, IncidentId = "inc-3",
            Trigger = ResponseManager.ContainedTrigger, Message = "pid 6100 c.exe: terminated; outbound network blocked" });
        book.Observe(Verdict("QUARANTINE", 6200, "inc-4", 95, "[+95] w") with { Process = "d.exe" });
        book.Observe(new BruceEvent { Level = "ACTION", Category = "response", TimeUtc = T0,
            Message = "pid 6200: d.exe had already exited; verdict recorded, nothing to contain" });

        var rows = book.Snapshots();
        Assert.Equal("Suspended", VerdictDisplay.State(rows.Single(r => r.Pid == 5120), monitorOnly: false));
        Assert.Equal("Not contained", VerdictDisplay.State(rows.Single(r => r.Pid == 6000), monitorOnly: false));
        Assert.Equal("Terminated", VerdictDisplay.State(rows.Single(r => r.Pid == 6100), monitorOnly: false));
        Assert.Equal("Ended", VerdictDisplay.State(rows.Single(r => r.Pid == 6200), monitorOnly: false));
    }

    [Fact]
    public void A_Trusted_Programs_Discount_Comes_From_The_Line_And_Each_Reason_Names_Its_Rule_Where_The_Title_Says_So()
    {
        var book = new ServiceIncidentBook();
        book.Observe(Verdict("QUARANTINE", 5120, "inc-1", 100,
            "[+60] Read a browser credential store [path=C:\\Users\\a\\Login Data] {T1555.003}",
            "[+40] Office spawned a shell",
            "[-30] Signed by a trusted publisher") with { RuleIds = new[] { "cred-browser-store", "office-shell", "builtin-trust-discount" } });
        var titles = new Dictionary<string, string> { ["cred-browser-store"] = "Read a browser credential store", ["office-shell"] = "Office spawned a shell" };

        var row = Assert.Single(book.Snapshots(id => titles.GetValueOrDefault(id)));
        Assert.True(row.Trusted);
        Assert.Equal(30, row.TrustDiscount);
        Assert.Equal(70, VerdictDisplay.Score(row));
        Assert.Equal(new[] { "cred-browser-store", "office-shell", "builtin-trust-discount" }, row.ReasonLog.Select(r => r.RuleId));
        Assert.Equal(new[] { 60, 40, -30 }, row.ReasonLog.Select(r => r.Points));
        Assert.Equal(new[] { "T1555.003" }, row.ReasonLog[0].Techniques);
        Assert.Equal("Read a browser credential store [path=C:\\Users\\a\\Login Data]", row.ReasonLog[0].Text);

        // Without the rule titles (or when two rules could have written a reason) the reason keeps its words and names no rule.
        var plain = Assert.Single(book.Snapshots());
        Assert.Equal(new[] { "", "", "builtin-trust-discount" }, plain.ReasonLog.Select(r => r.RuleId));
    }

    [Fact]
    public void An_Allowed_Program_Leaves_The_Rows_And_The_Book_Keeps_Only_The_Newest_Incidents()
    {
        var book = new ServiceIncidentBook();
        book.Observe(Verdict("QUARANTINE", 5120, "inc-1", 85, "[+85] x"));
        book.Observe(Verdict("WARN", 5121, "inc-2", 45, "[+45] x"));
        book.Observe(Verdict("WARN", 7000, "inc-3", 41, "[+41] y") with { Image = @"C:\Other\other.exe" });
        Assert.Equal(2, book.Forget(@"c:\tools\TOOL.exe"));                 // the path as Windows compares it
        Assert.Equal(new[] { "inc-3" }, book.Snapshots().Select(r => r.IncidentId));

        var full = new ServiceIncidentBook();
        for (int i = 0; i < ServiceIncidentBook.MaxIncidents + 10; i++)
            full.Observe(Verdict("WARN", 10000 + i, "inc-" + i, 45, "[+45] x") with { TimeUtc = T0.AddSeconds(i) });
        var kept = full.Snapshots();
        Assert.Equal(ServiceIncidentBook.MaxIncidents, kept.Count);
        Assert.DoesNotContain(kept, r => r.IncidentId == "inc-0");             // the oldest went first
        Assert.Contains(kept, r => r.IncidentId == "inc-" + (ServiceIncidentBook.MaxIncidents + 9));
        // A service row is never taken for a process of an engine in this app, which numbers its own from 1.
        Assert.All(kept, r => Assert.True(r.Generation > ServiceIncidentBook.GenerationBase));
    }

    // -------------------------------------------------------------- the window: the same path as this app's own engine
    private static string Gui(params string[] parts)
        => System.IO.File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_Window_Hands_The_Services_Lines_To_The_Engines_Own_Handler_And_Builds_Its_Rows_With_The_Same_Code()
    {
        string service = Gui("ViewModels", "MainViewModel.Service.cs");
        string vm = Gui("ViewModels", "MainViewModel.cs");

        // Every line goes to OnEvent, the handler this app's engine feeds through its sink (Live events, counters, the balloon) ...
        Assert.Contains("_serviceFeed = new ServiceFeed(path, OnEvent);", service);
        Assert.Contains("var sink = new UiEventSink(OnEvent);", vm);
        // ... which raises the verdict balloon through AlertRaised, where the throttle lives.
        string onEvent = vm[vm.IndexOf("private void OnEvent(BruceEvent e)", StringComparison.Ordinal)..vm.IndexOf("private void InsertEvent", StringComparison.Ordinal)];
        Assert.Contains("if (e.Level == \"QUARANTINE\" && !IsReplay)", onEvent);
        Assert.Contains("AlertRaised?.Invoke(", onEvent);
        // The rows go through MergeThreats, the code that builds rows from this app's engine.
        Assert.Contains("MergeThreats(snaps);", service);
        // Allow writes the config the service reloads; the allowed program leaves the service's rows too.
        Assert.Contains("feed.Book.Forget(image)", service);
        Assert.Contains("_justAllowed.Keys", service);

        // It follows while the service runs and this app runs no engine, and stops when either changes.
        Assert.Contains("bool want = !_isLive && _serviceWatch.ServiceRunning && path.Length > 0;", service);
        int setter = vm.IndexOf("public ServiceWatchState ServiceWatch", StringComparison.Ordinal);
        Assert.Contains("FollowServiceIfItRuns();", vm[setter..vm.IndexOf("public string EmptyListNote", setter, StringComparison.Ordinal)]);
        int live = vm.IndexOf("public bool IsLive", StringComparison.Ordinal);
        Assert.Contains("FollowServiceIfItRuns();", vm[live..vm.IndexOf("private bool _isSetupOpen", live, StringComparison.Ordinal)]);
        Assert.Contains("StopFollowingService(clearRows: false)", vm[vm.IndexOf("public void Dispose()", StringComparison.Ordinal)..]);
        // A poll that lands after this app's engine took over does not paint the service's rows over it.
        Assert.Contains("if (!ReferenceEquals(feed, _serviceFeed) || _isLive) return;", service);
    }

    [Fact]
    public void While_The_Service_Owns_The_Rows_The_Process_Buttons_Are_Off_And_Say_How_To_Act()
    {
        // The three commands need an engine in this app (IsRunning), which never runs beside the service.
        string vm = Gui("ViewModels", "MainViewModel.cs");
        foreach (var command in new[] { "ReleaseCommand = new RelayCommand(", "SuspendCommand = new RelayCommand(", "EndCommand     = new RelayCommand(" })
        {
            int at = vm.IndexOf(command, StringComparison.Ordinal);
            Assert.True(at > 0, command);
            Assert.Contains("HasSelection && IsRunning && !IsReplay", vm[at..vm.IndexOf('\n', at)]);
        }

        foreach (var words in new[] { ServiceControls.Suspend("BruceEDR"), ServiceControls.Release("BruceEDR"), ServiceControls.End("BruceEDR") })
        {
            Assert.StartsWith("Off: the BruceEDR service", words);
            Assert.Contains("schtasks /End /TN BruceEDRWatchdog, then sc stop BruceEDR", words);   // the watchdog first, or it restarts the service
            Assert.DoesNotContain("—", words);
        }
        Assert.Contains("BruceEDR.exe --console", ServiceControls.Suspend("BruceEDR"));
        Assert.Contains("Clean up in Settings", ServiceControls.Release("BruceEDR"));
        Assert.Contains("sc stop Guard", ServiceControls.End("Guard"));
        Assert.Contains("owns them", ServiceControls.Note("BruceEDR"));

        string service = Gui("ViewModels", "MainViewModel.Service.cs");
        Assert.Contains("public string SuspendTip => FollowsService ? ServiceControls.Suspend(_serviceWatch.ServiceName) : ServiceControls.SuspendLive;", service);
        string dash = Gui("Views", "DashboardView.xaml");
        Assert.Contains("Text=\"{Binding DataContext.ServiceControlsNote, RelativeSource={RelativeSource AncestorType=UserControl}}\"", dash);
        Assert.Contains("Visibility=\"{Binding DataContext.FollowsService, RelativeSource={RelativeSource AncestorType=UserControl}, Converter={StaticResource BoolToVis}}\"", dash);
    }

    [Fact]
    public void The_Rows_Use_The_Services_Own_Mode_Thresholds_And_Discount_From_The_Config()
    {
        var cfg = new BruceEDR.Configuration.BruceConfig();
        cfg.Response.Mode = "enforce";
        cfg.Detection.WarnThreshold = 35;
        cfg.Detection.QuarantineThreshold = 75;
        cfg.Detection.TrustDiscount = 25;
        cfg.Response.QuarantineVaultPath = "quarantine";
        var s = ServiceWatchSettings.From(cfg, @"C:\Program Files\BruceEDR");
        Assert.False(s.MonitorOnly);
        Assert.Equal(35, s.WarnAt);
        Assert.Equal(75, s.ContainAt);
        Assert.Equal(25, s.TrustDiscount);
        Assert.Equal(@"C:\Program Files\BruceEDR\quarantine", s.VaultDirectory);

        cfg.Response.UseEncryptedVault = false;
        Assert.Equal("", ServiceWatchSettings.From(cfg, @"C:\Program Files\BruceEDR").VaultDirectory);
        Assert.True(ServiceWatchSettings.Default(@"C:\Program Files\BruceEDR").MonitorOnly);   // monitor mode is the shipped default

        string service = Gui("ViewModels", "MainViewModel.Service.cs");
        Assert.Contains("IsMonitorOnly = s.MonitorOnly;", service);
        Assert.Contains("ContainAt = s.ContainAt;", service);
    }
}
