using BruceEDR.Activity;
using BruceEDR.Api;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Telemetry;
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
        // An ended row (state "Ended" or "Terminated") offers neither Suspend nor End; Release stays for its firewall block.
        Assert.Contains("SelectedThreat!.CanSuspend", vm);
        Assert.Contains("SelectedThreat!.CanEnd", vm);
        Assert.False(BruceEDR.Activity.ActionNotice.CanSuspend("Ended"));
        Assert.False(BruceEDR.Activity.ActionNotice.CanEnd("Ended"));
        Assert.True(BruceEDR.Activity.ActionNotice.CanRelease("Ended"));
        Assert.Contains("host.Resume(pid, generation)", vm);

        Assert.Contains("State = VerdictDisplay.State(s, monitorOnly);", rows);
        Assert.Contains(": s.Exited ? \"Ended\"", GuiSource("ViewModels", "Status", "VerdictDisplay.cs"));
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
    // ------------------------------------------------------------ engine helpers (as in the review's probes)

    private static (DetectionEngine Engine, ProcessTree Tree, ApiSurfaceInventory Surface, ManualClock Clock) NewEngine(
        Func<int, string?>? resolve = null)
    {
        var clock = new ManualClock(T0);
        var tree = new ProcessTree(clock);
        var surface = new ApiSurfaceInventory(clock);
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 },
            _ => false,
            new EngineDependencies { Clock = clock, Tree = tree, Surface = surface, ResolveProcessName = resolve });
        return (engine, tree, surface, clock);
    }

    private static Signal Start(int pid, string name, DateTime at, int ppid = 0) => new()
    {
        Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = ppid, ProcessName = name,
        ImagePath = @"C:\Temp\" + name, CommandLine = name, TimestampUtc = at
    };

    private static Signal Stop(int pid, string name, DateTime at, DateTime? created = null) => new()
    { Kind = SignalKind.ProcessStop, Pid = pid, ProcessName = name, TimestampUtc = at, ProcessCreatedUtc = created };

    private static Signal LoginData(int pid, DateTime at) => new()
    {
        Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = at,
        FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data"
    };

    private static Signal Loot(int pid, DateTime at) => new()
    { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = at, FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" };

    // ------------------------------------------------------------ finding 3: one process's evidence on the next

    [Fact]
    public void P2_A_Late_Kernel_Refusal_Of_The_Previous_Process_Neither_Scores_Nor_Renames_The_New_One()
    {
        const int pid = 70003;
        var (engine, _, _, _) = NewEngine();
        engine.Ingest(Start(pid, "stealer.exe", T0));
        engine.Ingest(Stop(pid, "stealer.exe", T0.AddSeconds(3)));
        engine.Ingest(Start(pid, "notepad.exe", T0.AddSeconds(4)));
        // Stamped when the agent received it, which is after the stealer stopped.
        var verdicts = engine.Ingest(new Signal
        {
            Kind = SignalKind.KernelRefusal, Pid = pid, ProcessName = "stealer.exe", ImagePath = @"C:\Temp\stealer.exe",
            FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            Detail = KernelRefusalDetail.Format("open", "chrome"), TimestampUtc = T0.AddSeconds(3.5)
        });

        var y = engine.SnapshotOne(pid)!;
        Assert.Equal("notepad.exe", y.ProcessName);
        Assert.Equal(@"C:\Temp\notepad.exe", y.ImagePath);
        Assert.Equal(0, y.Score);
        Assert.Equal(T0.AddSeconds(4), y.StartedUtc);
        Assert.All(verdicts, v => Assert.Equal("stealer.exe", v.Snapshot.ProcessName));
    }

    [Fact]
    public void P3_A_Process_That_Ran_Before_Monitoring_Keeps_Its_Late_Evidence_Off_The_Next_Process()
    {
        const int pid = 70005;
        var (engine, _, _, _) = NewEngine();
        engine.Ingest(Stop(pid, "oldapp.exe", T0.AddSeconds(3)));            // no profile: a stub now
        engine.Ingest(Start(pid, "notepad.exe", T0.AddSeconds(4)));
        var late = engine.Ingest(LoginData(pid, T0.AddSeconds(2))).Concat(engine.Ingest(Loot(pid, T0.AddSeconds(2.5)))).ToList();

        var y = engine.SnapshotOne(pid)!;
        Assert.Equal("notepad.exe", y.ProcessName);
        Assert.Equal(0, y.Score);
        // The evidence is the old process's, and the verdict says so (and that it had already exited).
        Assert.NotEmpty(late);
        Assert.All(late, v => { Assert.Equal("oldapp.exe", v.Snapshot.ProcessName); Assert.True(v.Snapshot.Exited); });
    }

    [Fact]
    public void P4_A_Wmi_Stop_Carrying_Another_Creation_Time_Does_Not_End_The_Process_Holding_The_Pid()
    {
        const int pid = 70007;
        var (engine, tree, _, _) = NewEngine();
        engine.Ingest(Start(pid, "oldapp.exe", T0));
        engine.Ingest(Start(pid, "malware.exe", T0.AddSeconds(10)));
        // The old process's deletion event, reported by the same poll after the new one's creation.
        engine.Ingest(Stop(pid, "oldapp.exe", T0.AddSeconds(10.2), created: T0));
        engine.Ingest(LoginData(pid, T0.AddSeconds(11)));
        engine.Ingest(Loot(pid, T0.AddSeconds(12)));

        Assert.False(tree.Get(pid)!.Exited);
        var y = engine.SnapshotOne(pid)!;
        Assert.False(y.Exited);
        Assert.Equal("malware.exe", y.ProcessName);
        Assert.Equal(@"C:\Temp\malware.exe", y.ImagePath);
        Assert.Equal(T0.AddSeconds(10), y.StartedUtc);
        Assert.True(y.Score >= 70, "the running process's own evidence must still count");

        // The matching stop does end it.
        engine.Ingest(Stop(pid, "malware.exe", T0.AddSeconds(20), created: T0.AddSeconds(10)));
        Assert.True(engine.SnapshotOne(pid)!.Exited);
        Assert.True(tree.Get(pid)!.Exited);
    }

    [Fact]
    public void P15_A_Profile_Starts_On_The_Event_Clock_So_The_Stop_Of_A_Process_Seen_Late_Is_Applied()
    {
        const int pid = 70037;
        var (engine, _, _, clock) = NewEngine(resolve: _ => "oldapp.exe");
        clock.Set(T0.AddSeconds(2));                                  // processed 2 s after it happened
        engine.Ingest(LoginData(pid, T0));
        engine.Ingest(Stop(pid, "oldapp.exe", T0.AddSeconds(1)));
        var x = engine.SnapshotOne(pid)!;
        Assert.True(x.Exited);
        Assert.Equal(T0, x.StartedUtc);
        Assert.False(x.StartSeen);

        engine.Ingest(Start(pid, "notepad.exe", T0.AddSeconds(3)));
        engine.Ingest(Loot(pid, T0.AddSeconds(0.5)));
        var y = engine.SnapshotOne(pid)!;
        Assert.Equal("notepad.exe", y.ProcessName);
        Assert.Equal(0, y.Score);
    }

    [Fact]
    public void An_Event_Stamped_Before_The_Current_Process_Started_And_Matching_No_Earlier_One_Is_Not_Scored_On_It()
    {
        const int pid = 70039;
        var (engine, _, _, _) = NewEngine();
        engine.Ingest(Start(pid, "notepad.exe", T0.AddSeconds(10)));
        engine.Ingest(LoginData(pid, T0));
        engine.Ingest(Loot(pid, T0.AddSeconds(1)));
        Assert.Equal(0, engine.SnapshotOne(pid)!.Score);
    }

    [Fact]
    public void A_Name_Carried_By_An_Event_Fills_Or_Refines_But_Never_Renames_A_Process()
    {
        const int pid = 70041;
        var (engine, _, _, _) = NewEngine();
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "averylongprocessname.exe", ImagePath = "averylongproce", TimestampUtc = T0 });
        engine.Ingest(new Signal { Kind = SignalKind.RegistryWrite, Pid = pid, ProcessName = "svchost", ImagePath = @"C:\Windows\svchost.exe", RegistryKey = @"HKCU\Software\x", TimestampUtc = T0.AddSeconds(1) });
        var s = engine.SnapshotOne(pid)!;
        Assert.Equal("averylongprocessname.exe", s.ProcessName);
        Assert.Equal("averylongproce", s.ImagePath);

        engine.Ingest(new Signal { Kind = SignalKind.RegistryWrite, Pid = pid, ProcessName = "averylongprocessname", ImagePath = @"C:\Apps\averylongprocessname.exe", RegistryKey = @"HKCU\Software\y", TimestampUtc = T0.AddSeconds(2) });
        s = engine.SnapshotOne(pid)!;
        Assert.Equal("averylongprocessname.exe", s.ProcessName);
        Assert.Equal(@"C:\Apps\averylongprocessname.exe", s.ImagePath);
    }
    // ------------------------------------------------------------ finding 2: the process map and file map

    [Fact]
    public void P6_A_Late_File_Event_Of_The_Previous_Process_Is_Drawn_On_Its_Own_Node()
    {
        const int pid = 70015;
        var model = new ActivityModel();
        model.Observe(Start(pid, "stealer.exe", T0));
        model.Observe(Stop(pid, "stealer.exe", T0.AddSeconds(3)));
        model.Observe(Start(pid, "notepad.exe", T0.AddSeconds(4)));
        model.Observe(new Signal { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = T0.AddSeconds(2), FilePath = @"C:\Users\u\AppData\Local\Temp\payload.dll" });

        var snap = model.Snapshot();
        var file = snap.Files.Single(f => f.Name == "payload.dll");
        Assert.Equal("stealer.exe", snap.Processes.Single(p => p.Id == file.CreatorId).Name);
    }

    [Fact]
    public void P6_An_Event_From_A_Process_The_Map_Never_Saw_Is_Not_Given_To_The_Process_Holding_The_Pid_Now()
    {
        const int pid = 70016;
        var model = new ActivityModel(new ActivityModelOptions { ResolveName = _ => "notepad.exe" });
        model.Observe(Start(pid, "notepad.exe", T0.AddSeconds(10)));
        model.Observe(new Signal { Kind = SignalKind.FileCreate, Pid = pid, TimestampUtc = T0, FilePath = @"C:\Users\u\AppData\Local\Temp\drop.dll" });

        var snap = model.Snapshot();
        var creator = snap.Processes.Single(p => p.Id == snap.Files.Single(f => f.Name == "drop.dll").CreatorId);
        Assert.NotEqual("notepad.exe", creator.Name);
        Assert.True(creator.PreExisting);
        Assert.Equal(T0.AddSeconds(10), creator.ExitUtc);
    }

    [Fact]
    public void P7_A_Verdict_Taken_Before_The_Pid_Was_Reused_Is_Painted_On_The_Process_It_Was_About()
    {
        const int pid = 70017;
        var model = new ActivityModel();
        model.Observe(Start(pid, "stealer.exe", T0));
        var stale = new ProfileSnapshot
        {
            Pid = pid, ProcessName = "stealer.exe", ImagePath = @"C:\Temp\stealer.exe", Score = 90, Trusted = false,
            Contained = true, SuspendedByAnalyst = false, Terminated = false, Reasons = new[] { "[+50] cred store" },
            StagedArchives = Array.Empty<string>(), FirstSeenUtc = T0, LastUpdatedUtc = T0, StartedUtc = T0, StartSeen = true
        };
        model.Observe(Stop(pid, "stealer.exe", T0.AddSeconds(3)));
        model.Observe(Start(pid, "notepad.exe", T0.AddSeconds(4)));
        model.ApplyProfiles(new[] { stale }, 70);

        var snap = model.Snapshot();
        Assert.Equal(0, snap.Processes.Single(p => p.Name == "notepad.exe").Score);
        Assert.Equal("", snap.Processes.Single(p => p.Name == "notepad.exe").State);
        Assert.Equal(90, snap.Processes.Single(p => p.Name == "stealer.exe").Score);
    }

    [Fact]
    public void P4_A_Wmi_Stop_Carrying_Another_Creation_Time_Does_Not_End_The_Map_Node()
    {
        const int pid = 70018;
        var model = new ActivityModel();
        model.Observe(Start(pid, "oldapp.exe", T0));
        model.Observe(Start(pid, "malware.exe", T0.AddSeconds(10)));
        model.Observe(Stop(pid, "oldapp.exe", T0.AddSeconds(10.2), created: T0));
        Assert.Null(model.Snapshot().Processes.Single(p => p.Name == "malware.exe").ExitUtc);
    }
    // ------------------------------------------------------------ finding 4: events that arrive before their own start

    [Fact]
    public void P13_Events_Delivered_Before_The_Process_Own_Start_Are_Kept_By_It()
    {
        const int pid = 70035;
        var (engine, _, _, _) = NewEngine();
        engine.Ingest(new Signal { Kind = SignalKind.ImageLoad, Pid = pid, FilePath = @"C:\Users\u\Downloads\stealer.exe", Detail = @"C:\Users\u\Downloads\stealer.exe", TimestampUtc = T0 });
        engine.Ingest(LoginData(pid, T0.AddMilliseconds(5)));
        long generation = engine.SnapshotOne(pid)!.Generation;
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "stealer.exe", ImagePath = "stealer.exe", CommandLine = "stealer.exe", TimestampUtc = T0 });

        var s = engine.SnapshotOne(pid)!;
        Assert.Equal(generation, s.Generation);
        Assert.True(s.Score >= 35, "the Login Data read was thrown away");
        Assert.Equal(@"C:\Users\u\Downloads\stealer.exe", s.ImagePath);
        Assert.Equal("stealer.exe", s.ProcessName);
        Assert.True(s.StartSeen);
        Assert.Equal(T0, s.StartedUtc);
    }

    [Fact]
    public void Events_Stamped_Before_A_Start_Still_Belong_To_The_Previous_Process_And_Are_Not_Adopted()
    {
        const int pid = 70043;
        var (engine, _, _, _) = NewEngine();
        engine.Ingest(LoginData(pid, T0));
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "notepad.exe", ImagePath = "notepad.exe", TimestampUtc = T0.AddSeconds(5) });

        var s = engine.SnapshotOne(pid)!;
        Assert.Equal(0, s.Score);
        Assert.Equal("notepad.exe", s.ProcessName);
    }
    // ------------------------------------------------------------ findings 5 and 13: lineage and parentName

    [Fact]
    public void P5_A_Child_Is_Not_Hung_Under_A_Parent_That_Exited_Before_It_Started()
    {
        var tree = new ProcessTree(new ManualClock(T0));
        tree.OnStart(70011, 0, "explorer.exe", @"C:\Windows\explorer.exe", "", T0);
        tree.OnExit(70011, T0.AddSeconds(5));
        tree.OnStart(70013, 70011, "powershell.exe", @"C:\x\powershell.exe", "", T0.AddMinutes(3));

        Assert.Equal("powershell.exe", tree.Lineage(70013));
        Assert.Empty(tree.Ancestors(70013));
        Assert.Empty(tree.Children(70011));
    }

    [Fact]
    public void A_Parent_Still_Running_Or_Exiting_As_The_Child_Starts_Is_Still_Its_Parent()
    {
        var tree = new ProcessTree(new ManualClock(T0));
        tree.OnStart(70051, 0, "cmd.exe", @"C:\Windows\System32\cmd.exe", "", T0);
        tree.OnStart(70053, 70051, "ping.exe", @"C:\Windows\System32\ping.exe", "", T0.AddSeconds(2));
        tree.OnExit(70051, T0.AddSeconds(1.5));   // reported just before the child's start
        Assert.Equal("cmd.exe -> ping.exe", tree.Lineage(70053));
    }

    [Fact]
    public void The_ParentName_Of_A_Child_Is_Not_The_Name_Of_A_Process_That_Exited_Before_It_Started()
    {
        // winword.exe -> powershell.exe scores as an unusual parent. A winword that ended minutes before is not the parent.
        var (engine, _, _, _) = NewEngine();
        engine.Ingest(Start(70061, "winword.exe", T0));
        engine.Ingest(Stop(70061, "winword.exe", T0.AddSeconds(5)));
        engine.Ingest(Start(70063, "powershell.exe", T0.AddMinutes(3), ppid: 70061));
        Assert.DoesNotContain(engine.SnapshotOne(70063)!.Reasons, r => r.Contains("Unusual parent/child"));

        var (live, _, _, _) = NewEngine();
        live.Ingest(Start(70061, "winword.exe", T0));
        live.Ingest(Start(70063, "powershell.exe", T0.AddMinutes(3), ppid: 70061));
        Assert.Contains(live.SnapshotOne(70063)!.Reasons, r => r.Contains("Unusual parent/child: winword.exe -> powershell.exe"));
    }
    // ------------------------------------------------------------ finding 8: what a SIEM gets for a detection

    private sealed class EventSink : IEventSink
    {
        public readonly List<BruceEvent> Events = new();
        public void Emit(BruceEvent e) { lock (Events) Events.Add(e); }
        public void Dispose() { }
    }

    [Fact]
    public void P9_A_Detection_Event_Carries_The_Incident_Parent_Command_Line_Lineage_Rules_Hash_And_Start()
    {
        const int pid = 70021;
        var clock = new ManualClock(T0);
        var tree = new ProcessTree(clock);
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { Clock = clock, Tree = tree, ImageHash = _ => new string('a', 64) });
        var sink = new EventSink();
        var log = new Logger(sink);
        string key = "AKIA" + "IOSFODNN7EXAMPLE";
        engine.Ingest(Start(70023, "parent.exe", T0));
        engine.Ingest(Start(pid, "stealer.exe", T0.AddSeconds(1), ppid: 70023) with
        {
            ImagePath = @"C:\Temp\stealer.exe", CommandLine = "stealer.exe --aws-key " + key
        });
        engine.Ingest(LoginData(pid, T0.AddSeconds(2)));
        var r = engine.Ingest(Loot(pid, T0.AddSeconds(3))).First();
        log.Quarantine(r);

        var e = sink.Events.Single();
        Assert.Equal(r.Snapshot.IncidentId, e.IncidentId);
        Assert.NotEqual("", e.IncidentId);
        Assert.Equal(70023, e.ParentPid);
        Assert.StartsWith("stealer.exe --aws-key ", e.CommandLine);
        Assert.DoesNotContain(key, e.CommandLine);
        Assert.Equal(new[] { "parent.exe (70023)" }, e.Ancestry);
        Assert.Equal(r.Snapshot.Techniques, e.Techniques);
        Assert.NotEmpty(e.RuleIds);
        Assert.Equal(new string('a', 64), e.Sha256);
        Assert.Equal(T0.AddSeconds(1), e.ProcessStartUtc);

        string ecs = new EcsFormatter("host1").Format(e);
        Assert.Contains("\"start\":\"2026-12-07T10:00:01.000Z\"", ecs);
        Assert.Contains("\"entity_id\":\"", ecs);
        Assert.Contains("\"parent\":{\"pid\":70023}", ecs);
        Assert.Contains("\"incident_id\":\"" + e.IncidentId + "\"", ecs);
        Assert.DoesNotContain(key, ecs);

        // The same pid with another start is another entity; the same process is always the same one.
        string again = new EcsFormatter("host1").Format(e);
        string other = new EcsFormatter("host1").Format(e with { ProcessStartUtc = T0.AddMinutes(5) });
        Assert.Equal(EntityId(ecs), EntityId(again));
        Assert.NotEqual(EntityId(ecs), EntityId(other));
        Assert.Contains("\"uid\":\"" + EntityId(ecs) + "\"", new OcsfFormatter("host1").Format(e));
    }

    private static string EntityId(string json)
    {
        int i = json.IndexOf("\"entity_id\":\"", StringComparison.Ordinal) + "\"entity_id\":\"".Length;
        return json[i..json.IndexOf('"', i)];
    }

    [Fact]
    public void An_Event_With_No_Known_Start_Serialises_As_It_Always_Did_So_Old_Audit_Chains_Still_Verify()
    {
        var e = new BruceEvent { Level = "INFO", Message = "x", TimeUtc = T0 };
        Assert.DoesNotContain("ProcessStartUtc", System.Text.Json.JsonSerializer.Serialize(e));
        Assert.Contains("ProcessStartUtc", System.Text.Json.JsonSerializer.Serialize(e with { ProcessStartUtc = T0 }));
    }

    [Fact]
    public void An_Event_Command_Line_Is_Capped()
    {
        string huge = "powershell.exe -c " + new string('x', 20_000);
        string sent = Logger.EventCommandLine(huge);
        Assert.True(sent.Length < Logger.MaxEventCommandLine + 40);
        Assert.EndsWith("chars]", sent);
    }
    // ------------------------------------------------------------ finding 6: a flagged process that exits stays listed

    [Fact]
    public void P1_A_Flagged_Process_Stays_Listed_As_Ended_When_Its_Pid_Is_Reused_And_Its_Late_Verdict_Is_Visible()
    {
        const int pid = 70001;
        var (engine, _, _, _) = NewEngine();
        engine.Ingest(Start(pid, "stealer.exe", T0));
        engine.Ingest(LoginData(pid, T0.AddSeconds(1)));
        engine.Ingest(Loot(pid, T0.AddSeconds(2)));
        engine.Ingest(Stop(pid, "stealer.exe", T0.AddSeconds(3)));
        engine.Ingest(Start(pid, "notepad.exe", T0.AddSeconds(4)));

        var listed = engine.Snapshot(onlyContained: false);
        var x = Assert.Single(listed, s => s.ProcessName == "stealer.exe");
        Assert.True(x.Exited);
        Assert.Equal(0, engine.SnapshotOne(pid)!.Score);

        // The stealer's late connection, stamped before its stop, lands on it and shows up in the list.
        var late = engine.Ingest(new Signal { Kind = SignalKind.NetworkConnect, Pid = pid, RemoteAddress = "203.0.113.9", RemotePort = 443, TimestampUtc = T0.AddSeconds(2.5) });
        Assert.All(late, v => Assert.Equal(x.Generation, v.Snapshot.Generation));
        var after = Assert.Single(engine.Snapshot(onlyContained: false), s => s.Generation == x.Generation);
        Assert.True(after.Score >= x.Score);
        Assert.Equal("notepad.exe", engine.SnapshotOne(pid)!.ProcessName);
    }
    // ------------------------------------------------------------ finding 7: live lookups by pid

    [Fact]
    public void P11_A_Process_Seen_Without_Its_Start_Is_Not_Named_After_A_Younger_Process_Holding_Its_Pid()
    {
        const int pid = 70027;
        var clock = new ManualClock(T0);
        var younger = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false,
            new EngineDependencies { Clock = clock, ResolveProcessName = _ => "svchost.exe", ProcessCreated = _ => T0.AddSeconds(30) });
        younger.Ingest(LoginData(pid, T0));
        Assert.Equal("", younger.SnapshotOne(pid)!.ProcessName);
        Assert.False(younger.SnapshotOne(pid)!.StartSeen);

        var same = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false,
            new EngineDependencies { Clock = clock, ResolveProcessName = _ => "oldapp.exe", ProcessCreated = _ => T0.AddHours(-1) });
        same.Ingest(LoginData(pid, T0));
        Assert.Equal("oldapp.exe", same.SnapshotOne(pid)!.ProcessName);
    }

    [Fact]
    public void P12_A_Map_Parent_Stand_In_Is_Not_Named_After_A_Younger_Process_Holding_Its_Pid()
    {
        var model = new ActivityModel(new ActivityModelOptions { ResolveName = _ => "unrelated.exe", ProcessCreated = _ => T0.AddMinutes(1) });
        model.Observe(Start(70031, "child.exe", T0, ppid: 70033));
        Assert.Equal("", model.Snapshot().Processes.Single(p => p.Pid == 70033).Name);

        var older = new ActivityModel(new ActivityModelOptions { ResolveName = _ => "explorer.exe", ProcessCreated = _ => T0.AddHours(-1) });
        older.Observe(Start(70031, "child.exe", T0, ppid: 70033));
        Assert.Equal("explorer.exe", older.Snapshot().Processes.Single(p => p.Pid == 70033).Name);
    }

    [Fact]
    public void A_Signature_Read_From_A_Process_Created_After_The_Flagged_One_Started_Is_Not_Its()
    {
        const int pid = 70045;
        var asked = new List<int>();
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false,
            new EngineDependencies
            {
                Clock = new ManualClock(T0),
                Standing = (p, path) =>
                {
                    asked.Add(p);
                    return p != 0
                        ? new Security.ImageStanding(true, "Someone Else", true, false, @"C:\Program Files\Other\other.exe") { ProcessCreatedUtc = T0.AddMinutes(5) }
                        : Security.ImageStanding.Unknown;
                }
            });
        engine.Ingest(Start(pid, "stealer.exe", T0));
        engine.Ingest(LoginData(pid, T0.AddSeconds(1)));
        engine.Ingest(Loot(pid, T0.AddSeconds(2)));

        var s = engine.SnapshotOne(pid)!;
        Assert.DoesNotContain("Someone Else", s.Signature);
        Assert.Equal(@"C:\Temp\stealer.exe", s.ImagePath);
        Assert.Contains(0, asked);
    }

    [Fact]
    public void The_Live_Description_Of_A_Process_Carries_Its_Creation_Time_And_A_Different_Program_Is_Not_Taken_For_It()
    {
        int self = Environment.ProcessId;
        using var me = System.Diagnostics.Process.GetCurrentProcess();
        var live = BruceEDR.Response.ContainmentGuard.Describe(self);
        Assert.NotNull(live!.CreatedUtc);
        Assert.True((live.CreatedUtc!.Value - me.StartTime.ToUniversalTime()).Duration() < TimeSpan.FromSeconds(1));
        Assert.Equal(live.CreatedUtc, BruceEDR.Response.ContainmentGuard.CreatedUtc(self));

        // Asked about this pid for a process whose own events named another program: the known file is judged.
        string known = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        var standing = Security.ImageStanding.Of(self, known);
        Assert.Equal(known, standing.ImagePath);
        Assert.Null(standing.ProcessCreatedUtc);
        Assert.NotNull(Security.ImageStanding.Of(self, "").ProcessCreatedUtc);
    }
    // ------------------------------------------------------------ finding 9: the network map

    [Fact]
    public void P8_The_Network_Map_Names_The_Process_And_Keeps_Its_Connections_When_The_Pid_Is_Reused()
    {
        const int pid = 70019;
        var (engine, _, surface, _) = NewEngine();
        engine.Ingest(Start(pid, "beacon.exe", T0));
        engine.Ingest(new Signal { Kind = SignalKind.NetworkConnect, Pid = pid, RemoteAddress = "203.0.113.7", RemotePort = 8443, TimestampUtc = T0.AddSeconds(1) });
        var before = Assert.Single(surface.All());
        Assert.Equal("beacon.exe", before.ProcessName);

        engine.Ingest(Stop(pid, "beacon.exe", T0.AddSeconds(2)));
        engine.Ingest(Start(pid, "notepad.exe", T0.AddSeconds(3)));
        engine.Ingest(new Signal { Kind = SignalKind.NetworkConnect, Pid = pid, RemoteAddress = "203.0.113.7", RemotePort = 8443, TimestampUtc = T0.AddSeconds(4) });

        var all = surface.All();
        Assert.Equal(2, all.Count);
        var old = Assert.Single(all, e => e.Retired > 0);
        Assert.Equal("beacon.exe", old.ProcessName);
        Assert.Equal(1, old.Connections);
        var now = Assert.Single(all, e => e.Retired == 0);
        Assert.Equal("notepad.exe", now.ProcessName);
        Assert.NotEqual(old.Key, now.Key);
    }
    // ------------------------------------------------------------ finding 10: processes running before monitoring

    private static Signal Rundown(int pid, string name, DateTime? created, int ppid = 0, string cmd = "") => new()
    {
        Kind = SignalKind.ProcessStart, Detail = ProcessRundown.Detail, Pid = pid, ParentPid = ppid, ProcessName = name,
        ImagePath = name, CommandLine = cmd, TimestampUtc = created ?? T0, ProcessCreatedUtc = created
    };

    [Fact]
    public void A_Process_Listed_By_The_Rundown_Gets_Its_Parent_Command_Line_And_Real_Start_And_Is_Not_Scored_For_Starting()
    {
        const int word = 70071, shell = 70073;
        var (engine, tree, _, _) = NewEngine(resolve: _ => "somethingelse.exe");
        var verdicts = engine.Ingest(Rundown(word, "winword.exe", T0.AddHours(-2)))
            .Concat(engine.Ingest(Rundown(shell, "powershell.exe", T0.AddHours(-1), ppid: word, cmd: "powershell -nop"))).ToList();
        Assert.Empty(verdicts);
        Assert.Null(engine.SnapshotOne(shell));   // nothing is tracked until it does something
        Assert.Equal("winword.exe -> powershell.exe", tree.Lineage(shell));

        engine.Ingest(LoginData(shell, T0));
        var s = engine.SnapshotOne(shell)!;
        Assert.Equal("powershell.exe", s.ProcessName);
        Assert.Equal(word, s.ParentPid);
        Assert.Equal("powershell -nop", s.CommandLine);
        Assert.True(s.StartSeen);
        Assert.Equal(T0.AddHours(-1), s.StartedUtc);
        Assert.DoesNotContain(s.Reasons, r => r.Contains("Unusual parent/child"));
    }

    [Fact]
    public void A_Rundown_Arriving_After_A_Process_Events_Completes_Its_Profile()
    {
        const int pid = 70075;
        var (engine, _, _, _) = NewEngine();
        engine.Ingest(LoginData(pid, T0));
        engine.Ingest(Rundown(pid, "oldapp.exe", T0.AddHours(-1), ppid: 70077, cmd: "oldapp --sync"));
        var s = engine.SnapshotOne(pid)!;
        Assert.Equal("oldapp.exe", s.ProcessName);
        Assert.Equal("oldapp --sync", s.CommandLine);
        Assert.Equal(T0.AddHours(-1), s.StartedUtc);
        Assert.True(s.StartSeen);

        // A rundown entry created after the profile's first event is another process's, and changes nothing.
        const int other = 70079;
        engine.Ingest(LoginData(other, T0));
        engine.Ingest(Rundown(other, "late.exe", T0.AddMinutes(5)));
        Assert.False(engine.SnapshotOne(other)!.StartSeen);
        Assert.NotEqual("late.exe", engine.SnapshotOne(other)!.ProcessName);
    }

    [Fact]
    public void The_Process_Map_Draws_A_Listed_Process_With_Its_Own_Name_Parent_And_Start_Only_Once_It_Acts()
    {
        var model = new ActivityModel(new ActivityModelOptions { ResolveName = _ => "wrong.exe" });
        model.Observe(Rundown(70081, "explorer.exe", T0.AddHours(-3)));
        model.Observe(Rundown(70083, "notepad.exe", T0.AddHours(-1), ppid: 70081, cmd: "notepad a.txt"));
        Assert.Empty(model.Snapshot().Processes);

        model.Observe(new Signal { Kind = SignalKind.FileCreate, Pid = 70083, TimestampUtc = T0, FilePath = @"C:\Users\u\a.txt" });
        var snap = model.Snapshot();
        var notepad = snap.Processes.Single(p => p.Pid == 70083);
        Assert.Equal("notepad.exe", notepad.Name);
        Assert.Equal("notepad a.txt", notepad.CommandLine);
        Assert.Equal(T0.AddHours(-1), notepad.StartUtc);
        Assert.True(notepad.PreExisting);
        Assert.Equal("explorer.exe", snap.Processes.Single(p => p.Id == notepad.ParentId).Name);
    }
    // ------------------------------------------------------------ finding 11: the WMI fallback says what it misses

    [Fact]
    public void The_Wmi_Fallback_Is_Shown_As_A_Coverage_Gap_That_Says_What_Process_Identity_Loses()
    {
        Assert.Contains("less than half a second", BruceHost.WmiIdentityGap);
        Assert.Contains("already running", BruceHost.WmiIdentityGap);
        string host = File.ReadAllText(RepoFile("Core", "BruceHost.cs"));
        Assert.Contains("gaps.Add(WmiIdentityGap);", host);
        string wmi = File.ReadAllText(RepoFile("Monitoring", "WmiProcessMonitor.cs"));
        Assert.Contains("ProcessCreatedUtc = CreationOf(target)", wmi);
        Assert.Contains("TimestampUtc = created ?? EventTime(ev)", wmi);
    }
    // ------------------------------------------------------------ finding 12: throttles keyed by pid alone

    [Fact]
    public void A_Refusal_From_Another_Program_That_Got_The_Same_Pid_Is_Not_Held_Back()
    {
        var sent = new List<Signal>();
        var feed = new BruceEDR.Driver.KernelRefusalFeed(sent.Add);
        string store = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data";
        var first = new BruceEDR.Driver.KernelDenial(BruceEDR.Driver.KernelOperation.Open, 70091, 0, store, @"C:\Temp\stealer.exe");
        var again = first with { Image = @"C:\Temp\stealer2.exe" };

        Assert.True(feed.Offer(first, "chrome", store, @"C:\Temp\stealer.exe", T0));
        Assert.False(feed.Offer(first, "chrome", store, @"C:\Temp\stealer.exe", T0.AddSeconds(5)));
        Assert.True(feed.Offer(again, "chrome", store, @"C:\Temp\stealer2.exe", T0.AddSeconds(6)));
        Assert.Equal(2, sent.Count);
    }

    // ------------------------------------------------------------ pids that changed hands while a start was lost

    [Fact]
    public void A_Listing_After_A_Restart_Of_The_Session_Replaces_The_Program_The_Pid_Had()
    {
        const int pid = 70091;
        var (engine, tree, surface, _) = NewEngine();
        engine.Ingest(Start(pid, "good.exe", T0));
        engine.Ingest(new Signal { Kind = SignalKind.NetworkConnect, Pid = pid, RemoteAddress = "203.0.113.7", RemotePort = 443, TimestampUtc = T0.AddSeconds(1) });

        // The session was down: good.exe ended and evil.exe got its pid, and neither was seen. The new session lists what runs.
        Assert.Empty(engine.Ingest(Rundown(pid, "evil.exe", T0.AddSeconds(22), ppid: 70077, cmd: "evil.exe -x")));
        engine.Ingest(LoginData(pid, T0.AddSeconds(26)));

        var s = engine.SnapshotOne(pid)!;
        Assert.Equal("evil.exe", s.ProcessName);
        Assert.Equal("evil.exe -x", s.CommandLine);
        Assert.Equal(T0.AddSeconds(22), s.StartedUtc);
        Assert.True(s.StartSeen);
        Assert.True(s.Score > 0);
        Assert.Equal("evil.exe", tree.Get(pid)!.Name);
        Assert.Equal("good.exe", Assert.Single(surface.All(), e => e.Retired > 0).ProcessName);

        // An event of the first one that was still queued is not charged to the second.
        int before = engine.SnapshotOne(pid)!.Score;
        engine.Ingest(LoginData(pid, T0.AddSeconds(2)));
        Assert.Equal(before, engine.SnapshotOne(pid)!.Score);
    }

    [Theory]
    [InlineData(0.0)]     // the same process, listed again
    [InlineData(1.5)]     // the same process, its creation time read from another clock
    [InlineData(null)]    // Windows would not say when it was created: nothing is confirmed, so nothing is given away
    public void A_Listing_That_Does_Not_Prove_Another_Process_Keeps_The_Profile(double? createdAfter)
    {
        const int pid = 70093;
        var (engine, tree, _, _) = NewEngine();
        engine.Ingest(Start(pid, "good.exe", T0));
        engine.Ingest(LoginData(pid, T0.AddSeconds(1)));
        var before = engine.SnapshotOne(pid)!;
        engine.Ingest(Rundown(pid, "good.exe", createdAfter is { } at ? T0.AddSeconds(at) : null) with { TimestampUtc = T0.AddSeconds(30) });
        var after = engine.SnapshotOne(pid)!;
        Assert.Equal(before.Generation, after.Generation);
        Assert.Equal(before.Score, after.Score);
        Assert.Equal(T0, tree.Get(pid)!.StartUtc);
    }

    [Fact]
    public void A_Listed_Process_Replaces_One_That_Is_Known_To_Have_Ended()
    {
        const int pid = 70095;
        var (engine, tree, _, _) = NewEngine();
        engine.Ingest(Start(pid, "good.exe", T0));
        engine.Ingest(LoginData(pid, T0.AddSeconds(1)));
        engine.Ingest(Stop(pid, "good.exe", T0.AddSeconds(3)));
        engine.Ingest(Rundown(pid, "next.exe", T0.AddSeconds(20)));
        engine.Ingest(LoginData(pid, T0.AddSeconds(26)));
        Assert.Equal("next.exe", engine.SnapshotOne(pid)!.ProcessName);
        Assert.Equal("next.exe", tree.Get(pid)!.Name);
        Assert.Null(tree.Get(pid)!.ExitUtc);
    }

    [Fact]
    public void A_Dead_Programs_Connections_Keep_Its_Name_When_The_Next_Start_On_Its_Pid_Was_Lost()
    {
        const int pid = 70097;
        var (engine, _, surface, _) = NewEngine(resolve: _ => "browser.exe");
        engine.Ingest(Start(pid, "beacon.exe", T0));
        engine.Ingest(new Signal { Kind = SignalKind.NetworkConnect, Pid = pid, RemoteAddress = "203.0.113.7", RemotePort = 8443, TimestampUtc = T0.AddSeconds(1) });
        engine.Ingest(Stop(pid, "beacon.exe", T0.AddSeconds(2)));
        engine.Ingest(new Signal { Kind = SignalKind.NetworkConnect, Pid = pid, RemoteAddress = "203.0.113.7", RemotePort = 8443, TimestampUtc = T0.AddSeconds(9) });

        var all = surface.All();
        Assert.Equal(2, all.Count);
        Assert.Equal("beacon.exe", Assert.Single(all, e => e.Retired > 0).ProcessName);
        Assert.NotEqual("beacon.exe", Assert.Single(all, e => e.Retired == 0).ProcessName);
    }

    // ------------------------------------------------------------ the lists a profile keeps

    [Fact]
    public void A_Flagged_Process_Keeps_A_Bounded_List_Of_Names_And_Addresses_And_Later_Ones_Still_Score()
    {
        const int pid = 70099, more = 500;
        var feed = BruceEDR.Intel.IocFeed.Parse(new[] { "late-indicator.example ; test" }, "unit");
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false,
            new EngineDependencies { Clock = new ManualClock(T0), Intel = feed });
        engine.Ingest(Start(pid, "busy.exe", T0));
        for (int i = 0; i < ThreatProfile.MaxKeptDestinations + more; i++)
        {
            engine.Ingest(new Signal { Kind = SignalKind.DnsQuery, Pid = pid, Domain = $"host{i}.example", TimestampUtc = T0.AddSeconds(1) });
            engine.Ingest(new Signal { Kind = SignalKind.NetworkConnect, Pid = pid, RemoteAddress = $"203.0.{i / 250}.{i % 250 + 1}", RemotePort = 443, TimestampUtc = T0.AddSeconds(1) });
        }
        var s = engine.SnapshotOne(pid)!;
        Assert.Equal(ThreatProfile.MaxKeptDestinations, s.Domains.Count);
        Assert.Equal(ThreatProfile.MaxKeptDestinations, s.RemoteEndpoints.Count);
        Assert.Equal(more, s.DomainsNotKept);
        Assert.Equal(more, s.RemoteEndpointsNotKept);

        engine.Ingest(new Signal { Kind = SignalKind.DnsQuery, Pid = pid, Domain = "late-indicator.example", TimestampUtc = T0.AddSeconds(2) });
        Assert.True(engine.SnapshotOne(pid)!.Score > s.Score);
        // Beyond the cap a name that is asked for again is counted again and scores no more than once.
        int score = engine.SnapshotOne(pid)!.Score;
        engine.Ingest(new Signal { Kind = SignalKind.DnsQuery, Pid = pid, Domain = "late-indicator.example", TimestampUtc = T0.AddSeconds(3) });
        Assert.Equal(score, engine.SnapshotOne(pid)!.Score);
    }
}
