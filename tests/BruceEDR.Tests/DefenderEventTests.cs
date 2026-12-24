using BruceEDR.AvBridgeExe;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Memory;
using BruceEDR.Monitoring;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Microsoft Defender's detections as BruceEDR signals. No test reads an event log or needs Defender: the events are
/// built here and handed in through <see cref="IDefenderEventSource"/>. No malware sample or test string is written
/// anywhere; a threat is only ever a name in an event.
/// </summary>
public sealed class DefenderEventTests : IDisposable
{
    private readonly List<BruceHost> _hosts = new();

    public void Dispose()
    {
        foreach (var h in _hosts) { try { h.Dispose(); } catch { } }
    }

    private static readonly DateTime T0 = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);
    private const string Threat = "Trojan:Win32/Example.A!test";
    private const string Dropped = @"C:\Users\u\Downloads\invoice.exe";
    private const string Downloader = @"C:\Tools\fetch.exe";

    private static DefenderRawEvent Raw(int id, string path = "file:_" + Dropped, string process = Downloader,
        string detectionId = "{11111111-2222-3333-4444-555555555555}", string? action = null, string? error = null, int atSeconds = 10)
    {
        var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Product Name"] = "Microsoft Defender Antivirus",
            ["Detection ID"] = detectionId,
            ["Threat ID"] = "2147519003",
            ["Threat Name"] = Threat,
            ["Severity Name"] = "Severe",
            ["Category Name"] = "Trojan",
            ["Source Name"] = "Real-Time Protection",
            ["Process Name"] = process,
            ["Detection User"] = @"PC\u",
            ["Path"] = path,
        };
        if (action is not null) data["Action Name"] = action;
        if (error is not null) data["Error Description"] = error;
        return new DefenderRawEvent(id, T0.AddSeconds(atSeconds), data);
    }

    // ------------------------------------------------------------------ parsing

    [Fact]
    public void The_events_read_are_exactly_the_detection_and_action_events_Microsoft_documents()
    {
        Assert.Equal(new[] { 1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119 }, DefenderEventParser.EventIds);
        Assert.Equal("Microsoft-Windows-Windows Defender/Operational", DefenderEventParser.LogName);
        Assert.Equal("*[System[(EventID=1006 or EventID=1007 or EventID=1008 or EventID=1015 or EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119)]]",
            DefenderEventParser.Query);
    }

    [Theory]
    [InlineData(1006, DefenderEventKind.Detected)]
    [InlineData(1015, DefenderEventKind.Detected)]
    [InlineData(1116, DefenderEventKind.Detected)]
    [InlineData(1007, DefenderEventKind.ActionTaken)]
    [InlineData(1117, DefenderEventKind.ActionTaken)]
    [InlineData(1008, DefenderEventKind.ActionFailed)]
    [InlineData(1118, DefenderEventKind.ActionFailed)]
    [InlineData(1119, DefenderEventKind.ActionFailed)]
    public void Each_event_id_is_a_detection_an_action_or_a_failed_action(int id, DefenderEventKind kind)
        => Assert.Equal(kind, DefenderEventParser.KindOf(id));

    [Theory]
    [InlineData(1000)]   // scan started
    [InlineData(2000)]   // definitions updated
    [InlineData(5007)]   // configuration changed
    public void Any_other_Defender_event_is_not_a_detection(int id)
    {
        Assert.Null(DefenderEventParser.KindOf(id));
        Assert.Null(DefenderEventParser.Parse(Raw(id)));
    }

    [Fact]
    public void A_detection_event_gives_the_threat_its_severity_the_file_the_program_and_the_user()
    {
        var d = DefenderEventParser.Parse(Raw(1116))!;

        Assert.Equal(DefenderEventKind.Detected, d.Kind);
        Assert.Equal(Threat, d.ThreatName);
        Assert.Equal("Severe", d.Severity);
        Assert.Equal("Trojan", d.Category);
        Assert.Equal("{11111111-2222-3333-4444-555555555555}", d.DetectionId);
        Assert.Equal(new[] { Dropped }, d.Files);
        Assert.Equal(Downloader, d.ProcessPath);
        Assert.Equal(@"PC\u", d.User);
        Assert.Equal("Real-Time Protection", d.DetectionSource);
        Assert.Equal(T0.AddSeconds(10), d.TimeUtc);
        Assert.Equal($"Microsoft Defender detected {Threat} (Severe) in {Dropped}; the program handling it was {Downloader}",
            DefenderEventParser.Describe(d));
    }

    [Fact]
    public void An_action_event_says_what_Defender_did_and_a_failed_one_says_the_threat_may_remain()
    {
        var taken = DefenderEventParser.Parse(Raw(1117, action: "Quarantine"))!;
        Assert.Equal(DefenderEventKind.ActionTaken, taken.Kind);
        Assert.Equal("Quarantine", taken.Action);
        Assert.EndsWith(": Quarantine", DefenderEventParser.Describe(taken));

        var failed = DefenderEventParser.Parse(Raw(1118, action: "Remove", error: "Access is denied."))!;
        Assert.Equal(DefenderEventKind.ActionFailed, failed.Kind);
        Assert.Equal("Access is denied.", failed.Error);
        string text = DefenderEventParser.Describe(failed);
        Assert.Contains("could NOT act on", text);
        Assert.Contains("(tried: Remove)", text);
        Assert.Contains("the threat may still be on this PC", text);
    }

    [Fact]
    public void The_path_field_is_split_into_files_and_processes()
    {
        long started = T0.ToFileTimeUtc();
        var (files, processes) = DefenderEventParser.ParseResources(
            @"containerfile:_C:\Users\u\a.zip; file:_C:\Users\u\a.zip->inner\payload.exe; file:_C:\Users\u\b.exe; " +
            $"process:_pid:7036,ProcessStart:{started}; behavior:_pid:8112:99887766; " +
            @"webfile:_C:\Users\u\c.exe|https://example.invalid/c.exe|pid:9000,ProcessStart:" + started + @"; regkey:_HKLM\SOFTWARE\x; nonsense");

        Assert.Equal(new[] { @"C:\Users\u\a.zip", @"C:\Users\u\b.exe", @"C:\Users\u\c.exe" }, files);
        Assert.Equal(new (int, DateTime?)[] { (7036, T0), (8112, null), (9000, T0) }, processes);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Unknown")]
    [InlineData("file:_relative\\name.exe")]
    [InlineData("process:_pid:0")]
    [InlineData("process:_pid:4,ProcessStart:1")]
    [InlineData("process:_pid:notanumber")]
    public void A_path_with_nothing_usable_gives_nothing_and_does_not_throw(string? path)
    {
        var (files, processes) = DefenderEventParser.ParseResources(path);

        Assert.Empty(files);
        Assert.Empty(processes);
    }

    [Fact]
    public void A_scan_that_lists_hundreds_of_files_is_capped()
    {
        string many = string.Join("; ", Enumerable.Range(0, 200).Select(i => $@"file:_C:\x\f{i}.exe"));

        Assert.Equal(DefenderEventParser.MaxResources, DefenderEventParser.ParseResources(many).Files.Count);
    }

    [Fact]
    public void The_named_fields_are_read_from_the_events_xml()
    {
        const string xml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System><Provider Name="Microsoft-Windows-Windows Defender" /><EventID>1116</EventID></System>
              <EventData>
                <Data Name="Product Name">Microsoft Defender Antivirus</Data>
                <Data Name="Threat Name">Trojan:Win32/Example.A!test</Data>
                <Data Name="Severity Name">Severe</Data>
                <Data Name="Path">file:_C:\Users\u\Downloads\invoice.exe</Data>
                <Data Name="Process Name">C:\Tools\fetch.exe</Data>
                <Data Name="Unused" />
              </EventData>
            </Event>
            """;

        var data = DefenderEventParser.ReadEventData(xml);
        var d = DefenderEventParser.Parse(new DefenderRawEvent(1116, T0, data))!;

        Assert.Equal("Severe", data["severity name"]);   // names are not case sensitive
        Assert.Equal(Threat, d.ThreatName);
        Assert.Equal(new[] { Dropped }, d.Files);
        Assert.Equal(Downloader, d.ProcessPath);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not xml at all")]
    [InlineData("<Event><EventData><Data Name=\"x\">unclosed")]
    [InlineData("<!DOCTYPE a [<!ENTITY e \"x\">]><Event><EventData><Data Name=\"x\">&e;</Data></EventData></Event>")]
    public void Text_that_is_not_an_event_gives_no_fields(string? xml)
        => Assert.Empty(DefenderEventParser.ReadEventData(xml));

    [Fact]
    public void A_field_from_the_log_cannot_break_a_log_line_or_grow_without_bound()
    {
        var raw = Raw(1116);
        var data = new Dictionary<string, string>(raw.Data, StringComparer.OrdinalIgnoreCase)
        {
            ["Threat Name"] = "Bad\r\nName\twith controls",
            ["Category Name"] = new string('x', 5000),
        };

        var d = DefenderEventParser.Parse(raw with { Data = data })!;

        Assert.Equal("Bad  Name with controls", d.ThreatName);
        Assert.True(d.Category.Length <= DefenderEventParser.MaxFieldChars + 3);
    }

    // ------------------------------------------------------------------ the monitor

    private sealed class FakeSource : IDefenderEventSource
    {
        public Exception? Fails { get; set; }
        public int Subscriptions { get; private set; }
        public int Disposed { get; private set; }
        private Action<DefenderRawEvent>? _onEvent;
        private Action<Exception>? _onFault;

        public IDisposable Subscribe(Action<DefenderRawEvent> onEvent, Action<Exception> onFault)
        {
            if (Fails is not null) throw Fails;
            Subscriptions++;
            _onEvent = onEvent;
            _onFault = onFault;
            return new Handle(this);
        }

        public void Write(DefenderRawEvent e) => _onEvent!(e);
        public void Fault(string message) => _onFault!(new InvalidOperationException(message));

        private sealed class Handle : IDisposable
        {
            private readonly FakeSource _owner;
            public Handle(FakeSource owner) => _owner = owner;
            public void Dispose() => _owner.Disposed++;
        }
    }

    private sealed class ManualClock : IClock
    {
        public DateTime UtcNow { get; set; } = T0;
    }

    private static DefenderEventOutput Output(RecordingSink sink)
    {
        var log = new Logger(sink, TextWriter.Null, null);
        return new() { Finding = log.Finding, Info = log.Info, Warn = log.Warn, ErrorLine = log.Error };
    }

    private static (DefenderEventMonitor Monitor, FakeSource Source, RecordingSink Sink, List<ExternalDetection> Reported, ManualClock Clock)
        NewMonitor(int score = 40)
    {
        var source = new FakeSource();
        var sink = new RecordingSink();
        var reported = new List<ExternalDetection>();
        var clock = new ManualClock();
        var monitor = new DefenderEventMonitor(reported.Add, Output(sink), () => score, source, clock);
        return (monitor, source, sink, reported, clock);
    }

    [Fact]
    public void A_detection_reaches_every_sink_as_a_detection_event_with_its_facts()
    {
        var (monitor, source, sink, reported, _) = NewMonitor();
        using var _m = monitor;
        monitor.Start();

        source.Write(Raw(1116, path: $"file:_{Dropped}; process:_pid:7036,ProcessStart:{T0.ToFileTimeUtc()}"));

        var e = Assert.Single(sink.Events);
        Assert.Equal("WARN", e.Level);
        Assert.Equal("detection", e.Category);
        Assert.Equal(DefenderEventMonitor.Trigger, e.Trigger);
        Assert.Equal(new[] { DefenderEventMonitor.RuleId }, e.RuleIds);
        Assert.Equal(Dropped, e.Image);
        Assert.Equal("fetch.exe", e.Process);
        Assert.Equal(7036, e.Pid);
        Assert.Equal(@"PC\u", e.User);
        Assert.Equal(T0.AddSeconds(10), e.TimeUtc);
        Assert.StartsWith("Microsoft Defender detected " + Threat, e.Message);
        Assert.Contains("threat: " + Threat, e.Reasons);
        Assert.Contains("severity: Severe", e.Reasons);
        Assert.Contains("defender event id: 1116", e.Reasons);
        Assert.Contains("seen by: Real-Time Protection", e.Reasons);

        var d = Assert.Single(reported);
        Assert.Equal("Microsoft Defender", d.Source);
        Assert.Equal(40, d.Points);
        Assert.Equal(DefenderEventMonitor.RuleId, d.RuleId);
        Assert.Equal(new[] { Dropped }, d.Files);
        Assert.Equal(Downloader, d.ActingImage);
        Assert.Equal(new (int, DateTime?)[] { (7036, T0) }, d.Processes);
        Assert.Equal(1, monitor.EventsSeen);
    }

    [Fact]
    public void A_detection_raised_by_BruceEDRs_own_scan_is_reported_but_not_scored_again()
    {
        var (monitor, source, sink, reported, _) = NewMonitor();
        using var _m = monitor;
        monitor.OwnProgramPath = Downloader.ToUpperInvariant();
        monitor.Start();

        source.Write(Raw(1116));

        Assert.Single(sink.Events);
        Assert.Empty(reported);
    }

    [Fact]
    public void The_action_Defender_took_is_an_event_too_and_scores_nothing_more()
    {
        var (monitor, source, sink, reported, _) = NewMonitor();
        using var _m = monitor;
        monitor.Start();

        source.Write(Raw(1116));
        source.Write(Raw(1117, action: "Quarantine"));
        source.Write(Raw(1118, action: "Remove", error: "Access is denied."));

        Assert.Equal(new[] { "WARN", "INFO", "WARN" }, sink.Events.Select(e => e.Level));
        Assert.All(sink.Events, e => Assert.Equal("detection", e.Category));
        Assert.Contains("action: Quarantine", sink.Events[1].Reasons);
        Assert.Contains("error: Access is denied.", sink.Events[2].Reasons);
        Assert.Single(reported);   // only the detection itself is scored
    }

    [Fact]
    public void The_same_event_written_again_within_a_minute_is_reported_once()
    {
        var (monitor, source, sink, reported, clock) = NewMonitor();
        using var _m = monitor;
        monitor.Start();

        source.Write(Raw(1116));
        source.Write(Raw(1116));
        Assert.Single(sink.Events);
        Assert.Single(reported);

        source.Write(Raw(1116, detectionId: "{99999999-0000-0000-0000-000000000000}"));   // another detection
        Assert.Equal(2, sink.Events.Count);

        clock.UtcNow = T0.AddMinutes(2);
        source.Write(Raw(1116));
        Assert.Equal(3, sink.Events.Count);
    }

    [Fact]
    public void A_score_of_zero_still_reports_the_detection_and_scores_nothing()
    {
        var (monitor, source, sink, reported, _) = NewMonitor(score: 0);
        using var _m = monitor;
        monitor.Start();

        source.Write(Raw(1116));

        Assert.Single(sink.Events);
        Assert.Empty(reported);
    }

    [Fact]
    public void An_event_that_is_not_a_detection_is_ignored_and_a_broken_one_does_not_stop_the_monitor()
    {
        var (monitor, source, sink, reported, _) = NewMonitor();
        using var _m = monitor;
        monitor.Start();

        source.Write(Raw(5007));
        source.Write(new DefenderRawEvent(1116, T0, null!));   // logged as a handler error, not thrown to the event log's thread
        source.Write(Raw(1116));

        Assert.Single(reported);
        Assert.Contains(sink.Events, e => e.Level == "ERROR" && e.Message.Contains("Microsoft Defender event handler"));
        Assert.Equal(MonitorState.Running, monitor.Health.State);
    }

    [Fact]
    public void A_subscription_that_stops_is_reopened_a_few_times_and_then_reported_down()
    {
        var (monitor, source, sink, _, _) = NewMonitor();
        using var _m = monitor;
        monitor.Start();

        source.Fault("the event log service restarted");

        Assert.Equal(2, source.Subscriptions);
        Assert.Equal(MonitorState.Running, monitor.Health.State);
        Assert.Contains(sink.Events, e => e.Level == "WARN" && e.Message.Contains("was reopened (attempt 1 of 3)"));

        for (int i = 0; i < DefenderEventMonitor.MaxResubscribes; i++) source.Fault("again");

        Assert.Equal(MonitorState.Down, monitor.Health.State);
        Assert.False(monitor.Health.Core);   // never decides whether the agent is monitoring
        Assert.Contains("was not reopened after 3 attempts", monitor.Health.Problem);
        Assert.Contains(sink.Events, e => e.Level == "ERROR" && e.Message.Contains("detections are not read until the antivirus bridge opens the log again"));
    }

    [Fact]
    public void Disposing_the_monitor_closes_the_subscription()
    {
        var (monitor, source, _, _, _) = NewMonitor();
        monitor.Start();
        monitor.Dispose();

        Assert.Equal(1, source.Disposed);
    }

    // ------------------------------------------------------------------ the host

    [Fact]
    public void A_PC_without_a_Defender_log_is_a_quiet_not_available_and_not_a_failed_monitor()
    {
        var sink = new RecordingSink();
        var source = new FakeSource { Fails = new DefenderLogUnavailableException("this PC has no Microsoft Defender event log (Defender is not installed, or was removed)") };
        var host = NewHost(sink, source);
        host.Start();

        using var bridge = new DefenderEventMonitor(d => host.ReportExternalDetection(d), Output(sink), () => 40, source);
        var failure = Assert.Throws<DefenderLogUnavailableException>(() => bridge.Start());
        Assert.Contains("no Microsoft Defender", failure.Message);

        Assert.StartsWith("not available: this PC has no Microsoft Defender event log", host.DefenderEvents);
        Assert.StartsWith("not available", host.StatsSnapshot().DefenderEvents);
        Assert.DoesNotContain(sink.Events, e => e.Level is "WARN" or "ERROR");
        Assert.DoesNotContain(host.GetMonitorHealth(), h => h.Name == DefenderEventMonitor.HealthName);
        Assert.Empty(host.CoverageGaps);
        Assert.Null(host.NotMonitoringReason());
    }

    [Fact]
    public void With_a_Defender_log_the_host_reads_it_and_reports_its_health_like_any_monitor()
    {
        var sink = new RecordingSink();
        var source = new FakeSource();
        var host = NewHost(sink, source);
        host.Start();

        using var bridge = new DefenderEventMonitor(d => host.ReportExternalDetection(d), Output(sink), () => 40, source);
        bridge.Start();

        Assert.DoesNotContain("DefenderEvents", host.ActiveMonitors);
        Assert.True(bridge.Health.Alive);
        Assert.False(bridge.Health.Core);
        bridge.Dispose();
        host.Stop();
        Assert.Equal(1, source.Disposed);
    }

    [Fact]
    public void A_host_that_was_not_asked_to_read_Defender_says_off()
    {
        var host = NewHost(new RecordingSink(), new FakeSource());
        host.Start();

        Assert.Equal("off", host.DefenderEvents);
        Assert.Empty(host.GetMonitorHealth());
    }

    [Fact]
    public void A_detection_of_the_program_a_tracked_process_runs_is_scored_on_that_process_and_warned_about()
    {
        var sink = new RecordingSink();
        var source = new FakeSource();
        var host = NewHost(sink, source);
        host.Start();
        using var bridge = new DefenderEventMonitor(d => host.ReportExternalDetection(d), Output(sink), () => 40, source);
        bridge.Start();
        const int pid = 777_401;   // invented: no such process exists

        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "invoice.exe", ImagePath = Dropped, TimestampUtc = DateTime.UtcNow });
        source.Write(Raw(1116));

        Assert.True(WaitFor(() => sink.Any(e => e.Level == "WARN" && e.Pid == pid && e.Trigger == "SecurityProductDetection")),
            "the process the detection is about gets a verdict of its own");
        var profile = host.ListProfiles(onlyContained: false).Single(p => p.Pid == pid);
        Assert.Equal(40, profile.Score);
        var reason = Assert.Single(profile.ReasonLog, r => r.RuleId == DefenderEventMonitor.RuleId);
        Assert.Equal(40, reason.Points);
        Assert.Equal($"Microsoft Defender detected {Threat}: the detection is about the program this process runs", reason.Text);
        // And the Defender event itself is in the same stream.
        Assert.True(sink.Any(e => e.Trigger == DefenderEventMonitor.Trigger && e.Category == "detection" && e.Image == Dropped));
    }

    [Fact]
    public void A_detection_about_nothing_BruceEDR_follows_is_reported_and_scores_no_one()
    {
        var sink = new RecordingSink();
        var source = new FakeSource();
        var host = NewHost(sink, source);
        host.Start();
        using var bridge = new DefenderEventMonitor(d => host.ReportExternalDetection(d), Output(sink), () => 40, source);
        bridge.Start();
        const int pid = 777_402;

        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "other.exe", ImagePath = @"C:\Tools\other.exe", TimestampUtc = DateTime.UtcNow });
        source.Write(Raw(1116, process: "Unknown"));
        // A later signal that does score proves the detection was dispatched before the reasons are read.
        host.Submit(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = pid, ProcessName = "other.exe", TimestampUtc = DateTime.UtcNow.AddSeconds(1),
            FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data"
        });
        host.Submit(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = pid, ProcessName = "other.exe", TimestampUtc = DateTime.UtcNow.AddSeconds(2),
            FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip"
        });

        Assert.True(WaitFor(() => host.ListProfiles(onlyContained: false).Any(p => p.Pid == pid)));
        Assert.True(sink.Any(e => e.Trigger == DefenderEventMonitor.Trigger));
        Assert.All(host.ListProfiles(onlyContained: false), p => Assert.DoesNotContain(p.ReasonLog, r => r.RuleId == DefenderEventMonitor.RuleId));
    }

    // ------------------------------------------------------------------ the engine

    private static DetectionEngine NewEngine()
        => new(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
               new EngineDependencies { ResolveProcessName = null, SelfPid = 999_999 });

    private static void Start(DetectionEngine engine, int pid, string image, int atSeconds = 0)
        => engine.Ingest(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = Path.GetFileName(image), ImagePath = image, TimestampUtc = T0.AddSeconds(atSeconds)
        });

    private static ExternalDetection Detection(string[]? files = null, string acting = "", (int, DateTime?)[]? processes = null,
        string id = "det-1", int points = 40)
        => new()
        {
            Source = "Microsoft Defender", Threat = Threat, Id = id, Points = points, RuleId = DefenderEventMonitor.RuleId,
            Files = files ?? Array.Empty<string>(), ActingImage = acting, Processes = processes ?? Array.Empty<(int, DateTime?)>(),
            TimeUtc = T0.AddSeconds(30)
        };

    [Fact]
    public void Every_running_process_of_a_detected_program_is_scored_once_per_detection()
    {
        var engine = NewEngine();
        Start(engine, 5001, Dropped);
        Start(engine, 5002, Dropped.ToUpperInvariant());   // the same file, as another event spelled it
        Start(engine, 5003, @"C:\Windows\System32\notepad.exe");

        var verdicts = engine.ApplyExternalDetection(Detection(files: new[] { Dropped }));
        engine.ApplyExternalDetection(Detection(files: new[] { Dropped }));   // the same detection, reported again

        Assert.Equal(new[] { 5001, 5002 }, verdicts.Select(v => v.Snapshot.Pid).OrderBy(p => p));
        Assert.All(verdicts, v => Assert.Equal(Verdict.Warn, v.Verdict));
        Assert.Equal(40, engine.SnapshotOne(5001)!.Score);
        Assert.Equal(40, engine.SnapshotOne(5002)!.Score);
        Assert.Equal(0, engine.SnapshotOne(5003)!.Score);

        engine.ApplyExternalDetection(Detection(files: new[] { Dropped }, id: "det-2"));   // a new detection counts again
        Assert.Equal(80, engine.SnapshotOne(5001)!.Score);
    }

    [Fact]
    public void A_process_named_by_pid_is_scored_only_when_it_is_the_process_that_had_the_pid_then()
    {
        var engine = NewEngine();
        Start(engine, 6001, @"C:\Tools\a.exe", atSeconds: 0);
        Start(engine, 6002, @"C:\Tools\b.exe", atSeconds: 5);

        engine.ApplyExternalDetection(Detection(processes: new (int, DateTime?)[]
        {
            (6001, T0),                  // started when Defender says: this process
            (6002, T0.AddHours(-1)),     // Defender means an earlier process that had the pid
        }));

        Assert.Equal(40, engine.SnapshotOne(6001)!.Score);
        Assert.Contains("the detection names this process", engine.SnapshotOne(6001)!.ReasonLog.Single(r => r.Points == 40).Text);
        Assert.Equal(0, engine.SnapshotOne(6002)!.Score);
    }

    [Fact]
    public void The_program_that_was_handling_the_file_is_scored_only_when_one_process_runs_it()
    {
        var engine = NewEngine();
        Start(engine, 7001, Downloader);
        Start(engine, 7002, @"C:\Program Files\Browser\browser.exe");
        Start(engine, 7003, @"C:\Program Files\Browser\browser.exe");

        engine.ApplyExternalDetection(Detection(files: new[] { Dropped }, acting: Downloader, id: "one"));
        engine.ApplyExternalDetection(Detection(files: new[] { Dropped }, acting: @"C:\Program Files\Browser\browser.exe", id: "many"));

        Assert.Equal(40, engine.SnapshotOne(7001)!.Score);
        Assert.Contains("was raised while this process handled the file", engine.SnapshotOne(7001)!.ReasonLog.Single(r => r.Points == 40).Text);
        // Two processes run the browser and the report does not say which one it was.
        Assert.Equal(0, engine.SnapshotOne(7002)!.Score);
        Assert.Equal(0, engine.SnapshotOne(7003)!.Score);
    }

    [Fact]
    public void A_program_that_only_opened_or_fetched_detected_files_is_scored_once_and_a_detected_one_every_time()
    {
        var engine = NewEngine();
        Start(engine, 7101, Downloader);
        Start(engine, 7102, @"C:\Program Files\Browser\browser.exe");
        Start(engine, 7103, Dropped);
        for (int i = 1; i <= 3; i++)
        {
            engine.ApplyExternalDetection(Detection(files: new[] { $@"D:\uploads\{i}.exe" }, acting: Downloader, id: "opened-" + i));
            engine.ApplyExternalDetection(Detection(files: new[] { $@"D:\uploads\{i}.exe" }, processes: new (int, DateTime?)[] { (7102, null) }, id: "fetched-" + i)
                with { Openers = new[] { 7102 } });
            engine.ApplyExternalDetection(Detection(files: new[] { Dropped }, acting: Dropped, id: "itself-" + i));
        }
        Assert.Equal(40, engine.SnapshotOne(7101)!.Score);
        Assert.Equal(40, engine.SnapshotOne(7102)!.Score);
        Assert.Equal(120, engine.SnapshotOne(7103)!.Score);
    }

    [Fact]
    public void The_bridge_tells_a_program_that_opened_a_detected_file_from_the_detected_one()
    {
        var running = new[]
        {
            new RunningProcess(7201, T0, Downloader), new RunningProcess(7202, T0, Dropped), new RunningProcess(7203, T0, @"C:\Program Files\Browser\browser.exe"),
        };
        var (files, processes) = DefenderEventParser.ParseResources($"file:_{Dropped};webfile:_D:\\x.exe|https://files.example/x.exe|pid:7203;process:_pid:7204", out var openers);
        Assert.Equal(new[] { 7203 }, openers);
        var hits = DefenderScoring.Resolve(Detection(files: files.ToArray(), acting: Downloader, processes: processes.ToArray()) with { Openers = openers },
            new Probe(running), ownPid: 1);

        Assert.Equal(new[] { (7201, true), (7202, false), (7203, true) }, hits.Select(h => (h.Process.Pid, h.Opened)).OrderBy(h => h.Pid));
        // A process the detection names for itself counts as detected, whatever else names it.
        DefenderEventParser.ParseResources(@"webfile:_D:\x.exe|https://files.example/x.exe|pid:9;process:_pid:9", out var none);
        Assert.Empty(none);
    }

    private sealed class Probe(RunningProcess[] all) : IProcessProbe
    {
        public RunningProcess? Find(int pid) => all.FirstOrDefault(p => p.Pid == pid);
        public IReadOnlyList<RunningProcess> Running() => all;
    }

    [Fact]
    public void An_exited_process_a_bare_name_and_a_detection_worth_nothing_score_nothing()
    {
        var engine = NewEngine();
        Start(engine, 8001, Dropped);
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStop, Pid = 8001, TimestampUtc = T0.AddSeconds(5) });
        Start(engine, 8002, "invoice.exe");   // only a name is known: it is not proof of being that file
        Start(engine, 8003, Dropped, atSeconds: 6);

        Assert.Empty(engine.ApplyExternalDetection(Detection(files: new[] { Dropped }, points: 0)));
        var verdicts = engine.ApplyExternalDetection(Detection(files: new[] { Dropped, "invoice.exe" }));

        Assert.Equal(8003, Assert.Single(verdicts).Snapshot.Pid);
        Assert.Equal(0, engine.SnapshotOne(8002)!.Score);
    }

    [Fact]
    public void A_Defender_detection_on_top_of_BruceEDRs_own_evidence_can_tip_a_process_into_quarantine()
    {
        var engine = NewEngine();
        Start(engine, 9001, Dropped);
        engine.Ingest(new Signal
        {
            Kind = SignalKind.FileCreate, Pid = 9001, ProcessName = "invoice.exe", TimestampUtc = T0.AddSeconds(1),
            FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data"
        });
        int before = engine.SnapshotOne(9001)!.Score;
        Assert.InRange(before, 30, 69);

        var verdict = Assert.Single(engine.ApplyExternalDetection(Detection(files: new[] { Dropped })));

        Assert.Equal(Verdict.Quarantine, verdict.Verdict);
        Assert.Equal("SecurityProductDetection", verdict.Trigger);
        Assert.Equal(before + 40, verdict.Snapshot.Score);
    }

    // ------------------------------------------------------------------ helpers

    private BruceHost NewHost(RecordingSink sink, IDefenderEventSource source)
    {
        var log = new Logger(sink, TextWriter.Null, null);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(
            new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 },
            _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false,
            EnableExtendedMonitors = false,
            MonitorOnly = true,
            RefuseContainment = _ => null,
            DefenderEventsText = () => source is FakeSource { Fails: not null } ? "not available: this PC has no Microsoft Defender event log" : "off",
        });
        _hosts.Add(host);
        return host;
    }

    private static bool WaitFor(Func<bool> condition, int millis = 5000)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < millis)
        {
            if (condition()) return true;
            Thread.Sleep(10);
        }
        return condition();
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private sealed class RecordingSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public bool Any(Func<BruceEvent, bool> match) { lock (_events) return _events.Any(match); }
        public IReadOnlyList<BruceEvent> Events { get { lock (_events) return _events.ToList(); } }
    }
}
