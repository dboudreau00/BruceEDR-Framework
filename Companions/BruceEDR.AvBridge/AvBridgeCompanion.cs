using BruceEDR.Api;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Monitoring;
using BruceEDR.Security;
using BruceEDR.Security.Samples;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;

namespace BruceEDR.AvBridgeExe;

/// <summary>Seams of <see cref="AvBridgeCompanion"/>: the defaults are the real machine, a test passes its own.</summary>
public sealed class AvBridgeOptions
{
    /// <summary>How often the bridge looks at the config, the Defender monitor and its counters.</summary>
    public TimeSpan Tick { get; init; } = TimeSpan.FromSeconds(2);
    /// <summary>Builds the scanners. Null is <see cref="FileScanService.ForMachine"/>: real AMSI, Defender's command line, the configured programs.</summary>
    public Func<Func<ScanConfig>, FileScanService>? Scanners { get; init; }
    /// <summary>Where Defender's events come from. Null reads the live event log.</summary>
    public IDefenderEventSource? DefenderSource { get; init; }
    /// <summary>The transport for VirusTotal. Null is the one <see cref="ApiClient"/> with its one-host policy.</summary>
    public IApiClient? SampleApi { get; init; }
    /// <summary>Test seam for a service's key: the key or null with the reason.</summary>
    public Func<SampleService, SamplesConfig, (string? Key, string? Problem)>? SampleKey { get; init; }
    /// <summary>What the bridge asks Windows about running processes. Null is the real one.</summary>
    public IProcessProbe? Probe { get; init; }
    /// <summary>Test seam for the check that only administrators can change the config (<see cref="ConfigLoader.TrustProblem"/>); null is the real one.</summary>
    public Func<string, string?>? ConfigWriteRisk { get; init; }
    /// <summary>False in tests: scans and lookups run only when <see cref="AvBridgeCompanion.RunPending"/> is called.</summary>
    public bool Background { get; init; } = true;
    public Func<DateTime> Now { get; init; } = () => DateTime.UtcNow;
    /// <summary>The Defender monitor's clock (its duplicate window). Null is the real one.</summary>
    public BruceEDR.Core.IClock? Clock { get; init; }
    /// <summary>How long a Defender monitor that stopped for good waits before it is opened again.</summary>
    public TimeSpan DefenderRetry { get; init; } = TimeSpan.FromSeconds(60);
    /// <summary>
    /// How long a detection the core had no room for waits before each time it is sent again; after the last one it is given up. A core that is
    /// busy gets fewer requests with every try.
    /// </summary>
    public IReadOnlyList<TimeSpan> DetectionRepeats { get; init; } = new[]
    { TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(5) };
    /// <summary>Test seam: the clock of those waits, in milliseconds. Null is the real one, which no change of the PC's clock moves.</summary>
    public Func<long>? Millis { get; init; }
}

/// <summary>
/// BruceEDR Antivirus Bridge: what used to run in the core and asks other security products. It follows the core's event stream through
/// the hub and, for each process that reaches a verdict, asks the installed antivirus about its program file once (the second opinion,
/// <c>integrations.scan</c>) and, when switched on, looks its hash up at VirusTotal (<c>integrations.samples</c>). It reads Microsoft
/// Defender's own detections from its event log (<c>integrations.defenderEvents</c>). Everything it finds goes back to the core as an
/// event, and a detection as points for one process, which the core checks (pid and start time) and scores once. It answers the core's
/// <c>scan</c> request (the playbook action ScanWithAntivirus) and runs <c>--scan</c>, <c>--lookup</c>, <c>--submit</c> and the key
/// commands. It scans, looks up and reads: it never changes, moves or deletes a file and it never changes another product's settings.
/// </summary>
public sealed class AvBridgeCompanion : ICompanion
{
    private readonly AvBridgeOptions _o;
    private readonly object _gate = new();
    private CompanionContext? _ctx;
    private volatile BruceConfig? _config;
    private FileScanService? _scans;
    private SecondOpinion? _opinion;
    private SampleSubmission? _samples;
    private DefenderEventMonitor? _defender;
    private string _defenderText = "off";
    private DateTime _defenderDownSince;
    private IProcessProbe _probe = null!;
    private CancellationTokenSource? _stop;
    private Task? _loop;
    private string _lastStamp = "";
    private bool _lastLoadFailed;
    private string? _configProblem;
    private string _scanText = "not started";
    private DateTime _scanTextAt;

    public AvBridgeCompanion() : this(new AvBridgeOptions()) { }
    public AvBridgeCompanion(AvBridgeOptions options) => _o = options;

    public CompanionDescriptor Descriptor { get; } = new(
        Name: CompanionNames.AvBridge,
        ServiceName: "BruceEDRAvBridge",
        DisplayName: "BruceEDR Antivirus Bridge",
        Description: "Asks the installed antivirus about a program, reads Microsoft Defender detections and looks files up at VirusTotal, kept apart from the core.",
        ExeName: "BruceEDR.AvBridge.exe")
    {
        Subscribes = true,
        Feature = "AvBridge"
    };

    // ------------------------------------------------------------------ run

    public Task StartAsync(CompanionContext context)
    {
        _ctx = context;
        _probe = _o.Probe ?? new WindowsProcessProbe();
        context.Hub.OnEvent = (_, e) => OnEvent(e);
        context.Hub.OnGap = OnGap;
        context.Hub.OnCoreRestarted = (from, to) => context.Log($"The core was restarted. The antivirus bridge had been handed every event of the run " +
            $"it followed last, up to number {from - 1}, and none of those is missing: the core's numbers start again at {to + 1}.");
        context.Hub.OnRequest = OnRequest;
        context.Hub.OnRefused = OnRefused;

        Reload(first: true);

        _stop = new CancellationTokenSource();
        var token = _stop.Token;
        _loop = Task.Run(async () =>
        {
            using var timer = new PeriodicTimer(_o.Tick);
            try
            {
                while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
                {
                    try { Tick(); }
                    catch (Exception ex) { context.Warn($"a check failed: {ex.GetType().Name}: {ex.Message}"); }
                }
            }
            catch (OperationCanceledException) { }
        });
        return Task.CompletedTask;
    }

    public async Task StopAsync()
    {
        try { _stop?.Cancel(); } catch { }
        if (_loop is not null) { try { await _loop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch { } }
        lock (_gate)
        {
            try { _defender?.Dispose(); } catch { }
            _defender = null;
            try { _opinion?.Dispose(); } catch { }
            _opinion = null;
            try { _samples?.Dispose(); } catch { }
            _samples = null;
        }
    }

    // ------------------------------------------------------------------ what the core says

    private void OnEvent(BruceEvent e)
    {
        var ctx = _ctx;
        // Only what the core itself decided is a verdict: nothing a companion sent (this one's own findings, Scout's actions) starts a scan.
        if (!ScanSubject.IsVerdict(e)) return;
        ctx?.Count("verdicts");
        var subject = ScanSubject.From(e);
        _opinion?.OnVerdict(subject);
        _samples?.OnVerdict(subject);
    }

    private void OnGap(long from, long to)
    {
        var ctx = _ctx;
        ctx?.Count("gaps");
        string message = $"The antivirus bridge missed core events {CompanionClient.DescribeMissed(from, to)}: it was stopped or could not keep up for longer than the core " +
                         "keeps them, so the verdicts among them got no antivirus second opinion. They are still in the core's incident log.";
        ctx?.Warn(message);
        ctx?.Hub.SendEvent(new BruceEvent { Level = "WARN", Category = "system", Process = "BruceEDR.AvBridge.exe", Trigger = "antivirus bridge gap", Message = message });
    }

    private void OnRequest(RequestMessage r)
    {
        var ctx = _ctx;
        if (r.Kind != CompanionRequestKinds.Scan) { ctx?.Log($"a request of kind '{r.Kind}' is not one this program does"); return; }
        ctx?.Count("scanRequests");
        var subject = ScanSubject.From(r);
        string note;
        var opinion = _opinion;
        if (opinion is null)
            note = "skipped; the antivirus bridge has no usable config, so no antivirus was asked";
        else if (!opinion.OnPlaybookAction(subject))
            note = "added nothing; this process was already scanned or queued for a scan, its program file has no full path, or the scan queue is full";
        else return;   // queued: the scan's own event is the answer
        ctx?.Hub.SendEvent(new BruceEvent
        {
            Level = "ACTION", Category = "response", Pid = r.Pid, Process = r.ProcessName, Image = r.ImagePath, IncidentId = r.IncidentId,
            ProcessStartUtc = r.ProcessStartUtc, Trigger = SecondOpinion.NotScannedTrigger, Message = $"pid {r.Pid}: ScanWithAntivirus {note}"
        });
    }

    private void OnRefused(RefusedMessage r)
    {
        var ctx = _ctx;
        ctx?.Count("refusedByCore");
        if (r.Again is { } detection) { Repeat(detection); return; }
        // A stale identity is the normal end of a scan that took longer than the process lived: say so plainly, and count it apart.
        bool gone = r.Reason.Contains("stale", StringComparison.OrdinalIgnoreCase) || r.Reason.Contains("not running", StringComparison.OrdinalIgnoreCase);
        if (gone) ctx?.Count("processGone");
        ctx?.Log(gone ? $"the core did not score a detection: the process is gone ({r.Reason})"
                      : $"the core did not take something this program sent ({r.For}): {r.Reason}");
    }

    /// <summary>A detection the core had no room for: how often it was sent again, and when it is due next (null while its answer is awaited).</summary>
    private sealed class Repeated
    {
        public required IngestDetectionMessage Detection;
        public int Times;
        public long? DueAt;
        public long TouchedAt;
    }

    private const int MaxRepeated = 200;
    private const long ForgetAfterMillis = 10 * 60 * 1000;
    private readonly Dictionary<string, Repeated> _repeated = new(StringComparer.Ordinal);

    private long Millis() => _o.Millis?.Invoke() ?? Environment.TickCount64;

    private static string KeyOf(IngestDetectionMessage d) => $"{d.Pid}|{d.ProcessStartUtc?.ToUniversalTime().Ticks}|{d.Source}|{d.ReasonId}";

    /// <summary>
    /// The core said that it scored nothing because its queue was full, and only then: the detection is sent again later, a limited number of
    /// times and each time after a longer wait. One the core took gets no answer, so it is never sent twice.
    /// </summary>
    private void Repeat(IngestDetectionMessage d)
    {
        var ctx = _ctx;
        string said;
        lock (_repeated)
        {
            string key = KeyOf(d);
            long now = Millis();
            // One that waits for nothing was sent again and most likely taken (the core does not answer then), so it gives up its place first.
            if (!_repeated.ContainsKey(key) && _repeated.Count >= MaxRepeated &&
                _repeated.Where(r => r.Value.DueAt is null).OrderBy(r => r.Value.TouchedAt).Select(r => r.Key).FirstOrDefault() is { } settled)
                _repeated.Remove(settled);
            if (!_repeated.TryGetValue(key, out var known) && _repeated.Count < MaxRepeated)
                known = _repeated[key] = new Repeated { Detection = d };
            if (known is null || known.Times >= _o.DetectionRepeats.Count)
            {
                _repeated.Remove(key);
                ctx?.Count("detectionsGivenUp");
                said = "it is not sent again: " + (known is null ? $"{MaxRepeated} others wait already" : $"that was tried {known.Times} time(s)");
            }
            else
            {
                var wait = _o.DetectionRepeats[known.Times++];
                known.DueAt = now + (long)wait.TotalMilliseconds;
                known.TouchedAt = now;
                said = $"it is sent again in {LogBackoff.Describe(wait)} (time {known.Times} of {_o.DetectionRepeats.Count})";
            }
        }
        ctx?.Log($"the core had no room for the detection '{d.ReasonId}' about pid {d.Pid} and scored nothing; {said}");
    }

    /// <summary>Sends what is due again, and forgets what the core took (it does not answer then).</summary>
    private void SendRepeats()
    {
        var due = new List<IngestDetectionMessage>();
        lock (_repeated)
        {
            long now = Millis();
            foreach (var (key, r) in _repeated.ToArray())
            {
                if (r.DueAt is { } at && now >= at) { r.DueAt = null; r.TouchedAt = now; due.Add(r.Detection); }
                else if (r.DueAt is null && now - r.TouchedAt > ForgetAfterMillis) _repeated.Remove(key);
            }
        }
        foreach (var d in due)
        {
            if (_ctx!.Hub.SendDetection(d)) _ctx.Count("detectionsRepeated");
            else Repeat(d);              // this program's own queue is full: the core is away
        }
    }

    // ------------------------------------------------------------------ config

    private string ConfigStamp()
    {
        try { var f = new FileInfo(_ctx!.ConfigPath); return f.Exists ? $"{f.LastWriteTimeUtc.Ticks}:{f.Length}" : "missing"; }
        catch { return "?"; }
    }

    /// <summary>The config the way the core loads it, refused when a standard user could have changed it (the service runs as SYSTEM and the config names programs it may start).</summary>
    private BruceConfig? LoadConfig(out string? problem) => _ctx!.LoadConfig(out problem, reload: _config is not null, _o.ConfigWriteRisk);

    private void Reload(bool first)
    {
        var ctx = _ctx!;
        var cfg = LoadConfig(out string? problem);
        _lastStamp = ConfigStamp();
        if (cfg is null)
        {
            _lastLoadFailed = true;
            if (problem != _configProblem)
            {
                _configProblem = problem;
                ctx.Degrade($"the config cannot be used: {problem}" + (_config is null ? "; nothing is scanned until it can" : "; keeping the settings as they are"));
            }
            return;
        }
        _lastLoadFailed = false;
        _configProblem = null;
        ctx.Recover();
        _config = cfg;
        lock (_gate)
        {
            if (_scans is null)
            {
                Func<ScanConfig> scanConfig = () => _config!.Integrations.Scan;
                _scans = (_o.Scanners ?? (c => FileScanService.ForMachine(c)))(scanConfig);
                _opinion = new SecondOpinion(new SecondOpinionOptions
                {
                    Config = scanConfig,
                    Scan = _scans.Scan,
                    Emit = Send,
                    ReportDetection = ReportScanDetection,
                    Now = _o.Now,
                    Background = _o.Background
                });
                _samples = new SampleSubmission(new SampleSubmissionOptions
                {
                    Config = () => _config!.Integrations.Samples,
                    Emit = Send,
                    ReportDetection = ReportSampleDetection,
                    Api = _o.SampleApi,
                    Key = _o.SampleKey,
                    Now = _o.Now,
                    Background = _o.Background,
                    CountIn = ctx.Paths
                });
                ctx.Log(first ? "started: " + Summary(cfg) : "config loaded: " + Summary(cfg));
            }
            else ctx.Log("config reloaded: " + Summary(cfg));
        }
        ApplyDefender(cfg);
    }

    private static string Summary(BruceConfig cfg)
    {
        var i = cfg.Integrations;
        return $"second opinion {(i.Scan.ScansOnVerdict ? "on a verdict" : "off")}, Microsoft Defender events {(i.DefenderEvents.Enabled ? "on" : "off")}, " +
               $"VirusTotal {(i.Samples.VirusTotal.Enabled ? (i.Samples.VirusTotal.LookupOnVerdict ? "on (lookup on a verdict)" : "on (lookup when asked)") : "off")}";
    }

    private void Tick()
    {
        SendRepeats();
        string stamp = ConfigStamp();
        if (stamp != _lastStamp || _lastLoadFailed) Reload(first: false);
        else if (_config is { } cfg) ApplyDefender(cfg);
        PublishCounters();
    }

    private void PublishCounters()
    {
        var ctx = _ctx;
        if (ctx is null) return;
        if (_opinion is { } o) { ctx.Set("scansPending", o.Pending); ctx.Set("scansDropped", o.Dropped); }
        if (_samples is { } s) { ctx.Set("lookupsPending", s.Pending); ctx.Set("lookupsDropped", s.Dropped); }
        if (_samples is { } v && _config is { } cfg)
        {
            // The number and the UTC day it belongs to, so that a reader never shows yesterday's as today's.
            var now = _o.Now();
            ctx.Set(AvBridgeNotice.RequestsDayCounter, AvBridgeNotice.DayNumber(now));
            ctx.Set(AvBridgeNotice.RequestsCounter, v.UsedToday(SampleService.VirusTotal));
            ctx.Set(AvBridgeNotice.DailyLimitCounter, cfg.Integrations.Samples.VirusTotal.DailyLimit);
        }
        if (_defender is { } d) ctx.Set("defenderEvents", d.EventsSeen);
    }

    // ------------------------------------------------------------------ sending to the core

    private void Send(BruceEvent e)
    {
        var ctx = _ctx;
        if (ctx is null) return;
        if (!ctx.Hub.SendEvent(e)) ctx.Count("eventsDropped");
        else ctx.Count("eventsSent");
    }

    /// <summary>
    /// The second opinion found something: tell the core which process (pid and start time) and why. A process that was already running
    /// when the core began to monitor has no start time in its event; it is looked up now, and only when what runs under the pid is the
    /// very program that was scanned.
    /// </summary>
    internal void ReportScanDetection(ScanSubject subject, string scanners, string threat, int points)
        => Report(subject, CompanionDetectionSources.Antivirus, "scan:" + Id(threat), $"{scanners}: {threat}", points, "antivirus detection");

    private void ReportSampleDetection(SampleSubject subject, string source, string label, int points)
        => Report(new ScanSubject { Pid = subject.Pid, ProcessStartUtc = subject.ProcessStartUtc, ProcessName = subject.ProcessName, ImagePath = subject.FilePath, IncidentId = subject.IncidentId },
            CompanionDetectionSources.VirusTotal, "vt:" + subject.Sha256, $"{source}: {label}", points, "VirusTotal detection");

    private void Report(ScanSubject subject, string source, string reasonId, string summary, int points, string what)
    {
        var ctx = _ctx;
        if (ctx is null || points <= 0 || subject.Pid <= 0) return;
        DateTime? start = subject.ProcessStartUtc;
        if (start is null)
        {
            var now = SafeFind(subject.Pid);
            if (now is not null && subject.ImagePath.Length > 0 && string.Equals(now.ImagePath, subject.ImagePath, StringComparison.OrdinalIgnoreCase))
                start = now.CreatedUtc;
        }
        if (start is null)
        {
            ctx.Count("detectionsNotScored");
            Send(new BruceEvent
            {
                Level = "ACTION", Category = "response", Pid = subject.Pid, Process = subject.ProcessName, Image = subject.ImagePath, IncidentId = subject.IncidentId,
                Trigger = SecondOpinion.DetectedTrigger,
                Message = $"pid {subject.Pid}: the {what} could not be scored: the process start time is not known and the process now running under that pid " +
                          "is not the program that was checked (or is gone). The score is unchanged."
            });
            return;
        }
        var message = new IngestDetectionMessage
        {
            Pid = subject.Pid, ProcessStartUtc = start, Points = Math.Clamp(points, 1, 100), Source = source, ReasonId = reasonId,
            Summary = ScanResult.Tidy(summary, 200)
        };
        lock (_repeated) _repeated.Remove(KeyOf(message));       // this report takes the place of one that waits to be sent again
        if (ctx.Hub.SendDetection(message)) ctx.Count("detectionsSent");
        else ctx.Count("detectionsDropped");
    }

    private RunningProcess? SafeFind(int pid)
    {
        try { return _probe.Find(pid); } catch { return null; }
    }

    private static string Id(string text) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text ?? "")))[..16];

    // ------------------------------------------------------------------ Microsoft Defender

    private void ApplyDefender(BruceConfig cfg)
    {
        var ctx = _ctx!;
        bool want = cfg.Integrations.DefenderEvents.Enabled;
        lock (_gate)
        {
            if (!want)
            {
                if (_defender is not null) { try { _defender.Dispose(); } catch { } _defender = null; ctx.Log("Microsoft Defender detections: switched off, no longer read"); }
                _defenderText = "off (integrations.defenderEvents.enabled is false)";
                return;
            }
            if (_defender is not null)
            {
                if (_defender.Health.State != MonitorState.Down) return;
                // It stopped for good (the log service restarted, the channel was cleared): open it again after a pause.
                if (_defenderDownSince == default) { _defenderDownSince = _o.Now(); _defenderText = "not available: " + _defender.Health.Problem; return; }
                if (_o.Now() - _defenderDownSince < _o.DefenderRetry) return;
                try { _defender.Dispose(); } catch { }
                _defender = null;
                _defenderDownSince = default;
            }
            else if (_defenderText.StartsWith("not available", StringComparison.Ordinal) && _defenderDownSince != default && _o.Now() - _defenderDownSince < _o.DefenderRetry)
                return;

            var output = new DefenderEventOutput
            {
                Finding = (e, warning) => Send(e with { Level = warning ? "WARN" : "INFO", Category = "detection" }),
                Info = ctx.Log, Warn = ctx.Warn, ErrorLine = ctx.Warn
            };
            var monitor = new DefenderEventMonitor(OnDefenderDetection, output, () => (_config ?? cfg).Integrations.DefenderEvents.Score, _o.DefenderSource, _o.Clock);
            try
            {
                monitor.Start();
                _defender = monitor;
                _defenderDownSince = default;
                _defenderText = "reading";
                ctx.Log("Microsoft Defender detections: reading its event log; each detection is sent to the core");
            }
            catch (DefenderLogUnavailableException ex)
            {
                // Quiet on purpose: a PC with another antivirus, or none, is a normal PC.
                monitor.Dispose();
                _defenderText = "not available: " + ex.Message;
                _defenderDownSince = _o.Now();
                ctx.Log($"Microsoft Defender detections: not available, {ex.Message}. Nothing else is affected.");
            }
            catch (Exception ex)
            {
                monitor.Dispose();
                _defenderText = "not available: " + ex.Message;
                _defenderDownSince = _o.Now();
                ctx.Warn($"Microsoft Defender detections: its event log could not be read ({ex.GetType().Name}: {ex.Message}).");
            }
        }
    }

    /// <summary>The one reason under which a program that only opened detected files is reported (see <see cref="OnDefenderDetection"/>).</summary>
    internal const string OpenedReason = "defender:opened";

    /// <summary>
    /// A Defender detection reached the monitor: find the running processes it is about and give each to the core as one detection. The
    /// core scores a process it follows once, and refuses one whose pid now belongs to another process.
    /// </summary>
    internal void OnDefenderDetection(ExternalDetection d)
    {
        var ctx = _ctx;
        if (ctx is null) return;
        IReadOnlyList<(RunningProcess Process, bool Opened)> targets;
        try { targets = DefenderScoring.Resolve(d, _probe, Environment.ProcessId); }
        catch (Exception ex) { ctx.Warn($"a Defender detection could not be tied to a process: {ex.GetType().Name}"); return; }
        if (targets.Count == 0) { ctx.Count("defenderNoProcess"); return; }
        string id = d.Id.Length > 0 ? d.Id : d.Threat + "|" + string.Join("|", d.Files);
        string threat = d.Threat.Length > 0 ? d.Threat : "a threat";
        foreach (var (p, opened) in targets)
        {
            // One reason for all the files a program only opened or fetched: a file server that received two infected uploads, or an
            // archive program looking at a folder of samples, is not twice as suspicious, and used to reach contain on that alone.
            // The core takes a reason once per process.
            var message = new IngestDetectionMessage
            {
                Pid = p.Pid, ProcessStartUtc = p.CreatedUtc, Points = Math.Clamp(d.Points, 1, 100), Source = CompanionDetectionSources.Defender,
                ReasonId = opened ? OpenedReason : "defender:" + id,
                Summary = ScanResult.Tidy("Microsoft Defender detected " + threat + (opened ? " in a file this program opened" : ""), 200)
            };
            lock (_repeated) _repeated.Remove(KeyOf(message));
            if (ctx.Hub.SendDetection(message)) ctx.Count("detectionsSent"); else ctx.Count("detectionsDropped");
        }
    }

    /// <summary>Test seam: runs the scans and lookups queued so far on the calling thread (built with <see cref="AvBridgeOptions.Background"/> false).</summary>
    internal void RunPending() { _opinion?.RunPending(); _samples?.RunPending(); }

    // ------------------------------------------------------------------ status

    public string? StatusDetail()
    {
        string defender, samples;
        lock (_gate)
        {
            defender = _defender is { } d && d.Health.State == MonitorState.Down ? "not available: " + d.Health.Problem : _defenderText;
            samples = SamplesText();
        }
        return string.Join(AvBridgeNotice.DetailSeparator,
            AvBridgeNotice.DefenderPart + defender, AvBridgeNotice.ScanPart + ScanText(), AvBridgeNotice.SamplesPart + samples);
    }

    private string ScanText()
    {
        var cfg = _config;
        if (cfg is null || _scans is null) return "off (the config cannot be used)";
        if (_o.Now() - _scanTextAt < TimeSpan.FromSeconds(30) && _scanTextAt != default) return _scanText;
        try
        {
            var scan = cfg.Integrations.Scan;
            int ready = _scans.Describe().Count(i => i.Enabled && i.Available);
            _scanText = (scan.ScansOnVerdict ? "second opinion on a verdict" : "second opinion off") + $", {ready} scanner(s) can answer";
        }
        catch (Exception ex) { _scanText = "the scanners could not be listed (" + ex.GetType().Name + ")"; }
        _scanTextAt = _o.Now();
        return _scanText;
    }

    private string SamplesText()
    {
        var cfg = _config;
        if (cfg is null || _samples is null) return "off";
        try
        {
            var (state, _) = _samples.State(SampleService.VirusTotal);
            return state switch
            {
                SampleServiceState.Off => "off",
                SampleServiceState.NoKey => "VirusTotal on, no usable key",
                SampleServiceState.NotAvailable => "off",
                _ => cfg.Integrations.Samples.VirusTotal.LookupOnVerdict ? "VirusTotal ready, lookup on a verdict" : "VirusTotal ready, lookup when asked"
            };
        }
        catch { return "its state could not be read"; }
    }

    // ------------------------------------------------------------------ doctor and commands

    public Task<int> DoctorAsync(TextWriter output, CompanionContext context)
        => Task.FromResult(AvBridgeDoctor.Run(output, context.ConfigPath, new WindowsAvBridgeSystem(), CompanionPaths.Machine, _o.ConfigWriteRisk));

    public async Task<int?> RunCommandAsync(string[] args, TextWriter output, TextReader input, CompanionContext context)
    {
        bool Has(string flag) => args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));
        string? Value(string option) => LaunchModes.Value(args, option);
        string config = context.ConfigPath;

        if (Has("--set-virustotal-key")) return SamplesCommandLine.SetKey(SampleService.VirusTotal, output, Console.Error, input);
        if (Has("--set-unpacme-key")) return SamplesCommandLine.SetKey(SampleService.UnpacMe, output, Console.Error, input);
        if (Has("--scan"))
            return ScanCommandLine.Run(config, Value("--scan") ?? "", output, Has("--json"), Has("--describe"));
        if (Has("--lookup") || Has("--submit"))
        {
            // With the core running the request is recorded through it, so it reaches every output (the Forwarder's included); without it, in the event log file.
            bool json = Has("--json");
            var emit = await ConnectForEventsAsync(context).ConfigureAwait(false);
            try
            {
                return Has("--lookup")
                    ? SamplesCommandLine.Lookup(config, Value("--lookup") ?? "", Value("--service"), output, emit, json, context.Paths)
                    : SamplesCommandLine.Submit(config, Value("--submit") ?? "", Value("--service"), Has("--yes"), output, input, emit, json, Value("--confirmed-sha256"), context.Paths);
            }
            finally
            {
                if (emit is not null)
                {
                    await Task.Delay(300).ConfigureAwait(false);   // the outbox writes within milliseconds once connected; give the last frame its turn
                    await context.Hub.StopAsync().ConfigureAwait(false);
                }
            }
        }
        return null;
    }

    /// <summary>Connects to the core for a few seconds. The sender to give the commands, or null when the core is not there (then they write the event log file).</summary>
    private static async Task<Action<BruceEvent>?> ConnectForEventsAsync(CompanionContext context)
    {
        try
        {
            context.Hub.Start();
            var until = DateTime.UtcNow + TimeSpan.FromSeconds(3);
            while (!context.Hub.Connected && DateTime.UtcNow < until) await Task.Delay(50).ConfigureAwait(false);
            if (context.Hub.Connected) return e => context.Hub.SendEvent(e);
            await context.Hub.StopAsync().ConfigureAwait(false);
        }
        catch { /* no core: the event log file is the record */ }
        return null;
    }

    public string CommandHelp() =>
        "  --scan <file>           ask the installed antivirus about one file (AMSI, Microsoft Defender, configured scanners); changes nothing\n" +
        "                          (exit code 0 nothing detected, 3 detected, 2 not scanned or a scanner failed)\n" +
        "  --lookup <file|sha256>  look one SHA-256 up at VirusTotal; sends the hash only, never the file (exit code 0 not flagged or unknown, 3 detected, 2 not sent)\n" +
        "  --submit <file> --service <virustotal|unpacme>   upload one file after a confirmation; needs allowUpload in integrations.samples\n" +
        "      --yes                    skip the confirmation question (for a caller that already asked a person)\n" +
        "      --json                   (with --lookup and --submit) print one line of JSON and nothing else; --submit needs --yes then\n" +
        "  --set-virustotal-key    store the VirusTotal API key where only SYSTEM and Administrators can read it (administrator)\n" +
        "  --set-unpacme-key       store the UnpacMe API key the same way (administrator; UnpacMe is not reached in this version)\n";
}
