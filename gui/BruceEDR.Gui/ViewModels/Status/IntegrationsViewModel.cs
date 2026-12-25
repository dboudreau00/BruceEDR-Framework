using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Input;
using BruceEDR.Configuration;
using BruceEDR.Security;
using BruceEDR.Security.Samples;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj) and run there against a fake
// IIntegrationsSource. Nothing in this file asks Windows, starts a scanner or sends an event: the source does, and
// only from RefreshAsync, ScanFileAsync and SendTestEventAsync, each of which runs it off the calling thread.

/// <summary>What one look at this PC and its config found, as the Integrations page needs it.</summary>
public sealed record IntegrationsFacts
{
    /// <summary>Why bruce.config.json could not be read ("" when it can). The rest is then the defaults.</summary>
    public string ConfigProblem { get; init; } = "";
    /// <summary>An engine is running in this app; its live state is in the facts.</summary>
    public bool EngineRunning { get; init; }
    public IntegrationsConfig Integrations { get; init; } = new();
    /// <summary>
    /// <c>integrations.scan</c> as the file has it, which is what the switches edit; null when it is the same object as
    /// <see cref="Integrations"/>. A running engine takes a saved file over only at the end of its reload, so showing the
    /// engine's copy right after a save put the old switches back.
    /// </summary>
    public ScanConfig? ScanInFile { get; init; }
    public TelemetryConfig Telemetry { get; init; } = new();
    /// <summary>The installed security products; null when detection is switched off in the config.</summary>
    public SecurityProductReport? Products { get; init; }
    /// <summary>The running engine's word on the Defender event log ("reading", "off", "not available: ..."); "" with no engine.</summary>
    public string DefenderEventsLive { get; init; } = "";
    public int VendorCount { get; init; }
    /// <summary>What went wrong loading the vendor list; empty when nothing did.</summary>
    public IReadOnlyList<string> VendorProblems { get; init; } = Array.Empty<string>();
    public IReadOnlyList<ScannerInfo> Scanners { get; init; } = Array.Empty<ScannerInfo>();
    /// <summary>The full paths of the event log and the audit log.</summary>
    public string EventLogPath { get; init; } = "";
    public string AuditLogPath { get; init; } = "";
    /// <summary>Sample lookup and submission (integrations.samples), one entry per service. Never a key.</summary>
    public IReadOnlyList<SampleServiceFacts> Samples { get; init; } = Array.Empty<SampleServiceFacts>();
    /// <summary>
    /// Whether the antivirus bridge and the Forwarder companions are installed beside BruceEDR. Since 3.9 the second opinion and
    /// Defender's detections are the bridge's, and syslog and the webhook the Forwarder's: a switch that is on without its companion
    /// does nothing, and the page says so instead of "switched off".
    /// </summary>
    public bool BridgeInstalled { get; init; } = true;
    public bool ForwarderInstalled { get; init; } = true;
    /// <summary>The Forwarder's status file is fresh. Installed but stopped, it sends nothing.</summary>
    public bool ForwarderRunning { get; init; } = true;
}

/// <summary>One sample service as the page shows it. <paramref name="UsedToday"/> is null when nothing here can tell: the AvBridge companion counts.</summary>
public sealed record SampleServiceFacts(SampleService Service, SampleServiceState State, string Problem, int? UsedToday, string UsageUnknown = "");

/// <summary>The four switches of <c>integrations.scan</c> the page edits.</summary>
public sealed record ScanSwitches(bool OnVerdict, bool UseAmsi, bool UseDefender, int DetectedScore)
{
    /// <summary>
    /// Puts the switches into <paramref name="scan"/>, and of them only those that differ from what the page <paramref name="read"/>:
    /// the others may have been changed or corrected in the file since. Null writes all four.
    /// </summary>
    public void ApplyTo(ScanConfig scan, ScanSwitches? read)
    {
        if (OnVerdict != read?.OnVerdict) scan.SecondOpinion = OnVerdict ? SecondOpinionModes.OnVerdict : SecondOpinionModes.Off;
        if (UseAmsi != read?.UseAmsi) scan.UseAmsi = UseAmsi;
        if (UseDefender != read?.UseDefender) scan.UseDefender = UseDefender;
        if (DetectedScore != read?.DetectedScore) scan.DetectedScore = DetectedScore;
    }
}

/// <summary>One press of "Send test event": the marker to search for and what each output did, or why nothing was sent.</summary>
public sealed record OutputTestRun(string Marker, IReadOnlyList<OutputTestResult> Results, string Refusal = "");

/// <summary>
/// Everything the Integrations page needs from the machine. The real one is Services/IntegrationsSource.cs; tests pass a
/// fake, so no test asks WMI, starts a scanner or sends an event.
/// </summary>
public interface IIntegrationsSource
{
    /// <summary>Reads only: the config, what Windows reports, the scanners' state. May take seconds (WMI).</summary>
    IntegrationsFacts Read();
    /// <summary>Asks every scanner that is switched on about one file. Changes nothing about the file.</summary>
    FileScanReport Scan(string filePath, CancellationToken cancel);
    /// <summary>Sends one marked test event through every output that is switched on.</summary>
    OutputTestRun SendTestEvent();
    /// <summary>Writes the switches to the config file. Null, or why it could not.</summary>
    string? SaveScanSwitches(ScanSwitches switches);
    /// <summary>The same, but only the switches that differ from what the page <paramref name="read"/> (<see cref="ScanSwitches.ApplyTo"/>).</summary>
    string? SaveScanSwitches(ScanSwitches switches, ScanSwitches? read) => SaveScanSwitches(switches);
    /// <summary>What to add to "Saved." after the last <see cref="SaveScanSwitches"/> (<see cref="BruceConfig.SaveNote"/>), or "".</summary>
    string ScanSaveNote => "";
}

public sealed class SecurityProductRow
{
    /// <summary>What a screen reader says for a row of this kind: its content, not the type name.</summary>
    public override string ToString() => $"{Name}: {State}";

    public SecurityProductRow(SecurityProductInfo p)
    {
        Name = p.Name;
        State = p.State switch
        {
            SecurityProductStates.On => "On",
            SecurityProductStates.Off => "Off",
            SecurityProductStates.Snoozed => "Snoozed: switched off for a while",
            SecurityProductStates.Expired => "Expired: its licence ran out",
            SecurityProductStates.Passive => "Passive: scans on request, does not block",
            _ => "Not reported",
        };
        Level = p.State switch
        {
            SecurityProductStates.On => "safe",
            SecurityProductStates.Passive or SecurityProductStates.Unknown => "info",
            _ => "watch",
        };
        RealTime = p.RealTimeProtection is { } rt ? (rt ? "On" : "OFF") : "Not reported";
        UpToDate = p.UpToDate is { } current ? (current ? "Yes" : "NO, out of date") : "Not reported";
        Detail = p.Detail;
        Source = p.Source;
    }

    public string Name { get; }
    public string State { get; }
    /// <summary>safe, watch or info: the colour of the state word.</summary>
    public string Level { get; }
    public string RealTime { get; }
    public string UpToDate { get; }
    public string Detail { get; }
    public string Source { get; }
}

public sealed class ScannerRow
{
    /// <summary>What a screen reader says for a row of this kind: its content, not the type name.</summary>
    public override string ToString() => $"{Name}: {State}";

    public ScannerRow(ScannerInfo s)
    {
        Name = s.Name;
        Kind = s.Kind switch
        {
            ScannerKinds.Amsi => "Windows AMSI: whichever antivirus is registered with Windows answers",
            ScannerKinds.Defender => "Microsoft Defender's command line scanner",
            ScannerKinds.External => "A program named in the config (integrations.scan.scanners)",
            _ => "",
        };
        IsOff = !s.Enabled;
        State = !s.Enabled ? "Off" : s.Available ? "Ready" : "Not available";
        Level = !s.Enabled ? "info" : s.Available ? "safe" : "watch";
        Detail = s.Detail;
    }

    public string Name { get; }
    public string Kind { get; }
    /// <summary>Off (switched off in the config), Ready, or Not available (switched on, but it cannot answer; Detail says why).</summary>
    public string State { get; }
    public bool IsOff { get; }
    public string Level { get; }
    public string Detail { get; }
}

public sealed class ScanAnswerRow
{
    public ScanAnswerRow(ScanResult r)
    {
        Provider = r.Provider;
        (Answer, Level) = r.Outcome switch
        {
            ScanOutcome.Clean => ("Clean", "safe"),
            ScanOutcome.Detected => ("DETECTED", "threat"),
            ScanOutcome.NotScanned => ("Not scanned", "info"),
            _ => ("Error", "watch"),
        };
        Detail = r.Outcome == ScanOutcome.Detected
            ? "Detected as " + r.ThreatName + (r.Reason.Length > 0 ? ". " + r.Reason : "")
            : r.Reason;
    }

    public string Provider { get; }
    public string Answer { get; }
    public string Level { get; }
    public string Detail { get; }
}

/// <summary>One output as the config has it: where it points and whether it is on. Never a secret, never a webhook's path or query.</summary>
public sealed class OutputStateRow
{
    /// <summary>What a screen reader says for this item: its content, not the type name.</summary>
    public override string ToString() => $"{Name}: {Destination}";

    /// <param name="sent">False for an output that is switched on but has nothing to send it (its companion is not installed).</param>
    public OutputStateRow(string name, string destination, bool on, string detail, bool sent = true)
    {
        Name = name;
        Destination = destination;
        State = !on ? "Off" : sent ? "On" : "Not sent";
        Level = !on ? "info" : sent ? "safe" : "watch";
        Detail = detail;
    }

    public string Name { get; }
    public string Destination { get; }
    public string State { get; }
    public string Level { get; }
    public string Detail { get; }
}

public sealed class OutputTestRow
{
    public OutputTestRow(OutputTestResult r)
    {
        Output = r.Output;
        Destination = r.Destination;
        (Answer, Level) = r.Status switch
        {
            OutputTestStatus.Ok => ("OK", "safe"),
            OutputTestStatus.Failed => ("FAILED", "threat"),
            OutputTestStatus.Off => ("Off", "info"),
            _ => ("Not tested", "info"),
        };
        Detail = r.Detail;
        Advice = r.Advice.Length > 0 ? "What to check: " + r.Advice : "";
    }

    public string Output { get; }
    public string Destination { get; }
    public string Answer { get; }
    public string Level { get; }
    public string Detail { get; }
    /// <summary>What to check when it failed; "" otherwise.</summary>
    public string Advice { get; }
}

/// <summary>
/// The Integrations page: the antivirus beside BruceEDR, the scanners it can ask for a second opinion, and the outputs
/// that carry its events to a SIEM. It shows what the source read; the two things that act ("Scan a file" and "Send
/// test event") run only when asked.
/// </summary>
public sealed class IntegrationsViewModel : ScoutObservable
{
    /// <summary>What BruceEDR never does to another security product. On the page whatever the probe found.</summary>
    public const string NeverText =
        "BruceEDR never adds an antivirus exclusion, never turns another product's protection off and never changes its " +
        "settings. It only reads what Windows reports. A program signed by a publisher on the vendor list and installed " +
        "where only administrators can write is never suspended, ended, cut off from the network or quarantined; what it " +
        "does is still scored and recorded.";

    /// <summary>The guides the page points at, as they ship beside the app.</summary>
    public const string CoexistenceDoc = "docs/AV_COEXISTENCE.md";
    public const string ScanningDoc = "docs/AV_SCANNING.md";
    public const string SiemDoc = "docs/SIEM.md";

    private readonly IIntegrationsSource _source;
    private readonly Func<DateTime> _now;
    private int _reading;
    private DateTime _readUtc = DateTime.MinValue;
    private bool _switchesEdited;
    private ScanSwitches? _switchesRead;
    private bool _applying;
    private bool _isSaving;

    public IntegrationsViewModel(IIntegrationsSource source, Func<DateTime>? now = null, Func<SampleService, string, string?>? writeSampleKey = null)
    {
        _source = source;
        _now = now ?? (() => DateTime.UtcNow);
        _writeSampleKey = writeSampleKey ?? ((service, key) => SampleKeys.Write(service, key));
        RefreshCommand = new ScoutCommand(() => _ = RefreshAsync(), () => !IsReading);
        SaveScanCommand = new ScoutCommand(() => _ = SaveScanAsync(), () => CanSaveScan);
        SendTestEventCommand = new ScoutCommand(() => _ = SendTestEventAsync(), () => CanSendTestEvent);
    }

    public ICommand RefreshCommand { get; }
    public ICommand SaveScanCommand { get; }
    public ICommand SendTestEventCommand { get; }

    private void RaiseCommands()
    {
        ((ScoutCommand)RefreshCommand).Raise();
        ((ScoutCommand)SaveScanCommand).Raise();
        ((ScoutCommand)SendTestEventCommand).Raise();
        OnPropertyChanged(nameof(CanSaveScan));
        OnPropertyChanged(nameof(CanSendTestEvent));
        OnPropertyChanged(nameof(CanScanFile));
        OnPropertyChanged(nameof(ScanFileHint));
        OnPropertyChanged(nameof(SendTestHint));
    }

    // -------------------------------------------------------------- reading
    private bool _isReading;
    public bool IsReading { get => _isReading; private set { if (Set(ref _isReading, value)) RaiseCommands(); } }

    private bool _hasRead;
    /// <summary>False until the first look has come back: the page says "Looking..." instead of showing empty lists as findings.</summary>
    public bool HasRead { get => _hasRead; private set { if (Set(ref _hasRead, value)) RaiseCommands(); } }

    private string _readLine = "Looking at this PC...";
    /// <summary>When the page was last filled, or that it is being filled.</summary>
    public string ReadLine { get => _readLine; private set => Set(ref _readLine, value); }

    private string _configProblem = "";
    public string ConfigProblem { get => _configProblem; private set { if (Set(ref _configProblem, value)) RaiseCommands(); } }

    /// <summary>Looks again. Runs the source off the calling thread; a second call while one is running does nothing.</summary>
    public async Task RefreshAsync()
    {
        if (Interlocked.Exchange(ref _reading, 1) == 1) return;
        IsReading = true;
        if (!HasRead) ReadLine = "Looking at this PC...";
        try
        {
            var facts = await Task.Run(_source.Read);
            Apply(facts);
            _readUtc = _now();
            HasRead = true;
            ReadLine = "Read at " + _readUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture) +
                       (facts.EngineRunning ? ", from the engine running in this app." : ", from the config file and Windows. No engine runs in this app.");
        }
        catch (Exception ex)
        {
            ReadLine = "This PC could not be read: " + ex.Message;
        }
        finally
        {
            Interlocked.Exchange(ref _reading, 0);
            IsReading = false;
        }
    }

    /// <summary>Looks again when the last look is older than <paramref name="maxAge"/>. The window's timer calls this while the page is open.</summary>
    public Task RefreshIfStaleAsync(TimeSpan maxAge)
        => _now() - _readUtc >= maxAge ? RefreshAsync() : Task.CompletedTask;

    private bool _bridgeInstalled = true;
    private bool _forwarderInstalled = true;

    private void Apply(IntegrationsFacts f)
    {
        _bridgeInstalled = f.BridgeInstalled;
        _forwarderInstalled = f.ForwarderInstalled;
        ConfigProblem = f.ConfigProblem;
        ApplyProducts(f);
        ApplyScanners(f);
        ApplyOutputs(f);
        ApplySamples(f);
    }

    // -------------------------------------------------------------- security products
    public ObservableCollection<SecurityProductRow> Products { get; } = new();

    private string _productsHeadline = "";
    public string ProductsHeadline { get => _productsHeadline; private set => Set(ref _productsHeadline, value); }

    private string _productsLevel = "info";
    public string ProductsLevel { get => _productsLevel; private set => Set(ref _productsLevel, value); }

    private string _productsNote = "";
    /// <summary>Why the list is empty or partial, as the probe said it; "" when it had nothing to add.</summary>
    public string ProductsNote { get => _productsNote; private set => Set(ref _productsNote, value); }

    private string _defenderEvents = "";
    public string DefenderEvents { get => _defenderEvents; private set => Set(ref _defenderEvents, value); }

    private string _defenderEventsLevel = "info";
    public string DefenderEventsLevel { get => _defenderEventsLevel; private set => Set(ref _defenderEventsLevel, value); }

    private string _vendors = "";
    public string Vendors { get => _vendors; private set => Set(ref _vendors, value); }

    private string _vendorsLevel = "info";
    public string VendorsLevel { get => _vendorsLevel; private set => Set(ref _vendorsLevel, value); }

    public ObservableCollection<string> VendorProblems { get; } = new();
    public bool HasVendorProblems => VendorProblems.Count > 0;

    public string Never => NeverText;

    private void ApplyProducts(IntegrationsFacts f)
    {
        Products.Clear();
        var report = f.Products;
        if (report is null)
        {
            ProductsHeadline = "Not looked for: integrations.securityProducts.detect is false in the config.";
            ProductsLevel = "info";
            ProductsNote = "";
        }
        else
        {
            foreach (var p in report.Products) Products.Add(new SecurityProductRow(p));
            var protecting = report.Products.Where(p => p.Enabled == true).Select(p => p.Name).ToList();
            if (report.Products.Count == 0)
            {
                ProductsHeadline = "No antivirus or anti-malware product was found on this PC. BruceEDR watches behaviour; it is not an " +
                                   "antivirus and does not scan files for known malware. Turn one on in Windows Security.";
                ProductsLevel = "watch";
            }
            else if (protecting.Count > 0)
            {
                ProductsHeadline = string.Join(" and ", protecting) + (protecting.Count == 1 ? " is" : " are") +
                                   " protecting this PC. BruceEDR runs beside " + (protecting.Count == 1 ? "it." : "them.");
                ProductsLevel = "safe";
            }
            else
            {
                ProductsHeadline = "None of these says it is protecting this PC. BruceEDR watches behaviour; it is not an antivirus and " +
                                   "does not scan files for known malware. Turn one on in Windows Security.";
                ProductsLevel = "watch";
            }
            ProductsNote = Sentence(report.Note);
        }

        var d = f.Integrations.DefenderEvents;
        string live = f.DefenderEventsLive.Trim();
        if (!d.Enabled)
            (DefenderEvents, DefenderEventsLevel) = ("Not read: integrations.defenderEvents.enabled is false in the config.", "info");
        else if (!f.BridgeInstalled)
            (DefenderEvents, DefenderEventsLevel) = ("Switched on, but not read: " + CompanionWords.BridgeMissing("reading Microsoft Defender's detections"), "watch");
        else if (!f.EngineRunning && live.Length == 0)
            (DefenderEvents, DefenderEventsLevel) = ("Switched on. The log is read while BruceEDR monitors, and no engine runs in this app right now. " +
                $"A detection that names a running process then adds {d.Score} points to it.", "info");
        else if (string.Equals(live, "reading", StringComparison.OrdinalIgnoreCase))
            (DefenderEvents, DefenderEventsLevel) = ($"Reading. A Defender detection that names a running process adds {d.Score} points to it, and " +
                "every detection is passed on to the outputs below.", "safe");
        else if (live.StartsWith("not available: the antivirus bridge", StringComparison.OrdinalIgnoreCase))
            (DefenderEvents, DefenderEventsLevel) = (Sentence(live), "info");
        else if (live.StartsWith("not available", StringComparison.OrdinalIgnoreCase))
            (DefenderEvents, DefenderEventsLevel) = (Sentence(live) + " That is expected when Microsoft Defender is removed or another antivirus has replaced it.", "info");
        else
            (DefenderEvents, DefenderEventsLevel) = ("Not being read by this engine. It starts with monitoring: stop and start monitoring to try again.", "watch");

        var s = f.Integrations.SecurityProducts;
        VendorProblems.Clear();
        if (!s.ProtectFromContainment)
            (Vendors, VendorsLevel) = ("Not used: integrations.securityProducts.protectFromContainment is false in the config. Protected processes, " +
                "which most antivirus engines are, are still never contained.", "watch");
        else if (s.VendorsPath.Trim().Length == 0)
            (Vendors, VendorsLevel) = ("No vendor list is configured (integrations.securityProducts.vendorsPath is empty). Protected processes, " +
                "which most antivirus engines are, are still never contained.", "watch");
        else
        {
            foreach (var problem in f.VendorProblems) VendorProblems.Add(Sentence(problem));
            bool fine = f.VendorCount > 0 && f.VendorProblems.Count == 0;
            Vendors = $"{f.VendorCount} publisher{(f.VendorCount == 1 ? "" : "s")} on the vendor list ({s.VendorsPath}). " +
                      (f.VendorCount > 0 ? "Containment leaves their signed, installed programs alone."
                                         : "With none on it, a part of another security product that does not run protected could be contained in enforce mode.");
            VendorsLevel = fine ? "safe" : "watch";
        }
        OnPropertyChanged(nameof(HasVendorProblems));
    }

    // -------------------------------------------------------------- antivirus second opinion
    public ObservableCollection<ScannerRow> Scanners { get; } = new();

    private bool _onVerdict;
    /// <summary><c>integrations.scan.secondOpinion</c>: on is "onVerdict", off is "off".</summary>
    public bool OnVerdict { get => _onVerdict; set { if (Set(ref _onVerdict, value)) SwitchEdited(); } }

    private bool _useAmsi;
    public bool UseAmsi { get => _useAmsi; set { if (Set(ref _useAmsi, value)) SwitchEdited(); } }

    private bool _useDefender;
    public bool UseDefender { get => _useDefender; set { if (Set(ref _useDefender, value)) SwitchEdited(); } }

    private int _detectedScore;
    public int DetectedScore
    {
        get => _detectedScore;
        set
        {
            _scoreTyped.Forget();
            if (Set(ref _detectedScore, value)) SwitchEdited();
            OnPropertyChanged(nameof(DetectedScoreText));
        }
    }
    private readonly TypedNumber _scoreTyped = new();
    /// <summary>The points box.</summary>
    public string DetectedScoreText
    {
        get => _scoreTyped.Text(_detectedScore);
        set { if (_scoreTyped.Take(value, out int points)) DetectedScore = points; else SwitchEdited(); }
    }

    private void SwitchEdited()
    {
        if (_applying) return;
        _switchesEdited = true;
        ScanSaveMessage = "Not saved yet.";
        ScanSaveFailed = false;
        RaiseCommands();
    }

    /// <summary>There is a change to save, and a config file that can take it.</summary>
    public bool CanSaveScan => _switchesEdited && !_isSaving && ConfigProblem.Length == 0;

    private string _scanSaveMessage = "";
    public string ScanSaveMessage { get => _scanSaveMessage; private set => Set(ref _scanSaveMessage, value); }

    private bool _scanSaveFailed;
    public bool ScanSaveFailed { get => _scanSaveFailed; private set => Set(ref _scanSaveFailed, value); }

    private void ApplyScanners(IntegrationsFacts f)
    {
        Scanners.Clear();
        foreach (var s in f.Scanners) Scanners.Add(new ScannerRow(s));
        OnPropertyChanged(nameof(CanScanFile));
        OnPropertyChanged(nameof(ScanFileHint));
        // A look that comes back while the user is half way through changing a switch must not undo the change.
        if (_switchesEdited) return;
        _applying = true;
        try
        {
            var scan = f.ScanInFile ?? f.Integrations.Scan;
            _switchesRead = new ScanSwitches(scan.ScansOnVerdict, scan.UseAmsi, scan.UseDefender, scan.DetectedScore);
            OnVerdict = scan.ScansOnVerdict;
            UseAmsi = scan.UseAmsi;
            UseDefender = scan.UseDefender;
            DetectedScore = scan.DetectedScore;
        }
        finally { _applying = false; }
    }

    /// <summary>Writes the four switches to the config file, off the calling thread, then looks again.</summary>
    public async Task SaveScanAsync()
    {
        if (!CanSaveScan) return;
        if (_scoreTyped.Problem("Points for a detection") is { } typed)
        {
            ScanSaveFailed = true;
            ScanSaveMessage = "Not saved. " + typed;
            return;
        }
        if (DetectedScore < ConfigLimits.Score.Min || DetectedScore > ConfigLimits.Score.Max)
        {
            ScanSaveFailed = true;
            ScanSaveMessage = $"Not saved. Points for a detection must be between {ConfigLimits.Score.Min} and {ConfigLimits.Score.Max}.";
            return;
        }
        var switches = new ScanSwitches(OnVerdict, UseAmsi, UseDefender, DetectedScore);
        _isSaving = true;
        RaiseCommands();
        string? problem;
        try { problem = await Task.Run(() => _source.SaveScanSwitches(switches, _switchesRead)); }
        catch (Exception ex) { problem = ex.Message; }
        _isSaving = false;
        if (problem is not null)
        {
            ScanSaveFailed = true;
            ScanSaveMessage = "Not saved: " + problem;
            RaiseCommands();
            return;
        }
        _switchesEdited = false;
        _switchesRead = switches;
        ScanSaveFailed = false;
        ScanSaveMessage = "Saved. A running engine reads the config again within a few seconds and uses the new switches." + _source.ScanSaveNote;
        RaiseCommands();
        await RefreshAsync();
    }

    private bool _isScanning;
    public bool IsScanning { get => _isScanning; private set { if (Set(ref _isScanning, value)) RaiseCommands(); } }

    /// <summary>A scan can be started: none is running and at least one scanner is switched on.</summary>
    public bool CanScanFile => !_isScanning && Scanners.Any(s => !s.IsOff);

    /// <summary>Beside the button: why it is greyed out, or what a scan does. A bridge that is not installed is not "every scanner is off".</summary>
    public string ScanFileHint => !HasRead ? ""
        : !_bridgeInstalled ? CompanionWords.BridgeMissing("Scanning a file, like the second opinion on a verdict,") + " The switches above are kept until then."
        : Scanners.All(s => s.IsOff) ? "Every scanner is switched off, so there is nobody to ask. Switch one on above and save."
        : "Asks each scanner that is switched on about one file you pick. The file is read, never changed, moved or uploaded.";

    public ObservableCollection<ScanAnswerRow> ScanAnswers { get; } = new();

    private string _scanFile = "";
    /// <summary>The file the answers below are about, with its SHA-256 and size.</summary>
    public string ScanFile { get => _scanFile; private set => Set(ref _scanFile, value); }

    private string _scanSummary = "";
    public string ScanSummary { get => _scanSummary; private set => Set(ref _scanSummary, value); }

    private string _scanSummaryLevel = "info";
    public string ScanSummaryLevel { get => _scanSummaryLevel; private set => Set(ref _scanSummaryLevel, value); }

    /// <summary>Scans one file with the scanners that are switched on, off the calling thread, and shows each answer.</summary>
    public async Task ScanFileAsync(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !CanScanFile) return;
        IsScanning = true;
        ScanAnswers.Clear();
        ScanFile = filePath;
        ScanSummaryLevel = "info";
        ScanSummary = "Scanning. A scanner may take up to its time limit to answer.";
        try
        {
            var report = await Task.Run(() => _source.Scan(filePath, CancellationToken.None));
            foreach (var r in report.Results) ScanAnswers.Add(new ScanAnswerRow(r));
            string shown = report.FilePath.Length > 0 ? report.FilePath : filePath;
            if (report.Sha256.Length > 0)
                shown += $"  (SHA-256 {report.Sha256}, {report.FileBytes.ToString("N0", CultureInfo.InvariantCulture)} bytes)";
            ScanFile = shown;
            (ScanSummary, ScanSummaryLevel) = report.Overall switch
            {
                ScanOutcome.Detected => ("DETECTED by " + string.Join(" and ", report.Detections.Select(d => d.Provider)) +
                                         ". BruceEDR changed nothing: the file is where it was.", "threat"),
                ScanOutcome.Clean => ("Nothing detected. A clean scan is not proof that a file is harmless: it says the scanners asked " +
                                      "do not know it as malicious today.", "safe"),
                ScanOutcome.Error => ("A scanner failed, so this is not a clean answer. Its line says what went wrong.", "watch"),
                _ => (report.Results.Count == 0
                        ? "Not scanned. Every scanner is switched off."
                        : "Not scanned. No scanner could answer; each line says why. " + ScanningDoc + " lists what each scanner needs.", "watch"),
            };
        }
        catch (Exception ex)
        {
            ScanSummaryLevel = "watch";
            ScanSummary = "The scan could not be run: " + ex.Message;
        }
        finally { IsScanning = false; }
    }

    // -------------------------------------------------------------- outputs
    public ObservableCollection<OutputStateRow> Outputs { get; } = new();

    private string _format = "";
    public string Format { get => _format; private set => Set(ref _format, value); }

    private void ApplyOutputs(IntegrationsFacts f)
    {
        var t = f.Telemetry;
        Format = $"Events leave this PC in the {t.Format} format (telemetry.format).";
        Outputs.Clear();
        Outputs.Add(new OutputStateRow("Event log", f.EventLogPath, true, "Every event, one JSON line each. The file a SIEM agent can pick up."));
        Outputs.Add(new OutputStateRow("Audit log", f.AuditLogPath, true, "Responses and control actions, each line chained to the one before so a change shows."));

        var s = t.Syslog;
        string syslog = s.Protocol switch
        {
            "tls" => "Encrypted (TLS). " + (s.TlsCertificateSha256.Length > 0 ? "Only the pinned certificate is accepted."
                        : s.TlsValidateCertificate ? "The server's certificate is checked."
                        : "The server's certificate is NOT checked, so any server can pose as yours."),
            "tcp" => "Not encrypted (TCP).",
            _ => "Not encrypted (UDP), and nothing confirms that an event arrived.",
        };
        // Since 3.9 syslog and the webhook are sent by the Forwarder companion: switched on without it, or while it is stopped, nothing leaves this PC.
        bool sent = f.ForwarderInstalled && f.ForwarderRunning;
        string notSent = f.ForwarderInstalled ? CompanionWords.Forwarder(CompanionState.NotRunning).Text + " "
            : CompanionWords.ForwarderMissing + CompanionWords.AddIt("Forwarder") + ". ";
        Outputs.Add(new OutputStateRow("Syslog", $"{s.Protocol} {s.Host}:{s.Port}", s.Enabled,
            s.Enabled ? (sent ? syslog : notSent + syslog) : "Switched off. Settings, Alert forwarding turns it on.", sent));

        var w = t.Webhook;
        string secret = w.SecretHeader.Length == 0 ? "No secret header."
            : w.SecretFile.Length > 0 ? $"Sends the secret header {w.SecretHeader} from a protected file."
            : w.SecretEnv.Length > 0 ? $"Sends the secret header {w.SecretHeader} from the environment variable {w.SecretEnv}."
            : $"The secret header {w.SecretHeader} has no source yet, so nothing is sent.";
        string envelope = w.Envelope == WebhookEnvelopes.SplunkHec ? "Wrapped for Splunk HEC. " : "";
        Outputs.Add(new OutputStateRow("Webhook", WebhookOrigin(w.Url), w.Enabled,
            w.Enabled ? (sent ? "" : notSent) + envelope + secret : "Switched off. Settings, Alert forwarding turns it on.", sent));
    }

    /// <summary>scheme://host:port of a webhook URL. The path and query are left out: a receiver's token can sit there.</summary>
    public static string WebhookOrigin(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return "(no URL)";
        return Uri.TryCreate(url.Trim(), UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps)
            ? u.Scheme + "://" + u.Authority.Split('@').Last()
            : "(not a valid http or https address)";
    }

    private bool _isTesting;
    public bool IsTesting { get => _isTesting; private set { if (Set(ref _isTesting, value)) RaiseCommands(); } }

    public bool CanSendTestEvent => !_isTesting && HasRead && ConfigProblem.Length == 0 && _forwarderInstalled;

    /// <summary>Under the button: why it is off when the Forwarder, which sends the test, is not installed; "" otherwise.</summary>
    public string SendTestHint => !HasRead || _forwarderInstalled ? ""
        : "Send test event needs the Forwarder companion, which is not installed: " + CompanionWords.AddIt("Forwarder") + ".";

    public ObservableCollection<OutputTestRow> TestResults { get; } = new();

    private string _testSummary = "";
    public string TestSummary { get => _testSummary; private set => Set(ref _testSummary, value); }

    private string _testSummaryLevel = "info";
    public string TestSummaryLevel { get => _testSummaryLevel; private set => Set(ref _testSummaryLevel, value); }

    private string _testMarker = "";
    /// <summary>What to search the SIEM for after a test that sent something; "" otherwise.</summary>
    public string TestMarker { get => _testMarker; private set => Set(ref _testMarker, value); }

    /// <summary>Sends one marked test event through every output that is switched on, off the calling thread, and shows what each did.</summary>
    public async Task SendTestEventAsync()
    {
        if (!CanSendTestEvent) return;
        IsTesting = true;
        TestResults.Clear();
        TestMarker = "";
        TestSummaryLevel = "info";
        TestSummary = "Sending one test event to each output that is switched on...";
        try
        {
            var run = await Task.Run(_source.SendTestEvent);
            if (run.Refusal.Length > 0)
            {
                TestSummaryLevel = "threat";
                TestSummary = "Nothing was sent: " + Sentence(run.Refusal);
                return;
            }
            foreach (var r in run.Results) TestResults.Add(new OutputTestRow(r));
            int failed = run.Results.Count(r => r.Status == OutputTestStatus.Failed);
            int sent = run.Results.Count(r => r.Status == OutputTestStatus.Ok && r.Output is "syslog" or "webhook");
            if (sent > 0)
                TestMarker = $"Search your SIEM for the marker {run.Marker}. It is in the message and in the incident id of the test event.";
            if (failed > 0)
                (TestSummary, TestSummaryLevel) = ($"{failed} output{(failed == 1 ? "" : "s")} FAILED. The agent's own events are not arriving there either.", "threat");
            else if (sent == 0)
                (TestSummary, TestSummaryLevel) = ("No syslog or webhook output is switched on, so nothing left this PC. Turn one on in Settings under " +
                                                   "Alert forwarding (" + SiemDoc + " has a recipe per product), then send again.", "info");
            else
                (TestSummary, TestSummaryLevel) = ("Every output that is switched on passed.", "safe");
        }
        catch (Exception ex)
        {
            TestSummaryLevel = "threat";
            TestSummary = "The test could not be run: " + ex.Message;
        }
        finally { IsTesting = false; }
    }

    // -------------------------------------------------------------- sample lookup and submission
    private readonly Func<SampleService, string, string?> _writeSampleKey;

    /// <summary>VirusTotal and UnpacMe: state, today's use against the limits, and whether uploads are allowed.</summary>
    public ObservableCollection<SampleServiceRow> SampleServiceRows { get; } = new();

    public const string SamplesDoc = "docs/SAMPLE_SUBMISSION.md";

    private string _sampleKeyMessage = "";
    /// <summary>What the last "Set key" did; never the key.</summary>
    public string SampleKeyMessage { get => _sampleKeyMessage; private set => Set(ref _sampleKeyMessage, value); }

    private bool _sampleKeyFailed;
    public bool SampleKeyFailed { get => _sampleKeyFailed; private set => Set(ref _sampleKeyFailed, value); }

    private void ApplySamples(IntegrationsFacts f)
    {
        SampleServiceRows.Clear();
        foreach (var s in f.Samples) SampleServiceRows.Add(new SampleServiceRow(s, f.Integrations.Samples));
    }

    /// <summary>
    /// "Set key": writes the key to the service's protected file (SYSTEM and Administrators only; this app runs elevated).
    /// The key goes straight to the writer and is not kept here; the config only ever names the file, and an empty
    /// <c>keyFile</c> already means that file. Looks again afterwards so the state shows the new key.
    /// </summary>
    public async Task<bool> SetSampleKeyAsync(SampleService service, string? key)
    {
        string name = SampleServices.Name(service);
        if (string.IsNullOrWhiteSpace(key))
        {
            SampleKeyFailed = true;
            SampleKeyMessage = $"Paste the {name} API key first.";
            return false;
        }
        string? problem;
        try { problem = await Task.Run(() => _writeSampleKey(service, key)); }
        catch (Exception ex) { problem = ex.Message; }
        if (problem is not null)
        {
            SampleKeyFailed = true;
            SampleKeyMessage = $"The {name} key was not saved: " + SampleKeys.Scrub(problem, key);
            return false;
        }
        SampleKeyFailed = false;
        SampleKeyMessage = $"Saved to {SampleServices.DefaultKeyFile(service)}, which only SYSTEM and Administrators can read. " +
                           $"Leave {SampleServices.Section(service)}.keyFile empty to use it.";
        await RefreshAsync();
        return true;
    }

    /// <summary>First letter capital, one full stop at the end: the probe and the loaders write fragments for a log line.</summary>
    internal static string Sentence(string? text)
    {
        string t = (text ?? "").Trim();
        if (t.Length == 0) return "";
        t = char.ToUpperInvariant(t[0]) + t[1..];
        return t.EndsWith('.') || t.EndsWith('!') || t.EndsWith('?') ? t : t + ".";
    }
}
