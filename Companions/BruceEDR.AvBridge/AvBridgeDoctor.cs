using System.Diagnostics.Eventing.Reader;
using System.Security.Principal;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Driver;
using BruceEDR.Hosting;
using BruceEDR.Monitoring;
using BruceEDR.Security.Samples;
using BruceEDR.Security.Scan;

namespace BruceEDR.AvBridgeExe;

/// <summary>What the bridge's checks read from this PC. Every member only reads. A test fills it with a fake.</summary>
public interface IAvBridgeSystem
{
    bool IsElevated { get; }
    /// <summary>Who else can change the file, or create files in the folder: null when only SYSTEM and administrators can.</summary>
    string? WriteRisk(string path);
    /// <summary>Whether Microsoft Defender's Operational event log is there to read. No event is read and none is written.</summary>
    DoctorDefenderLog DefenderEventLog();
    /// <summary>
    /// Each file scanner of <paramref name="scan"/> and whether it could answer now. No file is scanned and no scanner program is run.
    /// <paramref name="externalRefusal"/> is why configured scanners must not be used, or null.
    /// </summary>
    IReadOnlyList<ScannerInfo> Scanners(ScanConfig scan, string? externalRefusal);
}

/// <summary>What every check of the bridge is handed.</summary>
public sealed class AvBridgeDoctorContext
{
    public required string ConfigPath { get; init; }
    public bool ConfigExists { get; init; }
    public required BruceConfig Config { get; init; }
    public required IAvBridgeSystem System { get; init; }
}

public interface IAvBridgeCheck
{
    string Title { get; }
    IEnumerable<DoctorFinding> Run(AvBridgeDoctorContext context);
}

/// <summary>The real machine: reads the permissions of a file, the Defender log's properties and each scanner's own description. Changes nothing.</summary>
internal sealed class WindowsAvBridgeSystem : IAvBridgeSystem
{
    public bool IsElevated
    {
        get
        {
            try { using var id = WindowsIdentity.GetCurrent(); return id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }
    }

    public string? WriteRisk(string path)
    {
        try { return KernelPolicy.WriteRiskOfNearest(Path.GetFullPath(path)); }
        catch (Exception ex) { return $"its permissions could not be read ({ex.GetType().Name})"; }
    }

    /// <summary>
    /// Asks the event log service about the log the bridge subscribes to: whether it exists, whether it is switched on, and whether this
    /// account may read its properties. No event is read.
    /// </summary>
    public DoctorDefenderLog DefenderEventLog()
    {
        const string log = DefenderEventParser.LogName;
        try
        {
            using (var configuration = new EventLogConfiguration(log))
                if (!configuration.IsEnabled) return new DoctorDefenderLog(DoctorLogState.Disabled);
            _ = EventLogSession.GlobalSession.GetLogInformation(log, PathType.LogName);
            return new DoctorDefenderLog(DoctorLogState.Readable);
        }
        catch (EventLogNotFoundException) { return new DoctorDefenderLog(DoctorLogState.NotFound); }
        catch (UnauthorizedAccessException) { return new DoctorDefenderLog(DoctorLogState.Denied); }
        catch (Exception ex) { return new DoctorDefenderLog(DoctorLogState.Unknown, $"{ex.GetType().Name}: {ex.Message}"); }
    }

    /// <summary>
    /// The scanners as the bridge builds them, asked only to describe themselves: AMSI lists the registered providers, the others check
    /// that their program exists and who can change it. Nothing is scanned.
    /// </summary>
    public IReadOnlyList<ScannerInfo> Scanners(ScanConfig scan, string? externalRefusal)
    {
        try { return FileScanService.ForMachine(() => scan, () => externalRefusal).Describe(); }
        catch (Exception ex)
        {
            return new[] { new ScannerInfo { Name = "File scanners", Detail = $"Their state could not be read ({ex.GetType().Name}: {ex.Message})." } };
        }
    }
}

/// <summary>
/// <c>BruceEDR.AvBridge.exe --doctor</c>: whether this PC is ready for the antivirus bridge. It reads the config, the scanners' own
/// descriptions, the Defender log's properties, the key files' permissions and the bridge's status file, and scans, looks up and sends
/// nothing. Exit code 0 ready, 1 warnings, 2 problems.
/// </summary>
public static class AvBridgeDoctor
{
    public static IReadOnlyList<IAvBridgeCheck> Checks { get; } = new IAvBridgeCheck[]
    {
        new DefenderEventLogCheck(),
        new ScannersCheck(),
        new SamplesCheck(),
    };

    internal static int Run(TextWriter output, string configPath, IAvBridgeSystem system, CompanionPaths? paths = null,
        Func<string, string?>? configWriteRisk = null, IReadOnlyList<IAvBridgeCheck>? checks = null)
    {
        int warnings = 0, problems = 0;
        void Say(DoctorFinding f)
        {
            string tag = f.Level switch { DoctorLevel.Ok => " OK ", DoctorLevel.Info => "INFO", DoctorLevel.Warning => "WARN", _ => "FAIL" };
            output.WriteLine($"  [{tag}] {f.Text}");
            if (!string.IsNullOrWhiteSpace(f.Fix))
                output.WriteLine($"         {(f.Level is DoctorLevel.Warning or DoctorLevel.Problem ? "What to do" : "Tip")}: {f.Fix}");
            if (f.Level == DoctorLevel.Warning) warnings++;
            if (f.Level == DoctorLevel.Problem) problems++;
        }

        output.WriteLine("BruceEDR Antivirus Bridge doctor (reads only: it scans, looks up and sends nothing, and changes nothing)");
        output.WriteLine($"Config: {configPath}");

        // The config names scanner programs and key files, and the service runs as SYSTEM: a file a standard user can change is not used.
        string? trust = ConfigLoader.TrustProblem(configPath, configWriteRisk);
        if (trust is not null)
        {
            output.WriteLine();
            Say(DoctorFinding.Problem($"The config is not protected ({trust}), so the bridge does not start on it: anyone who can change it could name a program for it to run.",
                $"From an administrator prompt: icacls \"{configPath}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *S-1-5-32-545:R"));
            return Finish(output, warnings, problems);
        }
        BruceConfig config;
        bool exists = File.Exists(configPath);
        var notes = new List<string>();
        try { config = exists ? ConfigLoader.Load(configPath, notes.Add) : new BruceConfig(); }
        catch (Exception ex)
        {
            output.WriteLine();
            Say(DoctorFinding.Problem($"The config cannot be used: {ex.Message}", "Fix bruce.config.json (BruceEDR.exe --doctor says what is wrong with it)."));
            return Finish(output, warnings, problems);
        }
        var context = new AvBridgeDoctorContext { ConfigPath = configPath, ConfigExists = exists, Config = config, System = system };
        if (notes.Count > 0) { output.WriteLine(); foreach (var n in notes) Say(DoctorFinding.Info("config: " + n)); }

        foreach (var check in checks ?? Checks)
        {
            List<DoctorFinding> findings;
            try { findings = check.Run(context).ToList(); }
            catch (Exception ex)
            {
                findings = new List<DoctorFinding> { DoctorFinding.Warning($"This check could not be completed ({ex.GetType().Name}: {ex.Message}).", "Run the doctor again from an administrator prompt.") };
            }
            if (findings.Count == 0) continue;
            output.WriteLine();
            output.WriteLine(check.Title);
            foreach (var f in findings) Say(f);
        }

        // The bridge itself, and whether the core's door is there to listen at.
        output.WriteLine();
        output.WriteLine("The bridge and the core");
        var reading = CompanionStatusFile.Read(paths ?? CompanionPaths.Machine, CompanionNames.AvBridge);
        output.WriteLine("  " + CompanionStatusFile.Describe(CompanionNames.AvBridge, reading));
        if (reading.Running && reading.Status is { } s)
        {
            if (s.Hub != "connected") Say(DoctorFinding.Warning("The bridge is running but is not connected to the core, so it receives no verdicts.", "Start BruceEDR (the core). The bridge connects by itself within 30 seconds."));
            if (!string.IsNullOrWhiteSpace(s.LastProblem)) Say(DoctorFinding.Warning("The bridge reports a problem: " + s.LastProblem, ""));
        }
        else
            Say(DoctorFinding.Info("The bridge is not running now.", "BruceEDR.AvBridge.exe --install (administrator) installs and starts its service, or use --console to try it in this window."));
        if (!config.Companions.Hub.Enabled)
            Say(DoctorFinding.Warning("companions.hub.enabled is false, so the core opens no door and the bridge receives no verdicts and cannot report.", "Set companions.hub.enabled to true in bruce.config.json and restart BruceEDR."));
        return Finish(output, warnings, problems);
    }

    private static int Finish(TextWriter output, int warnings, int problems)
    {
        output.WriteLine();
        output.WriteLine(problems > 0 ? "Result: not ready; fix the lines marked FAIL."
            : warnings > 0 ? "Result: ready, with warnings."
            : "Result: ready.");
        return problems > 0 ? 2 : warnings > 0 ? 1 : 0;
    }
}

/// <summary>
/// Microsoft Defender's own detections are read from its Operational event log. A PC without that log (Defender removed, another
/// antivirus in its place) is not a fault.
/// </summary>
internal sealed class DefenderEventLogCheck : IAvBridgeCheck
{
    public string Title => "Microsoft Defender detections (event log)";

    public IEnumerable<DoctorFinding> Run(AvBridgeDoctorContext c)
    {
        var cfg = c.Config.Integrations.DefenderEvents;
        if (!cfg.Enabled)
        {
            yield return DoctorFinding.Info("Not read: integrations.defenderEvents.enabled is false, so Microsoft Defender's detections do not reach BruceEDR's outputs.");
            yield break;
        }

        const string log = DefenderEventParser.LogName;
        var state = c.System.DefenderEventLog();
        string because = state.Detail.Length > 0 ? " (" + state.Detail + ")" : "";
        switch (state.State)
        {
            case DoctorLogState.Readable:
                yield return DoctorFinding.Ok(
                    $"The event log '{log}' is there and can be read. While the bridge runs, each Microsoft Defender detection goes to every output" +
                    (cfg.Score > 0 ? $", and a process the detection names gets +{cfg.Score} points." : "; integrations.defenderEvents.score is 0, so it is reported and adds no points."));
                break;
            case DoctorLogState.NotFound:
                yield return DoctorFinding.Info(
                    $"This PC has no '{log}' event log: Microsoft Defender is not installed, or another antivirus replaced it. BruceEDR runs without it; the detections of a third-party antivirus are not read.");
                break;
            case DoctorLogState.Disabled:
                yield return DoctorFinding.Warning(
                    $"The event log '{log}' exists but is switched off, so Microsoft Defender's detections are not written to it and BruceEDR cannot pass them on.",
                    "Event Viewer > Applications and Services Logs > Microsoft > Windows > Windows Defender > Operational > Enable Log. BruceEDR does not change it for you.");
                break;
            case DoctorLogState.Denied when !c.System.IsElevated:
                yield return DoctorFinding.Info($"The event log '{log}' could not be read without administrator rights{because}. The service runs as SYSTEM and can read it.");
                break;
            case DoctorLogState.Denied:
                yield return DoctorFinding.Warning($"The event log '{log}' may not be read by this account{because}, so Microsoft Defender's detections would not reach BruceEDR.",
                    "Check the log's permissions in Event Viewer, or set integrations.defenderEvents.enabled to false if you do not want them.");
                break;
            default:
                yield return DoctorFinding.Info($"Whether the event log '{log}' can be read could not be told{because}. When the bridge starts, its log says whether Defender's detections are being read.");
                break;
        }
    }
}

/// <summary>
/// The file scanners behind the antivirus second opinion, <c>--scan</c> and the ScanWithAntivirus playbook action:
/// which are switched on, and which could answer on this PC now. No file is scanned.
/// </summary>
internal sealed class ScannersCheck : IAvBridgeCheck
{
    internal const string ScanningDoc = "docs/AV_SCANNING.md";

    public string Title => "Antivirus second opinion (file scanners)";

    public IEnumerable<DoctorFinding> Run(AvBridgeDoctorContext c)
    {
        var scan = c.Config.Integrations.Scan;
        // The config names scanner programs. The bridge starts none of them from a config a standard user can change.
        string? refusal = c.ConfigExists && c.System.WriteRisk(c.ConfigPath) is { } risk
            ? $"the config that names this scanner is not protected ({risk}), so no program it names is started"
            : null;
        var scanners = c.System.Scanners(scan, refusal);
        int ready = scanners.Count(s => s.Enabled && s.Available);

        yield return scan.ScansOnVerdict
            ? DoctorFinding.Ok($"The second opinion is on: when a verdict is raised, the program is scanned once by the scanners below, and a detection adds {scan.DetectedScore} points. A clean scan takes nothing away.")
            : DoctorFinding.Info("The second opinion is off (integrations.scan.secondOpinion). The scanners below still answer BruceEDR.AvBridge.exe --scan <file> and the ScanWithAntivirus playbook action.");

        foreach (var s in scanners)
        {
            string line = $"{s.Name}: {s.Detail}";
            if (!s.Enabled)
                yield return DoctorFinding.Info(line);
            else if (s.Available)
                yield return DoctorFinding.Ok(line);
            else if (s.Kind == ScannerKinds.External)
                yield return DoctorFinding.Warning($"The configured scanner {line} It is switched on and cannot be used, so it will never answer.",
                    $"Correct its entry under integrations.scan.scanners (the program must be a full path where only administrators can write; see {ScanningDoc}), or set its \"enabled\" to false.");
            else
                // AMSI without a provider, or no MpCmdRun.exe: normal on a PC whose antivirus does not offer them.
                yield return DoctorFinding.Info(line);
        }

        if (ready == 0)
        {
            const string none = "No scanner can answer on this PC";
            const string fix = "Turn on an antivirus with real-time protection (most register an AMSI provider), or add a command line scanner such as ClamAV under integrations.scan.scanners";
            yield return scan.ScansOnVerdict
                ? DoctorFinding.Warning($"{none}, so a verdict never gets a second opinion although integrations.scan.secondOpinion asks for one.",
                    $"{fix} ({ScanningDoc}), or set integrations.scan.secondOpinion to \"off\".")
                : DoctorFinding.Info($"{none}, so BruceEDR.AvBridge.exe --scan would say 'not scanned'.", $"{fix} ({ScanningDoc}).");
        }
        else
            yield return DoctorFinding.Info($"{ready} scanner(s) can answer. This check scanned nothing.", "To try them on a file: BruceEDR.AvBridge.exe --scan <file>");
    }
}

/// <summary>
/// Sample lookup and submission (integrations.samples), one line per service: off (fine), on with no key that can be read (a problem:
/// nothing is sent), on and ready, and a warning when uploads are allowed, because files can then leave the PC. The key is read to see
/// that it can be, and dropped at once: it is never shown.
/// </summary>
internal sealed class SamplesCheck : IAvBridgeCheck
{
    private readonly Func<SampleService, SamplesConfig, (string? Key, string? Problem)>? _key;

    /// <param name="key">Test seam: reads a service's key. Null reads it as the bridge does.</param>
    public SamplesCheck(Func<SampleService, SamplesConfig, (string? Key, string? Problem)>? key = null) => _key = key;

    public string Title => "Sample lookup and submission (VirusTotal, UnpacMe)";

    public IEnumerable<DoctorFinding> Run(AvBridgeDoctorContext c)
    {
        var samples = c.Config.Integrations.Samples;
        foreach (var service in SampleServices.All)
        {
            string name = SampleServices.Name(service);
            string section = SampleServices.Section(service);
            var (state, problem) = SampleSubmission.StateOf(service, samples, _key);
            switch (state)
            {
                case SampleServiceState.Off:
                    yield return DoctorFinding.Ok($"{name} is off ({section}.enabled is false): nothing is sent to it.");
                    continue;
                case SampleServiceState.NotAvailable:
                    yield return DoctorFinding.Info($"{name} is switched on, but this version does not reach it: {problem}",
                        $"Set {section}.enabled back to false to clear the configuration warning. Nothing was sent.");
                    continue;
                case SampleServiceState.NoKey when (problem ?? "").Contains("cannot be read by this account", StringComparison.Ordinal) && !c.System.IsElevated:
                    // A key file that is private, as it must be, cannot be opened from here. That is not a fault.
                    yield return DoctorFinding.Info(
                        $"Not checked: {name} is on and its key file is one only SYSTEM and administrators may read, and this window is not an administrator's.",
                        "Run BruceEDR.AvBridge.exe --doctor from an administrator prompt to check it.");
                    break;
                case SampleServiceState.NoKey:
                    yield return DoctorFinding.Problem($"{name} is on, but its API key cannot be used: {problem}. Nothing is sent to {name} until it can.",
                        $"From an administrator prompt: BruceEDR.AvBridge.exe {SampleServices.SetKeyCommand(service)}, then run the doctor again. " +
                        "docs/SAMPLE_SUBMISSION.md says where to get a key.");
                    break;
                default:
                    var vt = samples.VirusTotal;
                    yield return DoctorFinding.Ok($"{name} is on and its API key can be read (the key is not shown). " +
                        (vt.LookupOnVerdict ? "Each verdict looks the program's SHA-256 up" : "Lookups run when an analyst asks") +
                        $", at most {vt.MinutelyLimit} a minute and {vt.DailyLimit} a day.");
                    break;
            }
            if (SampleServices.AllowUpload(samples, service))
                yield return DoctorFinding.Warning(
                    $"Uploads to {name} are allowed ({section}.allowUpload is true): a file can leave this PC when someone confirms it, and " +
                    "under the service's terms an uploaded file is shared and cannot be taken back.",
                    $"Keep it only on a lab or analysis PC, never upload documents or anything with personal or company data, or set {section}.allowUpload to false.");
        }
    }
}
