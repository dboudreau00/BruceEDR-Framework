using System.IO;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Driver;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Hosting;
using BruceEDR.Security;
using BruceEDR.Security.Samples;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;

namespace BruceEDR.Gui.Services;

/// <summary>
/// The machine's side of the Integrations page (see <see cref="IntegrationsViewModel"/>). With an engine running in this app
/// it shows that engine's own state (its config, its last look at the security products, its scanners); with none it reads
/// the config file and asks Windows itself. Reading changes nothing. A file is scanned and a test event is sent only when
/// the page's two buttons call <see cref="Scan"/> and <see cref="SendTestEvent"/>. Every call here is made off the UI thread.
/// </summary>
internal sealed class IntegrationsSource : IIntegrationsSource
{
    private readonly string _configPath;
    private readonly Func<Composition?> _engine;

    /// <param name="engine">The engine this app runs, or null while it runs none.</param>
    public IntegrationsSource(string configPath, Func<Composition?> engine)
    {
        _configPath = configPath;
        _engine = engine;
    }

    /// <summary>A path from the config as the agent resolves it: a relative one is beside the program.</summary>
    private static string Resolve(string path)
        => string.IsNullOrWhiteSpace(path) ? AppContext.BaseDirectory
         : Path.IsPathRooted(path) ? path : Path.Combine(AppContext.BaseDirectory, path);

    public IntegrationsFacts Read()
    {
        var engine = _engine();
        BruceConfig config;
        string problem = "";
        if (engine is not null) config = engine.Config;
        else
        {
            try { config = ConfigLoader.Load(_configPath); }
            catch (Exception ex)
            {
                config = new BruceConfig();
                problem = "bruce.config.json could not be read, so this page shows the defaults: " + ex.Message;
            }
        }

        SecurityProductReport? products = null;
        if (config.Integrations.SecurityProducts.Detect)
        {
            // The engine looks every few minutes; before its first look has come back, ask here instead of showing nothing.
            products = engine?.SecurityProducts?.Latest;
            if (products is null || products.CheckedUtc == DateTime.MinValue)
                products = SecurityProductProbe.ForMachine().Detect();
        }

        int vendorCount = 0;
        var vendorProblems = new List<string>();
        var sp = config.Integrations.SecurityProducts;
        if (sp.ProtectFromContainment && sp.VendorsPath.Trim().Length > 0)
        {
            try { vendorCount = SecurityVendors.Load(Resolve(sp.VendorsPath), KernelPolicy.WriteRisk, vendorProblems.Add).Count; }
            catch (Exception ex) { vendorProblems.Add($"the list could not be read ({ex.GetType().Name}: {ex.Message})"); }
        }

        ScanConfig? scanInFile = null;
        if (engine is not null)
        {
            try { scanInFile = ConfigLoader.Load(_configPath).Integrations.Scan; }
            catch (Exception) { /* The engine's own copy is shown until the file can be read. */ }
        }

        return new IntegrationsFacts
        {
            ScanInFile = scanInFile,
            ConfigProblem = problem,
            EngineRunning = engine is not null,
            Integrations = config.Integrations,
            Telemetry = config.Telemetry,
            Products = products,
            DefenderEventsLive = AvBridgeNotice.DefenderEvents(config.Integrations.DefenderEvents.Enabled),
            VendorCount = vendorCount,
            VendorProblems = vendorProblems,
            Scanners = Scanners(),
            EventLogPath = Resolve(config.Telemetry.JsonlPath),
            AuditLogPath = Resolve(config.Telemetry.AuditPath),
            Samples = SampleFacts(engine, config),
            BridgeInstalled = BridgeCommand.Installed,
            ForwarderInstalled = CompanionPassThrough.Find(CompanionNames.Forwarder, AppContext.BaseDirectory) is not null,
            ForwarderRunning = ForwarderRuns(),
        };
    }

    /// <summary>As Settings tells it (CompanionStatesViewModel): from the companion's status file; unreadable is never "running".</summary>
    private static bool ForwarderRuns()
    {
        try { return CompanionStatusFile.Read(CompanionNames.Forwarder).Running; }
        catch (Exception) { return false; }
    }

    private static IReadOnlyList<SampleServiceFacts> SampleFacts(Composition? engine, BruceConfig config)
    {
        var list = new List<SampleServiceFacts>();
        foreach (var service in SampleServices.All)
        {
            try
            {
                var cfg = config.Integrations.Samples;
                string? problem = null;
                var state = !SampleServices.Enabled(cfg, service) ? SampleServiceState.Off
                    : !SampleServices.Available(service) ? SampleServiceState.NotAvailable
                    : SampleKeys.Read(service, cfg, out problem) is null ? SampleServiceState.NoKey : SampleServiceState.Ready;
                // Today's number is the bridge's to tell; there is nothing to say about a service that is off.
                var today = service == SampleService.VirusTotal && state != SampleServiceState.Off
                    ? AvBridgeNotice.VirusTotalRequests(AvBridgeNotice.Read(), cfg.VirusTotal.DailyLimit, DateTime.UtcNow)
                    : null;
                list.Add(new SampleServiceFacts(service, state, problem ?? "", today?.Used, today?.Why ?? ""));
            }
            catch (Exception ex)
            {
                list.Add(new SampleServiceFacts(service, SampleServiceState.NoKey, $"its state could not be read ({ex.GetType().Name})", null));
            }
        }
        return list;
    }

    private IReadOnlyList<ScannerInfo> Scanners()
    {
        if (!BridgeCommand.Installed) return Array.Empty<ScannerInfo>();
        try { return BridgeCommand.Run<ScannerInfo[]>(_configPath, "--scan", "--describe"); }
        catch (InvalidOperationException) { return Array.Empty<ScannerInfo>(); }
    }

    public FileScanReport Scan(string filePath, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        return BridgeCommand.Run<FileScanReport>(_configPath, "--scan", filePath);
    }

    /// <summary>
    /// What <c>BruceEDR.exe --test-outputs</c> does, with the same refusal: the config decides where the test event, and the
    /// webhook's secret with it, is sent, and this app runs as an administrator. A config a standard user can change must not
    /// be able to aim that at a host of the user's choosing. The sending is the Forwarder companion's; without it the answer
    /// is a refusal that says to add it, and nothing is sent.
    /// </summary>
    public OutputTestRun SendTestEvent()
    {
        if (ConfigLoader.TrustProblem(_configPath) is { } trust)
            return new OutputTestRun("", Array.Empty<OutputTestResult>(),
                trust + ". The config says where events and the webhook's secret go, so the test only runs on a config that only " +
                "administrators can change. BruceEDR.exe --test-outputs prints the command that fixes the file's permissions");

        try { _ = ConfigLoader.Load(_configPath); }
        catch (Exception ex) { return new OutputTestRun("", Array.Empty<OutputTestResult>(), ex.Message); }

        var report = OutputTest.RunViaForwarder(_configPath);
        if (report.Refusal.Length > 0) return new OutputTestRun(report.Marker, report.Results, report.Refusal);
        AppLog.Info($"output test {report.Marker}: " + string.Join(", ", report.Results.Select(r => r.Output + " " + r.Status)));
        return new OutputTestRun(report.Marker, report.Results);
    }

    public string ScanSaveNote { get; private set; } = "";

    /// <summary>Read, change, write against the file, as the Settings page does, so nothing another page saved is rolled back.</summary>
    public string? SaveScanSwitches(ScanSwitches switches) => SaveScanSwitches(switches, null);

    public string? SaveScanSwitches(ScanSwitches switches, ScanSwitches? read)
    {
        try
        {
            var onDisk = ConfigLoader.LoadToEdit(_configPath);
            switches.ApplyTo(onDisk.Integrations.Scan, read);
            ConfigLoader.Save(onDisk, _configPath);
            ScanSaveNote = onDisk.SaveNote;
            return null;
        }
        catch (Exception ex)
        {
            AppLog.Error("save scan switches", ex);
            return ex.Message;
        }
    }
}
