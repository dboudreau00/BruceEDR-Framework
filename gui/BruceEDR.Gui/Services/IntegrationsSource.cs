using System.IO;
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

        return new IntegrationsFacts
        {
            ConfigProblem = problem,
            EngineRunning = engine is not null,
            Integrations = config.Integrations,
            Telemetry = config.Telemetry,
            Products = products,
            DefenderEventsLive = engine?.Host.DefenderEvents ?? "",
            VendorCount = vendorCount,
            VendorProblems = vendorProblems,
            Scanners = Scanners(engine, config).Describe(),
            EventLogPath = Resolve(config.Telemetry.JsonlPath),
            AuditLogPath = Resolve(config.Telemetry.AuditPath),
            Samples = SampleFacts(engine, config),
        };
    }

    /// <summary>
    /// Each sample service's state. Reading the key only proves it can be read: the key itself goes no further than
    /// <see cref="SampleSubmission.StateOf"/>. Today's use is the running engine's count, so there is none without one.
    /// </summary>
    private static IReadOnlyList<SampleServiceFacts> SampleFacts(Composition? engine, BruceConfig config)
    {
        var list = new List<SampleServiceFacts>();
        foreach (var service in SampleServices.All)
        {
            try
            {
                var (state, problem) = engine?.Samples is { } running
                    ? running.State(service)
                    : SampleSubmission.StateOf(service, config.Integrations.Samples);
                list.Add(new SampleServiceFacts(service, state, problem, engine?.Samples?.UsedToday(service)));
            }
            catch (Exception ex)
            {
                list.Add(new SampleServiceFacts(service, SampleServiceState.NoKey, $"its state could not be read ({ex.GetType().Name})", null));
            }
        }
        return list;
    }

    /// <summary>
    /// The engine's scanners while one runs. Otherwise the machine's, set up from the config on disk; the config names
    /// programs and their arguments, so when a standard user could change that file its external scanners are not started
    /// (the built-in ones do not depend on it). The same rule as <c>BruceEDR.exe --scan</c>.
    /// </summary>
    private FileScanService Scanners(Composition? engine, BruceConfig config)
    {
        if (engine?.Scans is { } running) return running;
        string? trust = ConfigLoader.TrustProblem(_configPath);
        string? refusal = trust is null ? null
            : $"the config that names this scanner is not protected ({trust}), so no program it names is started";
        return FileScanService.ForMachine(() => config.Integrations.Scan, () => refusal);
    }

    public FileScanReport Scan(string filePath, CancellationToken cancel)
    {
        var engine = _engine();
        BruceConfig config = engine?.Config ?? ConfigLoader.Load(_configPath, strict: false);
        return Scanners(engine, config).Scan(filePath, cancel);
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

    /// <summary>Read, change, write against the file, as the Settings page does, so nothing another page saved is rolled back.</summary>
    public string? SaveScanSwitches(ScanSwitches switches)
    {
        try
        {
            var onDisk = ConfigLoader.Load(_configPath);
            var scan = onDisk.Integrations.Scan;
            scan.SecondOpinion = switches.OnVerdict ? SecondOpinionModes.OnVerdict : SecondOpinionModes.Off;
            scan.UseAmsi = switches.UseAmsi;
            scan.UseDefender = switches.UseDefender;
            scan.DetectedScore = switches.DetectedScore;
            ConfigLoader.Save(onDisk, _configPath);
            return null;
        }
        catch (Exception ex)
        {
            AppLog.Error("save scan switches", ex);
            return ex.Message;
        }
    }
}
