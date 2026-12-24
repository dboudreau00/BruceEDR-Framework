using System.Text.Json;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A start on defaults, on no rules or with a service that did not start must be said where the
/// operator looks, not only on a console nobody sees. Compositions here are built and disposed
/// without starting a monitor.
/// </summary>
public sealed class StartupHonestyTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-startup-" + Guid.NewGuid().ToString("N"));
    public StartupHonestyTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private sealed class CaptureSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public void Dispose() { }
    }

    [Fact]
    public void A_Missing_Config_Is_A_Warning_Every_Sink_Receives()
    {
        // The service used to start on defaults with nothing in audit.log or the event log: the
        // line was logged before any sink existed.
        string missing = Path.Combine(_dir, "nope", "bruce.config.json");
        var sink = new CaptureSink();
        using var comp = Composition.Build(missing, sink);

        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("not found; using defaults")
                                                         && e.Message.Contains("monitor mode"));
    }

    [Fact]
    public void Running_With_No_Rule_Pack_Is_A_Warning()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = true, rulesPath = Path.Combine(_dir, "no-rules-here") },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = Path.Combine(_dir, "i.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
        }));
        var sink = new CaptureSink();
        using var comp = Composition.Build(config, sink);

        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("not found"));
        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("running with builtin detections only"));
        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("detection rules: 0 loaded"));
    }

    [Fact]
    public void Kernel_Blocking_Turned_On_Without_A_Driver_Is_A_Warning_Not_A_Silent_Info()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        void Write(string mode, bool kernelBlocking) => LiveConfig.Save(config, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false, kernelBlocking },
            intel = new { enabled = false },
            response = new { mode, useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = Path.Combine(_dir, "i.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
        }));
        Write("monitor", false);
        var sink = new CaptureSink();
        using var comp = Composition.Build(config, sink);
        Assert.False(comp.KernelConnected);   // no BruceFilter driver for a test process
        Assert.DoesNotContain(sink.All(), e => e.Level == "WARN" && e.Message.Contains("BruceFilter"));   // nobody asked for it

        Write("enforce", true);
        comp.ReloadConfig();

        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("kernelBlocking=true not applied"));
        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("fltmc load BruceFilter"));   // and it keeps looking
    }

    [Fact]
    public void Kernel_Blocking_On_At_Start_Without_A_Driver_Is_A_Warning_That_Names_The_Way_Out()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        LiveConfig.Save(config, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false, kernelBlocking = true },
            intel = new { enabled = false },
            response = new { mode = "enforce", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = Path.Combine(_dir, "i.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
        }));
        var sink = new CaptureSink();
        using var comp = Composition.Build(config, sink);

        Assert.False(comp.KernelConnected);
        Assert.Single(sink.All(), e => e.Level == "WARN" && e.Message.Contains("fltmc load BruceFilter"));
    }

    [Fact]
    public void Settings_Does_Not_Claim_Kernel_Blocking_Applies_Live_Without_The_Driver()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? source = null;
        for (int i = 0; i < 10 && dir is not null && source is null; i++, dir = dir.Parent)
        {
            var probe = Path.Combine(dir.FullName, "gui", "BruceEDR.Gui", "ViewModels", "SettingsViewModel.cs");
            if (File.Exists(probe)) source = File.ReadAllText(probe);
        }
        Assert.NotNull(source);
        Assert.Contains("KernelBlocking && !kernelLive", source);
        Assert.Contains("Kernel blocking is NOT active here", source);
    }

    [Fact]
    public void Unreadable_Vault_Manifest_Lines_Are_A_Warning()
    {
        string vaultDir = Path.Combine(_dir, "vault");
        new BruceEDR.Response.QuarantineVault(vaultDir).Dispose();
        File.AppendAllText(Path.Combine(vaultDir, "manifest.jsonl"), "{\"torn\":" + Environment.NewLine);
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = true, quarantineVaultPath = vaultDir },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = Path.Combine(_dir, "i.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
        }));
        var sink = new CaptureSink();
        using var comp = Composition.Build(config, sink);

        Assert.Contains(sink.All(), e => e.Level == "WARN" && e.Message.Contains("1 manifest line(s) could not be read"));
    }

    [Fact]
    public void Install_Says_When_The_Service_Did_Not_Start()
    {
        string failed = ServiceControl.InstallSummary("BruceEDR", createRc: 0, running: false, startRc: 1053, taskRc: 0, taskRunRc: 0);
        Assert.Contains("installed but NOT running", failed);
        Assert.Contains("Event Viewer", failed);
        Assert.DoesNotContain("installed and running", failed);

        string ok = ServiceControl.InstallSummary("BruceEDR", 0, running: true, 0, 0, 0);
        Assert.Contains("installed and running", ok);
        Assert.Contains("watchdog task is created and running", ok);

        Assert.Contains("starts at the next boot", ServiceControl.InstallSummary("BruceEDR", 0, true, 0, 0, taskRunRc: 1));
    }
}
