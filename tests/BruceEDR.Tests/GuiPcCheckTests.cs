using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Hosting;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// "Check this PC" (usage review U18): the README calls the doctor step one, and nothing in the app led to it. The set-up page and
/// Settings now run the doctor's read-only checks in the app and show each finding with its fix. ViewModels/Status/PcCheck.cs is
/// compiled into this project and runs here against fake checks and a fake PC; nothing is asked of this machine.
/// </summary>
public class GuiPcCheckTests
{
    private sealed class FakePc : IDoctorSystem
    {
        public bool IsElevated { get; set; } = true;
        public bool ConfigThere { get; set; }
        public Version OsVersion => new(10, 0, 26100);
        public bool Is64BitOs => true;
        public bool FileExists(string path) => ConfigThere;
        public bool DirectoryExists(string path) => !path.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase);
        public string? FindLink(string path) => null;
        public string? WriteRisk(string path) => null;
        public long? FreeBytes(string path) => 50L << 30;
        public DoctorServiceState Service(string name) => DoctorServiceState.NotInstalled;
        public DoctorTaskState ScheduledTask(string name) => DoctorTaskState.NotFound;
        public EngineHolder? EngineHolder => null;
        public bool EngineRunning => false;
        public TimeSpan? HeartbeatAge(string path) => null;
        public IReadOnlyList<string>? EtwSessions() => Array.Empty<string>();
        public int EtwSessionLimit => 64;
        public (bool Active, DateTime? SinceUtc, string? Problem) ScoutLockdown() => (false, null, null);
        public SecurityProductReport SecurityProducts() => throw new NotSupportedException("not asked in these tests");
        public DoctorVendorList SecurityVendors(string file) => new(0, Array.Empty<string>());
        public string? WebhookSecretProblem(WebhookConfig webhook) => null;
        public (int Records, int PendingReview)? SuspensionRecords() => (0, 0);
        public BruceEDR.Detection.Sigma.SigmaLoadResult SigmaRules(string folder) => throw new NotSupportedException("not asked in these tests");
    }

    private sealed class Check : IDoctorCheck
    {
        private readonly Func<DoctorContext, IEnumerable<DoctorFinding>> _run;
        public Check(string title, Func<DoctorContext, IEnumerable<DoctorFinding>> run) { Title = title; _run = run; }
        public string Title { get; }
        public DoctorContext? Seen { get; private set; }
        public IEnumerable<DoctorFinding> Run(DoctorContext context) { Seen = context; return _run(context); }
    }

    private static readonly string Config = Path.Combine(Path.GetTempPath(), "gui-pccheck-" + Guid.NewGuid().ToString("N"), "bruce.config.json");

    [Fact]
    public void Every_Check_Is_Run_And_Each_Finding_Keeps_Its_Fix_And_A_Check_That_Fails_Is_A_Warning_Not_A_Pass()
    {
        var checks = new IDoctorCheck[]
        {
            new Check("Windows version", _ => new[] { DoctorFinding.Ok("Windows 11, 64-bit.") }),
            new Check("Service, watchdog and engine", _ => new[] { DoctorFinding.Info("The BruceEDR service is not installed.", "BruceEDR.exe --install, as administrator.") }),
            new Check("Event tracing (ETW)", _ => throw new InvalidOperationException("the session list did not answer")),
            new Check("Configuration", _ => new[] { DoctorFinding.Problem("The config cannot be read.", "Fix line 12.") }),
            new Check("Disk space", _ => Array.Empty<DoctorFinding>()),
        };
        var report = PcCheck.Run(Config, @"C:\Program Files\BruceEDR", new FakePc(), checks);

        Assert.Equal(new[] { "Windows version", "Service, watchdog and engine", "Event tracing (ETW)", "Configuration" }, report.Sections.Select(s => s.Title));
        var failed = Assert.Single(report.Sections[2].Findings);
        Assert.Equal(DoctorLevel.Warning, failed.Level);
        Assert.Contains("could not be completed (InvalidOperationException: the session list did not answer)", failed.Text);
        Assert.Equal("Tip: BruceEDR.exe --install, as administrator.", report.Sections[1].Findings[0].FixLine);
        Assert.Equal("Fix: Fix line 12.", report.Sections[3].Findings[0].FixLine);
        Assert.Equal("", report.Sections[0].Findings[0].FixLine);
        Assert.Equal(new[] { "OK", "Note", "Warning", "Problem" },
            new[] { DoctorLevel.Ok, DoctorLevel.Info, DoctorLevel.Warning, DoctorLevel.Problem }.Select(l => new PcCheckFinding(l, "x", "").Word));
        Assert.Equal("Not ready: 1 problem to fix first, and 1 warning.", report.Summary);
        Assert.Contains("Result: Not ready", report.ToText());
        Assert.Contains("  [Problem] The config cannot be read.", report.ToText());
        Assert.Equal("", report.AdminNote);                                  // run as administrator: nothing to add
    }

    [Fact]
    public void Without_Administrator_Rights_The_Report_Names_The_Checks_That_Could_Not_See_Everything()
    {
        var checks = new IDoctorCheck[]
        {
            new Check("Administrator rights", _ => new[] { DoctorFinding.Warning("This window does not run as administrator.", "Run as administrator.") }),
            new Check("Event tracing (ETW)", _ => new[] { DoctorFinding.Info("Not checked: listing and starting event tracing sessions needs administrator rights.") }),
            new Check("Kernel driver (optional)", _ => new[] { DoctorFinding.Info("The state of the BruceFilter driver could not be read without administrator rights.") }),
            new Check("Windows version", _ => new[] { DoctorFinding.Ok("Windows 11.") }),
        };
        var report = PcCheck.Run(Config, @"C:\Program Files\BruceEDR", new FakePc { IsElevated = false }, checks);

        Assert.False(report.Elevated);
        Assert.Equal(new[] { "Event tracing (ETW)", "Kernel driver (optional)" }, report.NeedsAdministrator);
        Assert.Equal("This app does not run as administrator, so these checks could not see everything: Event tracing (ETW), Kernel driver (optional). " +
                     "Open BruceEDR as administrator and check again.", report.AdminNote);
        Assert.Equal("Ready, with 1 warning. BruceEDR will run; read the warnings below.", report.Summary);
    }

    [Fact]
    public void The_Checks_Get_The_Config_As_The_Agent_Would_Load_It_Or_The_Defaults_And_Why()
    {
        var seen = new Check("Configuration", _ => Array.Empty<DoctorFinding>());
        PcCheck.Run(Config, @"C:\Program Files\BruceEDR", new FakePc { ConfigThere = false }, new IDoctorCheck[] { seen });
        Assert.False(seen.Seen!.ConfigExists);
        Assert.Null(seen.Seen.ConfigProblem);
        Assert.Equal(@"C:\Program Files\BruceEDR", seen.Seen.InstallDirectory);

        Directory.CreateDirectory(Path.GetDirectoryName(Config)!);
        try
        {
            File.WriteAllText(Config, "{ \"detection\": { this is not json");
            PcCheck.Run(Config, @"C:\Program Files\BruceEDR", new FakePc { ConfigThere = true }, new IDoctorCheck[] { seen });
            Assert.True(seen.Seen.ConfigExists);
            Assert.False(string.IsNullOrEmpty(seen.Seen.ConfigProblem));         // the reason the doctor prints, not an exception
            Assert.Equal(new BruceConfig().Detection.QuarantineThreshold, seen.Seen.Config.Detection.QuarantineThreshold);
        }
        finally { Directory.Delete(Path.GetDirectoryName(Config)!, true); }
    }

    [Fact]
    public async Task The_Card_Runs_The_Checks_Off_The_Window_And_Shows_The_Report()
    {
        var card = new RunModeViewModel(new ServiceInstaller(new NeverRun(), true, _ => null, _ => null), @"C:\Program Files\BruceEDR",
            @"C:\Program Files\BruceEDR\bruce.config.json");
        Assert.False(card.CanCheck);                                       // nothing to run: the button is off
        PcCheckReport? shown = null;
        card.RunCheck = () =>
            new PcCheckReport(new[] { new PcCheckSection("Windows version", new[] { new PcCheckFinding(DoctorLevel.Ok, "Windows 11.", "") }) }, true, Array.Empty<string>());
        card.ShowReport = r => { shown = r; return Task.CompletedTask; };
        Assert.True(card.CanCheck);
        await card.CheckAsync();

        Assert.NotNull(shown);
        Assert.Equal("Last check: Ready.", card.CheckMessage);
        Assert.False(card.IsChecking);
        Assert.Contains("BruceEDR.exe --doctor", card.CheckHint);
    }

    private sealed class NeverRun : IAgentRunner
    {
        public AgentRun Run(string exe, IReadOnlyList<string> arguments, bool elevate, TimeSpan timeout) => throw new InvalidOperationException("no program is started here");
    }

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_Window_Runs_The_Doctors_Own_Checks_And_The_Button_Is_On_The_Set_Up_Page_And_In_Settings()
    {
        string service = Gui("ViewModels", "MainViewModel.Service.cs");
        Assert.Contains("PcCheck.Run(_configPath, AppContext.BaseDirectory, new BruceEDR.Hosting.WindowsDoctorSystem(), BruceEDR.Hosting.Doctor.Checks)", service);
        Assert.Contains("Views.PcCheckCard.ShowAsync(", service);

        string card = Gui("Views", "RunModeCard.xaml");
        Assert.Contains("Command=\"{Binding CheckCommand}\"", card);
        Assert.Contains("AutomationProperties.Name=\"Check this PC\"", card);
        Assert.Contains("Text=\"{Binding CheckMessage}\"", card);

        // The findings carry their level in words on a squared tag, never colour alone, and can be copied as the doctor prints them.
        string report = Gui("Views", "PcCheckCard.cs");
        Assert.Contains("finding.Tone switch { \"safe\" => \"Tag.Safe\", \"watch\" => \"Tag.Watch\", \"threat\" => \"Tag.Threat\", _ => \"Tag.Info\" }", report);
        Assert.Contains("tag.Child = ChoiceCard.Words(finding.Word, \"Tag.Text\");", report);
        Assert.Contains("Clipboard.SetText(report.ToText());", report);
    }
}
