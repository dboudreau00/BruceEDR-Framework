using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using BruceEDR.Scout;
using BruceEDR.Security.Samples;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The config file and what reads it: a save that cannot leave it empty, the posture of a start without one, a replay scored as this PC
/// monitors, and the commands that looked past a broken or changed config. Temp folders only.
/// </summary>
public sealed class ConfigHandlingTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-cfg-" + Guid.NewGuid().ToString("N"));

    public ConfigHandlingTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private sealed class Quiet : IEventSink { public void Emit(BruceEvent e) { } public void Dispose() { } }

    [Fact]
    public async Task A_save_never_shows_a_reader_a_shorter_file_keeps_its_permissions_and_is_picked_up()
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        var cfg = new BruceConfig();
        ConfigLoader.Save(cfg, path);
        long whole = new FileInfo(path).Length;
        if (OperatingSystem.IsWindows()) Assert.Null(BruceEDR.Security.SecretFiles.Protect(path));
        // The entries and whether inheritance is off; ReplaceFile also sets the "inherited automatically" mark, which grants nothing.
        string Acl() => OperatingSystem.IsWindows()
            ? new FileInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access)
                .Replace("D:PAI(", "D:P(", StringComparison.Ordinal)
            : "";
        string before = Acl();

        using var reloaded = new ManualResetEventSlim();
        using var watcher = ConfigLoader.Watch(path, c => { if (c.Detection.WarnThreshold == 61) reloaded.Set(); });
        Assert.NotNull(watcher);

        using var done = new CancellationTokenSource();
        int shorter = 0;
        var reader = Task.Run(() =>
        {
            while (!done.IsCancellationRequested)
            {
                try
                {
                    using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    if (s.Length < whole) shorter++;
                }
                catch (IOException) { /* met the swap */ }
                catch (UnauthorizedAccessException) { /* met the swap */ }
            }
        });
        for (int i = 0; i < 100; i++) ConfigLoader.Save(cfg, path);
        cfg.Detection.WarnThreshold = 61;
        ConfigLoader.Save(cfg, path);
        done.Cancel();
        await reader;

        Assert.Equal(0, shorter);
        Assert.Equal(before, Acl());
        Assert.True(reloaded.Wait(TimeSpan.FromSeconds(30)), "the saved config was not reloaded");
        Assert.Equal(new[] { path }, Directory.GetFiles(_dir));
    }

    [Fact]
    public void Without_a_config_the_posture_is_the_one_a_new_install_ships()
    {
        var cfg = ConfigLoader.Load(Path.Combine(_dir, "none.json"));
        Assert.Equal((MonitoringProfiles.Neutral, 50, 80),
            (cfg.Detection.Profile, cfg.Detection.WarnThreshold, cfg.Detection.QuarantineThreshold));

        // A file that is there and names no profile is an existing one, and keeps what it had.
        string old = Path.Combine(_dir, "old.json");
        File.WriteAllText(old, "{ }");
        Assert.Equal(40, ConfigLoader.Load(old).Detection.WarnThreshold);
    }

    [Fact]
    public async Task A_replay_scored_with_this_PCs_settings_uses_its_profile_and_its_exceptions()
    {
        const string bot = @"C:\Program Files\Example Bot\Example Bot.exe", tool = @"C:\Program Files\Vendor\Migrate\migrate.exe";
        var cfg = new BruceConfig();
        cfg.Detection.Profile = MonitoringProfiles.Neutral;
        cfg.Detection.SigmaRulesPath = "";
        cfg.Detection.Exceptions = new[] { "browser-cookie-store-access", "chromium-local-state-key-access" }
            .Select(r => new DetectionExceptionConfig { Rule = r, Path = tool, Note = "a migration tool" }).ToArray();
        cfg.ClampAndValidate();

        var t0 = TraceFormat.DefaultStartUtc;
        var steps = new List<TraceStep>();
        void Add(int pid, string image, SignalKind kind, string file = "")
        {
            var at = TimeSpan.FromSeconds(steps.Count);
            steps.Add(new TraceStep(at, new Signal
            {
                Kind = kind, Pid = pid, ParentPid = 1000, ProcessName = Path.GetFileName(image), ImagePath = image,
                CommandLine = kind == SignalKind.ProcessStart ? "\"" + image + "\"" : "", FilePath = file, TimestampUtc = t0 + at,
            }));
        }
        foreach (var (pid, image, folder) in new[] { (4100, bot, "Example Bot"), (4200, tool, "Other App") })
        {
            Add(pid, image, SignalKind.ProcessStart);
            Add(pid, image, SignalKind.FileCreate, $@"C:\Users\sam\AppData\Roaming\{folder}\Network\Cookies");
            Add(pid, image, SignalKind.FileCreate, $@"C:\Users\sam\AppData\Roaming\{folder}\User Data\Local State");
        }

        var clock = new ManualClock(DateTime.UtcNow);
        using var session = ReplaySession.Start(cfg, new TraceScenario { Name = "own recording", StartUtc = t0, Events = steps }, new Quiet(),
            clock, (gap, _) => { clock.Advance(gap); return Task.CompletedTask; });
        await session.Completion.WaitAsync(TimeSpan.FromSeconds(30));
        var waited = System.Diagnostics.Stopwatch.StartNew();
        while (session.Host.StatsSnapshot().SignalsProcessed < session.Total && waited.Elapsed < TimeSpan.FromSeconds(30)) Thread.Sleep(10);

        Assert.Equal(session.Total, session.Host.StatsSnapshot().SignalsProcessed);
        Assert.All(session.Host.ListProfiles(onlyContained: false), p => Assert.Equal((p.Pid, 0), (p.Pid, p.Score)));
    }

    [Fact]
    public void Scout_test_on_a_config_that_does_not_parse_says_so()
    {
        string path = Path.Combine(_dir, "broken.json");
        File.WriteAllText(path, "{ \"scout\": ");
        var said = new StringWriter();
        Assert.Equal(2, ScoutCommandLine.Test(path, "my-rule", said));
        Assert.Contains("broken.json", said.ToString());
        Assert.Contains("Why:", said.ToString());
        Assert.DoesNotContain("Rules:", said.ToString());
    }

    [Fact]
    public void A_companion_looks_for_scripts_and_key_files_beside_the_agent_not_beside_itself()
    {
        string companions = Path.Combine(_dir, "companions");
        Directory.CreateDirectory(companions);
        File.WriteAllText(Path.Combine(_dir, "BruceEDR.exe"), "a stand-in");

        Assert.Equal(_dir, ScoutValidationContext.ForMachine(null, companions + Path.DirectorySeparatorChar).InstallDirectory.TrimEnd('\\'));
        Assert.Equal(Path.Combine(_dir, "vt.key"), SampleKeys.ResolveFile(SampleService.VirusTotal, "vt.key", companions));
    }

    [Fact]
    public void The_YARA_rules_folder_is_looked_up_beside_the_agent()
    {
        string hosting = DocsExampleTests.Read("Hosting/Hosting.cs");
        Assert.Contains("new YaraMemoryScanner(ResolvePath(d.YaraRulesPath), log.Warn)", hosting);
    }
}
