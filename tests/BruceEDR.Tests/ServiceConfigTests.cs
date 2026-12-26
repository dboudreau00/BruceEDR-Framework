using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The config a service runs on stays the one it was installed with. The MSI takes the service away and puts it back with a plain
/// <c>--install</c>, on an upgrade and on a repair, so a service installed with <c>--install --config D:\EDR\bruce.config.json</c> came back
/// on the shipped config beside the program: monitor mode, no watchlist, no exceptions, and nothing said so. And <c>--install</c> over a
/// service that is there, which the doctor advises when the watchdog task is lost, did the repair and then reported a failure.
/// Nothing here touches this PC's services, tasks or registry: the tools, the service's command line and the note are the test's own.
/// </summary>
public sealed class ServiceConfigTests : IDisposable
{
    private const string Exe = @"C:\Program Files\BruceEDR\BruceEDR.exe";
    private const string Beside = @"C:\Program Files\BruceEDR\bruce.config.json";
    private const string Service = "BruceEDR";
    private const string Note = "BruceEDR.Config";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-svc-" + Guid.NewGuid().ToString("N"));
    private readonly string _own;

    public ServiceConfigTests()
    {
        Directory.CreateDirectory(_dir);
        _own = Path.Combine(_dir, "my own config.json");
        File.WriteAllText(_own, "{ \"response\": { \"mode\": \"enforce\" } }");
    }

    public void Dispose() { ServiceMachine.Test.Value = null; try { Directory.Delete(_dir, recursive: true); } catch { } }

    private sealed class Notes : ICompanionServiceMemory
    {
        public readonly Dictionary<string, object> Values = new();
        public bool Broken;
        public object? Read(string name) => Broken ? throw new UnauthorizedAccessException("can be changed by a standard user") : Values.GetValueOrDefault(name);
        public void Write(string name, object value) => Values[name] = value;
        public void Delete(string name) => Values.Remove(name);
    }

    /// <summary>One service (absent, stopped 1 or running 4) with its command line, and one scheduled task, as sc.exe and schtasks.exe answer for them.</summary>
    private sealed class Pc
    {
        public int? State;
        public string? CommandLine;
        public string? Task;
        /// <summary>How many more calls find the old service deleted but held open by another program (1072); after them it is gone.</summary>
        public int HeldOpen;
        /// <summary>What schtasks answers when the watchdog task is created and when it is started.</summary>
        public int TaskCreateCode, TaskRunCode, ServiceStartCode;
        public readonly List<string> Reported = new();
        public readonly Notes Notes = new();
        public readonly List<string> Calls = new();
        public readonly List<string[]> Sc = new();

        public Pc(TimeSpan? deleteWait = null) => ServiceMachine.Test.Value = new ServiceMachine
        {
            DeleteWait = deleteWait ?? TimeSpan.FromSeconds(60),
            Tool = Run, CommandLine = _ => CommandLine, Memory = Notes, ReportError = Reported.Add,
            DefinitionFolder = Path.GetTempPath(),                      // the program folder of these tests does not exist
            ProgramFolder = Path.GetDirectoryName(Exe)!, StartType = _ => "auto", WriteRisk = _ => null,
            Deleted = _ => false, TaskState = _ => DoctorTaskState.NotFound, Engine = () => null,
        };

        private (int, string) Run(string tool, string[] args)
        {
            Calls.Add(tool + " " + args[0].TrimStart('/').ToLowerInvariant());
            if (tool == "sc") Sc.Add(args);
            string After(string name) => args[Array.IndexOf(args, name) + 1];
            if (HeldOpen > 0 && tool == "sc" && args[0] is "create" or "config" or "start")
            {
                if (--HeldOpen == 0) { State = null; CommandLine = null; }
                return (1072, "[SC] ChangeServiceConfig FAILED 1072:");
            }
            switch (tool + " " + args[0])
            {
                case "sc query":
                    return State is null ? (1060, "") : (0, $"SERVICE_NAME: {Service}\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : {State}  STATE\n");
                case "sc create" when State is not null: return (1073, "[SC] CreateService FAILED 1073:");
                case "sc create": State = 1; CommandLine = After("binPath="); return (0, "");
                case "sc config" when State is null: return (1060, "");
                case "sc config": CommandLine = After("binPath="); return (0, "");
                case "sc start" when State == 4: return (1056, "[SC] StartService FAILED 1056:");
                case "sc start" when ServiceStartCode != 0: return (ServiceStartCode, "");
                case "sc start": State = 4; return (0, "");
                case "sc stop": State = 1; return (0, "");
                case "sc delete" when State is null: return (1060, "");
                case "sc delete": State = null; CommandLine = null; return (0, "");
                case "schtasks /Create" when TaskCreateCode != 0: return (TaskCreateCode, "");
                case "schtasks /Run" when TaskRunCode != 0: return (TaskRunCode, "");
                case "schtasks /Create": Task = File.ReadAllText(After("/XML")); return (0, "");
                case "schtasks /Delete": Task = null; return (0, "");
                default: return (0, "");
            }
        }
    }

    private static readonly DateTime Now = new(2026, 12, 23, 10, 0, 0, DateTimeKind.Utc);

    private static (string? Config, string Said) Choose(Pc pc, bool afterUpgrade, Func<string, string?>? trust = null, DateTime? now = null)
    {
        var said = new StringWriter();
        string? config = ServiceConfigRecord.Choose(pc.Notes, Service, pc.CommandLine, afterUpgrade, Beside, now ?? Now, trust ?? (_ => null), said);
        return (config, said.ToString());
    }

    private static void Remember(Pc pc, DateTime? at = null)
        => ServiceConfigRecord.Remember(pc.Notes, Service, pc.CommandLine, Beside, at ?? Now, TextWriter.Null);

    // ------------------------------------------------------------------ reading a registration

    [Fact]
    public void The_config_is_read_from_the_command_line_a_service_is_registered_with()
    {
        Assert.Equal(@"D:\EDR files\bruce.config.json", ServiceConfigRecord.ConfigOf($"\"{Exe}\" --config \"D:\\EDR files\\bruce.config.json\""));
        Assert.Equal(@"D:\EDR\bruce.config.json", ServiceConfigRecord.ConfigOf($"\"{Exe}\" --CONFIG D:\\EDR\\bruce.config.json --no-pause"));
        Assert.Null(ServiceConfigRecord.ConfigOf($"\"{Exe}\""));
        Assert.Null(ServiceConfigRecord.ConfigOf($"\"{Exe}\" --config"));
        Assert.Null(ServiceConfigRecord.ConfigOf(null));
    }

    // ------------------------------------------------------------------ an upgrade, a repair and a cancelled repair

    [Fact]
    public void A_service_installed_with_its_own_config_keeps_it_through_the_installers_removal_and_install()
    {
        var pc = new Pc { State = 4, CommandLine = $"\"{Exe}\" --config \"{_own}\"" };

        // The removal, as the package runs it, then the install from the new files.
        Remember(pc);
        Assert.Contains(_own, Assert.Single(pc.Notes.Values).Value.ToString());
        pc.CommandLine = null;                                                  // sc delete
        var (config, said) = Choose(pc, afterUpgrade: true, now: Now.AddMinutes(3));

        Assert.Equal(_own, config);
        Assert.Contains(_own, said);
        Assert.Contains("--config", said);                                      // ...and how to choose another
        Assert.Empty(pc.Notes.Values);                                          // read once, and no key is left behind
        Assert.Null(Choose(pc, afterUpgrade: true, now: Now.AddMinutes(4)).Config);
    }

    [Fact]
    public void A_service_on_the_config_beside_the_program_is_noted_nowhere_and_put_back_as_before()
    {
        var pc = new Pc { State = 4, CommandLine = $"\"{Exe}\" --config \"{Beside.ToUpperInvariant()}\"" };
        Remember(pc);
        Assert.Empty(pc.Notes.Values);
        pc.CommandLine = null;
        var (config, said) = Choose(pc, afterUpgrade: true);
        Assert.Null(config);
        Assert.Equal("", said);
    }

    [Fact]
    public void A_removal_that_finds_no_service_leaves_the_note_of_the_one_before_it()
    {
        // A repair cancelled after its removal: the rollback runs a removal of its own, which finds nothing to remove, and then the install.
        var pc = new Pc { State = 4, CommandLine = $"\"{Exe}\" --config \"{_own}\"" };
        Remember(pc);
        pc.CommandLine = null;
        Remember(pc, Now.AddMinutes(1));
        Assert.Equal(_own, Choose(pc, afterUpgrade: true, now: Now.AddMinutes(2)).Config);
    }

    [Theory]
    [InlineData("gone", "is not there")]
    [InlineData("untrusted", "is not admin-only")]
    [InlineData("broken", "could not be parsed")]
    [InlineData("old", "")]
    [InlineData("future", "")]
    [InlineData("unreadable note", "could not be read")]
    [InlineData("garbage", "")]
    [InlineData("relative", "is not a full path")]
    public void A_noted_config_that_cannot_be_used_leaves_the_install_as_it_was_and_says_why(string kind, string says)
    {
        var pc = new Pc { State = 4, CommandLine = $"\"{Exe}\" --config \"{(kind == "relative" ? "bruce.json" : _own)}\"" };
        Remember(pc);
        pc.CommandLine = null;
        Func<string, string?> trust = _ => null;
        var now = Now.AddMinutes(3);
        switch (kind)
        {
            case "gone": File.Delete(_own); break;
            case "untrusted": trust = p => $"config '{p}' is not admin-only: Users can write it"; break;
            case "broken": File.WriteAllText(_own, "{ \"response\": "); break;
            case "old": now = Now.AddHours(2); break;
            case "future": now = Now.AddHours(-2); break;
            case "unreadable note": pc.Notes.Broken = true; break;
            case "garbage": pc.Notes.Values[Note] = "sometime " + _own; break;
        }
        var (config, said) = Choose(pc, afterUpgrade: true, trust, now);

        Assert.Null(config);                                                    // the config beside the program, as an install without a note
        if (says.Length > 0)
        {
            Assert.Contains(says, said);
            Assert.Contains(Beside, said);
        }
        Assert.Empty(pc.Notes.Values);
    }

    [Fact]
    public void An_install_by_hand_ignores_and_drops_a_note_that_an_upgrade_left()
    {
        var pc = new Pc();
        pc.Notes.Values[Note] = Now.ToString("O", CultureInfo.InvariantCulture) + " " + _own;
        Assert.Null(Choose(pc, afterUpgrade: false).Config);
        Assert.Empty(pc.Notes.Values);
    }

    [Fact]
    public void The_removal_notes_the_config_only_for_the_installer_and_a_plain_one_leaves_nothing()
    {
        var pc = new Pc { State = 4, CommandLine = $"\"{Exe}\" --config \"{_own}\"" };
        Assert.Equal(0, ServiceControl.Uninstall(new BruceConfig(), rememberForUpgrade: true));
        Assert.Null(pc.State);
        Assert.Contains(_own, pc.Notes.Values[Note].ToString());

        pc.State = 1; pc.CommandLine = $"\"{Exe}\" --config \"{_own}\"";
        Assert.Equal(0, ServiceControl.Uninstall(new BruceConfig()));
        Assert.Empty(pc.Notes.Values);                                          // nothing recorded, and what an upgrade left is dropped (#109)
    }

    // ------------------------------------------------------------------ --install over a service that is there

    [Fact]
    public void Install_over_a_running_service_puts_a_lost_watchdog_back_and_succeeds_without_touching_the_service()
    {
        // The state the doctor sends a person to --install for: the service runs and its watchdog task is gone.
        var pc = new Pc { State = 4, CommandLine = $"\"{Exe}\" --config \"{Beside}\"" };
        Assert.Equal(0, ServiceControl.Install(new BruceConfig(), Beside, Exe));

        Assert.Contains($"--watchdog --config \"{Beside}\"", pc.Task);
        Assert.Equal(4, pc.State);
        Assert.DoesNotContain("sc create", pc.Calls);
        Assert.DoesNotContain("sc stop", pc.Calls);                             // monitoring goes on: its registration did not change
        Assert.Contains("schtasks run", pc.Calls);
    }

    [Fact]
    public void Install_over_a_stopped_service_starts_it()
    {
        var pc = new Pc { State = 1, CommandLine = $"\"{Exe}\" --config \"{Beside}\"" };
        Assert.Equal(0, ServiceControl.Install(new BruceConfig(), Beside, Exe));
        Assert.Equal(4, pc.State);
    }

    [Fact]
    public void Install_with_another_config_moves_the_running_service_and_its_watchdog_to_it()
    {
        // The service reads the path it was started with, and so does the watchdog: both have to start again.
        const string other = @"C:\Program Files\BruceEDR\other.config.json";
        var pc = new Pc { State = 4, CommandLine = $"\"{Exe}\" --config \"{Beside}\"", Task = "old" };
        Assert.Equal(0, ServiceControl.Install(new BruceConfig(), other, Exe));

        Assert.Equal($"\"{Exe}\" --config \"{other}\"", pc.CommandLine);
        Assert.Contains(other, pc.Task);
        Assert.Equal(4, pc.State);
        int Turn(string call) => pc.Calls.IndexOf(call);
        Assert.InRange(Turn("sc config"), 0, Turn("sc stop"));
        Assert.InRange(Turn("sc stop"), 0, Turn("sc start"));
        Assert.InRange(Turn("schtasks end"), 0, Turn("schtasks run"));
    }

    [Fact]
    public void Install_waits_for_a_service_that_is_still_being_removed_and_then_creates_it()
    {
        var pc = new Pc { State = 1, CommandLine = $"\"{Exe}\" --config \"{Beside}\"", HeldOpen = 3 };
        Assert.Equal(0, ServiceControl.Install(new BruceConfig(), Beside, Exe));
        Assert.Equal(4, pc.State);
        Assert.Equal($"\"{Exe}\" --config \"{Beside}\"", pc.CommandLine);
        Assert.Contains("sc create", pc.Calls);
        Assert.NotNull(pc.Task);
    }

    [Fact]
    public void Install_gives_up_on_a_service_another_program_keeps_open_and_starts_nothing()
    {
        var pc = new Pc(deleteWait: TimeSpan.FromMilliseconds(600)) { State = 1, HeldOpen = int.MaxValue };
        Assert.Equal(1072, ServiceControl.Install(new BruceConfig(), Beside, Exe));
        Assert.DoesNotContain("sc start", pc.Calls);
        Assert.Null(pc.Task);
    }

    [Fact]
    public void Install_on_a_PC_without_the_service_creates_it_as_before()
    {
        var pc = new Pc();
        Assert.Equal(0, ServiceControl.Install(new BruceConfig(), Beside, Exe));
        Assert.Equal($"\"{Exe}\" --config \"{Beside}\"", pc.CommandLine);
        Assert.Equal(4, pc.State);
        Assert.DoesNotContain("sc config", pc.Calls);
        Assert.DoesNotContain("sc stop", pc.Calls);
        // Windows starts it again after a crash and after a start that failed, less and less often: the last wait repeats.
        Assert.Equal("restart/5000/restart/30000/restart/300000", pc.Sc.Single(a => a[0] == "failure").Last());
        Assert.Equal(new[] { "failureflag", Service, "1" }, pc.Sc.Single(a => a[0] == "failureflag"));
    }

    // ------------------------------------------------------------------ a start that fails

    private sealed class FakeServiceLifetime : System.ServiceProcess.ServiceBase, Microsoft.Extensions.Hosting.IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class FakeApplicationLifetime : Microsoft.Extensions.Hosting.IHostApplicationLifetime
    {
        public int Stops;
        public CancellationToken ApplicationStarted => default;
        public CancellationToken ApplicationStopping => default;
        public CancellationToken ApplicationStopped => default;
        public void StopApplication() => Interlocked.Increment(ref Stops);
    }

    [Theory]
    [InlineData("config", 1)]                   // the config is refused or does not load
    [InlineData("hung service", 1)]             // an older service process still holds the engine: Windows tries again
    [InlineData("desktop app", 0)]              // the app monitors: the watchdog starts the service when that ends
    [InlineData("asked to stop", 0)]            // the owner stopped it while it started
    public async Task A_core_that_could_not_start_stops_with_an_error_code_unless_nothing_failed(string kind, int expected)
    {
        int before = Environment.ExitCode;
        try
        {
            using var service = new FakeServiceLifetime();
            var application = new FakeApplicationLifetime();
            using var stopping = new CancellationTokenSource();
            using var worker = new BruceWorker(new WorkerOptions(_own), application, service,
                Microsoft.Extensions.Logging.Abstractions.NullLogger<BruceWorker>.Instance)
            {
                Build = _ =>
                {
                    if (kind == "asked to stop") stopping.Cancel();
                    throw kind switch
                    {
                        "hung service" => new EngineStartRefusedException("busy", BruceEDR.Core.EngineHolder.Service),
                        "desktop app" => new EngineStartRefusedException("busy", BruceEDR.Core.EngineHolder.DesktopApp),
                        _ => new EngineStartRefusedException("the config is not admin-only"),
                    };
                }
            };
            await worker.StartAsync(stopping.Token);
            await worker.StopAsync(CancellationToken.None);
            Assert.Equal(expected, service.ExitCode);
            Assert.Equal(kind == "asked to stop" ? 0 : 1, application.Stops);
        }
        finally { Environment.ExitCode = before; }
    }

    [Fact]
    public void An_install_that_names_no_config_keeps_the_one_the_service_is_registered_with()
    {
        // Else the doctor's advice for a lost watchdog would move the service, and the new watchdog, to the config beside the program.
        var pc = new Pc { State = 4, CommandLine = $"\"{Exe}\" --config \"{_own}\"" };
        var (config, said) = Choose(pc, afterUpgrade: false);
        Assert.Equal(_own, config);
        Assert.Contains(_own, said);

        pc.CommandLine = $"\"{Exe}\"";                                           // registered by hand without one: the one beside the program
        Assert.Null(Choose(pc, afterUpgrade: false).Config);
    }

    [Fact]
    public void The_summary_says_what_was_done_to_a_service_that_was_there()
    {
        string said = ServiceControl.InstallSummary(Service, createRc: 0, running: true, startRc: 0, taskRc: 0, taskRunRc: 0, updated: true);
        Assert.Contains("updated and running", said);
        Assert.Contains("The watchdog task is created and running", said);
        Assert.Contains("could not be updated", ServiceControl.InstallSummary(Service, createRc: 5, false, 0, 0, 0, updated: true));
        Assert.Contains("updated but NOT running", ServiceControl.InstallSummary(Service, 0, false, 1053, 0, 0, updated: true));
    }

    // ------------------------------------------------------------------ a service with another name, and an install that fails

    [Fact]
    public void A_service_with_another_name_is_noted_for_the_installer_and_the_usual_one_is_not()
    {
        var pc = new Pc();
        var guard = new BruceConfig();
        guard.Service.ServiceName = "Guard";
        Assert.Equal(0, ServiceControl.Install(guard, Beside, Exe));
        Assert.Equal("Guard", pc.Notes.Values[ServiceConfigRecord.OtherNameValue]);
        Assert.Equal(0, ServiceControl.Uninstall(guard));
        Assert.Empty(pc.Notes.Values);

        Assert.Equal(0, ServiceControl.Install(new BruceConfig(), Beside, Exe));
        Assert.Empty(pc.Notes.Values);
    }

    [Theory]
    [InlineData(5, 0, 0, true)]             // the task could not be created
    [InlineData(0, 7, 0, true)]             // created, not started
    [InlineData(0, 0, 1053, false)]         // the service itself did not start
    [InlineData(5, 0, 1053, false)]         // neither works: the service is what matters
    public void The_application_log_says_whether_the_service_or_only_its_watchdog_task_failed(int create, int run, int start, bool serviceRuns)
    {
        var pc = new Pc { TaskCreateCode = create, TaskRunCode = run, ServiceStartCode = start };
        int rc = ServiceControl.Install(new BruceConfig(), Beside, Exe, out bool runs);
        Assert.NotEqual(0, rc);
        Assert.Equal(serviceRuns, runs);
        Assert.Equal(rc, ServiceControl.ReportInstall(rc, serviceRuns: runs));
        string text = Assert.Single(pc.Reported);
        Assert.Equal(serviceRuns, text.Contains("is installed and running, but its watchdog task", StringComparison.Ordinal));
        Assert.Equal(!serviceRuns, text.Contains("may not be monitoring this PC", StringComparison.Ordinal));
        Assert.Contains($"exit code {rc}", text);
        Assert.Contains("BruceEDR.exe --install", text);
    }

    [Fact]
    public void An_install_that_fails_is_written_to_the_application_log_and_one_that_works_is_not()
    {
        var written = new List<string>();
        ServiceMachine.Test.Value = new ServiceMachine { ReportError = written.Add };
        Assert.Equal(0, ServiceControl.ReportInstall(0));
        Assert.Empty(written);
        Assert.Equal(2, ServiceControl.ReportInstall(2, "bruce.config.json line 4 is not valid."));
        string text = Assert.Single(written);
        Assert.Contains("exit code 2", text);
        Assert.Contains("line 4 is not valid", text);
        Assert.Contains("BruceEDR.exe --install", text);

        ServiceMachine.Test.Value = new ServiceMachine { ReportError = _ => throw new InvalidOperationException("the log is full") };
        Assert.Equal(5, ServiceControl.ReportInstall(5));                       // never a second failure
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        Assert.Contains("ServiceControl.ReportInstall(2, unusableConfig)", program);
        Assert.Contains("int rc = ServiceControl.ReportInstall(", program);
        Assert.Contains("serviceRuns: serviceRuns)", program);
    }

    // ------------------------------------------------------------------ the package and the command line agree

    [Fact]
    public void Every_command_the_package_runs_the_agent_with_is_one_it_accepts_and_the_pairs_carry_the_note()
    {
        // The agent refuses an option it does not know with exit code 2, and the package ignores exit codes: a word only one side knows
        // would leave the PC without its service and say nothing.
        XNamespace wix = "http://wixtoolset.org/schemas/v4/wxs";
        var set = XDocument.Load(TeachingFixtures.RepoFile(Path.Combine("installer", "Package.wxs"))).Descendants(wix + "SetProperty")
            .ToDictionary(s => s.Attribute("Id")!.Value, s => s.Attribute("Value")!.Value);
        string[] Arguments(string id, bool upgrade) => Regex.Replace(set[id].Split("BruceEDR.exe\" ")[1], @"\[(\w+)\]", m => upgrade ? set[m.Groups[1].Value] : "")
            .Split(' ', StringSplitOptions.RemoveEmptyEntries);

        foreach (string id in set.Keys.Where(k => set[k].Contains("[InstallDir]BruceEDR.exe\" ", StringComparison.Ordinal)))
            foreach (bool upgrade in new[] { false, true })
                Assert.Null(LaunchModes.Problem(Arguments(id, upgrade)));

        // Taken away: by an upgrade, by a repair, and by the rollback of a repair that had put it back. An uninstall keeps no note for an
        // upgrade; the one it makes for its own rollback goes when it has succeeded (ServiceUndoTests).
        Assert.Contains("--remember-for-upgrade", Arguments("RemoveBruceService", upgrade: true));
        Assert.DoesNotContain("--remember-for-upgrade", Arguments("RemoveBruceService", upgrade: false));
        Assert.EndsWith("[BruceUndoArg]", set["RemoveBruceService"]);
        Assert.Equal("--remember-for-undo", set["BruceUndoArg"]);
        foreach (string id in new[] { "RemoveBruceService", "StopBruceForRepair", "RollbackRestoreBruceService" })
            Assert.Equal(LaunchMode.Uninstall, LaunchModes.Resolve(Arguments(id, upgrade: true), runningAsService: false));
        Assert.Contains("--remember-for-upgrade", Arguments("StopBruceForRepair", upgrade: false));
        Assert.Contains("--remember-for-upgrade", Arguments("RollbackRestoreBruceService", upgrade: false));
        // Put back: after an upgrade or a repair, and by the rollback of a repair.
        foreach (string id in new[] { "RestoreBruceService", "RollbackBruceRepair" })
        {
            Assert.Contains("--after-upgrade", Arguments(id, upgrade: false));
            Assert.Equal(LaunchMode.Install, LaunchModes.Resolve(Arguments(id, upgrade: false), runningAsService: false));
        }
    }

    [Fact]
    public void The_program_asks_which_config_to_keep_before_it_checks_and_loads_one()
    {
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        int keep = program.IndexOf("ServiceControl.ConfigToKeep(configPath", StringComparison.Ordinal);
        Assert.InRange(keep, 0, program.IndexOf("ConfigPreflight.Problem(configPath)", StringComparison.Ordinal));
        Assert.Contains("rememberForUpgrade: args.Contains(\"--remember-for-upgrade\"", program);
    }
}
