using BruceEDR.Core;
using BruceEDR.Hosting;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// <c>BruceEDR.exe --doctor</c>: the read-only preflight. Every check reads the machine through
/// <see cref="IDoctorSystem"/>, so these run them against a fake PC: nothing here asks the real service manager, the
/// real Task Scheduler or the real ETW, and nothing is started. The only real files are a config in a temp folder.
/// </summary>
public sealed class DoctorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-doctor-" + Guid.NewGuid().ToString("N"));

    public DoctorTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    /// <summary>A PC in the state a fresh, correct install is in. Each test changes one thing.</summary>
    private sealed class FakePc : IDoctorSystem
    {
        public bool IsElevated { get; set; } = true;
        public Version OsVersion { get; set; } = new(10, 0, 26100);
        public bool Is64BitOs { get; set; } = true;
        public HashSet<string> MissingFolders { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> Risks { get; } = new(StringComparer.OrdinalIgnoreCase);
        public long? Free { get; set; } = 80L << 30;
        public Dictionary<string, DoctorServiceState> Services { get; } = new(StringComparer.OrdinalIgnoreCase);
        public DoctorTaskState Task { get; set; } = DoctorTaskState.NotFound;
        public EngineHolder? EngineHolder { get; set; }
        public bool EngineRunning => EngineHolder is not null;
        public TimeSpan? Heartbeat { get; set; }
        public List<string>? Sessions { get; set; } = new() { "EventLog-Application", "EventLog-System", "DiagLog" };
        public int EtwSessionLimit { get; set; } = 64;
        public (bool Active, DateTime? SinceUtc, string? Problem) Lockdown { get; set; } = (false, null, null);

        public bool FileExists(string path) => File.Exists(path);
        public bool DirectoryExists(string path) => !MissingFolders.Contains(path);
        public string? WriteRisk(string path) => Risks.TryGetValue(path, out var r) ? r : null;
        public long? FreeBytes(string path) => Free;
        public DoctorServiceState Service(string name) => Services.TryGetValue(name, out var s) ? s : DoctorServiceState.NotInstalled;
        public DoctorTaskState ScheduledTask(string name) => Task;
        public TimeSpan? HeartbeatAge(string path) => Heartbeat;
        public IReadOnlyList<string>? EtwSessions() => Sessions;
        public (bool Active, DateTime? SinceUtc, string? Problem) ScoutLockdown() => Lockdown;
    }

    private string Config(string json = "{ \"response\": { \"mode\": \"monitor\" } }")
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, json);
        return path;
    }

    private (int Exit, string Output) Run(FakePc pc, string? config = null, IReadOnlyList<IDoctorCheck>? checks = null)
    {
        var w = new StringWriter();
        int exit = Doctor.Run(config ?? Config(), _dir, pc, checks ?? Doctor.Checks, w);
        return (exit, w.ToString());
    }

    private List<DoctorFinding> Findings<TCheck>(FakePc pc, string? config = null) where TCheck : IDoctorCheck, new()
        => new TCheck().Run(Doctor.BuildContext(config ?? Config(), _dir, pc)).ToList();

    // ------------------------------------------------------------------ the answer as a whole

    [Fact]
    public void A_fresh_correct_install_is_ready_with_exit_code_0()
    {
        var (exit, output) = Run(new FakePc());

        Assert.True(exit == Doctor.ExitReady, output);
        Assert.Contains("Result: READY.", output);
        Assert.DoesNotContain("[WARN]", output);
        Assert.DoesNotContain("[FAIL]", output);
        Assert.Contains("Read-only: nothing is started, stopped or changed", output);
        Assert.Contains("         Tip: For monitoring that starts with Windows", output);   // optional things get a tip, not a fix
        Assert.DoesNotContain("Fix:", output);
        // Every area the preflight covers has a heading.
        foreach (string heading in new[]
                 {
                     "Administrator rights", "Windows version", "Configuration", "Folders and permissions", "Service, watchdog and engine",
                     "Event tracing (ETW)", "Kernel driver (optional)", "Outputs (where events go)", "Control API", "Scout (exact-name tripwires)", "Disk space"
                 })
            Assert.Contains(heading, output);
    }

    [Fact]
    public void A_warning_is_exit_code_1_and_a_problem_is_exit_code_2()
    {
        var notElevated = Run(new FakePc { IsElevated = false });
        Assert.Equal(Doctor.ExitWarnings, notElevated.Exit);
        Assert.Contains("Result: READY, with 1 warning.", notElevated.Output);

        var lowDisk = Run(new FakePc { IsElevated = false, Free = 50L << 20 });
        Assert.Equal(Doctor.ExitProblems, lowDisk.Exit);
        Assert.Contains("Result: NOT READY. 1 problem to fix first, and 1 warning.", lowDisk.Output);
    }

    [Fact]
    public void Every_warning_and_problem_comes_with_a_fix_whatever_state_the_PC_is_in()
    {
        string enforceEverything = Config("""
            {
              "response": { "mode": "enforce" },
              "detection": { "kernelBlocking": true },
              "telemetry": { "syslog": { "enabled": true, "host": "" }, "webhook": { "enabled": true, "url": "http://siem.example/hook" } },
              "api": { "control": { "enabled": true, "allowActions": true } },
              "scout": { "mode": "armed", "allowCustomCommands": true },
              "unknownSection": 1
            }
            """);
        var states = new List<FakePc>
        {
            new(),
            new() { IsElevated = false, OsVersion = new(10, 0, 14393), Free = 1L << 30 },
            new() { Is64BitOs = false, OsVersion = new(6, 1, 7601), Free = 10L << 20, Sessions = null },
            new() { Task = DoctorTaskState.Ready, Lockdown = (true, DateTime.UtcNow, null), Sessions = Enumerable.Range(0, 64).Select(i => "s" + i).ToList() },
            new() { Task = DoctorTaskState.Disabled, Lockdown = (false, null, "unreadable"), EngineHolder = EngineHolder.DesktopApp, Free = null },
        };
        states[3].Services["BruceEDR"] = DoctorServiceState.Stopped;
        states[4].Services["BruceEDR"] = DoctorServiceState.Running;
        states[4].Services["BruceFilter"] = DoctorServiceState.Stopped;
        states[2].Risks[_dir] = "can be changed by BUILTIN\\Users";
        states[2].Risks[FoldersCheck.DataFolder] = "is owned by a standard user";
        states[1].MissingFolders.Add(Path.Combine(_dir, "rules", "detection"));
        states[1].MissingFolders.Add(Path.Combine(_dir, "safe-processes"));

        int seen = 0;
        foreach (var pc in states)
            foreach (string config in new[] { Config(), enforceEverything })
            {
                var context = Doctor.BuildContext(config, _dir, pc);
                foreach (var check in Doctor.Checks)
                    foreach (var f in check.Run(context))
                    {
                        Assert.False(string.IsNullOrWhiteSpace(f.Text), check.Title);
                        if (f.Level is DoctorLevel.Warning or DoctorLevel.Problem)
                        {
                            seen++;
                            Assert.False(string.IsNullOrWhiteSpace(f.Fix), $"{check.Title}: '{f.Text}' has no fix");
                        }
                    }
            }
        Assert.True(seen >= 25, $"the states above should provoke many findings, saw {seen}");
    }

    [Fact]
    public void A_check_that_throws_is_a_warning_and_the_others_still_run()
    {
        var checks = new IDoctorCheck[] { new Throws(), new DiskSpaceCheck() };
        var (exit, output) = Run(new FakePc(), checks: checks);

        Assert.Equal(Doctor.ExitWarnings, exit);
        Assert.Contains("This check could not be completed (InvalidOperationException: boom).", output);
        Assert.Contains("Disk space", output);
    }

    private sealed class Throws : IDoctorCheck
    {
        public string Title => "Broken";
        public IEnumerable<DoctorFinding> Run(DoctorContext context) => throw new InvalidOperationException("boom");
    }

    // ------------------------------------------------------------------ adding a check

    private sealed class SecurityProductsStandIn : IDoctorCheck
    {
        public string Title => "Security products";
        public IEnumerable<DoctorFinding> Run(DoctorContext context)
        {
            yield return DoctorFinding.Ok("Microsoft Defender is on and up to date.");
        }
    }

    [Fact]
    public void A_new_check_is_one_more_entry_in_the_list()
    {
        var checks = Doctor.Checks.Append(new SecurityProductsStandIn()).ToList();
        var (exit, output) = Run(new FakePc(), checks: checks);

        Assert.Equal(Doctor.ExitReady, exit);
        Assert.Contains("Security products", output);
        Assert.Contains("[ OK ] Microsoft Defender is on and up to date.", output);
    }

    [Fact]
    public void The_shipped_list_has_each_check_once_and_is_one_line_per_check_in_the_source()
    {
        Assert.Equal(11, Doctor.Checks.Count);
        Assert.Equal(Doctor.Checks.Count, Doctor.Checks.Select(c => c.GetType()).Distinct().Count());
        Assert.Equal(Doctor.Checks.Count, Doctor.Checks.Select(c => c.Title).Distinct().Count());

        string source = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Doctor.cs"));
        foreach (var check in Doctor.Checks)
            Assert.Matches(@"(?m)^\s*new " + check.GetType().Name + @"\(\),\s*$", source);
    }

    // ------------------------------------------------------------------ read-only

    [Fact]
    public void The_doctor_and_its_view_of_the_PC_contain_nothing_that_starts_or_changes_anything()
    {
        string code = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Doctor.cs")) +
                      File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "DoctorSystem.cs"));
        foreach (string forbidden in new[]
                 {
                     "Process.Start", "ProcessStartInfo", "new TraceEventSession", "EnableProvider", ".Stop()", ".Start()", "TryAcquire(",
                     "EnsurePrivateDirectory", "RequirePrivateDirectory", "CreateDirectory", "File.Write", "File.Create", "File.Delete", "File.Move",
                     "Directory.Delete", "SetValue(", "CreateSubKey", "DeleteSubKey", "writable: true", "ServiceControl.", "Composition.", "BruceHost",
                     "ResolveHeartbeatPath", "FolderProblem()", "RegisterTaskDefinition", ".Run(null)", "netsh", "ReplacePrivateFile", "WritePrivateFile"
                 })
            Assert.False(code.Contains(forbidden, StringComparison.Ordinal), $"the doctor must only read, but its source contains '{forbidden}'");
    }

    [Fact]
    public void Running_the_doctor_leaves_the_install_folder_as_it_was()
    {
        string config = Config();
        var before = Directory.GetFileSystemEntries(_dir, "*", SearchOption.AllDirectories).OrderBy(p => p).ToList();
        var stamp = File.GetLastWriteTimeUtc(config);

        Run(new FakePc(), config);
        Run(new FakePc { IsElevated = false }, config);

        Assert.Equal(before, Directory.GetFileSystemEntries(_dir, "*", SearchOption.AllDirectories).OrderBy(p => p).ToList());
        Assert.Equal(stamp, File.GetLastWriteTimeUtc(config));
    }

    // ------------------------------------------------------------------ elevation and Windows

    [Fact]
    public void Without_administrator_rights_the_doctor_says_so_and_does_not_guess_at_ETW()
    {
        var pc = new FakePc { IsElevated = false };
        var elevation = Assert.Single(Findings<ElevationCheck>(pc));
        Assert.Equal(DoctorLevel.Warning, elevation.Level);
        Assert.Contains("Run as administrator", elevation.Fix);

        var etw = Assert.Single(Findings<EtwCheck>(pc));
        Assert.Equal(DoctorLevel.Info, etw.Level);
        Assert.StartsWith("Not checked", etw.Text);
    }

    [Theory]
    [InlineData(10, 0, 26100, true, DoctorLevel.Ok)]
    [InlineData(10, 0, 19045, true, DoctorLevel.Ok)]
    [InlineData(10, 0, 17763, true, DoctorLevel.Ok)]
    [InlineData(10, 0, 14393, true, DoctorLevel.Warning)]
    [InlineData(6, 3, 9600, true, DoctorLevel.Problem)]
    [InlineData(10, 0, 26100, false, DoctorLevel.Problem)]
    public void The_Windows_version_is_judged_by_build_and_bitness(int major, int minor, int build, bool x64, DoctorLevel expected)
    {
        var findings = Findings<WindowsVersionCheck>(new FakePc { OsVersion = new(major, minor, build), Is64BitOs = x64 });
        Assert.Equal(expected, findings.Max(f => f.Level));
    }

    // ------------------------------------------------------------------ config

    [Fact]
    public void A_config_that_does_not_parse_is_a_problem_with_the_line_and_no_stack_trace()
    {
        string config = Config("{\n  \"response\": { \"mode\": \"monitor\" }\n  \"detection\": {}\n}");
        var (exit, output) = Run(new FakePc(), config);

        Assert.Equal(Doctor.ExitProblems, exit);
        Assert.Contains("cannot be read, so BruceEDR will not start. Where: line 3", output);
        Assert.Contains("Why:", output);
        Assert.DoesNotContain("   at ", output);
        Assert.DoesNotContain("Exception", output);
        // The other checks still ran, on the defaults.
        Assert.Contains("Disk space", output);
    }

    [Fact]
    public void A_mistyped_setting_is_a_warning_and_an_unusable_value_is_a_problem()
    {
        var typo = Findings<ConfigCheck>(new FakePc(), Config("{ \"respnse\": { \"mode\": \"monitor\" } }"));
        Assert.Contains(typo, f => f.Level == DoctorLevel.Warning && f.Text.StartsWith("Config: ", StringComparison.Ordinal));
        Assert.DoesNotContain(typo, f => f.Level == DoctorLevel.Problem);

        var bad = Findings<ConfigCheck>(new FakePc(), Config("{ \"response\": { \"mode\": \"enforced\" } }"));
        Assert.Contains(bad, f => f.Level == DoctorLevel.Problem && f.Text.Contains("mode", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_config_a_standard_user_can_change_is_a_problem_with_the_icacls_line()
    {
        string config = Config();
        var pc = new FakePc();
        pc.Risks[config] = "can be changed by BUILTIN\\Users";

        var problem = Assert.Single(Findings<ConfigCheck>(pc, config), f => f.Level == DoctorLevel.Problem);
        Assert.Contains("not admin-only: can be changed by BUILTIN\\Users", problem.Text);
        Assert.Contains("icacls \"" + config + "\" /setowner *S-1-5-32-544", problem.Fix);
        Assert.Contains("icacls \"" + config + "\" /inheritance:r", problem.Fix);
    }

    [Fact]
    public void A_missing_config_is_a_warning_and_enforce_mode_is_named()
    {
        var missing = Findings<ConfigCheck>(new FakePc(), Path.Combine(_dir, "nope.json"));
        Assert.Equal(DoctorLevel.Warning, Assert.Single(missing).Level);

        var enforce = Findings<ConfigCheck>(new FakePc(), Config("{ \"response\": { \"mode\": \"enforce\" } }"));
        Assert.Contains(enforce, f => f.Level == DoctorLevel.Info && f.Text.Contains("ENFORCE", StringComparison.Ordinal));
        Assert.DoesNotContain(enforce, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
    }

    // ------------------------------------------------------------------ folders

    [Fact]
    public void A_user_writable_install_folder_a_missing_rule_folder_and_a_squatted_data_folder_are_each_named()
    {
        var pc = new FakePc();
        pc.Risks[_dir] = "can be changed by BUILTIN\\Users";
        pc.MissingFolders.Add(Path.Combine(_dir, "rules", "detection"));
        pc.Risks[FoldersCheck.DataFolder] = "is owned by LAB\\student";

        var findings = Findings<FoldersCheck>(pc);
        Assert.Contains(findings, f => f.Level == DoctorLevel.Warning && f.Text.Contains("--install refuses", StringComparison.Ordinal) && f.Fix.Contains("Program Files", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Problem && f.Text.Contains("rule packs folder", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Problem && f.Text.Contains("is owned by LAB\\student", StringComparison.Ordinal));
    }

    [Fact]
    public void A_data_folder_that_does_not_exist_yet_is_only_information()
    {
        var pc = new FakePc();
        pc.MissingFolders.Add(FoldersCheck.DataFolder);
        var finding = Assert.Single(Findings<FoldersCheck>(pc), f => f.Text.Contains("does not exist yet", StringComparison.Ordinal));
        Assert.Equal(DoctorLevel.Info, finding.Level);
    }

    // ------------------------------------------------------------------ service, watchdog, engine

    [Fact]
    public void A_service_that_is_not_installed_is_information_with_the_install_command()
    {
        var findings = Findings<ServiceCheck>(new FakePc());
        Assert.DoesNotContain(findings, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(findings, f => f.Text.Contains("is not installed", StringComparison.Ordinal) && f.Fix.Contains("--install", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Text == "No BruceEDR engine is monitoring right now.");
    }

    [Fact]
    public void A_running_service_with_a_fresh_heartbeat_and_a_running_watchdog_is_fine()
    {
        var pc = new FakePc { Heartbeat = TimeSpan.FromSeconds(3), Task = DoctorTaskState.Running, EngineHolder = EngineHolder.Service };
        pc.Services["BruceEDR"] = DoctorServiceState.Running;

        var findings = Findings<ServiceCheck>(pc);
        Assert.DoesNotContain(findings, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text.Contains("wrote its heartbeat 3 s ago", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Text == "Monitoring now: the BruceEDR service.");
    }

    [Fact]
    public void A_running_service_with_a_stale_heartbeat_is_alive_and_not_monitoring()
    {
        var pc = new FakePc { Heartbeat = TimeSpan.FromMinutes(10), Task = DoctorTaskState.Running };
        pc.Services["BruceEDR"] = DoctorServiceState.Running;
        Assert.Contains(Findings<ServiceCheck>(pc), f => f.Level == DoctorLevel.Warning && f.Text.Contains("600 s old", StringComparison.Ordinal) && f.Text.Contains("not monitoring", StringComparison.Ordinal));
    }

    [Fact]
    public void A_stopped_service_is_a_warning_unless_the_desktop_app_is_monitoring()
    {
        var alone = new FakePc { Task = DoctorTaskState.Running };
        alone.Services["BruceEDR"] = DoctorServiceState.Stopped;
        Assert.Contains(Findings<ServiceCheck>(alone), f => f.Level == DoctorLevel.Warning && f.Fix.StartsWith("sc start BruceEDR", StringComparison.Ordinal));

        var withApp = new FakePc { Task = DoctorTaskState.Running, EngineHolder = EngineHolder.DesktopApp };
        withApp.Services["BruceEDR"] = DoctorServiceState.Stopped;
        var findings = Findings<ServiceCheck>(withApp);
        Assert.DoesNotContain(findings, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(findings, f => f.Text.Contains("another BruceEDR engine is monitoring", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(DoctorTaskState.NotFound, "is not there")]
    [InlineData(DoctorTaskState.Ready, "is not running")]
    [InlineData(DoctorTaskState.Disabled, "is disabled")]
    public void An_installed_service_without_a_working_watchdog_is_a_warning(DoctorTaskState task, string says)
    {
        var pc = new FakePc { Task = task, Heartbeat = TimeSpan.FromSeconds(1) };
        pc.Services["BruceEDR"] = DoctorServiceState.Running;
        Assert.Contains(Findings<ServiceCheck>(pc), f => f.Level == DoctorLevel.Warning && f.Text.Contains(says, StringComparison.Ordinal));
    }

    [Fact]
    public void A_watchdog_task_without_its_service_is_a_leftover()
    {
        var pc = new FakePc { Task = DoctorTaskState.Ready };
        Assert.Contains(Findings<ServiceCheck>(pc), f => f.Level == DoctorLevel.Warning && f.Text.Contains("leftover", StringComparison.Ordinal) && f.Fix.Contains("--uninstall", StringComparison.Ordinal));
    }

    [Fact]
    public void The_service_name_comes_from_the_config()
    {
        var pc = new FakePc();
        pc.Services["MyEdr"] = DoctorServiceState.Stopped;
        var findings = Findings<ServiceCheck>(pc, Config("{ \"service\": { \"serviceName\": \"MyEdr\" } }"));
        Assert.Contains(findings, f => f.Text.Contains("'MyEdr' is installed but stopped", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ ETW

    [Fact]
    public void Room_for_the_sessions_is_reported_and_the_check_says_it_started_none()
    {
        var finding = Assert.Single(Findings<EtwCheck>(new FakePc()));
        Assert.Equal(DoctorLevel.Ok, finding.Level);
        Assert.Contains("3 of 64 event tracing sessions are in use", finding.Text);
        Assert.Contains("starts no session, so it cannot prove one will start", finding.Text);
    }

    [Fact]
    public void A_full_session_table_is_a_warning_with_the_logman_commands()
    {
        var pc = new FakePc { Sessions = Enumerable.Range(0, 62).Select(i => "other-" + i).ToList() };
        var warning = Assert.Single(Findings<EtwCheck>(pc), f => f.Level == DoctorLevel.Warning);
        Assert.Contains("allows 64 event tracing sessions on this PC and 62 are running. BruceEDR needs 5 more", warning.Text);
        Assert.Contains("logman query -ets", warning.Fix);

        // With only the core monitor configured, one slot is enough.
        var core = Findings<EtwCheck>(pc, Config("{ \"detection\": { \"enableExtendedMonitors\": false } }"));
        Assert.DoesNotContain(core, f => f.Level == DoctorLevel.Warning);
    }

    [Fact]
    public void Sessions_of_a_running_engine_are_fine_and_sessions_without_an_engine_are_leftovers()
    {
        var sessions = new List<string> { "EventLog-System", "BruceEDR-Kernel", "BruceEDR-Dns" };
        var running = Findings<EtwCheck>(new FakePc { Sessions = sessions, EngineHolder = EngineHolder.Service });
        Assert.Contains(running, f => f.Level == DoctorLevel.Ok && f.Text.Contains("monitoring with 2 of its 5", StringComparison.Ordinal));

        var leftover = Findings<EtwCheck>(new FakePc { Sessions = sessions });
        Assert.Contains(leftover, f => f.Level == DoctorLevel.Info && f.Text.Contains("left over from an earlier run", StringComparison.Ordinal));
    }

    [Fact]
    public void Sessions_that_cannot_be_listed_are_a_warning_not_a_pass()
    {
        Assert.Equal(DoctorLevel.Warning, Assert.Single(Findings<EtwCheck>(new FakePc { Sessions = null })).Level);
    }

    // ------------------------------------------------------------------ driver

    [Fact]
    public void A_missing_driver_matters_only_when_the_config_asks_for_kernel_blocking()
    {
        Assert.Equal(DoctorLevel.Info, Assert.Single(Findings<DriverCheck>(new FakePc())).Level);

        var wanted = Assert.Single(Findings<DriverCheck>(new FakePc(), Config("{ \"detection\": { \"kernelBlocking\": true } }")));
        Assert.Equal(DoctorLevel.Warning, wanted.Level);
        Assert.Contains("nothing is blocked in the kernel", wanted.Text);

        var loaded = new FakePc();
        loaded.Services[DriverCheck.DriverService] = DoctorServiceState.Running;
        Assert.Equal(DoctorLevel.Ok, Assert.Single(Findings<DriverCheck>(loaded)).Level);
    }

    // ------------------------------------------------------------------ outputs

    [Fact]
    public void No_SIEM_output_is_information_and_a_configured_one_is_named_without_sending_anything()
    {
        var none = Findings<OutputsCheck>(new FakePc());
        Assert.Contains(none, f => f.Level == DoctorLevel.Info && f.Text.StartsWith("No SIEM output is on", StringComparison.Ordinal));

        var both = Findings<OutputsCheck>(new FakePc(), Config("""
            { "telemetry": { "syslog": { "enabled": true, "host": "10.0.0.5", "port": 6514, "protocol": "tcp" },
                             "webhook": { "enabled": true, "url": "https://siem.example/services/collector?token=SECRET-IN-URL" } } }
            """));
        Assert.DoesNotContain(both, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(both, f => f.Text.Contains("10.0.0.5:6514 over tcp", StringComparison.Ordinal));
        Assert.Contains(both, f => f.Text.Contains("sends to siem.example", StringComparison.Ordinal));
        // Only the host is printed: a token carried in the address must not land in a pasted doctor report.
        Assert.DoesNotContain(both, f => f.Text.Contains("SECRET-IN-URL", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("", DoctorLevel.Problem)]
    [InlineData("siem.example/hook", DoctorLevel.Problem)]
    [InlineData("http://siem.example/hook", DoctorLevel.Warning)]
    [InlineData("http://127.0.0.1:9000/hook", DoctorLevel.Ok)]
    public void A_webhook_address_that_cannot_work_or_is_not_encrypted_is_called_out(string url, DoctorLevel expected)
    {
        var findings = Findings<OutputsCheck>(new FakePc(), Config("{ \"telemetry\": { \"webhook\": { \"enabled\": true, \"url\": \"" + url + "\" } } }"));
        Assert.Equal(expected, findings.Where(f => f.Text.Contains("webhook", StringComparison.OrdinalIgnoreCase)).Max(f => f.Level));
    }

    // ------------------------------------------------------------------ control API

    [Fact]
    public void The_control_API_is_off_by_default_and_a_non_loopback_address_is_a_problem()
    {
        Assert.Equal(DoctorLevel.Ok, Assert.Single(Findings<ControlApiCheck>(new FakePc())).Level);

        var exposed = Assert.Single(Findings<ControlApiCheck>(new FakePc(), Config("{ \"api\": { \"control\": { \"enabled\": true, \"address\": \"0.0.0.0\" } } }")));
        Assert.Equal(DoctorLevel.Problem, exposed.Level);
        Assert.Contains("127.0.0.1", exposed.Fix);
    }

    [Fact]
    public void A_control_API_that_may_act_is_a_warning_and_the_token_is_never_printed()
    {
        var findings = Findings<ControlApiCheck>(new FakePc(),
            Config("{ \"api\": { \"control\": { \"enabled\": true, \"allowActions\": true, \"token\": \"TOKEN-VALUE-123\" } } }"));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text.Contains("http://127.0.0.1:8787/", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Warning && f.Text.Contains("allowActions", StringComparison.Ordinal));
        Assert.DoesNotContain(findings, f => (f.Text + f.Fix).Contains("TOKEN-VALUE-123", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ Scout

    [Fact]
    public void Scout_off_is_fine_and_a_lockdown_in_place_is_a_warning_with_the_unlock_command()
    {
        Assert.Equal(DoctorLevel.Ok, Assert.Single(Findings<ScoutCheck>(new FakePc())).Level);

        var locked = Findings<ScoutCheck>(new FakePc { Lockdown = (true, new DateTime(2026, 12, 12, 8, 0, 0, DateTimeKind.Utc), null) });
        Assert.Contains(locked, f => f.Level == DoctorLevel.Warning && f.Text.Contains("lockdown is in place since", StringComparison.Ordinal) && f.Fix.Contains("--scout-unlock", StringComparison.Ordinal));
    }

    [Fact]
    public void Armed_Scout_rules_and_custom_commands_are_named()
    {
        var findings = Findings<ScoutCheck>(new FakePc(), Config("""
            { "scout": { "mode": "armed", "allowCustomCommands": true,
                         "rules": [ { "id": "r1", "mode": "armed", "names": ["mimikatz.exe"], "steps": [ { "id": "s1", "action": "Log" } ] } ] } }
            """));
        Assert.Contains(findings, f => f.Text.Contains("armed with 1 armed rule(s)", StringComparison.Ordinal) && f.Text.Contains("even while the response mode is monitor", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Warning && f.Text.Contains("custom commands are allowed", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ disk

    [Theory]
    [InlineData(100L << 20, DoctorLevel.Problem)]
    [InlineData(1L << 30, DoctorLevel.Warning)]
    [InlineData(40L << 30, DoctorLevel.Ok)]
    public void Free_space_is_judged_against_200_MB_and_2_GB(long free, DoctorLevel expected)
    {
        Assert.Equal(expected, Findings<DiskSpaceCheck>(new FakePc { Free = free }).Max(f => f.Level));
    }

    [Fact]
    public void Free_space_that_cannot_be_read_is_information()
    {
        Assert.All(Findings<DiskSpaceCheck>(new FakePc { Free = null }), f => Assert.Equal(DoctorLevel.Info, f.Level));
    }

    // ------------------------------------------------------------------ the command line

    [Fact]
    public void Doctor_is_a_command_of_its_own_that_takes_a_config_and_no_other_command()
    {
        Assert.Equal(LaunchMode.Doctor, LaunchModes.Resolve(new[] { "--doctor" }, runningAsService: false));
        Assert.Equal(LaunchMode.Doctor, LaunchModes.Resolve(new[] { "--doctor", "--config", @"C:\x\bruce.config.json", "--no-pause" }, runningAsService: false));
        Assert.Equal(LaunchMode.Invalid, LaunchModes.Resolve(new[] { "--doctor", "--install" }, runningAsService: false));
        Assert.Contains("--doctor", LaunchModes.Problem(new[] { "--docter" }));
    }

    [Fact]
    public void The_program_runs_the_doctor_without_asking_for_elevation_and_documents_its_exit_codes()
    {
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        int at = program.IndexOf("if (mode == LaunchMode.Doctor)", StringComparison.Ordinal);
        Assert.True(at > 0);
        string block = program.Substring(at, 220);
        Assert.Contains("Doctor.Run(configPath, Console.Out)", block);
        Assert.DoesNotContain("RequireElevation", block);
        Assert.Contains("exit code 0 ready, 1 warnings, 2 problems", program);
    }
}
