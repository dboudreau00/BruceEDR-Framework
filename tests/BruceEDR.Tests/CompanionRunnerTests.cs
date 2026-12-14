using System.Text.Json;
using BruceEDR.Companions;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>The status files, the shared command line of the companion programs, the service commands and the pass-through. None of it starts an exe or a service.</summary>
public sealed class CompanionRunnerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-runner-" + Guid.NewGuid().ToString("N"));
    private readonly CompanionPaths _paths;

    public CompanionRunnerTests()
    {
        Directory.CreateDirectory(_dir);
        _paths = TempPaths(Path.Combine(_dir, "companions"));
    }

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    // ------------------------------------------------------------------ status files

    private static CompanionStatus Status(string name = "scout", DateTime? written = null, int? pid = null, string state = "running", string hub = "connected") => new()
    {
        Name = name, Version = "3.9.0", Pid = pid ?? Environment.ProcessId, StartedUtc = DateTime.UtcNow,
        WrittenUtc = written ?? DateTime.UtcNow, State = state, Hub = hub, LastEventSeq = 77,
        Counters = new Dictionary<string, long> { ["matches"] = 3 }, LastProblem = null, Detail = "armed"
    };

    [Fact]
    public void A_status_that_was_just_written_by_a_live_process_is_fresh_and_reads_back_whole()
    {
        Assert.True(CompanionStatusFile.TryWrite(_paths, Status(), out var problem), problem);

        var r = CompanionStatusFile.Read(_paths, "scout");

        Assert.Equal(CompanionFreshness.Fresh, r.Freshness);
        Assert.True(r.Running);
        Assert.Equal("running", r.Status!.State);
        Assert.Equal(77, r.Status.LastEventSeq);
        Assert.Equal(3, r.Status.Counters["matches"]);
        Assert.Equal("armed", r.Status.Detail);
        Assert.Contains("connected", CompanionStatusFile.Describe("scout", r));
    }

    [Fact]
    public void A_status_written_long_ago_or_by_a_process_that_is_gone_is_stale()
    {
        CompanionStatusFile.TryWrite(_paths, Status(written: DateTime.UtcNow.AddSeconds(-60)), out _);
        Assert.Equal(CompanionFreshness.Stale, CompanionStatusFile.Read(_paths, "scout").Freshness);

        CompanionStatusFile.TryWrite(_paths, Status(), out _);
        Assert.Equal(CompanionFreshness.Stale, CompanionStatusFile.Read(_paths, "scout", processExists: (_, _) => false).Freshness);
        Assert.Equal(CompanionFreshness.Fresh, CompanionStatusFile.Read(_paths, "scout", processExists: (_, _) => true).Freshness);
        // 20 seconds is the line.
        var now = DateTime.UtcNow;
        CompanionStatusFile.TryWrite(_paths, Status(written: now.AddSeconds(-19)), out _);
        Assert.Equal(CompanionFreshness.Fresh, CompanionStatusFile.Read(_paths, "scout", now, (_, _) => true).Freshness);
        Assert.Equal(CompanionFreshness.Stale, CompanionStatusFile.Read(_paths, "scout", now.AddSeconds(3), (_, _) => true).Freshness);
    }

    [Fact]
    public void A_pid_that_no_process_has_is_not_alive()
    {
        Assert.False(CompanionStatusFile.ProcessExists(0, null));
        Assert.False(CompanionStatusFile.ProcessExists(int.MaxValue - 1, null));
        Assert.True(CompanionStatusFile.ProcessExists(Environment.ProcessId, DateTime.UtcNow));
        // A process that started after the companion says it did is another process that took the pid.
        Assert.False(CompanionStatusFile.ProcessExists(Environment.ProcessId, DateTime.UtcNow.AddDays(-30)));
    }

    [Fact]
    public void No_file_is_missing_and_a_damaged_file_is_damaged_and_neither_throws()
    {
        Assert.Equal(CompanionFreshness.Missing, CompanionStatusFile.Read(_paths, "forwarder").Freshness);

        Directory.CreateDirectory(_paths.Root);
        foreach (var bad in new[] { "", "{", "not json", "[1]", "{\"name\":\"scout\"}", "{\"name\":\"other\",\"writtenUtc\":\"2030-01-01T00:00:00Z\"}" })
        {
            File.WriteAllText(_paths.StatusFile("scout"), bad);
            var r = CompanionStatusFile.Read(_paths, "scout");
            Assert.Equal(CompanionFreshness.Damaged, r.Freshness);
            Assert.False(string.IsNullOrEmpty(r.Problem));
            Assert.Null(r.Status);
            Assert.Contains("damaged", CompanionStatusFile.Describe("scout", r));
        }
        File.WriteAllBytes(_paths.StatusFile("scout"), new byte[] { 0xFF, 0xFE, 0x00, 0x13, 0x37 });
        Assert.Equal(CompanionFreshness.Damaged, CompanionStatusFile.Read(_paths, "scout").Freshness);
    }

    [Fact]
    public void The_folder_and_the_files_in_it_are_made_private_before_any_content()
    {
        Assert.True(CompanionStatusFile.TryWrite(_paths, Status(), out var problem), problem);

        var dir = new DirectoryInfo(_paths.Root).GetAccessControl();
        Assert.True(dir.AreAccessRulesProtected, "the companions folder inherits nothing from ProgramData");
        Assert.True(BruceEDR.Security.SecretFiles.IsProtected(_paths.StatusFile("scout")));
        Assert.True(Directory.Exists(_paths.Logs));
        Assert.True(new DirectoryInfo(_paths.Logs).GetAccessControl().AreAccessRulesProtected);
    }

    [Fact]
    public void A_folder_that_cannot_be_trusted_is_a_reason_not_a_crash()
    {
        var paths = new CompanionPaths(Path.Combine(_dir, "bad"), _ => "owned by someone else");
        Assert.False(CompanionStatusFile.TryWrite(paths, Status(), out var problem));
        Assert.Equal("owned by someone else", problem);
        Assert.Equal("owned by someone else", paths.FolderProblem());
    }

    // ------------------------------------------------------------------ the shared command line

    private sealed class FakeCompanion : ICompanion
    {
        public CompanionDescriptor Descriptor { get; } = new("scout", "BruceEDRScout", "BruceEDR Scout", "Test companion.", "BruceEDR.Scout.exe")
        { Subscribes = false, Feature = "Scout" };
        public int Started, Stopped;
        public string? OwnCommand;
        public CompanionContext? Context;
        public Func<CompanionContext, Task>? OnStart;

        public async Task StartAsync(CompanionContext context)
        {
            Context = context;
            Interlocked.Increment(ref Started);
            if (OnStart is not null) await OnStart(context);
        }
        public Task StopAsync() { Interlocked.Increment(ref Stopped); return Task.CompletedTask; }
        public Task<int> DoctorAsync(TextWriter output, CompanionContext context) { output.WriteLine("doctor ran"); return Task.FromResult(1); }
        public string? StatusDetail() => "armed";
        public Task<int?> RunCommandAsync(string[] args, TextWriter output, TextReader input, CompanionContext context)
        {
            if (!args.Contains("--scout-test")) return Task.FromResult<int?>(null);
            OwnCommand = string.Join(" ", args);
            output.WriteLine("scout test");
            return Task.FromResult<int?>(7);
        }
        public string CommandHelp() => "  --scout-test <rule>   dry run";
    }

    private (CompanionRunnerEnvironment Env, StringWriter Out, StringWriter Err) Env(Action<EnvTuning>? tune = null)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        var t = new EnvTuning();
        tune?.Invoke(t);
        var env = new CompanionRunnerEnvironment
        {
            Out = o, Error = e, In = new StringReader(""), Paths = _paths, PipeName = RandomPipe(), VerifyServer = _ => null,
            IsElevated = () => t.Elevated, RunningAsService = () => false, ServiceTool = t.Tool, ExePath = t.Exe,
            BaseDirectory = _dir, ConsoleStop = t.Stop, StatusInterval = TimeSpan.FromMilliseconds(100), Version = "3.9.0"
        };
        return (env, o, e);
    }

    private sealed class EnvTuning
    {
        public bool Elevated { get; set; } = true;
        public CompanionServiceInstaller.ToolRunner? Tool { get; set; }
        public string Exe { get; set; } = @"C:\Program Files\BruceEDR\companions\BruceEDR.Scout.exe";
        public CancellationToken? Stop { get; set; }
    }

    [Fact]
    public async Task Version_prints_the_name_and_the_number_and_help_lists_every_command_including_the_companions_own()
    {
        var (env, o, _) = Env();
        Assert.Equal(0, await CompanionRunner.Run(new[] { "--version" }, new FakeCompanion(), env));
        Assert.Equal("BruceEDR.Scout 3.9.0", o.ToString().Trim());

        var (env2, o2, _) = Env();
        Assert.Equal(0, await CompanionRunner.Run(new[] { "--help" }, new FakeCompanion(), env2));
        string help = o2.ToString();
        foreach (var word in new[] { "--install", "--uninstall", "--status", "--doctor", "--console", "--version", "--config", "--scout-test" })
            Assert.Contains(word, help);
        Assert.DoesNotContain("\u2014", help);
        Assert.DoesNotContain("\u2013", help);
    }

    [Fact]
    public async Task An_option_nobody_has_is_an_error_and_the_companions_own_command_runs_with_its_exit_code()
    {
        var (env, _, err) = Env();
        Assert.Equal(2, await CompanionRunner.Run(new[] { "--consle" }, new FakeCompanion(), env));
        Assert.Contains("--consle", err.ToString());

        var own = new FakeCompanion();
        var (env2, o2, _) = Env();
        Assert.Equal(7, await CompanionRunner.Run(new[] { "--scout-test", "rule-1" }, own, env2));
        Assert.Equal("--scout-test rule-1", own.OwnCommand);
        Assert.Contains("scout test", o2.ToString());
        Assert.Equal(0, own.Started);                                  // a command never starts the companion
    }

    [Fact]
    public async Task Status_exits_0_when_running_and_connected_1_when_running_with_a_problem_and_2_when_it_is_not_running()
    {
        var c = new FakeCompanion();

        var (env, o, _) = Env();
        Assert.Equal(2, await CompanionRunner.Run(new[] { "--status" }, c, env));
        Assert.Contains("not installed", o.ToString());

        CompanionStatusFile.TryWrite(_paths, Status(), out _);
        var (env2, o2, _) = Env();
        Assert.Equal(0, await CompanionRunner.Run(new[] { "--status" }, c, env2));
        Assert.Contains("running", o2.ToString());
        Assert.Contains("matches 3", o2.ToString());

        CompanionStatusFile.TryWrite(_paths, Status(hub: "retrying"), out _);
        Assert.Equal(1, await CompanionRunner.Run(new[] { "--status" }, c, Env().Env));

        CompanionStatusFile.TryWrite(_paths, Status(state: "degraded"), out _);
        Assert.Equal(1, await CompanionRunner.Run(new[] { "--status" }, c, Env().Env));

        CompanionStatusFile.TryWrite(_paths, Status(written: DateTime.UtcNow.AddMinutes(-5)), out _);
        Assert.Equal(2, await CompanionRunner.Run(new[] { "--status" }, c, Env().Env));

        File.WriteAllText(_paths.StatusFile("scout"), "garbage");
        var (env3, o3, _) = Env();
        Assert.Equal(2, await CompanionRunner.Run(new[] { "--status" }, c, env3));
        Assert.Contains("damaged", o3.ToString());
    }

    [Fact]
    public async Task Doctor_asks_the_companion_and_starts_nothing()
    {
        var c = new FakeCompanion();
        var (env, o, _) = Env();

        Assert.Equal(1, await CompanionRunner.Run(new[] { "--doctor" }, c, env));

        Assert.Contains("doctor ran", o.ToString());
        Assert.Equal(0, c.Started);
        Assert.False(File.Exists(_paths.StatusFile("scout")));
    }

    [Fact]
    public async Task Console_runs_the_companion_writes_its_status_and_stops_it_when_asked()
    {
        var c = new FakeCompanion();
        c.OnStart = ctx => { ctx.Count("things", 2); return Task.CompletedTask; };
        using var stop = new CancellationTokenSource();
        var (env, o, _) = Env(t => t.Stop = stop.Token);

        var run = CompanionRunner.Run(new[] { "--console" }, c, env);
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(_paths, "scout").Running, 8000), "no status file appeared");

        var reading = CompanionStatusFile.Read(_paths, "scout");
        Assert.Equal("running", reading.Status!.State);
        Assert.Equal(2, reading.Status.Counters["things"]);
        Assert.Equal("armed", reading.Status.Detail);
        Assert.Equal("scout", reading.Status.Name);
        Assert.Equal("3.9.0", reading.Status.Version);
        Assert.Equal(Environment.ProcessId, reading.Status.Pid);
        Assert.Equal("retrying", reading.Status.Hub);                  // there is no core on this test's pipe
        Assert.Equal(1, c.Started);

        stop.Cancel();
        Assert.Equal(0, await run.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(1, c.Stopped);
        Assert.Equal("stopping", CompanionStatusFile.Read(_paths, "scout").Status!.State);
        Assert.True(File.Exists(_paths.LogFile("scout")));
        Assert.Contains("starting", File.ReadAllText(_paths.LogFile("scout")));
        Assert.Contains("is running", o.ToString());
    }

    [Fact]
    public async Task A_companion_that_says_it_is_degraded_shows_that_in_its_status_until_it_recovers()
    {
        var c = new FakeCompanion { OnStart = ctx => { ctx.Degrade("the SIEM did not answer"); return Task.CompletedTask; } };
        using var stop = new CancellationTokenSource();
        var (env, _, _) = Env(t => t.Stop = stop.Token);

        var run = CompanionRunner.Run(new[] { "--console" }, c, env);
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(_paths, "scout").Status?.State == "degraded", 8000));
        Assert.Equal("the SIEM did not answer", CompanionStatusFile.Read(_paths, "scout").Status!.LastProblem);

        c.Context!.Recover();
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(_paths, "scout").Status?.State == "running", 8000));
        stop.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task A_companion_that_cannot_start_ends_with_a_failing_code_and_says_why()
    {
        var c = new FakeCompanion { OnStart = _ => throw new InvalidOperationException("the config is not trusted") };
        using var stop = new CancellationTokenSource();
        var (env, _, _) = Env(t => t.Stop = stop.Token);

        Assert.Equal(2, await CompanionRunner.Run(new[] { "--console" }, c, env));

        Assert.Contains("the config is not trusted", File.ReadAllText(_paths.LogFile("scout")));
        Assert.Equal(1, c.Stopped);
    }

    [Fact]
    public async Task Console_install_and_uninstall_need_administrator()
    {
        var c = new FakeCompanion();
        foreach (var arg in new[] { "--console", "--install", "--uninstall" })
        {
            var (env, _, err) = Env(t => t.Elevated = false);
            Assert.Equal(1, await CompanionRunner.Run(new[] { arg }, c, env));
            Assert.Contains("Administrator", err.ToString());
        }
        Assert.Equal(0, c.Started);
    }

    [Fact]
    public async Task A_folder_that_cannot_be_trusted_stops_the_companion_before_it_starts()
    {
        var c = new FakeCompanion();
        var o = new StringWriter(); var e = new StringWriter();
        using var stop = new CancellationTokenSource();
        var env = new CompanionRunnerEnvironment
        {
            Out = o, Error = e, Paths = new CompanionPaths(Path.Combine(_dir, "evil"), _ => "a standard user made it"),
            PipeName = RandomPipe(), IsElevated = () => true, RunningAsService = () => false, ConsoleStop = stop.Token, BaseDirectory = _dir
        };

        Assert.Equal(2, await CompanionRunner.Run(new[] { "--console" }, c, env));

        Assert.Contains("a standard user made it", e.ToString());
        Assert.Equal(0, c.Started);
    }

    [Fact]
    public void The_default_config_is_found_beside_the_program_or_one_folder_up()
    {
        string root = Path.Combine(_dir, "install");
        string sub = Path.Combine(root, "companions");
        Directory.CreateDirectory(sub);
        Assert.Equal(Path.Combine(sub, "bruce.config.json"), CompanionRunner.ResolveConfigPath(Array.Empty<string>(), sub));
        File.WriteAllText(Path.Combine(root, "bruce.config.json"), "{}");
        Assert.Equal(Path.GetFullPath(Path.Combine(root, "bruce.config.json")), Path.GetFullPath(CompanionRunner.ResolveConfigPath(Array.Empty<string>(), sub)));
        File.WriteAllText(Path.Combine(sub, "bruce.config.json"), "{}");
        Assert.Equal(Path.Combine(sub, "bruce.config.json"), CompanionRunner.ResolveConfigPath(Array.Empty<string>(), sub));
        Assert.Equal(@"D:\x\mine.json", CompanionRunner.ResolveConfigPath(new[] { "--config", @"D:\x\mine.json" }, sub));
    }

    // ------------------------------------------------------------------ the service commands

    [Fact]
    public void The_service_is_created_delayed_automatic_with_the_recovery_actions_and_no_scheduled_task()
    {
        var d = new FakeCompanion().Descriptor;
        var commands = CompanionServiceInstaller.CreateCommands(d, @"C:\Program Files\BruceEDR\companions\BruceEDR.Scout.exe", @"C:\Program Files\BruceEDR\bruce.config.json", alreadyExists: false);

        var create = commands[0];
        Assert.Equal(new[] { "create", "BruceEDRScout", "binPath=" }, create.Take(3));
        Assert.Equal("\"C:\\Program Files\\BruceEDR\\companions\\BruceEDR.Scout.exe\" --config \"C:\\Program Files\\BruceEDR\\bruce.config.json\"", create[3]);
        Assert.Contains("delayed-auto", create);
        Assert.Contains("BruceEDR Scout", create);
        Assert.DoesNotContain(commands, c => c.Any(a => a.Contains("depend", StringComparison.OrdinalIgnoreCase)));
        Assert.Equal(new[] { "failure", "BruceEDRScout", "reset=", "86400", "actions=", "restart/5000/restart/30000/restart/300000" }, commands.Single(c => c[0] == "failure"));
        Assert.Equal(new[] { "failureflag", "BruceEDRScout", "1" }, commands.Single(c => c[0] == "failureflag"));
        Assert.Equal("config", CompanionServiceInstaller.CreateCommands(d, "x", "y", alreadyExists: true)[0][0]);
        Assert.DoesNotContain(commands, c => c[0].Contains("schtasks"));
    }

    [Fact]
    public async Task Install_from_a_folder_a_standard_user_can_write_runs_nothing()
    {
        var ran = new List<string>();
        var (env, _, err) = Env(t =>
        {
            t.Exe = Path.Combine(_dir, "BruceEDR.Scout.exe");
            t.Tool = (tool, args) => { ran.Add(tool + " " + string.Join(" ", args)); return (0, ""); };
        });

        Assert.Equal(1, await CompanionRunner.Run(new[] { "--install", "--config", Path.Combine(_dir, "bruce.config.json") }, new FakeCompanion(), env));

        Assert.Contains("Refusing to install a SYSTEM service", err.ToString());
        Assert.Empty(ran);
    }

    [Fact]
    public void Uninstall_stops_a_running_service_then_deletes_it_and_a_missing_one_is_not_an_error()
    {
        var calls = new List<string>();
        int state = 4;
        var o = new StringWriter();
        var installer = new CompanionServiceInstaller(o, new StringWriter(), (tool, args) =>
        {
            calls.Add(tool + " " + args[0]);
            if (args[0] == "query") return (0, $"SERVICE_NAME: BruceEDRScout\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : {state}  {(state == 4 ? "RUNNING" : "STOPPED")}\n");
            if (args[0] == "stop") { state = 1; return (0, ""); }
            return (0, "");
        });

        Assert.Equal(0, installer.Uninstall(new FakeCompanion().Descriptor));
        Assert.Equal(new[] { "sc query", "sc stop", "sc query", "sc delete" }, calls);

        var missing = new CompanionServiceInstaller(new StringWriter(), new StringWriter(), (tool, args) => args[0] == "delete" ? (1060, "") : (1060, ""));
        Assert.Equal(0, missing.Uninstall(new FakeCompanion().Descriptor));
    }

    // ------------------------------------------------------------------ the old command names

    private static readonly CompanionPassThroughOptions NotWritable = new() { WriteRisk = _ => null };

    [Fact]
    public void A_companion_that_is_not_installed_says_which_feature_to_add_and_returns_2()
    {
        var o = new StringWriter();
        int rc = CompanionPassThrough.Run("avbridge", new[] { "--scan", "x.exe" }, o, new StringReader(""),
            new CompanionPassThroughOptions { BaseDirectory = _dir, WriteRisk = _ => null });

        Assert.Equal(2, rc);
        Assert.Contains("AvBridge", o.ToString());
        Assert.Contains("not installed", o.ToString());
        Assert.Contains("BruceEDR.AvBridge.exe", o.ToString());
        Assert.DoesNotContain("\u2014", o.ToString());
    }

    [Fact]
    public void The_companion_is_looked_for_in_companions_first_then_beside_the_core()
    {
        Assert.Null(CompanionPassThrough.Find("scout", _dir));
        Assert.Null(CompanionPassThrough.Find("nobody", _dir));
        File.WriteAllText(Path.Combine(_dir, "BruceEDR.Scout.exe"), "x");
        Assert.Equal(Path.Combine(_dir, "BruceEDR.Scout.exe"), CompanionPassThrough.Find("scout", _dir));
        Directory.CreateDirectory(Path.Combine(_dir, "companions"));
        File.WriteAllText(Path.Combine(_dir, "companions", "BruceEDR.Scout.exe"), "x");
        Assert.Equal(Path.Combine(_dir, "companions", "BruceEDR.Scout.exe"), CompanionPassThrough.Find("scout", _dir));
        Assert.Equal("BruceEDR.Forwarder.exe", CompanionPassThrough.ExeName("forwarder"));
    }

    [Fact]
    public void A_program_a_standard_user_could_replace_is_not_run()
    {
        // The real check, on a file in the user's own temp folder: it must be refused whatever the file is.
        string companions = Path.Combine(_dir, "companions");
        Directory.CreateDirectory(companions);
        File.WriteAllText(Path.Combine(companions, "BruceEDR.Forwarder.exe"), "not a program");
        var o = new StringWriter();

        int rc = CompanionPassThrough.Run("forwarder", new[] { "--test-outputs" }, o, new StringReader(""), new CompanionPassThroughOptions { BaseDirectory = _dir });

        Assert.Equal(2, rc);
        Assert.Contains("was not run", o.ToString());
        Assert.Contains("standard user could replace it", o.ToString());
    }

    [Fact]
    public void An_installed_companion_is_run_with_the_same_arguments_and_its_exit_code_comes_back()
    {
        // The "companion" is a copy of cmd.exe under the companions' name: it echoes its arguments and exits with the code it was given.
        string companions = Path.Combine(_dir, "companions");
        Directory.CreateDirectory(companions);
        string fake = Path.Combine(companions, "BruceEDR.AvBridge.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), fake);
        var o = new StringWriter();

        int rc = CompanionPassThrough.Run("avbridge", new[] { "/c", "echo", "passed-through", "&", "exit", "3" }, o, new StringReader(""),
            new CompanionPassThroughOptions { BaseDirectory = _dir, WriteRisk = _ => null });

        Assert.Equal(3, rc);
        Assert.Contains("passed-through", o.ToString());
    }

    [Fact]
    public void A_name_that_is_not_a_companion_is_refused()
    {
        var o = new StringWriter();
        Assert.Equal(2, CompanionPassThrough.Run("mallory", Array.Empty<string>(), o, new StringReader("")));
        Assert.Contains("not a companion", o.ToString());
    }
}
