using System.Security.AccessControl;
using System.Security.Principal;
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
        Assert.Contains("starting", LiveConfig.ReadLog(_paths.LogFile("scout")));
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
    public async Task A_refused_pipe_server_is_in_the_companion_log_once_with_its_reason_not_at_every_try()
    {
        // The 3.9.2 lab test: with powershell.exe squatting the pipe's name, the status file said why the companion did not connect and
        // its log said nothing.
        var c = new FakeCompanion();
        using var stop = new CancellationTokenSource();
        using var impostorStop = new CancellationTokenSource();
        string pipe = RandomPipe();
        int connections = 0;
        var impostor = Task.Run(async () =>
        {
            while (!impostorStop.IsCancellationRequested)
            {
                try
                {
                    using var s = new System.IO.Pipes.NamedPipeServerStream(pipe, System.IO.Pipes.PipeDirection.InOut, 4,
                        System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.Asynchronous);
                    await s.WaitForConnectionAsync(impostorStop.Token);
                    Interlocked.Increment(ref connections);
                }
                catch { }
            }
        });
        var env = new CompanionRunnerEnvironment
        {
            Out = new StringWriter(), Error = new StringWriter(), In = new StringReader(""), Paths = _paths, PipeName = pipe,
            VerifyServer = _ => "the pipe's server is 'powershell.exe', not BruceEDR", IsElevated = () => true, RunningAsService = () => false,
            BaseDirectory = _dir, ConsoleStop = stop.Token, StatusInterval = TimeSpan.FromMilliseconds(100), Version = "3.9.3"
        };

        var run = CompanionRunner.Run(new[] { "--console" }, c, env);
        Assert.True(await WaitAsync(() => Volatile.Read(ref connections) >= 3, 20000), "the companion did not try three times");
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(_paths, "scout").Status?.LastProblem?.Contains("'powershell.exe', not BruceEDR") == true, 8000));
        stop.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        impostorStop.Cancel();
        try { await impostor.WaitAsync(TimeSpan.FromSeconds(10)); } catch { }

        var lines = LiveConfig.ReadLog(_paths.LogFile("scout")).Split('\n').Where(l => l.Contains("refused the pipe")).ToArray();
        string line = Assert.Single(lines);
        Assert.Contains(" WARN ", line);
        Assert.Contains($"refused the pipe '{pipe}': the pipe's server is 'powershell.exe', not BruceEDR", line);
        Assert.Contains("at most once every 1 h", line);
    }

    [Fact]
    public void A_problem_that_goes_on_is_logged_at_once_then_after_waits_that_double_up_to_their_cap_and_at_once_after_a_reset()
    {
        long now = 0;
        var backoff = new LogBackoff(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), () => now);
        var at = new List<long>();
        var held = new List<long>();
        for (now = 0; now <= 20 * 60_000; now += 2000)                    // the Forwarder looks every 2 seconds
            if (backoff.ShouldLog(out long h)) { at.Add(now / 1000); held.Add(h); }

        Assert.Equal(new long[] { 0, 60, 180, 420, 720, 1020 }, at);       // then +1 min, +2, +4, and every 5 min (the cap)
        Assert.Equal(new long[] { 0, 29, 59, 119, 149, 149 }, held);       // the lines in between, counted
        Assert.Equal(TimeSpan.FromMinutes(5), backoff.NextWait);

        backoff.Reset();
        Assert.True(backoff.ShouldLog(out long none));
        Assert.Equal(0, none);
        Assert.Equal(TimeSpan.FromMinutes(1), backoff.NextWait);

        var hourly = new LogBackoff(TimeSpan.FromHours(1), TimeSpan.FromHours(1), () => now);
        Assert.True(hourly.ShouldLog(out _));
        now += 3_599_000;
        Assert.False(hourly.ShouldLog(out _));
        now += 1000;
        Assert.True(hourly.ShouldLog(out long once));
        Assert.Equal(1, once);
        Assert.Equal("1 h", LogBackoff.Describe(hourly.NextWait));
        Assert.Equal("2 min", LogBackoff.Describe(TimeSpan.FromMinutes(2)));
        Assert.Equal("30 s", LogBackoff.Describe(TimeSpan.FromSeconds(30)));
    }

    [Fact]
    public async Task A_companion_that_cannot_start_ends_with_a_failing_code_and_says_why()
    {
        var c = new FakeCompanion { OnStart = _ => throw new InvalidOperationException("the config is not trusted") };
        using var stop = new CancellationTokenSource();
        var (env, _, _) = Env(t => t.Stop = stop.Token);

        Assert.Equal(2, await CompanionRunner.Run(new[] { "--console" }, c, env));

        Assert.Contains("the config is not trusted", LiveConfig.ReadLog(_paths.LogFile("scout")));
        Assert.Equal(1, c.Stopped);
    }

    [Theory]
    [InlineData(CompanionStates.Running, true)]
    [InlineData(CompanionStates.Stopping, false)]     // a service that is being restarted is not in the way of its successor
    public async Task A_second_copy_says_which_one_runs_and_does_not_start(string state, bool refused)
    {
        using var other = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("ping.exe", "-n 300 127.0.0.1")
        { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        try
        {
            Assert.True(CompanionStatusFile.TryWrite(_paths, new CompanionStatus
            { Name = "scout", Pid = other.Id, StartedUtc = DateTime.UtcNow, WrittenUtc = DateTime.UtcNow, State = state, Hub = "connected" }, out var problem), problem);
            var c = new FakeCompanion();
            using var stop = new CancellationTokenSource();
            c.OnStart = _ => { stop.Cancel(); return Task.CompletedTask; };
            var (env, _, err) = Env(t => t.Stop = stop.Token);
            Assert.Equal(refused ? 2 : 0, await CompanionRunner.Run(new[] { "--console" }, c, env));
            Assert.Equal(refused ? 0 : 1, c.Started);
            if (!refused) return;
            Assert.Contains($"already running (pid {other.Id})", err.ToString());
            Assert.Contains("sc stop BruceEDRScout", err.ToString());
            Assert.Equal(other.Id, CompanionStatusFile.Read(_paths, "scout").Status!.Pid);
        }
        finally { try { other.Kill(); } catch { } }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_position_of_an_earlier_install_is_no_gap_and_costs_no_event_and_an_upgrade_still_reports_one(bool upgrade)
    {
        var cursor = new CompanionCursorStore(_paths.CursorFile("scout"), _paths.FolderProblem);
        Assert.True(cursor.TryWrite(900, out var problem), problem);
        var scm = new FakeScm();
        var env = new CompanionRunnerEnvironment
        {
            Out = new StringWriter(), Error = new StringWriter(), In = new StringReader(""), Paths = _paths, PipeName = RandomPipe(), VerifyServer = _ => null,
            IsElevated = () => true, RunningAsService = () => false, ServiceTool = scm.Run, ServiceMemory = new FakeMemory(), ExePath = InstalledExe,
            BaseDirectory = _dir, Version = "3.9.3"
        };
        string[] args = upgrade ? new[] { "--install", "--after-upgrade", "--config", InstalledConfig } : new[] { "--install", "--config", InstalledConfig };
        Assert.Equal(0, await CompanionRunner.Run(args, new FakeCompanion(), env));

        using var hub = NewHub();
        hub.Emit(Event("before the companion started"));
        int gaps = 0;
        var seen = new List<string>();
        using var client = new CompanionClient(new CompanionClientOptions { Name = "scout", PipeName = hub.PipeName, Cursor = cursor, VerifyServer = _ => null });
        client.OnGap = (_, _) => Interlocked.Increment(ref gaps);
        client.OnEvent = (_, e) => { lock (seen) seen.Add(e.Message); };
        client.Start();
        Assert.True(await WaitAsync(() => { lock (seen) return seen.Count == 1; }, 30000));
        Assert.Equal(upgrade ? 1 : 0, gaps);
    }

    private sealed class FakeServiceLifetime : System.ServiceProcess.ServiceBase, Microsoft.Extensions.Hosting.IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class FakeApplicationLifetime : Microsoft.Extensions.Hosting.IHostApplicationLifetime
    {
        public readonly TaskCompletionSource Stopped = new();
        public CancellationToken ApplicationStarted => default;
        public CancellationToken ApplicationStopping => default;
        public CancellationToken ApplicationStopped => default;
        public void StopApplication() => Stopped.TrySetResult();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_service_that_could_not_start_stops_with_an_error_code_so_that_Windows_tries_again(bool fails)
    {
        int before = Environment.ExitCode;
        try
        {
            var c = new FakeCompanion();
            var started = new TaskCompletionSource();
            c.OnStart = _ => { started.TrySetResult(); return fails ? throw new InvalidOperationException("the config is not trusted") : Task.CompletedTask; };
            var (env, _, _) = Env();
            using var service = new FakeServiceLifetime();
            var application = new FakeApplicationLifetime();
            using var worker = new CompanionWorker(new CompanionWorkerOptions(c, env, Path.Combine(_dir, "c.json"), "3.9.0"), application, service,
                Microsoft.Extensions.Logging.Abstractions.NullLogger<CompanionWorker>.Instance);
            await worker.StartAsync(CancellationToken.None);
            await started.Task.WaitAsync(TimeSpan.FromSeconds(30));
            if (fails) await application.Stopped.Task.WaitAsync(TimeSpan.FromSeconds(30));
            await worker.StopAsync(CancellationToken.None);
            Assert.Equal(fails ? 1 : 0, service.ExitCode);
        }
        finally { Environment.ExitCode = before; }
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

        // Deleted already and still open in another program: it is gone as soon as that one closes, so the removal has worked.
        var held = new CompanionServiceInstaller(o, new StringWriter(), (tool, args) => args[0] == "delete" ? (1072, "") : (1060, ""));
        Assert.Equal(0, held.Uninstall(new FakeCompanion().Descriptor));
        Assert.Contains("is removed already", o.ToString());
    }

    // ------------------------------------------------------------------ #103: a repair or an upgrade keeps a stopped service stopped

    /// <summary>The service manager as sc.exe sees it: one service, absent (null), stopped (1) or running (4).</summary>
    private sealed class FakeScm
    {
        public int? State;
        /// <summary>How many of the next <c>sc start</c> calls fail (the service does not respond), leaving the service stopped.</summary>
        public int StartFails;
        public readonly List<string> Calls = new();
        /// <summary>Another program has the deleted service open: this many more calls that change or create it answer 1072, then it is gone.</summary>
        public int HeldOpenFor;

        public (int, string) Run(string tool, string[] args)
        {
            Calls.Add(args[0]);
            if (HeldOpenFor > 0 && args[0] is "config" or "create")
            {
                if (--HeldOpenFor == 0) State = null;
                return (1072, "The specified service has been marked for deletion.");
            }
            switch (args[0])
            {
                case "query":
                case "queryex":
                    return State is null ? (1060, "") : (0, $"SERVICE_NAME: BruceEDRScout\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : {State}  {(State == 4 ? "RUNNING" : "STOPPED")}\n");
                case "create": State = 1; return (0, "");
                case "start":
                    if (State == 4) return (1056, "");
                    if (StartFails > 0) { StartFails--; return (1053, "The service did not respond to the start or control request in a timely fashion."); }
                    State = 4;
                    return (0, "");
                case "stop": State = 1; return (0, "");
                case "delete": State = null; return (0, "");
                default: return (0, "");
            }
        }
    }

    /// <summary>The registry key in memory. <see cref="Broken"/> makes every read fail, as a key that cannot be trusted does.</summary>
    private sealed class FakeMemory : ICompanionServiceMemory
    {
        public readonly Dictionary<string, object> Values = new();
        public bool Broken;
        /// <summary>Makes every write fail, as a key that cannot be written does.</summary>
        public bool WriteBroken;
        public object? Read(string name) => Broken ? throw new UnauthorizedAccessException("can be changed by a standard user") : Values.GetValueOrDefault(name);
        public void Write(string name, object value) { if (WriteBroken) throw new UnauthorizedAccessException("access to the key is denied"); Values[name] = value; }
        public void Delete(string name) => Values.Remove(name);
    }

    private const string InstalledExe = @"C:\Program Files\BruceEDR\companions\BruceEDR.Scout.exe";
    private const string InstalledConfig = @"C:\Program Files\BruceEDR\bruce.config.json";
    private static readonly string Record = CompanionServiceInstaller.UpgradeRecordName(new FakeCompanion().Descriptor);

    private static CompanionServiceInstaller Installer(FakeScm scm, FakeMemory memory, StringWriter output, DateTime? now = null)
        => new(output, new StringWriter(), scm.Run, memory: memory, utcNow: now is null ? null : () => now.Value);

    [Theory]
    [InlineData(1, false)]      // the administrator had stopped it: the upgrade leaves it stopped
    [InlineData(4, true)]       // it was running: the upgrade starts it again
    public void An_upgrade_keeps_a_stopped_companion_stopped_and_starts_a_running_one_and_the_record_is_used_once(int before, bool runsAfter)
    {
        var d = new FakeCompanion().Descriptor;
        var scm = new FakeScm { State = before };
        var memory = new FakeMemory();

        // The version being replaced, as the upgrade removes it.
        var removal = new StringWriter();
        Assert.Equal(0, Installer(scm, memory, removal).Uninstall(d, rememberForUpgrade: true));
        Assert.Null(scm.State);
        Assert.StartsWith(runsAfter ? "running " : "stopped ", (string)memory.Values[Record]);
        Assert.Contains($"was {(runsAfter ? "running" : "stopped")}", removal.ToString());

        // The new version, once its files are in place.
        scm.Calls.Clear();
        var install = new StringWriter();
        Assert.Equal(0, Installer(scm, memory, install).Install(d, InstalledExe, InstalledConfig, afterUpgrade: true));
        Assert.Equal(runsAfter ? 4 : 1, scm.State);
        Assert.Equal(runsAfter, scm.Calls.Contains("start"));
        if (!runsAfter) Assert.Contains("left stopped, as it was before the upgrade", install.ToString());
        Assert.False(memory.Values.ContainsKey(Record));                                    // read once

        // The record is gone, so a second install after an upgrade starts the service.
        scm.State = null;
        var again = new StringWriter();
        Assert.Equal(0, Installer(scm, memory, again).Install(d, InstalledExe, InstalledConfig, afterUpgrade: true));
        Assert.Equal(4, scm.State);
        Assert.Contains("No record", again.ToString());
    }

    /// <summary>
    /// An upgrade cancelled before the old version removed anything is undone with the same command (PutBack in Package.wxs). There is no
    /// record then, and the service is still there: in the lab a Forwarder its owner had stopped was running afterwards.
    /// </summary>
    [Fact]
    public void A_stopped_companion_an_upgrade_never_touched_is_left_stopped()
    {
        var d = new FakeCompanion().Descriptor;
        var scm = new FakeScm { State = 1 };
        var said = new StringWriter();
        Assert.Equal(0, Installer(scm, new FakeMemory(), said).Install(d, InstalledExe, InstalledConfig, afterUpgrade: true));
        Assert.Equal(1, scm.State);
        Assert.Contains("left stopped, as it was before the upgrade", said.ToString());

        // Deleted already and only held open by another program: that one was removed, and without a record it is started.
        var held = new FakeScm { State = 1, HeldOpenFor = 2 };
        Assert.Equal(0, Installer(held, new FakeMemory(), new StringWriter()).Install(d, InstalledExe, InstalledConfig, afterUpgrade: true));
        Assert.Equal(4, held.State);

        // An --install the administrator types starts it.
        scm.State = 1;
        Assert.Equal(0, Installer(scm, new FakeMemory(), new StringWriter()).Install(d, InstalledExe, InstalledConfig));
        Assert.Equal(4, scm.State);
    }

    [Theory]
    [InlineData(3, true)]
    [InlineData(int.MaxValue, false)]
    public void An_install_waits_for_a_service_another_program_holds_open_and_says_what_to_close(int calls, bool installed)
    {
        var d = new FakeCompanion().Descriptor;
        var scm = new FakeScm { State = 1, HeldOpenFor = calls };
        var error = new StringWriter();
        int asked = 0;
        var installer = new CompanionServiceInstaller(new StringWriter(), error, scm.Run, waitCheck: _ => installed || ++asked < 3, memory: new FakeMemory());

        int rc = installer.Install(d, InstalledExe, InstalledConfig);

        if (installed)
        {
            Assert.Equal(0, rc);
            Assert.Equal(4, scm.State);
            Assert.Contains("create", scm.Calls);
            return;
        }
        Assert.Equal(1072, rc);
        Assert.Contains("Close the Services window", error.ToString());
        Assert.Contains("--install", error.ToString());
    }

    [Fact]
    public async Task A_line_written_while_a_program_reads_the_log_is_not_lost()
    {
        string path = Path.Combine(Path.GetTempPath(), "bruce-companion-log-" + Guid.NewGuid().ToString("N") + ".log");
        try
        {
            using var log = new CompanionLog(path, null);
            log.Info("before");
            using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)) log.Warn("while it is read");
            // Nothing else is written: the log tries again by itself.
            string Text()
            {
                using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
                return reader.ReadToEnd();
            }
            for (int i = 0; i < 600 && !Text().Contains("while it is read"); i++) await Task.Delay(50);
            Assert.Equal(2, Text().Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        }
        finally { try { File.Delete(path); } catch { } }
    }

    [Fact]
    public void A_status_file_this_account_may_not_read_is_not_taken_for_a_companion_that_is_not_installed()
    {
        var paths = CompanionTestKit.TempPaths(Path.Combine(Path.GetTempPath(), "bruce-status-" + Guid.NewGuid().ToString("N")));
        Assert.Equal(CompanionFreshness.Missing, CompanionStatusFile.Read(paths, "forwarder").Freshness);
        Assert.True(CompanionStatusFile.TryWrite(paths, new CompanionStatus { Name = "forwarder", WrittenUtc = DateTime.UtcNow }, out var problem), problem);
        string file = paths.StatusFile("forwarder");
        var nobody = new System.Security.AccessControl.FileSecurity();
        nobody.SetAccessRuleProtection(true, false);
        nobody.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-5-18"),
            System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
        var before = new FileInfo(file).GetAccessControl();
        new FileInfo(file).SetAccessControl(nobody);
        try { Assert.Equal(CompanionFreshness.Unreadable, CompanionStatusFile.Read(paths, "forwarder").Freshness); }
        finally
        {
            before.SetAccessRuleProtection(false, false);
            try { new FileInfo(file).SetAccessControl(before); Directory.Delete(Path.GetDirectoryName(file)!, true); } catch { }
        }
    }

    [Fact]
    public void A_fresh_install_or_a_feature_added_later_starts_the_service_and_drops_any_record_left_behind()
    {
        var d = new FakeCompanion().Descriptor;
        var scm = new FakeScm();
        var memory = new FakeMemory();
        memory.Values[Record] = "stopped " + DateTime.UtcNow.ToString("O");     // left by an upgrade that did not install this feature

        Assert.Equal(0, Installer(scm, memory, new StringWriter()).Install(d, InstalledExe, InstalledConfig));

        Assert.Equal(4, scm.State);
        Assert.Contains("start", scm.Calls);
        Assert.Empty(memory.Values);
        // A plain uninstall (a removal, not an upgrade) records nothing.
        Assert.Equal(0, Installer(scm, memory, new StringWriter()).Uninstall(d));
        Assert.Empty(memory.Values);
    }

    [Theory]
    [InlineData("missing", "No record")]
    [InlineData("broken", "could not be read")]
    [InlineData("old", "not from this upgrade")]
    [InlineData("future", "not from this upgrade")]
    [InlineData("garbage", "not understood")]
    [InlineData("number", "not understood")]
    public void After_an_upgrade_anything_but_a_fresh_record_of_a_stopped_service_starts_it_and_says_why(string kind, string said)
    {
        var d = new FakeCompanion().Descriptor;
        var now = new DateTime(2026, 12, 16, 4, 40, 0, DateTimeKind.Utc);
        var scm = new FakeScm();
        var memory = new FakeMemory();
        switch (kind)
        {
            case "broken": memory.Values[Record] = "stopped " + now.ToString("O"); memory.Broken = true; break;
            case "old": memory.Values[Record] = "stopped " + now.AddHours(-2).ToString("O"); break;
            case "future": memory.Values[Record] = "stopped " + now.AddHours(2).ToString("O"); break;
            case "garbage": memory.Values[Record] = "paused " + now.ToString("O"); break;
            case "number": memory.Values[Record] = 0; break;
        }
        var output = new StringWriter();

        Assert.Equal(0, Installer(scm, memory, output, now).Install(d, InstalledExe, InstalledConfig, afterUpgrade: true));

        Assert.Equal(4, scm.State);
        Assert.Contains(said, output.ToString());
        Assert.False(memory.Values.ContainsKey(Record));
        // The same record within the hour keeps it stopped: the checks above are what made the difference.
        memory.Broken = false;
        memory.Values[Record] = "stopped " + now.AddMinutes(-3).ToString("O");
        scm.State = null;
        Assert.Equal(0, Installer(scm, memory, new StringWriter(), now).Install(d, InstalledExe, InstalledConfig, afterUpgrade: true));
        Assert.Equal(1, scm.State);
    }

    [Fact]
    public void A_repair_still_remembers_only_a_running_service_and_resumes_it_once()
    {
        var d = new FakeCompanion().Descriptor;
        var memory = new FakeMemory();

        var running = new FakeScm { State = 4 };
        Assert.Equal(0, Installer(running, memory, new StringWriter()).Repair(d, resume: false));
        Assert.Equal(1, running.State);
        Assert.Equal(1, memory.Values[d.ServiceName]);
        Assert.Equal(0, Installer(running, memory, new StringWriter()).Repair(d, resume: true));
        Assert.Equal(4, running.State);
        Assert.Empty(memory.Values);                                                      // consumed
        Assert.Equal(0, Installer(running, memory, new StringWriter()).Repair(d, resume: true));   // a rollback after it starts nothing more

        var stopped = new FakeScm { State = 1 };
        Assert.Equal(0, Installer(stopped, memory, new StringWriter()).Repair(d, resume: false));
        Assert.Empty(memory.Values);
        Assert.Equal(0, Installer(stopped, memory, new StringWriter()).Repair(d, resume: true));
        Assert.Equal(1, stopped.State);
        Assert.DoesNotContain("start", stopped.Calls);

        // A record that cannot be read or trusted does not keep a security service stopped.
        var output = new StringWriter();
        memory.Broken = true;
        Assert.Equal(0, Installer(stopped, memory, output).Repair(d, resume: true));
        Assert.Equal(4, stopped.State);
        Assert.Contains("could not be read", output.ToString());
    }

    // ------------------------------------------------------------------ #108: a cancelled repair does not leave a service holding files

    /// <summary>
    /// The repair's custom actions in the order Windows Installer runs them (pause, files, resume) and the order a rollback runs them
    /// (the stop scheduled before the resume, then the files, then the rollback's own resume), with the service as a service manager would
    /// have it. <see cref="Moments"/> records the state of the service whenever files are written or put back: a service that is running then
    /// holds them, and Windows Installer moves a held file aside to a TBD*.tmp file that only a reboot deletes.
    /// </summary>
    private sealed class RepairRun
    {
        private readonly CompanionDescriptor _d = new FakeCompanion().Descriptor;
        public readonly FakeScm Scm;
        public readonly FakeMemory Memory = new();
        public readonly StringWriter Output = new();
        public readonly List<string> Moments = new();

        public RepairRun(int before) => Scm = new FakeScm { State = before };

        private CompanionServiceInstaller Installer() => new(Output, new StringWriter(), Scm.Run, memory: Memory);
        private string Now => Scm.State switch { 4 => "running", 1 => "stopped", _ => "absent" };

        public int Pause() => Installer().Repair(_d, resume: false);               // PauseScoutService
        public int Resume() => Installer().Repair(_d, resume: true);               // ResumeScoutService, and the rollback's RollbackScoutRepair
        public int StopForRollback() => Installer().StopForRollback(_d);          // RollbackResumeScoutService
        public void FilesWritten() => Moments.Add("new files written, service " + Now);
        public void FilesPutBack() => Moments.Add("old files put back, service " + Now);
    }

    [Fact]
    public void A_cancelled_repair_stops_the_service_it_had_started_before_the_old_files_come_back_and_starts_it_again_after()
    {
        var run = new RepairRun(before: 4);
        Assert.Equal(0, run.Pause());                       // recorded as running, stopped
        run.FilesWritten();                                 // nothing holds the files
        Assert.Equal(0, run.Resume());                      // started from the new files, the record used up
        Assert.Equal(4, run.Scm.State);
        Assert.Empty(run.Memory.Values);

        // The cancel. The rollback script runs the stop first (it is scheduled before the resume), then restores the files, then runs the
        // rollback resume that sits before the pause.
        Assert.Equal(0, run.StopForRollback());
        Assert.Equal(1, run.Scm.State);
        run.FilesPutBack();
        Assert.Equal(0, run.Resume());

        Assert.Equal(new[] { "new files written, service stopped", "old files put back, service stopped" }, run.Moments);   // never held
        Assert.Equal(4, run.Scm.State);                     // running again, as before the repair, from the old files
        Assert.Empty(run.Memory.Values);                    // and nothing left in the registry
        Assert.Contains("stopped so the old files can be put back", run.Output.ToString());
    }

    [Fact]
    public void Without_the_stop_a_cancelled_repair_puts_the_files_back_under_a_running_service_which_is_what_left_the_tmp_files()
    {
        // The 3.9.3 lab (#108), as the sequence ran before the fix: no stop between the resume and the files being put back.
        var run = new RepairRun(before: 4);
        run.Pause();
        run.FilesWritten();
        run.Resume();
        run.FilesPutBack();                                 // the rollback restores the files while the service holds the new ones
        Assert.Equal("old files put back, service running", run.Moments.Last());
    }

    [Fact]
    public void A_service_that_was_stopped_before_the_repair_stays_stopped_through_a_cancelled_one_and_is_never_touched()
    {
        var run = new RepairRun(before: 1);
        Assert.Equal(0, run.Pause());
        run.FilesWritten();
        Assert.Equal(0, run.Resume());                      // no record, so not started
        Assert.Equal(0, run.StopForRollback());             // not running: nothing to stop
        run.FilesPutBack();
        Assert.Equal(0, run.Resume());

        Assert.Equal(1, run.Scm.State);
        Assert.DoesNotContain("start", run.Scm.Calls);
        Assert.DoesNotContain("stop", run.Scm.Calls);
        Assert.Empty(run.Memory.Values);
        Assert.Contains("not running; nothing to stop", run.Output.ToString());
    }

    [Fact]
    public void A_resume_that_could_not_start_the_service_keeps_its_record_through_the_rollback_stop_and_the_rollback_resume_uses_it()
    {
        // The reason the stop is not --pause-for-repair: that deletes the record first, and a service that was running before the repair and
        // could not be started by its resume would then stay down for good after the cancel (a security service, fail open).
        var run = new RepairRun(before: 4);
        run.Pause();
        run.Scm.StartFails = 1;
        Assert.NotEqual(0, run.Resume());                   // could not start: the record stays, the service is stopped
        Assert.Equal(1, run.Scm.State);
        Assert.Equal(1, run.Memory.Values["BruceEDRScout"]);

        Assert.Equal(0, run.StopForRollback());             // not running: nothing to stop, and the record is left alone
        Assert.Equal(1, run.Memory.Values["BruceEDRScout"]);
        run.FilesPutBack();
        Assert.Equal(0, run.Resume());                      // the rollback's resume still has its record

        Assert.Equal(4, run.Scm.State);
        Assert.Empty(run.Memory.Values);
    }

    [Fact]
    public void A_service_that_cannot_be_recorded_as_running_is_left_running_rather_than_stopped_for_good()
    {
        var run = new RepairRun(before: 4) { };
        run.Memory.WriteBroken = true;

        Assert.Equal(1, run.StopForRollback());

        Assert.Equal(4, run.Scm.State);                     // a few files for the next restart, not a security service that stays down
        Assert.DoesNotContain("stop", run.Scm.Calls);
        Assert.Contains("left running", run.Output.ToString());
        Assert.Empty(run.Memory.Values);
    }

    [Fact]
    public async Task The_stop_for_rollback_word_reaches_the_service_through_the_runner_and_needs_an_elevated_run()
    {
        var scm = new FakeScm { State = 4 };
        var memory = new FakeMemory();
        bool elevated = false;
        CompanionRunnerEnvironment Env2() => new()
        {
            Out = new StringWriter(), Error = new StringWriter(), In = new StringReader(""), Paths = _paths, PipeName = RandomPipe(), VerifyServer = _ => null,
            IsElevated = () => elevated, RunningAsService = () => false, ServiceTool = scm.Run, ServiceMemory = memory, ExePath = InstalledExe,
            BaseDirectory = _dir, Version = "3.11.1"
        };

        Assert.Equal(1, await CompanionRunner.Run(new[] { "--stop-for-rollback" }, new FakeCompanion(), Env2()));   // a standard user changes nothing
        Assert.Empty(scm.Calls);
        Assert.Empty(memory.Values);

        elevated = true;
        Assert.Equal(0, await CompanionRunner.Run(new[] { "--stop-for-rollback" }, new FakeCompanion(), Env2()));
        Assert.Equal(1, scm.State);
        Assert.Equal(1, memory.Values["BruceEDRScout"]);                                                          // so the rollback's resume starts it
        Assert.Equal(0, await CompanionRunner.Run(new[] { "--resume-after-repair" }, new FakeCompanion(), Env2()));
        Assert.Equal(4, scm.State);
    }

    [Fact]
    public async Task The_installer_words_reach_the_service_commands_through_the_runner()
    {
        var scm = new FakeScm { State = 1 };
        var memory = new FakeMemory();
        CompanionRunnerEnvironment Env2() => new()
        {
            Out = new StringWriter(), Error = new StringWriter(), In = new StringReader(""), Paths = _paths, PipeName = RandomPipe(), VerifyServer = _ => null,
            IsElevated = () => true, RunningAsService = () => false, ServiceTool = scm.Run, ServiceMemory = memory, ExePath = InstalledExe,
            BaseDirectory = _dir, Version = "3.9.3"
        };

        Assert.Equal(0, await CompanionRunner.Run(new[] { "--uninstall", "--remember-for-upgrade" }, new FakeCompanion(), Env2()));
        Assert.StartsWith("stopped ", (string)memory.Values[Record]);
        Assert.Equal(0, await CompanionRunner.Run(new[] { "--install", "--after-upgrade", "--config", InstalledConfig }, new FakeCompanion(), Env2()));
        Assert.Equal(1, scm.State);
        Assert.Empty(memory.Values);
        scm.State = null;
        Assert.Equal(0, await CompanionRunner.Run(new[] { "--install", "--config", InstalledConfig }, new FakeCompanion(), Env2()));
        Assert.Equal(4, scm.State);
    }

    [Fact]
    public void The_record_is_trusted_only_when_SYSTEM_and_Administrators_alone_own_and_can_change_its_key()
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var creatorOwner = new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null);
        RegistrySecurity Key(SecurityIdentifier owner, RegistryRights usersRights)
        {
            var s = new RegistrySecurity();
            s.SetOwner(owner);
            s.AddAccessRule(new(system, RegistryRights.FullControl, AccessControlType.Allow));
            s.AddAccessRule(new(admins, RegistryRights.FullControl, AccessControlType.Allow));
            s.AddAccessRule(new(users, usersRights, AccessControlType.Allow));
            s.AddAccessRule(new(creatorOwner, RegistryRights.FullControl, InheritanceFlags.ContainerInherit, PropagationFlags.InheritOnly, AccessControlType.Allow));
            return s;
        }

        // What HKLM\SOFTWARE hands down: standard users read, SYSTEM and Administrators change.
        Assert.Null(RegistryServiceMemory.WriteProblem(Key(system, RegistryRights.ReadKey)));
        Assert.Null(RegistryServiceMemory.WriteProblem(Key(admins, RegistryRights.ReadKey)));
        Assert.Contains("can be changed by " + users.Value, RegistryServiceMemory.WriteProblem(Key(system, RegistryRights.ReadKey | RegistryRights.SetValue)));
        Assert.Contains("is owned by " + users.Value, RegistryServiceMemory.WriteProblem(Key(users, RegistryRights.ReadKey)));
        Assert.Equal(@"SOFTWARE\BruceEDR\Repair", RegistryServiceMemory.KeyPath);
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

    /// <summary>
    /// A companion works in its own folder. A name typed against the folder the person is in was looked for there instead: a scan of a
    /// file in Downloads said there is no such file, and a relative --config ran on the built-in defaults and said the outputs are off.
    /// </summary>
    [Fact]
    public void A_file_name_typed_for_a_companions_command_means_the_folder_the_person_is_in()
    {
        const string here = @"C:\Users\sam\Downloads";
        string[] Full(params string[] args) => CompanionPassThrough.WithFullPaths(args, here);

        Assert.Equal(new[] { "--scan", here + @"\setup.exe", "--config", @"C:\Users\sam\my.json" }, Full("--scan", "setup.exe", "--config", @"..\my.json"));
        Assert.Equal(new[] { "--SUBMIT", here + @"\in\a b.zip", "--service", "virustotal", "--yes" }, Full("--SUBMIT", @"in\a b.zip", "--service", "virustotal", "--yes"));
        Assert.Equal(new[] { "--lookup", here + @"\setup.exe" }, Full("--lookup", "setup.exe"));

        // Not a file name, or already a full one: passed on as typed.
        string sha = new('a', 64);
        Assert.Equal(new[] { "--lookup", sha }, Full("--lookup", sha));
        Assert.Equal(new[] { "--scan", here + "\\" + sha }, Full("--scan", sha));                 // a sample saved under its hash is a file here
        Assert.Equal(new[] { "--scan", @"D:\x\y.exe", "--config", @"\\server\share\c.json" }, Full("--scan", @"D:\x\y.exe", "--config", @"\\server\share\c.json"));
        Assert.Equal(new[] { "--scan", "", "--describe", "--json" }, Full("--scan", "", "--describe", "--json"));
        Assert.Equal(new[] { "--scan", "--json" }, Full("--scan", "--json"));
        Assert.Equal(new[] { "--test-outputs", "--config" }, Full("--test-outputs", "--config"));
        Assert.Equal(new[] { "--scout-unlock", "--password-stdin", "--via", "the desktop app" }, Full("--scout-unlock", "--password-stdin", "--via", "the desktop app"));
    }

    [Fact]
    public void The_companion_is_started_with_those_full_paths()
    {
        string companions = Path.Combine(_dir, "companions");
        Directory.CreateDirectory(companions);
        File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), Path.Combine(companions, "BruceEDR.AvBridge.exe"));
        var o = new StringWriter();
        CompanionPassThrough.Run("avbridge", new[] { "/c", "echo", "--scan", "setup-of-a-test.exe" }, o, new StringReader(""),
            new CompanionPassThroughOptions { BaseDirectory = _dir, WriteRisk = _ => null });
        Assert.Contains("--scan " + Path.GetFullPath("setup-of-a-test.exe"), o.ToString().Replace("\"", ""));
    }

    [Fact]
    public void A_name_that_is_not_a_companion_is_refused()
    {
        var o = new StringWriter();
        Assert.Equal(2, CompanionPassThrough.Run("mallory", Array.Empty<string>(), o, new StringReader("")));
        Assert.Contains("not a companion", o.ToString());
    }
}
