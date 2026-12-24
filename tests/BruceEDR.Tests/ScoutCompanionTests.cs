using System.Collections.Concurrent;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Scout;
using BruceEDR.ScoutExe;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>
/// Scout as a companion program (docs/SCOUT.md, docs/COMPANIONS.md): its own watcher feeding the engine, the steps that must stay with
/// the core going through the hub, the core running without any Scout engine, and every command. Nothing here starts an exe, a
/// service, a kernel session or touches the machine: the process source, the actuators' machine calls and the pipe are fakes or a
/// loopback pipe with a random name.
/// </summary>
public sealed class ScoutCompanionTests : IDisposable
{
    private readonly string _dir = Links.NewDir();
    private readonly List<IDisposable> _disposables = new();

    public void Dispose()
    {
        foreach (var d in _disposables) { try { d.Dispose(); } catch { } }
        Links.Clean(_dir);
    }

    private T Track<T>(T d) where T : IDisposable { _disposables.Add(d); return d; }

    private static ScoutStepConfig Step(string id, string action, int after = 0, string? message = null)
        => new() { Id = id, Action = action, AfterSeconds = after, Message = message };

    private static ScoutRuleConfig Rule(string id, string mode, string name, params ScoutStepConfig[] steps)
        => new() { Id = id, Mode = mode, Names = new[] { name }, Steps = steps };

    private static BruceConfig Config(string mode, params ScoutRuleConfig[] rules) => new()
    {
        Response = new ResponseConfig { IsolationAllowlist = new[] { "10.0.0.5" } },
        Scout = new ScoutConfig { Mode = mode, AllowHostActions = false, CooldownSeconds = 0, Rules = rules }
    };

    private ScoutPaths NewPaths()
        => new(Path.Combine(_dir, "scout"), "Local\\BruceEDR-Scout-Test-" + Guid.NewGuid().ToString("N"), p => { Directory.CreateDirectory(p); return null; });

    // ------------------------------------------------------------------ the core builds no Scout engine

    [Fact]
    public void The_core_assembly_has_no_engine_no_actuators_and_no_lockdown_code_and_the_companion_has_all_of_it()
    {
        var core = typeof(ScoutService).Assembly;
        var companion = typeof(ScoutEngine).Assembly;
        Assert.NotSame(core, companion);
        foreach (var name in new[] { "ScoutEngine", "ScoutEngineOptions", "ScoutLockdownManager", "WindowsScoutActuators", "IScoutActuators", "ScoutHostNative" })
        {
            Assert.Null(core.GetTypes().FirstOrDefault(t => t.Name == name));
            Assert.NotNull(companion.GetTypes().FirstOrDefault(t => t.Name == name));
        }
        // What the core keeps is read-only or shared: the stores, the offline service, the launcher and the three steps the vault and the firewall need.
        foreach (var name in new[] { "ScoutService", "ScoutLockdownStore", "ScoutBootLoop", "ScoutProcessActions", "WindowsProcessLauncher", "ScoutPaths" })
            Assert.NotNull(core.GetTypes().FirstOrDefault(t => t.Name == name));
        // The P/Invoke surface that changes the PC is not in the core either.
        var native = core.GetTypes().Single(t => t.Name == "ScoutNative");
        foreach (var m in new[] { "InitiateShutdownW", "WTSLogoffSession", "WTSDisconnectSession", "DnsFlushResolverCache", "SetupDiCallClassInstaller", "NtShutdownSystem" })
            Assert.Null(native.GetMethod(m));
    }

    [Fact]
    public void A_composition_has_the_offline_Scout_service_and_no_engine()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["detection"] = new { enableRuleEngine = false }, ["intel"] = new { enabled = false },
            ["response"] = new { mode = "monitor", useEncryptedVault = false, isolationAllowlist = Array.Empty<string>() },
            ["watchlist"] = new { enabled = false },
            ["telemetry"] = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") }
        }));
        using var comp = Composition.Build(config, null);

        Assert.IsType<ScoutService>(comp.Scout);
        Assert.Null(typeof(Composition).GetProperty("ScoutEngine", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public));
        // The three steps the vault and the firewall need are still the core's, for the hub to run.
        Assert.NotNull(comp.HostActuators);
        // Nothing in the core's own pipeline of process starts is Scout's any more.
        Assert.Contains("ObserverChain(log, activity.Observe)", File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Hosting.cs")));
    }

    [Theory]
    [InlineData(CompanionFreshness.Missing, "not installed")]
    [InlineData(CompanionFreshness.Stale, "is not running")]
    [InlineData(CompanionFreshness.Fresh, "has not reported its state yet")]
    public void The_offline_service_says_why_nothing_is_watching_from_the_companions_own_status(CompanionFreshness reading, string words)
    {
        // Armed: with Scout mode off, a companion that is not installed is "off" and not an alarm (below).
        var config = Config(ScoutModes.Armed, Rule("r1", ScoutModes.Armed, "tool.exe", Step("s1", ScoutActions.Kill)));
        string path = Path.Combine(_dir, "armed.json");
        ConfigLoader.Save(config, path);
        var svc = ScoutService.Offline(path, NewPaths(), null, null, "test",
            companion: () => new CompanionStatusReading(reading, null, null));

        var status = svc.Status();

        Assert.False(status.Watching);
        Assert.StartsWith("no engine is running", status.NotWatchingReason);
        Assert.Contains(words, status.NotWatchingReason);
    }

    [Theory]
    [InlineData(CompanionFreshness.Missing)]
    [InlineData(CompanionFreshness.Stale)]      // the companion was removed or stopped, and its last status file is still there
    public void A_PC_without_a_running_companion_and_with_Scout_off_says_it_is_off(CompanionFreshness reading)
    {
        var svc = ScoutService.Offline(Path.Combine(_dir, "none.json"), NewPaths(), null, null, "test",
            companion: () => new CompanionStatusReading(reading, null, null));

        Assert.Equal(ScoutStatus.OffReason, svc.Status().NotWatchingReason);
    }

    [Fact]
    public void A_config_that_cannot_be_read_is_not_called_off()
    {
        string path = Path.Combine(_dir, "broken.json");
        File.WriteAllText(path, "{ \"scout\": { \"mode\": \"armed\", ");
        var svc = ScoutService.Offline(path, NewPaths(), null, null, "test",
            companion: () => new CompanionStatusReading(CompanionFreshness.Stale, null, null));

        Assert.Contains("is not running", svc.Status().NotWatchingReason);
    }

    [Fact]
    public void The_offline_service_dry_runs_validates_and_reads_history_with_no_companion()
    {
        var paths = NewPaths();
        var svc = ScoutService.Offline(Path.Combine(_dir, "none.json"), paths, null, null, "test",
            companion: () => new CompanionStatusReading(CompanionFreshness.Missing, null, null));
        var rule = Rule("r1", ScoutModes.Armed, "mimikatz.exe", Step("s1", ScoutActions.Log), Step("s2", ScoutActions.Kill));
        var scout = new ScoutConfig { Mode = ScoutModes.DryRun, Rules = new[] { rule } };

        var plan = svc.Test(rule, scout, "mimikatz.exe");

        Assert.Equal(new[] { "s1", "s2" }, plan.Steps.Select(s => s.StepId));
        Assert.All(plan.Steps, s => Assert.NotEqual(ScoutStepOutcome.Done, s.Outcome));     // a dry run executes nothing
        Assert.DoesNotContain(svc.Validate(scout), i => i.Severity == ScoutIssueSeverity.Error);
        Assert.Empty(svc.History());
    }

    [Fact]
    public void The_hosts_Scout_status_is_read_from_files_at_most_every_five_seconds()
    {
        int reads = 0;
        long now = 0;
        var cached = Composition.CachedScoutStatus(() => { reads++; return new ScoutStatus { Mode = ScoutModes.Armed }; }, TimeSpan.FromSeconds(5), () => now);

        Assert.Equal(ScoutModes.Armed, cached().Mode);
        now = 4_900; cached();
        Assert.Equal(1, reads);
        now = 5_100; cached();
        Assert.Equal(2, reads);

        // A read that fails is not kept: the next call tries again.
        int calls = 0;
        var flaky = Composition.CachedScoutStatus(() => ++calls == 1 ? throw new IOException("busy") : new ScoutStatus(), TimeSpan.FromSeconds(5), () => now);
        Assert.Throws<IOException>(() => flaky());
        Assert.NotNull(flaky());
    }

    // ------------------------------------------------------------------ unlock is the companion program's, and says so when it is not there

    [Fact]
    public void An_unlock_with_no_Scout_program_says_which_installer_feature_to_add()
    {
        var r = CompanionUnlock.Run("a password that is never printed", "the desktop app", new CompanionPassThroughOptions { BaseDirectory = _dir, WriteRisk = _ => null });

        Assert.False(r.Ok);
        Assert.Contains("Scout", r.Message);
        Assert.Contains("not installed", r.Message);
        Assert.DoesNotContain("a password that is never printed", r.Message);
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(1, false)]
    [InlineData(2, false)]
    public void An_unlock_gives_the_Scout_program_the_password_on_its_input_never_on_its_command_line_and_its_exit_code_is_the_answer(int exit, bool ok)
    {
        string[]? given = null;
        string? typed = null;
        var r = CompanionUnlock.Run("a password that is never printed", "the desktop app", new CompanionPassThroughOptions(), (args, o, i) =>
        {
            given = args; typed = i.ReadLine();
            o.WriteLine("the answer of the program");
            return exit;
        });

        Assert.Equal(ok, r.Ok);
        Assert.Equal("the answer of the program", r.Message);
        Assert.Equal(new[] { "--scout-unlock", "--password-stdin", "--via", "the desktop app" }, given);
        Assert.DoesNotContain(given!, a => a.Contains("password that", StringComparison.Ordinal));
        Assert.Equal("a password that is never printed", typed);
    }

    [Fact]
    public void A_companion_started_for_a_program_with_no_console_gets_no_window_and_one_on_the_console_shares_it()
    {
        var shared = CompanionPassThrough.StartInfo(@"C:\x\BruceEDR.Scout.exe", new[] { "--scout-unlock" }, shareConsole: true);
        Assert.False(shared.CreateNoWindow);
        Assert.False(shared.RedirectStandardInput);
        Assert.False(shared.RedirectStandardOutput);

        var taken = CompanionPassThrough.StartInfo(@"C:\x\BruceEDR.Scout.exe", new[] { "--scout-unlock", "--password-stdin" }, shareConsole: false);
        Assert.True(taken.CreateNoWindow);
        Assert.True(taken.RedirectStandardInput && taken.RedirectStandardOutput && taken.RedirectStandardError);
        Assert.False(taken.UseShellExecute);
        Assert.Equal(new[] { "--scout-unlock", "--password-stdin" }, taken.ArgumentList);
        Assert.Equal(System.Text.Encoding.UTF8.CodePage, taken.StandardInputEncoding!.CodePage);
        Assert.Empty(taken.StandardInputEncoding.GetPreamble());
    }

    [Fact]
    public void The_console_command_passes_what_was_typed_to_the_Scout_program_and_adds_the_config_when_none_was_named()
    {
        Assert.Equal(new[] { "--scout-unlock", "--config", @"C:\x\bruce.config.json" }, ScoutCommandLine.PassArguments(new[] { "--scout-unlock" }, @"C:\x\bruce.config.json"));
        Assert.Equal(new[] { "--scout-unlock", "--config", "other.json" }, ScoutCommandLine.PassArguments(new[] { "--scout-unlock", "--config", "other.json" }, @"C:\x\bruce.config.json"));
    }

    private (ScoutPaths Paths, FakeScoutActuators Act, PasswordUnlockFactor Factor) LockedPc()
    {
        var paths = NewPaths();
        var act = new FakeScoutActuators();
        var factor = new PasswordUnlockFactor(paths, 1000);
        Assert.True(factor.Set(null, ScoutRigSecrets.Password, DateTime.UtcNow).Ok);
        var store = new ScoutLockdownStore(paths);
        store.AddIntent("r1", "run1", LockdownKinds.Adapter, "11111111-1111-1111-1111-111111111111", "enabled", "Ethernet0", DateTime.UtcNow);
        act.DisabledAdapters.Add(Guid.Parse("11111111-1111-1111-1111-111111111111"));
        return (paths, act, factor);
    }

    [Fact]
    public void The_unlock_command_takes_the_password_from_its_input_prints_only_the_answer_and_undoes_the_lockdown()
    {
        var (paths, act, factor) = LockedPc();
        var o = new StringWriter();

        int rc = ScoutUnlockCommand.Run(Path.Combine(_dir, "none.json"), o, new StringReader(ScoutRigSecrets.Password + "\n"), true, "the desktop app",
            paths, act, factor, elevated: () => true);

        Assert.Equal(0, rc);
        Assert.Contains("Unlocked", o.ToString());
        Assert.DoesNotContain(ScoutRigSecrets.Password, o.ToString());
        Assert.Empty(act.DisabledAdapters);
        Assert.Null(new ScoutLockdownStore(paths).TryRead(out _));
    }

    [Fact]
    public void A_wrong_password_unlocks_nothing_and_a_console_that_is_not_elevated_is_told_so()
    {
        var (paths, act, factor) = LockedPc();
        var o = new StringWriter();

        Assert.Equal(1, ScoutUnlockCommand.Run(Path.Combine(_dir, "none.json"), o, new StringReader("not the password at all\n"), true, "test", paths, act, factor, elevated: () => true));
        Assert.NotEmpty(act.DisabledAdapters);
        Assert.DoesNotContain("not the password at all", o.ToString());

        var o2 = new StringWriter();
        Assert.Equal(1, ScoutUnlockCommand.Run(Path.Combine(_dir, "none.json"), o2, new StringReader(""), true, "test", paths, act, factor, elevated: () => false));
        Assert.Contains("elevated", o2.ToString());
    }

    [Fact]
    public void The_interactive_unlock_lists_the_lockdown_first_and_a_pc_not_in_lockdown_has_nothing_to_unlock()
    {
        var (paths, act, factor) = LockedPc();
        var o = new StringWriter();

        Assert.Equal(0, ScoutUnlockCommand.Run(Path.Combine(_dir, "none.json"), o, TextReader.Null, false, "test", paths, act, factor,
            elevated: () => true, readSecret: _ => ScoutRigSecrets.Password));
        Assert.Contains("LOCKDOWN since", o.ToString());
        Assert.Contains("Ethernet0", o.ToString());

        var o2 = new StringWriter();
        Assert.Equal(0, ScoutUnlockCommand.Run(Path.Combine(_dir, "none.json"), o2, TextReader.Null, false, "test", paths, act, factor, elevated: () => true));
        Assert.Contains("not in a Scout lockdown", o2.ToString());
    }

    [Fact]
    public void The_unlock_command_clears_a_marker_left_behind_when_there_is_no_record_at_all()
    {
        var (paths, act, factor) = LockedPc();
        File.Delete(paths.State);                                // the record deleted by hand; the note any account can read stays
        Assert.True(File.Exists(paths.LockdownMarker));
        var o = new StringWriter();

        Assert.Equal(0, ScoutUnlockCommand.Run(Path.Combine(_dir, "none.json"), o, TextReader.Null, false, "test", paths, act, factor, elevated: () => true));

        Assert.Contains("not in a Scout lockdown", o.ToString());
        Assert.False(File.Exists(paths.LockdownMarker));
    }

    [Fact]
    public void The_installers_last_check_names_the_lockdown_record_and_the_unlock_command_with_its_path_and_fails_closed()
    {
        const string Exe = @"C:\Program Files\BruceEDR\companions\BruceEDR.Scout.exe";
        var paths = NewPaths();
        var clean = new StringWriter();
        Assert.Equal(0, ScoutCompanion.CheckRemoval(paths, clean, Exe));
        Assert.Equal("", clean.ToString());

        File.WriteAllText(paths.State, "{}");
        var locked = new StringWriter();
        Assert.Equal(1, ScoutCompanion.CheckRemoval(paths, locked, Exe));
        Assert.Contains(paths.State, locked.ToString());
        Assert.Contains("\"" + Exe + "\" --scout-unlock", locked.ToString());
        Assert.Contains("not removed", locked.ToString());

        // A folder that cannot be trusted is a doubt, and a doubt refuses the removal too.
        var bad = new ScoutPaths(Path.Combine(_dir, "bad"), "Local\\BruceEDR-Scout-Test-" + Guid.NewGuid().ToString("N"), _ => "owned by a standard user");
        var doubt = new StringWriter();
        Assert.Equal(2, ScoutCompanion.CheckRemoval(bad, doubt, Exe));
        Assert.Contains("owned by a standard user", doubt.ToString());
        Assert.Contains("not removed", doubt.ToString());
    }

    [Fact]
    public void Every_Scout_command_name_is_known_to_the_Scout_program_with_the_exit_codes_it_always_had()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, "{}");
        foreach (var name in new[] { "--scout-test", "--scout-set-password", "--scout-unlock", "--scout-ack-commands", "--scout-ack-poweroff", "--scout-rearm" })
            Assert.Contains(name, ScoutCommandDispatch.Help);
        Assert.Null(ScoutCommandDispatch.Run(new[] { "--status" }, TextWriter.Null, TextReader.Null, config));

        var o = new StringWriter();
        Assert.Equal(2, ScoutCommandDispatch.Run(new[] { "--scout-test", "nobody.exe" }, o, TextReader.Null, config));      // an unknown rule or name
        Assert.Contains("No Scout rule", o.ToString());
        // The core's old name gives the same answer, from the same code.
        var core = new StringWriter();
        Assert.Equal(2, ScoutCommandLine.Test(config, "nobody.exe", core));
        Assert.Equal(o.ToString(), core.ToString());
    }

    // ------------------------------------------------------------------ the steps that need the core go through the hub

    private static ScoutMatch Match(int pid = 4242424, DateTime? started = null) => new()
    {
        RunId = "scout-test-1", RuleId = "r1", ConfiguredName = "mimikatz.exe", Pid = pid, ProcessName = "mimikatz.exe",
        ImagePath = @"C:\Users\x\Downloads\mimikatz.exe", ProcessStartUtc = started ?? DateTime.UtcNow
    };

    private CompanionClient ScoutClient(string pipe)
    {
        var c = Track(new CompanionClient(new CompanionClientOptions
        {
            Name = "scout", Version = "3.9.0-test", PipeName = pipe, Subscribe = false, VerifyServer = _ => null,
            BackoffMin = TimeSpan.FromMilliseconds(50), BackoffMax = TimeSpan.FromMilliseconds(200), ActTimeout = TimeSpan.FromSeconds(5)
        }));
        c.Start();
        return c;
    }

    [Fact]
    public async Task Each_process_step_reaches_the_core_as_one_act_with_the_identity_scout_captured()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        var client = ScoutClient(hub.PipeName);
        Assert.True(await WaitAsync(() => client.Connected));
        var core = new HubScoutCoreActions(client);
        var m = Match(started: new DateTime(2026, 12, 13, 8, 0, 0, DateTimeKind.Utc));

        var results = await Task.Run(() => new[]
        {
            core.Suspend(m), core.CollectTriage(m), core.MemoryDump(m, 128), core.FirewallBlock(m), core.Kill(m), core.QuarantineImage(m),
            core.Isolate(new[] { "1.2.3.4" }), core.ReleaseIsolation()
        });

        Assert.All(results, r => Assert.True(r.Ok, r.Message));
        var acts = backend.Acts.Select(a => a.Act).ToArray();
        Assert.Equal(new[] { "suspend", "triage", "memory-dump", "firewall-block", "kill", "quarantine-image", "isolate", "release-isolation" }, acts.Select(a => a.Action));
        Assert.All(backend.Acts, a => Assert.Equal("scout", a.Companion));
        var suspend = acts[0];
        Assert.Equal(m.Pid, suspend.Pid);
        Assert.Equal(m.ProcessStartUtc, suspend.ProcessStartUtc!.Value.ToUniversalTime());
        Assert.Equal("scout-test-1", suspend.RunId);
        Assert.Equal("r1", suspend.Args!["ruleId"]);
        Assert.Equal("128", acts[2].Args!["maxMegabytes"]);
        // Host isolation never carries an allowlist over the pipe: the core uses its own.
        Assert.DoesNotContain(acts[6].Args ?? new Dictionary<string, string>(), kv => kv.Value.Contains("1.2.3.4"));
        Assert.Equal(0, acts[6].Pid);
    }

    [Fact]
    public async Task The_hub_still_refuses_what_an_analyst_action_would_refuse_when_scout_asks()
    {
        var backend = new FakeBackend();
        const int corePid = 4_000_001;                       // the hub's own process in this test is not the test's process
        using var hub = NewHub(backend, tune: b => b.SelfPid = corePid);
        var client = ScoutClient(hub.PipeName);
        Assert.True(await WaitAsync(() => client.Connected));
        var core = new HubScoutCoreActions(client);

        var system = await Task.Run(() => core.Kill(Match(pid: 4)));
        var itself = await Task.Run(() => core.Suspend(Match(pid: corePid)));
        var noStart = await Task.Run(() => core.Kill(Match() with { ProcessStartUtc = null }));

        Assert.False(system.Ok);
        Assert.Contains("never a target", system.Message);
        Assert.False(itself.Ok);
        Assert.Contains("core itself", itself.Message);
        Assert.False(noStart.Ok);
        Assert.Contains("start time", noStart.Message);
        Assert.Empty(backend.Acts);                         // nothing reached the engine
    }

    [Fact]
    public async Task With_the_core_down_every_core_step_says_it_needs_the_core_engine_and_nothing_throws()
    {
        var client = ScoutClient(RandomPipe());             // nobody listens on this pipe
        await Task.Delay(100);
        var core = new HubScoutCoreActions(client);
        var m = Match();

        var results = await Task.Run(() => new[]
        {
            core.Suspend(m), core.Kill(m), core.CollectTriage(m), core.MemoryDump(m, 64), core.FirewallBlock(m), core.QuarantineImage(m),
            core.Isolate(new[] { "1.2.3.4" }), core.ReleaseIsolation()
        });

        Assert.All(results, r => { Assert.False(r.Ok); Assert.Contains("needs the core engine", r.Message); });
    }

    [Fact]
    public void A_core_that_cannot_be_reached_never_stops_the_rest_of_a_schedule()
    {
        // The real actuators, with the core out of reach: the process steps fail, the Log step after them still runs, and no machine call is made.
        var core = new HubScoutCoreActions((a, t) => new ActResultMessage { Id = a.Id, Ok = false, Message = "needs the core engine: it is not reachable" });
        var actuators = new WindowsScoutActuators(core, ScoutEngineHosts.Service);
        var paths = NewPaths();
        var events = new ConcurrentQueue<BruceEvent>();
        var cfg = Config(ScoutModes.Armed, Rule("r1", ScoutModes.Armed, "mimikatz.exe", Step("s1", ScoutActions.Suspend), Step("s2", ScoutActions.CollectTriage),
            Step("s3", ScoutActions.Kill), Step("s4", ScoutActions.Log, message: "still here")));
        using var engine = new ScoutEngine(new ScoutEngineOptions
        {
            Actuators = actuators, Paths = paths, Emit = events.Enqueue, Processes = new FakeProcessReader(), CommandFiles = new FakeCommandFiles(),
            Background = false, InstallDirectory = _dir
        }, cfg.Scout, cfg.Response);

        engine.Observe(new Signal { Kind = SignalKind.ProcessStart, Pid = 4242424, ProcessName = "mimikatz.exe", ImagePath = @"C:\Users\x\mimikatz.exe", TimestampUtc = DateTime.UtcNow });
        var until = DateTime.UtcNow.AddSeconds(10);
        while (DateTime.UtcNow < until && !events.Any(e => e.Trigger == "Scout run finished")) Thread.Sleep(20);

        var run = engine.History(5).Single();
        Assert.Equal(ScoutStepOutcome.Failed, run.Steps.Single(s => s.StepId == "s1").Outcome);
        Assert.Contains("needs the core engine", run.Steps.Single(s => s.StepId == "s1").Message);
        Assert.Equal(ScoutStepOutcome.Failed, run.Steps.Single(s => s.StepId == "s3").Outcome);
        Assert.Equal(ScoutStepOutcome.Done, run.Steps.Single(s => s.StepId == "s4").Outcome);
        Assert.Contains(events, e => e.Message.Contains("needs the core engine", StringComparison.Ordinal));
    }

    [Fact]
    public void Scout_never_asks_the_core_to_act_on_the_Scout_program_itself_and_a_rule_may_not_watch_any_BruceEDR_program_to_act_on_it()
    {
        int sent = 0;
        var core = new HubScoutCoreActions((a, t) => { sent++; return new ActResultMessage { Id = a.Id, Ok = true, Message = "ok" }; });
        var self = Match(pid: Environment.ProcessId);

        Assert.False(core.Kill(self).Ok);
        Assert.False(core.MemoryDump(self, 64).Ok);
        Assert.Equal(0, sent);

        foreach (var own in new[] { "BruceEDR.exe", "BruceEDR.Gui.exe", "BruceEDR.Scout.exe", "BruceEDR.Forwarder.exe", "bruceedr.avbridge.exe" })
        {
            var cfg = new ScoutConfig { Mode = ScoutModes.Armed, Rules = new[] { Rule("r1", ScoutModes.Armed, own, Step("s1", ScoutActions.Kill)) } };
            Assert.Contains(ScoutValidation.Validate(cfg, new ScoutValidationContext()), i => i.Severity == ScoutIssueSeverity.Error && i.Message.Contains("protected", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void The_real_actuators_hand_the_six_process_steps_to_the_core_and_the_rest_stay_in_the_companion()
    {
        var asked = new List<string>();
        var core = new HubScoutCoreActions((a, t) => { asked.Add(a.Action); return new ActResultMessage { Id = a.Id, Ok = true, Message = "ok" }; });
        var actuators = new WindowsScoutActuators(core, ScoutEngineHosts.Service);
        var m = Match();

        actuators.Suspend(m); actuators.Kill(m); actuators.CollectTriage(m); actuators.MemoryDump(m, 100); actuators.FirewallBlock(m); actuators.QuarantineImage(m);

        Assert.Equal(new[] { "suspend", "kill", "triage", "memory-dump", "firewall-block", "quarantine-image" }, asked);
        Assert.Equal(ScoutEngineHosts.Service, actuators.Account);
    }

    // ------------------------------------------------------------------ the companion: its own watcher, the config, the events, the status file

    private sealed class FakeSource : IScoutProcessSource
    {
        public Action<Signal> Observe = _ => { };
        public bool Up = true;
        public int Releases;
        public string Description => "a fake process source";
        public bool Alive => Up;
        public string? Problem => Up ? null : "the fake source stopped";
        public void Dispose() => Releases++;
    }

    private sealed class Running : IAsyncDisposable
    {
        public required Task<int> Run;
        public required CancellationTokenSource Stop;
        public required ScoutCompanion Companion;
        public required FakeSource Source;
        public required CompanionPaths CompanionFiles;
        public required Action<BruceConfig> Reload;
        public async ValueTask DisposeAsync() { Stop.Cancel(); try { await Run.WaitAsync(TimeSpan.FromSeconds(10)); } catch { } }
    }

    private async Task<Running> StartCompanion(string pipe, BruceConfig? config, ScoutPaths paths, Func<CompanionContext, (BruceConfig?, string?)>? load = null,
        string? guard = null, FakeSource? source = null, TimeSpan? guardRetry = null)
    {
        source ??= new FakeSource();
        var parts = new ScoutCompanionParts
        {
            Paths = paths, ProcessSource = (observe, _) => { source.Observe = observe; return source; },
            Processes = new FakeProcessReader(), CommandFiles = new FakeCommandFiles(),
            LoadConfig = load ?? (_ => (config, null)), ConfigTrust = _ => null, WatchConfig = false, Background = false, InstallDirectory = _dir,
            GuardName = guard ?? "Local\\BruceEDR-Scout-Guard-" + Guid.NewGuid().ToString("N"), EngineHost = ScoutEngineHosts.Console,
            GuardRetry = guardRetry ?? TimeSpan.FromSeconds(30)
        };
        var companion = new ScoutCompanion(parts);
        var stop = new CancellationTokenSource();
        var files = TempPaths(Path.Combine(_dir, "companions-" + Guid.NewGuid().ToString("N")[..8]));
        var env = new CompanionRunnerEnvironment
        {
            Out = new StringWriter(), Error = new StringWriter(), In = new StringReader(""), Paths = files, PipeName = pipe, VerifyServer = _ => null,
            IsElevated = () => true, RunningAsService = () => false, ConsoleStop = stop.Token, BaseDirectory = _dir,
            StatusInterval = TimeSpan.FromMilliseconds(100), Version = "3.9.0"
        };
        var run = CompanionRunner.Run(new[] { "--console" }, companion, env);
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(files, "scout").Running, 8000), "the companion wrote no status file");
        return new Running { Run = run, Stop = stop, Companion = companion, Source = source, CompanionFiles = files, Reload = c => companion.ApplyConfigForTest(c) };
    }

    private static void Start(FakeSource s, int pid, string name)
        => s.Observe(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = name, ImagePath = @"C:\Users\x\Downloads\" + name, TimestampUtc = DateTime.UtcNow });

    [Fact]
    public async Task A_program_that_starts_is_seen_by_the_companions_own_watcher_acted_on_through_the_hub_and_reported_to_the_core()
    {
        var backend = new FakeBackend();
        using var hub = NewHub(backend);
        var cfg = Config(ScoutModes.Armed, Rule("r1", ScoutModes.Armed, "mimikatz.exe", Step("s1", ScoutActions.Notify), Step("s2", ScoutActions.Suspend), Step("s3", ScoutActions.Kill)));
        await using var c = await StartCompanion(hub.PipeName, cfg, NewPaths());
        Assert.True(await WaitAsync(() => hub.Status().Clients.Any(x => x.Name == "scout")), "the companion did not join the hub");

        Start(c.Source, 4242424, "mimikatz.exe");

        Assert.True(await WaitAsync(() => backend.Acts.Count >= 2, 10_000), "the process steps never reached the core");
        Assert.Equal(new[] { "suspend", "kill" }, backend.Acts.Select(a => a.Act.Action));
        Assert.Equal(4242424, backend.Acts[0].Act.Pid);
        Assert.NotNull(backend.Acts[0].Act.ProcessStartUtc);
        // Every Scout event reaches the core as an event of the companion called scout.
        Assert.True(await WaitAsync(() => backend.Events.Any(e => e.Event.Trigger == "Scout run finished"), 10_000));
        Assert.All(backend.Events.ToArray(), e => Assert.Equal("scout", e.Companion));
        Assert.Contains(backend.Events.ToArray(), e => e.Event.Trigger == "Scout match" && e.Event.Pid == 4242424);
        Assert.Contains(backend.Events.ToArray(), e => e.Event.Trigger == "Scout escalation");
        // And the status file says what happened, from the companion's own counters.
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(c.CompanionFiles, "scout").Status?.Counters.GetValueOrDefault("matches") >= 1, 8000));   // the file may not be written yet
        var status = CompanionStatusFile.Read(c.CompanionFiles, "scout").Status!;
        Assert.Equal("scout", status.Name);
        Assert.Contains("watching through a fake process source", status.Detail);
        Assert.Contains("1 armed", status.Detail);
    }

    [Fact]
    public async Task With_no_core_at_all_the_companion_still_matches_and_runs_the_steps_it_can_and_says_what_needs_the_core()
    {
        var cfg = Config(ScoutModes.Armed, Rule("r1", ScoutModes.Armed, "mimikatz.exe", Step("s1", ScoutActions.Suspend), Step("s2", ScoutActions.Log, message: "tripwire")));
        await using var c = await StartCompanion(RandomPipe(), cfg, NewPaths());

        Start(c.Source, 4242424, "mimikatz.exe");

        Assert.True(await WaitAsync(() => c.Companion.Engine!.History(5).Any(r => r.Steps.All(s => s.Outcome != ScoutStepOutcome.Pending && s.Outcome != ScoutStepOutcome.Running)), 10_000));
        var run = c.Companion.Engine!.History(5).Single();
        Assert.Contains("needs the core engine", run.Steps.Single(s => s.StepId == "s1").Message);
        Assert.Equal(ScoutStepOutcome.Done, run.Steps.Single(s => s.StepId == "s2").Outcome);
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(c.CompanionFiles, "scout").Status?.Counters.GetValueOrDefault("needsCore") >= 1, 8000));
        Assert.Equal("retrying", CompanionStatusFile.Read(c.CompanionFiles, "scout").Status!.Hub);
        Assert.True(File.Exists(c.CompanionFiles.LogFile("scout")));
        Assert.Contains("Scout match", LiveConfig.ReadLog(c.CompanionFiles.LogFile("scout")));        // the local record, with no core
    }

    [Fact]
    public async Task A_config_reload_reaches_the_engine_and_lowering_a_rule_cancels_what_was_waiting()
    {
        var armed = Rule("r1", ScoutModes.Armed, "mimikatz.exe", Step("s1", ScoutActions.Log, message: "now"), Step("s2", ScoutActions.Log, after: 60, message: "later"));
        await using var c = await StartCompanion(RandomPipe(), Config(ScoutModes.Armed, armed), NewPaths());
        Assert.Equal(1, c.Companion.Engine!.Status().ArmedRules);

        Start(c.Source, 4242424, "mimikatz.exe");
        Assert.True(await WaitAsync(() => c.Companion.Engine!.History(5).Any(r => r.Steps.Any(s => s.StepId == "s1" && s.Outcome == ScoutStepOutcome.Done)), 10_000));

        var lowered = Rule("r1", ScoutModes.DryRun, "mimikatz.exe", Step("s1", ScoutActions.Log, message: "now"), Step("s2", ScoutActions.Log, after: 60, message: "later"));
        c.Reload(Config(ScoutModes.Armed, lowered));

        Assert.Equal(0, c.Companion.Engine!.Status().ArmedRules);
        Assert.True(await WaitAsync(() => c.Companion.Engine!.History(5).Any(r => r.Steps.Any(s => s.StepId == "s2" && s.Outcome == ScoutStepOutcome.Cancelled)), 10_000));
        Assert.Contains("lowered the rule to a dry run", c.Companion.Engine!.History(5).Single().Steps.Single(s => s.StepId == "s2").Message);
    }

    [Fact]
    public async Task A_reload_the_core_would_refuse_for_trust_is_refused_here_too()
    {
        var armed = Rule("r1", ScoutModes.Armed, "mimikatz.exe", Step("s1", ScoutActions.Log));
        var parts = new ScoutCompanionParts
        {
            Paths = NewPaths(), ProcessSource = (_, _) => new FakeSource(), Processes = new FakeProcessReader(), CommandFiles = new FakeCommandFiles(),
            LoadConfig = _ => (Config(ScoutModes.Armed, armed), null), ConfigTrust = _ => "a standard user can write it", WatchConfig = false, Background = false,
            InstallDirectory = _dir, GuardName = "Local\\BruceEDR-Scout-Guard-" + Guid.NewGuid().ToString("N")
        };
        var companion = new ScoutCompanion(parts);
        var ctx = new CompanionContext(companion.Descriptor, Track(new CompanionClient(new CompanionClientOptions { Name = "scout", Version = "t", PipeName = RandomPipe(), VerifyServer = _ => null })),
            TempPaths(Path.Combine(_dir, "cf")), Path.Combine(_dir, "bruce.config.json"), _ => { }, _ => { }, CancellationToken.None, "t");
        await companion.StartAsync(ctx);
        Assert.Equal(1, companion.Engine!.Status().ArmedRules);

        companion.ApplyConfigForTest(Config(ScoutModes.Off));

        Assert.Equal(1, companion.Engine!.Status().ArmedRules);       // kept what it had
        await companion.StopAsync();
    }

    [Fact]
    public async Task A_companion_that_cannot_read_its_config_does_nothing_and_says_why_and_a_fixed_config_starts_it()
    {
        await using var c = await StartCompanion(RandomPipe(), null, NewPaths(), load: _ => (null, "the config is writable by standard users"));

        Assert.Null(c.Companion.Engine);
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(c.CompanionFiles, "scout").Status?.State == "degraded", 8000));
        var status = CompanionStatusFile.Read(c.CompanionFiles, "scout").Status!;
        Assert.Contains("cannot read its config, so it does nothing", status.LastProblem);
        Assert.Contains("writable by standard users", status.LastProblem);
        Start(c.Source, 4242424, "mimikatz.exe");               // nothing is watching: this goes nowhere
        Assert.Null(c.Companion.Engine);

        c.Reload(Config(ScoutModes.DryRun, Rule("r1", ScoutModes.DryRun, "mimikatz.exe", Step("s1", ScoutActions.Log))));

        Assert.NotNull(c.Companion.Engine);
        Assert.Equal(1, c.Companion.Engine!.Status().DryRunRules);
    }

    [Fact]
    public async Task Two_Scouts_never_run_at_once()
    {
        string guard = "Local\\BruceEDR-Scout-Guard-" + Guid.NewGuid().ToString("N");
        var cfg = Config(ScoutModes.DryRun, Rule("r1", ScoutModes.DryRun, "mimikatz.exe", Step("s1", ScoutActions.Log)));
        await using var first = await StartCompanion(RandomPipe(), cfg, NewPaths(), guard: guard);
        await using var second = await StartCompanion(RandomPipe(), cfg, NewPaths(), guard: guard);

        Assert.NotNull(first.Companion.Engine);
        Assert.Null(second.Companion.Engine);
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(second.CompanionFiles, "scout").Status?.State == "degraded", 8000));
        Assert.Contains("already running", CompanionStatusFile.Read(second.CompanionFiles, "scout").Status!.LastProblem);
    }

    [Fact]
    public async Task A_Scout_that_found_another_one_running_starts_when_that_one_ends()
    {
        string guard = "Local\\BruceEDR-Scout-Guard-" + Guid.NewGuid().ToString("N");
        var cfg = Config(ScoutModes.DryRun, Rule("r1", ScoutModes.DryRun, "mimikatz.exe", Step("s1", ScoutActions.Log)));
        var first = await StartCompanion(RandomPipe(), cfg, NewPaths(), guard: guard);
        await using var second = await StartCompanion(RandomPipe(), cfg, NewPaths(), guard: guard, guardRetry: TimeSpan.FromMilliseconds(100));
        Assert.Null(second.Companion.Engine);

        await first.DisposeAsync();

        Assert.True(await WaitAsync(() => second.Companion.Engine is not null, 20_000), "the second Scout never started");
        Assert.True(await WaitAsync(() => CompanionStatusFile.Read(second.CompanionFiles, "scout").Status?.State != "degraded", 20_000), "it still says it is degraded");
    }

    [Fact]
    public async Task Off_releases_the_watcher_and_a_reload_can_start_it_again()
    {
        await using var c = await StartCompanion(RandomPipe(), Config(ScoutModes.Off), NewPaths());
        Assert.False(c.Companion.Engine!.Status().Watching);
        Assert.Equal(ScoutStatus.OffReason, c.Companion.Engine.Status().NotWatchingReason);
        Assert.DoesNotContain("watching through", c.Companion.StatusDetail());
        var enabled = Config(ScoutModes.DryRun, Rule("r1", ScoutModes.DryRun, "test.exe", Step("s1", ScoutActions.Log)));
        c.Reload(enabled);
        Assert.True(c.Companion.Engine.Status().Watching);
        Assert.Equal(0, c.Source.Releases);
        c.Reload(Config(ScoutModes.Off));
        Assert.Equal(1, c.Source.Releases);
        Assert.False(c.Companion.Engine.Status().Watching);
        c.Reload(enabled);
        Assert.True(c.Companion.Engine.Status().Watching);
    }

    [Fact]
    public async Task A_watcher_that_stops_is_reported_as_not_watching_and_not_as_fine()
    {
        var cfg = Config(ScoutModes.Armed, Rule("r1", ScoutModes.Armed, "mimikatz.exe", Step("s1", ScoutActions.Log)));
        await using var c = await StartCompanion(RandomPipe(), cfg, NewPaths());
        Assert.True(c.Companion.Engine!.Status().Watching);

        c.Source.Up = false;

        var status = c.Companion.Engine.Status();
        Assert.False(status.Watching);
        Assert.Contains("process-start watcher stopped", status.NotWatchingReason);
        Assert.Contains("NOT WATCHING", c.Companion.StatusDetail());
    }

    [Fact]
    public async Task A_process_source_that_cannot_start_leaves_the_engine_up_for_the_lockdown_and_says_it_cannot_see_programs_start()
    {
        var parts = new ScoutCompanionParts
        {
            Paths = NewPaths(), ProcessSource = (_, _) => throw new InvalidOperationException("no process source could start"),
            Processes = new FakeProcessReader(), CommandFiles = new FakeCommandFiles(),
            LoadConfig = _ => (Config(ScoutModes.Armed, Rule("r1", ScoutModes.Armed, "mimikatz.exe", Step("s1", ScoutActions.Log))), null),
            WatchConfig = false, Background = false, InstallDirectory = _dir, GuardName = "Local\\BruceEDR-Scout-Guard-" + Guid.NewGuid().ToString("N")
        };
        var companion = new ScoutCompanion(parts);
        var warned = new List<string>();
        var ctx = new CompanionContext(companion.Descriptor, Track(new CompanionClient(new CompanionClientOptions { Name = "scout", Version = "t", PipeName = RandomPipe(), VerifyServer = _ => null })),
            TempPaths(Path.Combine(_dir, "cf2")), Path.Combine(_dir, "bruce.config.json"), _ => { }, warned.Add, CancellationToken.None, "t");

        await companion.StartAsync(ctx);

        var status = companion.Engine!.Status();
        Assert.False(status.Watching);
        Assert.Contains("cannot see programs start", ctx.DegradedReason);
        Assert.Contains("NOT WATCHING", companion.StatusDetail());
        await companion.StopAsync();
    }

    // ------------------------------------------------------------------ the doctor

    [Fact]
    public void The_Scout_doctor_names_a_config_it_cannot_trust_a_missing_core_and_a_lockdown_and_starts_nothing()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, "{ \"scout\": { \"mode\": \"armed\", \"rules\": [ { \"id\": \"r1\", \"mode\": \"armed\", \"names\": [\"mimikatz.exe\"], \"steps\": [ { \"id\": \"s1\", \"action\": \"Log\" } ] } ] } }");
        var (paths, _, _) = LockedPc();
        var o = new StringWriter();

        int rc = ScoutDoctor.Run(o, config, paths, coreReachable: () => false);

        string text = o.ToString();
        Assert.Equal(2, rc);                                                 // a config in the user's temp folder is never trusted
        Assert.Contains("will not run on this config", text);
        Assert.Contains("needs the core engine", text);
        Assert.Contains("A Scout lockdown is in force", text);
        Assert.Contains("--scout-unlock", text);
        Assert.DoesNotContain("\u2014", text);
        Assert.False(File.Exists(Path.Combine(_dir, "scout", "history.jsonl")));
    }

    [Fact]
    public void The_Scout_program_help_lists_its_commands_without_a_dash_the_release_script_rejects()
    {
        Assert.DoesNotContain("\u2014", ScoutCommandDispatch.Help);
        Assert.DoesNotContain("\u2013", ScoutCommandDispatch.Help);
    }
}
