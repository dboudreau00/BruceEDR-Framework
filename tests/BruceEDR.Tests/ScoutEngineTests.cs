using BruceEDR.Configuration;
using BruceEDR.Scout;
using Xunit;
using static BruceEDR.Tests.ScoutConfigTests;

namespace BruceEDR.Tests;

/// <summary>The Scout engine against fake actuators: matching, the schedule, the switches, cooldown, the cap, PowerOff.</summary>
public class ScoutEngineTests
{
    private static ScoutConfig Armed(params ScoutRuleConfig[] rules)
    {
        foreach (var r in rules) r.Mode = ScoutModes.Armed;
        return new ScoutConfig { Mode = ScoutModes.Armed, AllowHostActions = true, Rules = rules };
    }

    private static readonly DateTime Created = DateTime.UtcNow.AddSeconds(-1);

    // ------------------------------------------------------------------ matching

    [Theory]
    [InlineData("mimikatz.exe", true)]
    [InlineData("MIMIKATZ.EXE", true)]
    [InlineData("mimikatz.exe.txt", false)]
    [InlineData("xmimikatz.exe", false)]
    [InlineData("mimikatz", false)]
    public void Names_match_whole_and_without_case(string observed, bool runs)
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "mimikatz.exe" }, Step("s1", "Suspend"))));
        rig.Start(100, observed, Created);
        if (runs) { rig.WaitRuns(1); Assert.True(rig.Act.Called("Suspend 100")); }
        else { Thread.Sleep(400); Assert.Empty(rig.Act.Calls); }
    }

    [Fact]
    public void A_truncated_kernel_name_matches_only_after_the_full_name_is_read_off_the_owner_thread()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "credentialdumper.exe" }, Step("s1", "Suspend"))));
        rig.Reader.FullNames[200] = @"C:\x\credentialdumper.exe";
        rig.Reader.FullNames[201] = @"C:\x\credentialdumpers-helper.exe";
        int owner = Environment.CurrentManagedThreadId;
        rig.Start(200, "credentialdumpe", Created);   // 15 characters, the kernel's short name
        rig.Start(201, "credentialdumpe", Created);
        rig.WaitRuns(1);
        Thread.Sleep(300);
        Assert.True(rig.Act.Called("Suspend 200"));
        Assert.False(rig.Act.Called("Suspend 201"));
        Assert.Equal(2, rig.Reader.FullNameCalls);
        Assert.NotEqual(owner, rig.Reader.CallerThread);
    }

    [Fact]
    public void The_owner_thread_never_touches_the_process_reader_for_an_exact_hit()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Log"))));
        rig.Start(300, "a.exe", Created);
        rig.Start(301, "notepad.exe", Created);
        rig.WaitRuns(1);
        Assert.Equal(0, rig.Reader.FullNameCalls);
    }

    // ------------------------------------------------------------------ schedule

    [Fact]
    public void A_live_start_without_a_full_path_gets_the_path_read_from_the_process()
    {
        // The kernel's process-start event names the file only; QuarantineImage and BRUCE_SCOUT_IMAGE_PATH need the path.
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "q.exe" }, Step("s1", "Log"))));
        rig.Reader.FullNames[310] = @"C:\lab\q.exe";
        rig.Start(310, "q.exe", Created, image: "q.exe");
        rig.WaitRuns(1);
        var match = Assert.Single(rig.Events, e => e.Trigger == "Scout match");
        Assert.Equal(@"C:\lab\q.exe", match.Image);
    }

    [Fact]
    public void Steps_run_in_offset_then_list_order()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" },
            Step("late", "Kill", 1), Step("first", "Suspend", 0), Step("second", "CollectTriage", 0))));
        rig.Start(10, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Equal(new[] { "Suspend 10", "CollectTriage 10", "Kill 10" }, rig.Act.Calls.ToArray());
        var run = rig.Runs().Single();
        Assert.Equal(new[] { "first", "second", "late" }, run.Steps.Select(s => s.StepId));
        Assert.True(rig.StepOf(run, "late").StartedUtc >= run.TriggeredUtc.AddSeconds(0.9));
    }

    [Fact]
    public void A_slow_step_delays_its_own_run_and_not_another_rules_first_step()
    {
        var gate = new ManualResetEventSlim();
        using var rig = new ScoutRig(Armed(
            Rule("slow", new[] { "a.exe" }, Step("s1", "MemoryDump"), Step("s2", "Kill")),
            Rule("fast", new[] { "b.exe" }, Step("s1", "Suspend"))));
        rig.Act.OnCall = c => { if (c.StartsWith("MemoryDump")) gate.Wait(5000); };
        rig.Start(1, "a.exe", Created);
        Thread.Sleep(200);
        rig.Start(2, "b.exe", Created);
        var until = DateTime.UtcNow.AddSeconds(5);
        while (!rig.Act.Called("Suspend 2") && DateTime.UtcNow < until) Thread.Sleep(20);
        Assert.True(rig.Act.Called("Suspend 2"));
        Assert.False(rig.Act.Called("Kill 1"));
        gate.Set();
        rig.WaitRuns(2);
        var calls = rig.Act.Calls.ToArray();
        Assert.True(Array.IndexOf(calls, "Kill 1") > Array.IndexOf(calls, "MemoryDump 1 256"));
    }

    [Fact]
    public void At_most_four_runs_execute_and_the_queue_drops_past_sixteen_with_one_error()
    {
        var gate = new ManualResetEventSlim();
        var rule = Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"));
        var cfg = Armed(rule);
        cfg.CooldownSeconds = 0;
        using var rig = new ScoutRig(cfg);
        int running = 0, max = 0;
        rig.Act.OnCall = c =>
        {
            int now = Interlocked.Increment(ref running);
            lock (rig) max = Math.Max(max, now);
            gate.Wait(10_000);
            Interlocked.Decrement(ref running);
        };
        for (int i = 0; i < 4; i++) rig.Start(1000 + i, "a.exe", Created);
        Thread.Sleep(500);
        for (int i = 0; i < 26; i++) rig.Start(2000 + i, "a.exe", Created);
        var until = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < until && !rig.Events.Any(e => e.Level == "ERROR" && e.Message.Contains("dropped"))) Thread.Sleep(50);
        Assert.Single(rig.Events, e => e.Level == "ERROR" && e.Message.Contains("dropped"));
        // Four run, one waits for a slot, sixteen wait in the queue: of the 30 starts, 9 or 10 were dropped. The first report
        // may come while the starts are still arriving, so it counts at least one; the rest are reported a minute later.
        var report = rig.Events.Single(e => e.Level == "ERROR" && e.Message.Contains("dropped"));
        int reported = int.Parse(System.Text.RegularExpressions.Regex.Match(report.Message, @"dropped (\d+) match").Groups[1].Value);
        Assert.InRange(reported + rig.Engine.Dropped, 9, 10);
        gate.Set();
        rig.WaitRuns(20, 20_000);
        Assert.Equal(4, max);
    }

    [Fact]
    public void StopOnFailure_cancels_the_rest()
    {
        var fail = Step("s1", "Suspend"); fail.StopOnFailure = true;
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, fail, Step("s2", "Kill"), Step("s3", "Log"))));
        rig.Act.Answer = c => c.StartsWith("Suspend") ? ScoutActResult.Failed("denied") : ScoutActResult.Done("ok");
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        var run = rig.Runs().Single();
        Assert.Equal(ScoutStepOutcome.Failed, rig.StepOf(run, "s1").Outcome);
        Assert.All(new[] { "s2", "s3" }, id => Assert.Equal(ScoutStepOutcome.Cancelled, rig.StepOf(run, id).Outcome));
        Assert.Contains("an earlier step failed", rig.StepOf(run, "s2").Message);
        Assert.False(rig.Act.Called("Kill"));
    }

    [Fact]
    public void Host_level_actuators_never_run_at_the_same_time()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut")), Rule("r2", new[] { "b.exe" }, Step("s1", "IsolateHost")),
            Rule("r3", new[] { "c.exe" }, Step("s1", "LogOffUser")));
        cfg.MaxHostActionRunsPerHour = 20;
        using var rig = new ScoutRig(cfg);
        rig.Act.HostDelay = TimeSpan.FromMilliseconds(300);
        rig.Start(1, "a.exe", Created);
        rig.Start(2, "b.exe", Created);
        rig.Start(3, "c.exe", Created);
        rig.WaitRuns(3);
        Assert.Equal(1, rig.Act.MaxConcurrent);
    }

    // ------------------------------------------------------------------ safety

    [Theory]
    [InlineData("off", "off", "off")]
    [InlineData("off", "armed", "off")]
    [InlineData("dryrun", "off", "off")]
    [InlineData("dryrun", "dryrun", "dryrun")]
    [InlineData("dryrun", "armed", "dryrun")]
    [InlineData("armed", "off", "off")]
    [InlineData("armed", "dryrun", "dryrun")]
    [InlineData("armed", "armed", "armed")]
    [InlineData("armed", "armd", "dryrun")]
    [InlineData("bogus", "armed", "off")]
    public void The_global_and_rule_modes_take_the_lower(string global, string rule, string effective)
        => Assert.Equal(effective, ScoutPlanner.EffectiveMode(new ScoutConfig { Mode = global }, new ScoutRuleConfig { Mode = rule }));

    [Fact]
    public void A_dry_run_rule_runs_nothing_and_says_what_would_run()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"), Step("s2", "NetworkCut")));
        cfg.Rules[0].Mode = ScoutModes.DryRun;
        using var rig = new ScoutRig(cfg);
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Empty(rig.Act.Calls);
        var run = rig.Runs().Single();
        Assert.True(run.DryRun);
        Assert.All(run.Steps, s => Assert.Equal(ScoutStepOutcome.WouldRun, s.Outcome));
        Assert.Contains(rig.Events, e => e.Trigger == "Scout step would run (dry run)");
    }

    [Fact]
    public void Host_steps_are_skipped_without_allowHostActions_and_the_rest_runs()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"), Step("s2", "NetworkCut"), Step("s3", "Kill")));
        cfg.AllowHostActions = false;
        using var rig = new ScoutRig(cfg);
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        var run = rig.Runs().Single();
        Assert.Equal(ScoutStepOutcome.Skipped, rig.StepOf(run, "s2").Outcome);
        Assert.Contains("allowHostActions", rig.StepOf(run, "s2").Message);
        Assert.True(rig.Act.Called("Suspend 1") && rig.Act.Called("Kill 1"));
        Assert.False(rig.Act.Called("DisableAdapter"));
    }

    [Fact]
    public void Within_the_cooldown_a_second_copy_gets_only_the_process_steps()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Notify"), Step("s2", "Suspend"), Step("s3", "Kill"), Step("s4", "NetworkCut"))));
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        rig.Start(2, "a.exe", Created);
        rig.WaitRuns(2);
        var second = rig.Runs().First(r => r.Pid == 2);
        Assert.Equal(ScoutStepOutcome.Skipped, rig.StepOf(second, "s1").Outcome);
        Assert.Equal(ScoutStepOutcome.Skipped, rig.StepOf(second, "s4").Outcome);
        Assert.Contains("cooldown", rig.StepOf(second, "s4").Message);
        Assert.True(rig.Act.Called("Suspend 2") && rig.Act.Called("Kill 2"));
        Assert.Single(rig.Act.Calls, c => c.StartsWith("DisableAdapter"));
    }

    [Fact]
    public void The_hourly_cap_downgrades_host_steps_keeps_process_steps_and_survives_a_restart()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"), Step("s2", "LogOffUser")),
            Rule("r2", new[] { "b.exe" }, Step("s1", "Suspend"), Step("s2", "LogOffUser")));
        cfg.MaxHostActionRunsPerHour = 1;
        using var rig = new ScoutRig(cfg);
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        rig.Start(2, "b.exe", Created);
        rig.WaitRuns(2);
        var second = rig.Runs().First(r => r.Pid == 2);
        Assert.Equal(ScoutStepOutcome.WouldRun, rig.StepOf(second, "s2").Outcome);
        Assert.Equal(ScoutStepOutcome.Done, rig.StepOf(second, "s1").Outcome);
        Assert.Contains("hourly cap", second.DowngradedBecause);
        Assert.Contains(rig.Events, e => e.Level == "ERROR" && e.Message.Contains("hourly cap"));
        Assert.Single(rig.Act.Calls, c => c.StartsWith("LogOffUser"));

        rig.Restart();
        Assert.Equal(1, rig.Engine.HostActionRunsLastHour());
        Assert.Equal(1, rig.Engine.Status().HostActionRunsLastHour);
    }

    [Fact]
    public void Without_an_unlock_password_a_rule_that_needs_one_runs_dry_with_a_problem()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"), Step("s2", "NetworkCut"))), password: false);
        Assert.Contains(rig.Engine.Status().Problems, p => p.Contains("no unlock password is set"));
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Empty(rig.Act.Calls);
        var run = rig.Runs().Single();
        Assert.True(run.DryRun);
        Assert.Contains("no unlock password", run.DowngradedBecause);
        Assert.Contains(rig.Events, e => e.Level == "ERROR" && e.Message.Contains("no unlock password"));
    }

    [Fact]
    public void A_scout_folder_that_cannot_be_trusted_turns_unlockable_rules_into_dry_runs()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut"))));
        rig.FolderCheck = p => $"{p} is owned by DESKTOP\\student, not SYSTEM or Administrators";
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Empty(rig.Act.Calls);
        Assert.Contains(rig.Engine.Status().Problems, p => p.Contains("cannot be trusted"));
    }

    [Fact]
    public void A_match_without_a_start_time_refuses_process_steps()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"), Step("s2", "Log"))));
        rig.Start(1, "a.exe", created: null, rundown: true);   // a rundown without a creation time
        rig.WaitRuns(1);
        var run = rig.Runs().Single();
        Assert.Equal(ScoutStepOutcome.Failed, rig.StepOf(run, "s1").Outcome);
        Assert.Contains("start time could not be captured", rig.StepOf(run, "s1").Message);
        Assert.Equal(ScoutStepOutcome.Done, rig.StepOf(run, "s2").Outcome);
        Assert.Empty(rig.Act.Calls);
    }

    // ------------------------------------------------------------------ start-up and reload

    [Fact]
    public void The_rundown_runs_once_per_rule_and_a_reload_that_adds_a_name_scans_once()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend")));
        cfg.CooldownSeconds = 0;
        using var rig = new ScoutRig(cfg);
        rig.Start(1, "a.exe", Created, rundown: true);
        rig.Start(1, "a.exe", Created, rundown: true);
        rig.WaitRuns(1);
        Thread.Sleep(300);
        Assert.Single(rig.Act.Calls, c => c == "Suspend 1");
        Assert.True(rig.Runs().Single().FromStartupScan);

        rig.Reader.List.Add(new ScoutRunningProcess(5, "b.exe", @"C:\x\b.exe", Created));
        rig.Reader.List.Add(new ScoutRunningProcess(1, "a.exe", @"C:\x\a.exe", Created));
        var next = Armed(Rule("r1", new[] { "a.exe", "b.exe" }, Step("s1", "Suspend")));
        next.CooldownSeconds = 0;
        rig.Engine.Apply(next, new ResponseConfig());
        rig.WaitRuns(2);
        Thread.Sleep(300);
        Assert.Single(rig.Act.Calls, c => c == "Suspend 5");
        Assert.Single(rig.Act.Calls, c => c == "Suspend 1");
    }

    [Fact]
    public void A_reload_that_lowers_a_rule_cancels_its_pending_steps()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"), Step("s2", "Kill", 30)));
        using var rig = new ScoutRig(cfg);
        rig.Start(1, "a.exe", Created);
        var until = DateTime.UtcNow.AddSeconds(5);
        while (!rig.Act.Called("Suspend 1") && DateTime.UtcNow < until) Thread.Sleep(20);
        var lowered = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"), Step("s2", "Kill", 30)));
        lowered.Rules[0].Mode = ScoutModes.DryRun;
        rig.Engine.Apply(lowered, new ResponseConfig());
        rig.WaitRuns(1);
        var run = rig.Runs().Single();
        Assert.Equal(ScoutStepOutcome.Cancelled, rig.StepOf(run, "s2").Outcome);
        Assert.Contains("dry run", rig.StepOf(run, "s2").Message);
        Assert.False(rig.Act.Called("Kill"));
    }

    // ------------------------------------------------------------------ PowerOff

    [Fact]
    public void PowerOff_is_refused_on_a_physical_machine_from_a_running_match_and_early_after_boot()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "PowerOff")));
        cfg.CooldownSeconds = 0;
        using var rig = new ScoutRig(cfg);
        rig.Act.Facts = new HypervisorFacts { CpuIdSupported = true, HypervisorBit = true, HypervisorVendor = "Microsoft Hv", CreatePartitionsPrivilege = true,
            SmbiosManufacturer = "Dell Inc.", SmbiosProduct = "XPS 15" };
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Equal(ScoutStepOutcome.Failed, rig.Runs()[0].Steps[0].Outcome);
        Assert.Contains("not known to be a virtual machine", rig.Runs()[0].Steps[0].Message);

        rig.Act.Facts = new FakeScoutActuators().Facts;
        rig.Start(2, "a.exe", Created, rundown: true);
        rig.WaitRuns(2);
        var scan = rig.Runs().First(r => r.Pid == 2);
        Assert.Equal(ScoutStepOutcome.Skipped, scan.Steps[0].Outcome);
        Assert.Contains("already running", scan.Steps[0].Message);
        Assert.False(rig.Act.Called("PowerOff"));
    }

    [Fact]
    public void PowerOff_waits_ten_minutes_after_boot()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "PowerOff")));
        using var rig = new ScoutRig(cfg);
        rig.Act.UptimeValue = TimeSpan.FromMinutes(3);
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Equal(ScoutStepOutcome.Skipped, rig.Runs()[0].Steps[0].Outcome);
        Assert.False(rig.Act.Called("PowerOff"));
    }

    [Fact]
    public void The_PowerOff_override_needs_its_acknowledgement_and_immediate_picks_the_immediate_actuator()
    {
        var step = Step("s1", "PowerOff"); step.Immediate = true;
        var rule = Rule("r1", new[] { "a.exe" }, step);
        rule.PowerOffOnRunningMatch = true;
        var cfg = Armed(rule);
        cfg.CooldownSeconds = 0;
        using var rig = new ScoutRig(cfg);
        rig.Act.UptimeValue = TimeSpan.FromMinutes(2);

        // Without the acknowledgement: no power-off for a running match.
        rig.Start(1, "a.exe", Created, rundown: true);
        rig.WaitRuns(1);
        Assert.False(rig.Act.Called("PowerOff"));
        Assert.Contains(ScoutValidation.Validate(cfg, new ScoutValidationContext { PowerOffAcknowledged = false }),
            i => i.Severity == ScoutIssueSeverity.Error && i.Field == "powerOffOnRunningMatch");

        Assert.False(new ScoutPowerOffAckStore(rig.Paths).Acknowledge(new[] { true, true, false, true }, "test", DateTime.UtcNow).Ok);
        Assert.True(new ScoutPowerOffAckStore(rig.Paths).Acknowledge(new[] { true, true, true, true }, "test", DateTime.UtcNow).Ok);
        rig.Start(2, "a.exe", Created, rundown: true);
        rig.WaitRuns(2);
        Assert.True(rig.Act.Called("PowerOff immediate"));
        Assert.DoesNotContain(ScoutValidation.Validate(cfg, new ScoutValidationContext { PowerOffAcknowledged = true }),
            i => i.Severity == ScoutIssueSeverity.Error);
    }

    [Fact]
    public void Immediate_without_the_acknowledgement_uses_the_forced_request()
    {
        var step = Step("s1", "PowerOff"); step.Immediate = true;
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, step)));
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.True(rig.Act.Called("PowerOff forced"));
        Assert.False(rig.Act.Called("PowerOff immediate"));
    }

    [Fact]
    public void A_PowerOff_that_Windows_refuses_does_not_count_towards_the_boot_loop_breaker()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "PowerOff")));
        using var rig = new ScoutRig(cfg);
        rig.Act.Answer = c => c.StartsWith("PowerOff") ? ScoutActResult.Failed("the shutdown privilege could not be enabled") : ScoutActResult.Done(c + " done");
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.True(rig.Act.Called("PowerOff"));
        Assert.Empty(new ScoutBootLoop(rig.Paths).Read().PowerOffs);
    }

    [Fact]
    public void The_privilege_struct_has_the_layout_Windows_expects()
        => Assert.Equal(16, System.Runtime.InteropServices.Marshal.SizeOf<BruceEDR.Native.ScoutHostNative.TOKEN_PRIVILEGES>());

    [Fact]
    public void PowerOff_records_itself_before_the_actuator_and_the_loop_breaker_holds_only_PowerOff()
    {
        var rule = Rule("r1", new[] { "a.exe" }, Step("s1", "PowerOff"), Step("s2", "Suspend"));
        rule.BootLoopLimit = 2;
        var cfg = Armed(rule);
        cfg.CooldownSeconds = 0;
        using var rig = new ScoutRig(cfg);
        rig.Act.OnCall = c => { if (c.StartsWith("PowerOff")) Assert.NotEmpty(new ScoutBootLoop(rig.Paths).Read().PowerOffs); };
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.True(rig.Act.Called("PowerOff"));

        var loop = new ScoutBootLoop(rig.Paths);
        var t = DateTime.UtcNow;
        // Two earlier boots on which the rule powered off within 10 minutes, then this boot.
        var log = new ScoutBootLoop.Log
        {
            Boots = new[] { t.AddHours(-2), t.AddHours(-1) },
            PowerOffs = new[]
            {
                new ScoutBootLoop.PowerOffRecord { RuleId = "r1", BootUtc = t.AddHours(-2), TimeUtc = t.AddHours(-2).AddMinutes(1), MinutesSinceBoot = 1 },
                new ScoutBootLoop.PowerOffRecord { RuleId = "r1", BootUtc = t.AddHours(-1), TimeUtc = t.AddHours(-1).AddMinutes(1), MinutesSinceBoot = 1 }
            }
        };
        Security.SafePaths.ReplacePrivateFile(Path.Combine(rig.Paths.Root, "poweroffs.json"), System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(log,
            new System.Text.Json.JsonSerializerOptions { PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase }));
        rig.Act.UptimeValue = TimeSpan.FromMinutes(1);
        rig.Restart();
        rig.Engine.OnAgentStart();
        Assert.True(loop.IsHeld("r1"));
        Assert.Contains(rig.Events, e => e.Level == "ERROR" && e.Message.Contains("held back power-off for r1"));
        Assert.Single(rig.Engine.Status().PowerOffHeldBack);

        int before = rig.Act.Calls.Count(c => c.StartsWith("PowerOff"));
        rig.Act.UptimeValue = TimeSpan.FromHours(1);
        rig.Start(9, "a.exe", Created);
        rig.WaitRuns(2);
        var held = rig.Runs().First(r => r.Pid == 9);
        Assert.Equal(ScoutStepOutcome.WouldRun, rig.StepOf(held, "s1").Outcome);
        Assert.Contains("boot loop breaker", rig.StepOf(held, "s1").Message);
        Assert.Equal(ScoutStepOutcome.Done, rig.StepOf(held, "s2").Outcome);
        Assert.Equal(before, rig.Act.Calls.Count(c => c.StartsWith("PowerOff")));

        Assert.True(ScoutEngineService.For(rig.Engine, "test").RearmPowerOff("r1").Ok);
        Assert.False(loop.IsHeld("r1"));
    }

    [Fact]
    public void The_loop_breaker_counts_consecutive_boots_and_a_quiet_boot_resets_the_count()
    {
        var t = new DateTime(2026, 12, 9, 12, 0, 0, DateTimeKind.Utc);
        ScoutBootLoop.PowerOffRecord Off(DateTime boot) => new() { RuleId = "r1", BootUtc = boot, TimeUtc = boot.AddMinutes(2), MinutesSinceBoot = 2 };
        var b1 = t.AddHours(-3); var b2 = t.AddHours(-2); var b3 = t.AddHours(-1);
        var limits = new Dictionary<string, int> { ["r1"] = 2 };

        var log = new ScoutBootLoop.Log { Boots = new[] { b1, b2, b3, t }, PowerOffs = new[] { Off(b2), Off(b3) } };
        Assert.Equal(2, ScoutBootLoop.ConsecutiveBoots(log, "r1", new[] { b3, b2, b1 }));
        Assert.Single(ScoutBootLoop.Evaluate(log, t, limits, t).Added);

        // b3 was a boot without a power-off: the run of boots is over.
        var quiet = log with { PowerOffs = new[] { Off(b1), Off(b2) } };
        Assert.Equal(0, ScoutBootLoop.ConsecutiveBoots(quiet, "r1", new[] { b3, b2, b1 }));
        Assert.Empty(ScoutBootLoop.Evaluate(quiet, t, limits, t).Added);

        // One boot is under the limit of two.
        Assert.Empty(ScoutBootLoop.Evaluate(log with { PowerOffs = new[] { Off(b3) } }, t, limits, t).Added);
        // A late power-off (20 minutes after boot) is not a boot loop.
        var late = log with { PowerOffs = new[] { Off(b2), Off(b3) with { MinutesSinceBoot = 20 } } };
        Assert.Equal(0, ScoutBootLoop.ConsecutiveBoots(late, "r1", new[] { b3, b2, b1 }));
        // A re-arm after the boots starts the count again.
        var rearmed = log with { Rearms = new[] { new ScoutBootLoop.Rearm { RuleId = "r1", TimeUtc = b3.AddMinutes(5) } } };
        Assert.Equal(0, ScoutBootLoop.ConsecutiveBoots(rearmed, "r1", new[] { b3, b2, b1 }));
    }

    // ------------------------------------------------------------------ hypervisor, devices, adapters

    [Fact]
    public void Hypervisor_detection_fails_closed()
    {
        var guest = new HypervisorFacts { CpuIdSupported = true, HypervisorBit = true, HypervisorVendor = "Microsoft Hv", CreatePartitionsPrivilege = false,
            SmbiosManufacturer = "Microsoft Corporation", SmbiosProduct = "Virtual Machine" };
        Assert.True(ScoutChoices.IsVirtualMachine(guest, out _));
        Assert.False(ScoutChoices.IsVirtualMachine(guest with { CreatePartitionsPrivilege = true, SmbiosManufacturer = "LENOVO", SmbiosProduct = "20XW" }, out var root));
        Assert.Contains("root partition", root);
        Assert.False(ScoutChoices.IsVirtualMachine(guest with { SmbiosManufacturer = "Dell Inc.", SmbiosProduct = "OptiPlex" }, out var disagree));
        Assert.Contains("disagree", disagree);
        Assert.False(ScoutChoices.IsVirtualMachine(guest with { CpuIdSupported = false }, out _));
        Assert.False(ScoutChoices.IsVirtualMachine(guest with { HypervisorVendor = "Unknown" }, out _));
        Assert.False(ScoutChoices.IsVirtualMachine(guest with { CreatePartitionsPrivilege = null }, out _));
        Assert.True(ScoutChoices.IsVirtualMachine(new HypervisorFacts { CpuIdSupported = true, HypervisorBit = true, HypervisorVendor = "KVMKVMKVM",
            SmbiosManufacturer = "QEMU", SmbiosProduct = "Standard PC (Q35 + ICH9, 2009)" }, out _));
    }

    [Fact]
    public void The_smbios_parser_reads_the_system_structure()
    {
        var table = new List<byte>();
        // type 0 (BIOS) with one string, then type 1 (system) with manufacturer=1, product=2.
        table.AddRange(new byte[] { 0, 4, 0, 0 }); table.AddRange(System.Text.Encoding.ASCII.GetBytes("Phoenix\0\0"));
        table.AddRange(new byte[] { 1, 8, 1, 0, 1, 2, 0, 0 }); table.AddRange(System.Text.Encoding.ASCII.GetBytes("VMware, Inc.\0VMware7,1\0\0"));
        table.AddRange(new byte[] { 127, 4, 2, 0, 0, 0 });
        var raw = new byte[8 + table.Count];
        BitConverter.GetBytes(table.Count).CopyTo(raw, 4);
        table.CopyTo(raw, 8);
        Assert.Equal(("VMware, Inc.", "VMware7,1"), ScoutChoices.ParseSmbiosSystem(raw));
        Assert.Equal((null, null), ScoutChoices.ParseSmbiosSystem(new byte[] { 1, 2, 3 }));
    }

    [Fact]
    public void UsbLock_picks_only_storage_drivers_never_input_composite_or_hub_nodes()
    {
        var chosen = ScoutChoices.StorageDevices(new FakeScoutActuators().DeviceList);
        Assert.Equal(new[] { "USBSTOR", "UASPStor" }, chosen.Select(d => d.Service));
        Assert.DoesNotContain(chosen, d => d.Class is "HIDClass" or "Keyboard" || d.Service is "usbccgp" or "USBHUB3");
    }

    [Fact]
    public void UsbLock_is_refused_when_windows_runs_from_usb()
    {
        var u = Step("s1", "UsbLock"); u.IncludeConnected = true;
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, u)));
        rig.Act.DiskOnUsb = true;
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Equal(ScoutStepOutcome.Failed, rig.Runs()[0].Steps[0].Outcome);
        Assert.Contains("unbootable", rig.Runs()[0].Steps[0].Message);
        Assert.False(rig.Act.Called("SetServiceStart"));
        Assert.False(rig.Act.Called("DisableDevice"));
    }

    [Fact]
    public void UsbLock_disables_only_storage_and_records_it_for_unlock()
    {
        var u = Step("s1", "UsbLock"); u.IncludeConnected = true; u.DenyRemovableStorage = true;
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, u)));
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Equal(ScoutStepOutcome.Done, rig.Runs()[0].Steps[0].Outcome);
        Assert.Equal(new[] { @"USBSTOR\DISK&VEN_SANDISK\1234", @"SCSI\DISK&VEN_SAMSUNG&PROD_T7\5678" }, rig.Act.DisabledDevices.ToArray());
        Assert.Equal(4, rig.Act.Services["USBSTOR"]);
        Assert.Equal(4, rig.Act.Services["UASPStor"]);
        Assert.Equal(6, rig.Act.Policy.Count);
        var lockdown = rig.Engine.Status().Lockdown;
        Assert.NotNull(lockdown);
        Assert.Equal(10, lockdown!.Changes.Count);
    }

    [Fact]
    public void NetworkCut_chooses_hardware_adapters_and_fails_for_an_unknown_name()
    {
        var all = new FakeScoutActuators().AdapterList;
        Assert.Equal(new[] { "Ethernet0" }, ScoutChoices.AdaptersToCut(all, null, out _).Select(a => a.Alias));
        var down = all.Select(a => a with { AdminUp = a.Alias != "Ethernet0" }).ToList();
        Assert.Empty(ScoutChoices.AdaptersToCut(down, null, out _));
        Assert.Equal(new[] { "vEthernet (WSL)" }, ScoutChoices.AdaptersToCut(all, new[] { "22222222-2222-2222-2222-222222222222" }, out _).Select(a => a.Alias));
        ScoutChoices.AdaptersToCut(all, new[] { "Wi-Fi" }, out var missing);
        Assert.Equal(new[] { "Wi-Fi" }, missing);
    }

    [Fact]
    public void The_if_row_struct_has_the_native_size()
        => Assert.Equal(1352, System.Runtime.InteropServices.Marshal.SizeOf<Native.ScoutNative.MIB_IF_ROW2>());

    // ------------------------------------------------------------------ monitor mode

    [Fact]
    public void An_armed_rule_acts_while_the_engine_is_in_monitor_mode()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"))));
        var response = new ResponseConfig { Mode = ResponseModes.Monitor };
        Assert.False(response.IsEnforcing);
        rig.Engine.Apply(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"))), response);
        rig.Start(7, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.True(rig.Act.Called("Suspend 7"));
    }
}
