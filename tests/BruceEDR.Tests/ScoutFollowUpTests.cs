using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Scout;
using BruceEDR.ScoutExe;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;
using static BruceEDR.Tests.ScoutConfigTests;

namespace BruceEDR.Tests;

/// <summary>
/// Scout when the settings, the clock or the lockdown change under a run: what is called off, what still counts, and what it says. All of it
/// against fakes and temp folders.
/// </summary>
public class ScoutFollowUpTests
{
    private static ScoutConfig Armed(params ScoutRuleConfig[] rules)
    {
        foreach (var r in rules) r.Mode = ScoutModes.Armed;
        return new ScoutConfig { Mode = ScoutModes.Armed, AllowHostActions = true, MaxHostActionRunsPerHour = 20, Rules = rules };
    }

    private static readonly DateTime Created = DateTime.UtcNow.AddSeconds(-1);

    private static void Until(Func<bool> condition, string what)
    {
        var limit = System.Diagnostics.Stopwatch.StartNew();
        while (!condition() && limit.Elapsed < TimeSpan.FromSeconds(60)) Thread.Sleep(10);
        Assert.True(condition(), what);
    }

    // ------------------------------------------------------------------ a rule that is lowered

    [Theory]
    [InlineData(ScoutModes.DryRun, false)]
    [InlineData(ScoutModes.Off, false)]
    [InlineData(ScoutModes.DryRun, true)]       // lowered and armed again before the slot frees: what was called off stays called off
    public void A_match_that_waits_for_a_slot_does_nothing_once_Scout_was_lowered(string lowered, bool armedAgain)
    {
        ScoutConfig Rules() => Armed(Rule("busy", new[] { "a.exe" }, Step("s1", "MemoryDump")), Rule("cut", new[] { "b.exe" }, Step("s1", "Suspend"), Step("s2", "NetworkCut")));
        using var gate = new ManualResetEventSlim();
        using var rig = new ScoutRig(Rules());
        rig.Act.OnCall = c => { if (c.StartsWith("MemoryDump")) gate.Wait(TimeSpan.FromSeconds(60)); };
        for (int pid = 1; pid <= 4; pid++) rig.Start(pid, "a.exe", Created);
        Until(() => rig.Act.Calls.Count(c => c.StartsWith("MemoryDump")) == 4, "the four slots did not fill");
        rig.Start(5, "b.exe", Created);
        Until(() => rig.Events.Any(e => e.Trigger == "Scout match" && e.Pid == 5), "the fifth match was not taken up");

        var next = Rules();
        next.Mode = lowered;
        rig.Engine.Apply(next, new ResponseConfig());
        if (armedAgain) rig.Engine.Apply(Rules(), new ResponseConfig());
        gate.Set();
        rig.WaitRuns(5);

        Assert.False(rig.Act.Called("Suspend 5"));
        Assert.Empty(rig.Act.DisabledAdapters);
        var run = rig.Runs().First(r => r.Pid == 5);
        Assert.All(run.Steps, s => Assert.Equal(ScoutStepOutcome.Cancelled, s.Outcome));
        Assert.Contains("config reload", run.Steps[0].Message);
    }

    [Fact]
    public void A_machine_wide_step_that_waits_for_another_one_is_called_off_when_Scout_is_lowered_meanwhile()
    {
        ScoutConfig Rules() => Armed(Rule("first", new[] { "a.exe" }, Step("s1", "LogOffUser")), Rule("cut", new[] { "b.exe" }, Step("s0", "Suspend"), Step("s1", "NetworkCut")));
        using var gate = new ManualResetEventSlim();
        using var rig = new ScoutRig(Rules());
        rig.Act.OnCall = c => { if (c.StartsWith("LogOffUser")) gate.Wait(TimeSpan.FromSeconds(60)); };
        rig.Start(1, "a.exe", Created);
        Until(() => rig.Act.Called("LogOffUser"), "the first step did not start");
        rig.Start(2, "b.exe", Created);
        Until(() => rig.Runs().Any(r => r.Pid == 2 && r.Steps[0].Outcome == ScoutStepOutcome.Done), "the second run did not reach its machine-wide step");
        var next = Rules();
        next.Mode = ScoutModes.DryRun;
        rig.Engine.Apply(next, new ResponseConfig());
        gate.Set();
        rig.WaitRuns(2);

        Assert.Empty(rig.Act.DisabledAdapters);
        Assert.Equal(ScoutStepOutcome.Cancelled, rig.StepOf(rig.Runs().First(r => r.Pid == 2), "s1").Outcome);
    }

    // ------------------------------------------------------------------ cooldown and cap against the clock

    [Fact]
    public void A_clock_set_back_neither_stretches_the_cooldown_nor_makes_a_wanted_step_wait()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut"), Step("s2", "LogOffUser", 1)));
        cfg.CooldownSeconds = 1;
        using var rig = new ScoutRig(cfg);
        var ahead = TimeSpan.FromHours(5);
        rig.Clock = () => DateTime.UtcNow + ahead;
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        ahead = TimeSpan.Zero;                                         // Windows Time put the clock right
        Thread.Sleep(1200);                                            // the cooldown itself is over
        rig.Start(2, "a.exe", Created);
        rig.WaitRuns(2);
        Assert.DoesNotContain(rig.Runs().First(r => r.Pid == 2).Steps, s => s.Message.Contains("cooldown"));
    }

    [Fact]
    public void A_clock_set_ahead_does_not_end_the_cooldown_early()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Suspend"), Step("s2", "LogOffUser")));
        cfg.CooldownSeconds = 3600;
        using var rig = new ScoutRig(cfg);
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        rig.Clock = () => DateTime.UtcNow.AddHours(5);
        rig.Start(2, "a.exe", Created);
        rig.WaitRuns(2);
        Assert.Contains("cooldown", rig.StepOf(rig.Runs().First(r => r.Pid == 2), "s2").Message);
        Assert.Equal(1, rig.Engine.HostActionRunsLastHour());
        Assert.Single(rig.Act.Calls, c => c.StartsWith("LogOffUser"));
    }

    [Fact]
    public void A_rule_armed_right_after_its_dry_run_acts_in_full()
    {
        ScoutConfig Rules() => Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Notify"), Step("s2", "Suspend"), Step("s3", "NetworkCut")));
        var dry = Rules();
        dry.Mode = ScoutModes.DryRun;
        using var rig = new ScoutRig(dry);
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        rig.Engine.Apply(Rules(), new ResponseConfig());
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(2);
        Assert.All(rig.Runs().First(r => !r.DryRun).Steps, s => Assert.Equal(ScoutStepOutcome.Done, s.Outcome));
        rig.Start(2, "a.exe", Created);                                // and the real run started the cooldown as ever
        rig.WaitRuns(3);
        Assert.Contains("cooldown", rig.StepOf(rig.Runs().First(r => r.Pid == 2), "s3").Message);
    }

    // ------------------------------------------------------------------ the boot loop breaker against the clock

    private static readonly DateTime Noon = new(2026, 12, 9, 12, 0, 0, DateTimeKind.Utc);
    private static readonly Dictionary<string, int> TwoBoots = new() { ["r1"] = 2 };

    private static ScoutPaths BootPaths(string dir) => new(Path.Combine(dir, "scout"), "Local\\BruceEDR-Scout-Test-" + Guid.NewGuid().ToString("N"), p => { Directory.CreateDirectory(p); return null; });

    [Theory]
    [InlineData("right")]
    [InlineData("slow at start")]        // three minutes behind until Windows Time runs
    [InlineData("fast at start")]
    [InlineData("stuck")]                // a flat battery: every start says the same time
    [InlineData("a day back each time")]
    [InlineData("ahead once")]           // the first boot ran five hours ahead
    public void The_loop_breaker_holds_back_whatever_the_clock_does(string clock)
    {
        string dir = Links.NewDir();
        try
        {
            var paths = BootPaths(dir);
            int heldAt = 0;
            for (int boot = 1; boot <= 6 && heldAt == 0; boot++)
            {
                DateTime up = Noon.AddMinutes(5 * boot);
                (DateTime start, DateTime off) = clock switch
                {
                    "slow at start" => (up.AddMinutes(-3), up),
                    "fast at start" => (up.AddMinutes(3), up),
                    "stuck" => (Noon, Noon),
                    "a day back each time" => (Noon.AddDays(-boot), Noon.AddDays(-boot)),
                    "ahead once" => boot == 1 ? (up.AddHours(5), up.AddHours(5)) : (up, up),
                    _ => (up, up)
                };
                var loop = new ScoutBootLoop(paths);                   // a new program at each boot
                loop.OnAgentStart(start.AddMinutes(1), TimeSpan.FromMinutes(1), TwoBoots);
                if (loop.IsHeld("r1")) { heldAt = boot; break; }
                loop.RecordPowerOff("r1", off.AddMinutes(2), TimeSpan.FromMinutes(2));
            }
            Assert.Equal(3, heldAt);
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void A_power_off_on_a_boot_nobody_recorded_counts_and_a_quiet_boot_still_ends_the_count()
    {
        string dir = Links.NewDir();
        try
        {
            var paths = BootPaths(dir);
            // The rule was added by a reload, so the start recorded no boot.
            new ScoutBootLoop(paths).RecordPowerOff("r1", Noon.AddMinutes(2), TimeSpan.FromMinutes(2));
            var second = new ScoutBootLoop(paths);
            Assert.Empty(second.OnAgentStart(Noon.AddMinutes(11), TimeSpan.FromMinutes(1), TwoBoots));
            second.RecordPowerOff("r1", Noon.AddMinutes(12), TimeSpan.FromMinutes(2));
            Assert.Single(new ScoutBootLoop(paths).OnAgentStart(Noon.AddMinutes(21), TimeSpan.FromMinutes(1), TwoBoots));

            Assert.True(second.RearmRule("r1", Noon.AddMinutes(22)).Ok);
            second = new ScoutBootLoop(paths);
            second.OnAgentStart(Noon.AddMinutes(31), TimeSpan.FromMinutes(1), TwoBoots);
            second.RecordPowerOff("r1", Noon.AddMinutes(32), TimeSpan.FromMinutes(2));
            new ScoutBootLoop(paths).OnAgentStart(Noon.AddMinutes(41), TimeSpan.FromMinutes(1), TwoBoots);      // quiet
            Assert.Empty(new ScoutBootLoop(paths).OnAgentStart(Noon.AddHours(3), TimeSpan.FromMinutes(1), TwoBoots));
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void A_rearm_made_while_the_clock_was_ahead_does_not_blind_the_loop_breaker()
    {
        string dir = Links.NewDir();
        try
        {
            var paths = BootPaths(dir);
            Assert.True(new ScoutBootLoop(paths).RearmRule("r1", Noon.AddHours(5)).Ok);
            for (int boot = 1; boot <= 2; boot++)
            {
                var loop = new ScoutBootLoop(paths);
                Assert.Empty(loop.OnAgentStart(Noon.AddMinutes(5 * boot + 1), TimeSpan.FromMinutes(1), TwoBoots));
                loop.RecordPowerOff("r1", Noon.AddMinutes(5 * boot + 2), TimeSpan.FromMinutes(2));
            }
            Assert.Single(new ScoutBootLoop(paths).OnAgentStart(Noon.AddMinutes(16), TimeSpan.FromMinutes(1), TwoBoots));
        }
        finally { Links.Clean(dir); }
    }

    [Theory]
    [InlineData(5)]
    [InlineData(1)]
    public void A_power_off_after_a_rearm_later_in_the_same_boot_counts_and_counts_once(int rearmedAtMinute)
    {
        string dir = Links.NewDir();
        try
        {
            var paths = BootPaths(dir);
            var first = new ScoutBootLoop(paths);
            first.OnAgentStart(Noon.AddMinutes(1), TimeSpan.FromMinutes(1), TwoBoots);
            first.RecordPowerOff("r1", Noon.AddSeconds(30), TimeSpan.FromSeconds(30));           // before the re-arm: forgotten
            Assert.True(first.RearmRule("r1", Noon.AddMinutes(rearmedAtMinute)).Ok);
            first.RecordPowerOff("r1", Noon.AddMinutes(rearmedAtMinute + 1), TimeSpan.FromMinutes(rearmedAtMinute + 1));

            var second = new ScoutBootLoop(paths);
            Assert.Empty(second.OnAgentStart(Noon.AddMinutes(21), TimeSpan.FromMinutes(1), TwoBoots));      // one boot so far
            second.RecordPowerOff("r1", Noon.AddMinutes(22), TimeSpan.FromMinutes(2));

            var hold = Assert.Single(new ScoutBootLoop(paths).OnAgentStart(Noon.AddMinutes(41), TimeSpan.FromMinutes(1), TwoBoots));
            Assert.Equal(2, hold.Count);
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public async Task The_loop_breaker_decides_before_the_watcher_can_report_a_program()
    {
        string dir = Links.NewDir();
        var paths = BootPaths(dir);
        for (int boot = 1; boot <= 2; boot++)
        {
            var loop = new ScoutBootLoop(paths);
            DateTime at = DateTime.UtcNow.AddHours(-10 + boot);
            loop.OnAgentStart(at.AddMinutes(1), TimeSpan.FromMinutes(1), TwoBoots);
            loop.RecordPowerOff("r1", at.AddMinutes(2), TimeSpan.FromMinutes(2));
        }
        bool? heldWhenWatching = null;
        var act = new FakeScoutActuators { UptimeValue = TimeSpan.FromMinutes(1) };
        var companion = new ScoutCompanion(new ScoutCompanionParts
        {
            Paths = paths, Actuators = (_, _) => act, Processes = new FakeProcessReader(), CommandFiles = new FakeCommandFiles(), InstallDirectory = dir,
            ProcessSource = (_, _) => { heldWhenWatching = new ScoutBootLoop(paths).IsHeld("r1"); throw new InvalidOperationException("the test needs no source"); },
            LoadConfig = _ => (new BruceConfig { Scout = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "PowerOff"))) }, null),
            WatchConfig = false, Background = true, GuardName = "Local\\BruceEDR-Scout-Guard-" + Guid.NewGuid().ToString("N"), EngineHost = ScoutEngineHosts.Console
        });
        using var client = new CompanionClient(new CompanionClientOptions { Name = "scout", PipeName = RandomPipe(), Subscribe = false });
        try
        {
            await companion.StartAsync(new CompanionContext(companion.Descriptor, client, TempPaths(Path.Combine(dir, "companions")), Path.Combine(dir, "c.json"),
                _ => { }, _ => { }, CancellationToken.None, "test"));
            Assert.True(heldWhenWatching);
        }
        finally { await companion.StopAsync(); Links.Clean(dir); }
    }

    // ------------------------------------------------------------------ a second match during a lockdown

    [Fact]
    public void A_second_match_during_a_lockdown_says_what_already_holds()
    {
        var cut = Step("s1", "NetworkCut"); cut.StopOnFailure = true;
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, cut, Step("s2", "IsolateHost"), Step("s3", "RequireUnlock"), Step("s4", "MessageUser")));
        cfg.CooldownSeconds = 0;
        using var rig = new ScoutRig(cfg);
        for (int pid = 1; pid <= 3; pid++)
        {
            rig.Start(pid, "a.exe", Created);
            rig.WaitRuns(pid);
            rig.Act.AdapterList[0] = rig.Act.AdapterList[0] with { AdminUp = false };       // as Windows lists a disabled adapter
        }
        var run = rig.Runs().First(r => r.Pid == 3);
        Assert.All(run.Steps, s => Assert.Equal(ScoutStepOutcome.Done, s.Outcome));
        Assert.Contains("already cut by this lockdown", rig.StepOf(run, "s1").Message);
        Assert.Contains("unlock lifts it", rig.StepOf(run, "s2").Message);
        Assert.Contains("already in a lockdown", rig.StepOf(run, "s3").Message);
        var state = new ScoutLockdownStore(rig.Paths).TryRead(out _)!;
        Assert.Single(state.Entries, e => e.Kind == LockdownKinds.Marker);
        Assert.Single(state.Entries, e => e.Kind == LockdownKinds.Isolation);
        Assert.Single(state.Entries, e => e.Kind == LockdownKinds.Adapter);
    }

    [Theory]
    [InlineData("Ethernet0")]
    [InlineData("11111111-1111-1111-1111-111111111111")]
    public void A_named_adapter_this_lockdown_cut_is_still_known_when_Windows_no_longer_lists_it(string name)
    {
        var cut = Step("s1", "NetworkCut"); cut.Adapters = new[] { name }; cut.StopOnFailure = true;
        var both = Step("s1", "NetworkCut"); both.Adapters = new[] { name, "vEthernet (WSL)" };
        var wrong = Step("s1", "NetworkCut"); wrong.Adapters = new[] { name, "Wi-Fi 9" };
        var cfg = Armed(Rule("one", new[] { "a.exe" }, cut, Step("s2", "MessageUser")), Rule("two", new[] { "b.exe" }, both), Rule("three", new[] { "c.exe" }, wrong));
        cfg.CooldownSeconds = 0;
        using var rig = new ScoutRig(cfg);
        rig.Act.HideDisabledAdapters = true;
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        rig.Start(2, "a.exe", Created);
        rig.WaitRuns(2);
        var again = rig.Runs().First(r => r.Pid == 2);
        Assert.Contains("already cut by this lockdown", rig.StepOf(again, "s1").Message);
        Assert.All(again.Steps, s => Assert.Equal(ScoutStepOutcome.Done, s.Outcome));

        rig.Start(3, "c.exe", Created);                                // a name nobody has is still a refusal
        rig.WaitRuns(3);
        Assert.Contains("no adapter is named 'Wi-Fi 9'", rig.StepOf(rig.Runs().First(r => r.Pid == 3), "s1").Message);
        rig.Start(4, "b.exe", Created);                                // and one that is still up is cut
        rig.WaitRuns(4);
        Assert.Equal(ScoutStepOutcome.Done, rig.StepOf(rig.Runs().First(r => r.Pid == 4), "s1").Outcome);
        Assert.Equal(2, rig.Act.DisabledAdapters.Count);

        // Switched on by hand and gone from the list (taken out, renamed): that is not a cut that holds.
        rig.Act.EnableAdapter(rig.Act.AdapterList[0].InterfaceGuid, "Ethernet0");
        rig.Act.AdapterList.RemoveAt(0);
        rig.Start(5, "a.exe", Created);
        rig.WaitRuns(5);
        Assert.Equal(ScoutStepOutcome.Failed, rig.StepOf(rig.Runs().First(r => r.Pid == 5), "s1").Outcome);
    }

    [Fact]
    public void An_adapter_switched_on_again_during_a_lockdown_is_cut_again_and_a_cut_that_does_not_hold_is_not_called_one()
    {
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut")));
        cfg.CooldownSeconds = 0;
        using var rig = new ScoutRig(cfg);
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        rig.Act.EnableAdapter(rig.Act.AdapterList[0].InterfaceGuid, "Ethernet0");             // by hand; still up in the list
        rig.Start(2, "a.exe", Created);
        rig.WaitRuns(2);
        Assert.Equal(2, rig.Act.Calls.Count(c => c.StartsWith("DisableAdapter")));

        rig.Act.EnableAdapter(rig.Act.AdapterList[0].InterfaceGuid, "Ethernet0");
        rig.Act.AdapterList[0] = rig.Act.AdapterList[0] with { AdminUp = false };             // not disabled by anybody, yet not up either
        rig.Start(3, "a.exe", Created);
        rig.WaitRuns(3);
        Assert.Equal(ScoutStepOutcome.Failed, rig.StepOf(rig.Runs().First(r => r.Pid == 3), "s1").Outcome);
    }

    // ------------------------------------------------------------------ words that match what happens

    [Fact]
    public void A_mistyped_rule_mode_is_a_dry_run_everywhere_and_a_number_out_of_range_says_the_rule_does_not_load()
    {
        var typed = Rule("typo", new[] { "a.exe" }, Step("s1", "Kill"));
        var late = Rule("late", new[] { "b.exe" }, Step("s1", "Kill", 5000));
        var who = Step("s1", "LockSession"); who.Sessions = "everyone";
        var cfg = Armed(typed, late, Rule("who", new[] { "c.exe" }, who));
        typed.Mode = "armd";
        cfg.AllowHostActions = true;
        using var rig = new ScoutRig(cfg);
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        rig.Start(2, "b.exe", Created);

        Assert.True(rig.Runs().Single().DryRun);
        Assert.Equal(ScoutStepOutcome.WouldRun, rig.Runs().Single().Steps[0].Outcome);
        var status = rig.Engine.Status();
        Assert.Equal((0, 1, 2), (status.ArmedRules, status.DryRunRules, status.InvalidRules));
        Assert.Contains(status.Problems, x => x.Contains("'armd'") && x.Contains("only logs what it would do"));
        var issues = ScoutValidation.Validate(cfg);
        Assert.DoesNotContain(issues, i => i.RuleId is "late" or "who" && i.Message.Contains("using "));
        Assert.Contains(issues, i => i.RuleId == "late" && i.Message.Contains("the rule does not load"));
        Assert.Contains(issues, i => i.RuleId == "who" && i.Message.Contains("the rule does not load"));
        Assert.DoesNotContain("does not load", ScoutPlanner.Plan(new ScoutGateContext { Scout = cfg, Rule = typed }, "a.exe", issues).Blocked);
        Assert.Empty(rig.Act.Calls);
    }

    [Theory]
    [InlineData("Scout cannot read its config, so it does nothing: the file is not valid")]
    [InlineData("another BruceEDR Scout is already running on this PC")]
    public void When_the_running_Scout_said_why_it_does_nothing_the_app_says_that_too(string problem)
    {
        string dir = Links.NewDir();
        try
        {
            string path = Path.Combine(dir, "armed.json");
            ConfigLoader.Save(new BruceConfig { Scout = Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "Kill"))) }, path);
            var svc = ScoutService.Offline(path, BootPaths(dir), null, null, "test", companion: () => new CompanionStatusReading(CompanionFreshness.Fresh,
                new CompanionStatus { Name = "scout", State = CompanionStates.Degraded, LastProblem = problem }, null));
            Assert.Contains(problem, svc.Status().NotWatchingReason);
            Assert.DoesNotContain("half a minute", svc.Status().NotWatchingReason);
        }
        finally { Links.Clean(dir); }
    }
}
