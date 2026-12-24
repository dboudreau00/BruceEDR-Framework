using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Scout;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.ScoutConfigTests;

namespace BruceEDR.Tests;

/// <summary>
/// What a lockdown must keep when something goes wrong in the middle: the owner gets out of it with the right password, and the record
/// says neither more nor less than what was changed. The unlock here is a manager of its own, as in the product, where it runs in
/// another program than the service.
/// </summary>
public sealed class ScoutLockdownRecoveryTests : IDisposable
{
    private static readonly Guid Ethernet = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly ScoutMatch Match = new() { RuleId = "r1", RunId = "run-1" };
    private const string Stick = @"USBSTOR\DISK&VEN_SANDISK\1234";

    private readonly ScoutRig _rig = new(Armed());
    private readonly ScoutLockdownStore _store;
    private readonly ScoutLockdownManager _service;

    public ScoutLockdownRecoveryTests()
    {
        _store = new ScoutLockdownStore(_rig.Paths);
        _service = new ScoutLockdownManager(_store, _rig.Act, _rig.Events.Enqueue);
    }

    public void Dispose() => _rig.Dispose();

    private static ScoutConfig Armed(params ScoutRuleConfig[] rules)
    {
        foreach (var r in rules) r.Mode = ScoutModes.Armed;
        return new ScoutConfig { Mode = ScoutModes.Armed, AllowHostActions = true, CooldownSeconds = 0, MaxHostActionRunsPerHour = 20, Rules = rules };
    }

    private static ScoutResult Unlock(ScoutRig rig)
        => new ScoutLockdownManager(new ScoutLockdownStore(rig.Paths), rig.Act, rig.Events.Enqueue).Unlock(rig.Password, ScoutRigSecrets.Password, "test");

    private ScoutResult Unlock() => Unlock(_rig);

    private bool Off(Guid adapter) => _rig.Act.AdapterDisabled(adapter) == true;

    private void UndoByHand(Guid adapter) { lock (_rig.Act.DisabledAdapters) _rig.Act.DisabledAdapters.Remove(adapter); }

    // ------------------------------------------------------------------ a record that cannot be written

    [Fact]
    public void An_unlock_that_meets_a_reader_of_the_record_still_undoes_everything()
    {
        Assert.True(_service.BlockImage(Match, new[] { "a.exe" }, @"C:\x\blocked.exe").Ok);
        Assert.True(_service.NetworkCut(Match, null).Ok);
        FileStream? reader = null;
        _rig.Act.OnCall = c =>
        {
            // A status read holds the record while the first change is taken off the list, and is over by the next one.
            if (c.StartsWith("EnableAdapter")) reader = new FileStream(_rig.Paths.State, FileMode.Open, FileAccess.Read, FileShare.Read);
            else reader?.Dispose();
        };

        var r = Unlock();

        Assert.True(r.Ok, r.Message);
        Assert.False(Off(Ethernet));
        Assert.Empty(_rig.Act.Ifeo);
        Assert.Null(_store.Read());
    }

    [Fact]
    public void An_unlock_on_a_full_disk_undoes_everything_and_deletes_the_record()
    {
        Assert.True(_service.BlockImage(Match, new[] { "a.exe" }, @"C:\x\blocked.exe").Ok);
        Assert.True(_service.NetworkCut(Match, null).Ok);
        _rig.FolderCheck = p => p == _rig.Paths.Root ? "stands in for a full disk: nothing can be written" : null;

        var r = Unlock();

        Assert.True(r.Ok, r.Message);
        Assert.False(Off(Ethernet));
        Assert.Empty(_rig.Act.Ifeo);
        Assert.False(File.Exists(_rig.Paths.State));
    }

    [Fact]
    public void A_record_that_stays_locked_is_named_and_does_not_keep_the_PC_locked()
    {
        Assert.True(_service.NetworkCut(Match, null).Ok);
        using (new FileStream(_rig.Paths.State, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var r = Unlock();
            Assert.False(r.Ok);
            Assert.Contains("1 change(s) undone", r.Message);
            Assert.Contains("Stop-Service BruceEDRScout", r.Message);
            Assert.False(Off(Ethernet));
        }
        Assert.True(Unlock().Ok);
        Assert.Null(_store.Read());
    }

    // ------------------------------------------------------------------ an unlock while a run goes on

    [Fact]
    public void The_right_password_calls_off_what_the_run_still_had_planned_for_the_machine()
    {
        var off = Step("s5", "PowerOff");
        off.AllowOnPhysicalHost = true;
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut"), Step("s2", "MessageUser"),
            Step("s3", "IsolateHost"), Step("s4", "RequireUnlock"), off, Step("s6", "Log"))));
        ScoutResult? unlocked = null;
        rig.Act.OnCall = c => { if (c.StartsWith("MessageUser")) unlocked ??= Unlock(rig); };

        rig.Start(1, "a.exe", DateTime.UtcNow.AddSeconds(-1));
        rig.WaitRuns(1);

        Assert.True(unlocked!.Ok, unlocked.Message);
        var run = rig.Runs()[0];
        foreach (var id in new[] { "s3", "s4", "s5" })
        {
            Assert.Equal(ScoutStepOutcome.Cancelled, rig.StepOf(run, id).Outcome);
            Assert.Contains("the lockdown was unlocked", rig.StepOf(run, id).Message);
        }
        Assert.Equal(ScoutStepOutcome.Done, rig.StepOf(run, "s6").Outcome);
        Assert.False(rig.Act.Called("Isolate"));
        Assert.False(rig.Act.Called("PowerOff"));
        Assert.Null(rig.Engine.Status().Lockdown);
    }

    [Fact]
    public void A_change_that_lands_after_the_unlock_is_undone_at_once()
    {
        ScoutResult? unlocked = null;
        _rig.Act.OnCall = c =>
        {
            if (!c.StartsWith("DisableAdapter")) return;
            var other = new Thread(() => unlocked = Unlock());
            other.Start();
            other.Join();
        };

        var step = _service.NetworkCut(Match, null);

        Assert.True(unlocked!.Ok, unlocked.Message);
        Assert.False(step.Ok);
        Assert.Contains("was unlocked while this change was being made, so it was undone again", step.Message);
        Assert.False(Off(Ethernet));
        Assert.Null(_store.Read());
    }

    [Fact]
    public void A_change_that_lands_after_the_unlock_and_cannot_be_undone_is_recorded_for_the_next_unlock()
    {
        bool unlockedOnce = false;
        _rig.Act.OnCall = c =>
        {
            if (!c.StartsWith("DisableAdapter")) return;
            var other = new Thread(() => Unlock());
            other.Start();
            other.Join();
            unlockedOnce = true;
        };
        _rig.Act.Answer = c => unlockedOnce && c.StartsWith("EnableAdapter") ? ScoutActResult.Failed("the driver refused") : ScoutActResult.Done("ok");

        var step = _service.NetworkCut(Match, null);

        Assert.False(step.Ok);
        Assert.Contains("unlock once more", step.Message);
        Assert.True(Off(Ethernet));
        Assert.Single(_store.Read()!.Entries);
        _rig.Act.OnCall = null;
        _rig.Act.Answer = null;
        Assert.True(Unlock().Ok);
        Assert.False(Off(Ethernet));
    }

    // ------------------------------------------------------------------ a failure that was none

    [Fact]
    public void A_change_that_was_reported_as_failed_but_is_in_force_stays_recorded_and_is_unlocked()
    {
        _rig.Act.OnCall = c => { if (c.StartsWith("DisableAdapter")) lock (_rig.Act.DisabledAdapters) _rig.Act.DisabledAdapters.Add(Ethernet); };
        _rig.Act.Answer = c => c.StartsWith("DisableAdapter") ? ScoutActResult.Failed("netsh: timed out after 15 s") : ScoutActResult.Done("ok");

        var step = _service.NetworkCut(Match, null);

        Assert.False(step.Ok);
        Assert.Contains("the change is in force", step.Message);
        Assert.Equal(LockdownStatus.Applied, _store.Read()!.Entries.Single().Status);
        Assert.True(Unlock().Ok);
        Assert.False(Off(Ethernet));
    }

    [Fact]
    public void An_isolation_the_core_may_still_make_stays_recorded_and_one_it_refused_does_not()
    {
        _rig.Act.Answer = c => c == "Isolate" ? ScoutActResult.Failed("the core did not answer within 60 s") with { MayStillRun = true } : ScoutActResult.Done("ok");
        Assert.False(_service.Isolate(Match, new[] { "10.0.0.5" }).Ok);
        Assert.Equal(LockdownStatus.Intent, _store.Read()!.Entries.Single().Status);
        _rig.Act.Isolated = true;   // a moment later the core has finished
        Assert.True(Unlock().Ok);
        Assert.False(_rig.Act.Isolated);

        _rig.Act.Answer = c => c == "Isolate" ? ScoutActResult.Failed("the core refused it") : ScoutActResult.Done("ok");
        Assert.False(_service.Isolate(Match, new[] { "10.0.0.5" }).Ok);
        Assert.Null(_store.Read());
    }

    [Fact]
    public void Only_a_missing_answer_of_the_core_leaves_it_open_whether_a_step_was_done()
    {
        ScoutActResult Asked(ActResultMessage answer) => new HubScoutCoreActions((_, _) => answer).Isolate(Array.Empty<string>());
        Assert.True(Asked(new ActResultMessage { Unanswered = true, Message = "no answer" }).MayStillRun);
        Assert.False(Asked(new ActResultMessage { Message = "refused" }).MayStillRun);
        Assert.DoesNotContain("unanswered", System.Text.Json.JsonSerializer.Serialize(new ActResultMessage { Unanswered = true }, CompanionCodec.Options),
            StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------------ USB storage

    [Fact]
    public void Unlocking_USB_storage_frees_the_drivers_first_and_does_not_end_in_a_new_lockdown()
    {
        Assert.True(_service.UsbLock(Match, denyRemovableStorage: false, includeConnected: true).Ok);
        var order = new List<string>();
        Thread? arrival = null;
        _rig.Act.OnCall = c =>
        {
            lock (order) order.Add(c);
            if (arrival is not null || !c.StartsWith("EnableDevice")) return;
            // The service's own check runs in the middle of the unlock and has to wait for it.
            arrival = new Thread(() => _service.OnDiskArrival()) { IsBackground = true };
            arrival.Start();
            SpinWait.SpinUntil(() => arrival.ThreadState.HasFlag(ThreadState.WaitSleepJoin) || !arrival.IsAlive, 10_000);
        };

        var r = Unlock();
        Assert.True(arrival!.Join(60_000));

        Assert.True(r.Ok, r.Message);
        Assert.Null(_store.Read());
        Assert.Empty(_rig.Act.DisabledDevices);
        Assert.True(order.FindLastIndex(c => c.StartsWith("SetServiceStart")) < order.FindIndex(c => c.StartsWith("EnableDevice")), string.Join(", ", order));
    }

    [Fact]
    public void A_stick_that_is_in_use_is_said_to_work_until_the_restart_and_not_to_be_undone_by_hand()
    {
        _rig.Act.DevicesInUse = true;
        _service.UsbLock(Match, denyRemovableStorage: false, includeConnected: true);
        int tries = _rig.Act.Calls.Count(c => c.StartsWith("DisableDevice"));
        for (int i = 0; i < 7; i++) _service.CheckDrift(reapply: true);

        Assert.Equal(tries, _rig.Act.Calls.Count(c => c.StartsWith("DisableDevice")));
        Assert.DoesNotContain(_rig.Events, e => e.Trigger.StartsWith("Scout lockdown"));
        Assert.Contains(_service.Drift, l => l.Contains(Stick) && l.Contains("until the next restart"));

        // A service that started after the lockdown learns it from Windows, with one try.
        var restarted = new ScoutLockdownManager(_store, _rig.Act, _rig.Events.Enqueue);
        for (int i = 0; i < 7; i++) restarted.CheckDrift(reapply: true);
        Assert.Equal(tries + 2, _rig.Act.Calls.Count(c => c.StartsWith("DisableDevice")));
    }

    // ------------------------------------------------------------------ second tries and later lockdowns

    [Fact]
    public void The_second_try_of_an_unlock_really_unblocks_the_program()
    {
        Assert.True(_service.BlockImage(Match, new[] { "a.exe" }, @"C:\x\blocked.exe").Ok);
        _rig.Act.OnCall = c => { if (c.StartsWith("DeleteImageDebugger")) throw new UnauthorizedAccessException("denied"); };
        Assert.False(Unlock().Ok);
        Assert.Equal(2, _rig.Act.Ifeo.Count);
        _rig.Act.OnCall = null;
        _rig.Act.Ifeo[@"32\a.exe"] = @"C:\someone\else.exe";   // not Scout's any more

        Assert.True(Unlock().Ok);

        Assert.Equal(@"32\a.exe", Assert.Single(_rig.Act.Ifeo).Key);
        Assert.Null(_store.Read());
    }

    [Fact]
    public void A_new_lockdown_starts_with_a_clean_count_of_what_was_undone_by_hand()
    {
        Assert.True(_service.NetworkCut(Match, null).Ok);
        for (int i = 0; i < 7; i++) { UndoByHand(Ethernet); _service.CheckDrift(reapply: true); }
        Assert.Contains(_service.Drift, l => l.Contains("stopped re-applying"));
        Assert.True(Unlock().Ok);

        Assert.True(_service.NetworkCut(Match with { RunId = "run-2" }, null).Ok);
        Assert.Empty(_service.CheckDrift(reapply: true));
        UndoByHand(Ethernet);
        Assert.Contains("re-applied it 1 time", Assert.Single(_service.CheckDrift(reapply: true)));
        Assert.True(Off(Ethernet));
    }

    [Theory]
    [InlineData(false, true, false)]    // the baseline of this PC blocks outbound: not Scout's
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]    // put back with Windows' own tools
    [InlineData(true, null, null)]
    public void An_isolation_is_in_force_only_while_the_firewall_says_so(bool marked, bool? blocked, bool? inForce)
        => Assert.Equal(inForce, WindowsScoutActuators.IsolationInForce(() => marked, () => blocked));

    // ------------------------------------------------------------------ one rule never holds up another

    [Fact]
    public void A_command_that_runs_for_long_holds_up_no_other_rule()
    {
        var command = Step("s1", "RunCommand");
        command.Command = "collect.ps1";
        var cfg = Armed(Rule("cmd", new[] { "a.exe" }, command), Rule("cut", new[] { "b.exe" }, Step("s1", "NetworkCut")));
        cfg.AllowCustomCommands = true;
        using var rig = new ScoutRig(cfg);
        Assert.True(new ScoutAckStore(rig.Paths).Acknowledge(ScoutWarnings.CustomCommandsPhrase, "test", DateTime.UtcNow).Ok);
        using var running = new ManualResetEventSlim();
        using var end = new ManualResetEventSlim();
        rig.Act.FakeLaunch.OnRun = () => { running.Set(); end.Wait(60_000); };
        try
        {
            rig.Start(1, "a.exe", DateTime.UtcNow.AddSeconds(-1));
            Assert.True(running.Wait(20_000), string.Join(" | ", rig.Events.Select(e => e.Message)));
            rig.Start(2, "b.exe", DateTime.UtcNow.AddSeconds(-1));
            rig.WaitRuns(1);
            Assert.True(rig.Act.Called("DisableAdapter"));
        }
        finally { end.Set(); }
        rig.WaitRuns(2);
    }

    // ------------------------------------------------------------------ the password

    [Fact]
    public void A_wrong_password_typed_while_the_clock_was_ahead_delays_the_right_one_by_seconds()
    {
        var now = DateTime.UtcNow;
        Assert.Equal(UnlockVerdict.Wrong, _rig.Password.Check("wrong password!!", now.AddDays(400)).Verdict);
        Assert.InRange(_rig.Password.RetryAfterSeconds(now), 0, 1);
        Assert.Equal(UnlockVerdict.Accepted, _rig.Password.Check(ScoutRigSecrets.Password, now.AddSeconds(2)).Verdict);
    }

    [Fact]
    public void A_damaged_counter_makes_the_owner_wait_once_and_not_for_good()
    {
        File.WriteAllText(_rig.Paths.Attempts, "{ not json");
        var now = DateTime.UtcNow;
        var first = _rig.Password.Check(ScoutRigSecrets.Password, now);
        Assert.Equal(UnlockVerdict.TooSoon, first.Verdict);
        Assert.Equal(PasswordUnlockFactor.Backoff(9), first.RetryAfterSeconds);
        Assert.Equal(PasswordUnlockFactor.Backoff(9) - 100, _rig.Password.RetryAfterSeconds(now.AddSeconds(100)));
        Assert.Equal(UnlockVerdict.Accepted, _rig.Password.Check(ScoutRigSecrets.Password, now.AddSeconds(300)).Verdict);
    }

    [Fact]
    public void Two_first_passwords_set_at_once_are_one_password()
    {
        using var rig = new ScoutRig(Armed(), password: false);
        using var go = new ManualResetEventSlim();
        var results = new ScoutResult[2];
        var secrets = new[] { "the first long password", "the second long password" };
        var threads = Enumerable.Range(0, 2).Select(i => new Thread(() =>
        {
            go.Wait();
            results[i] = new PasswordUnlockFactor(rig.Paths, 100_000).Set(null, secrets[i], DateTime.UtcNow);
        })).ToArray();
        foreach (var t in threads) t.Start();
        go.Set();
        foreach (var t in threads) t.Join();

        int set = Array.FindIndex(results, r => r.Ok);
        Assert.Single(results, r => r.Ok);
        Assert.Contains("already set", results[1 - set].Message);
        Assert.Equal(UnlockVerdict.Accepted, new PasswordUnlockFactor(rig.Paths, 100_000).Check(secrets[set], DateTime.UtcNow).Verdict);
    }
}
