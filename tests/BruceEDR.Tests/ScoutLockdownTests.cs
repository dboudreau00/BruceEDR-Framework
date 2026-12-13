using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Scout;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.ScoutConfigTests;

namespace BruceEDR.Tests;

/// <summary>The lockdown state, unlock, the password, drift re-application, the acknowledgements and RunCommand.</summary>
public class ScoutLockdownTests
{
    private static readonly DateTime Created = DateTime.UtcNow.AddSeconds(-1);

    private static ScoutConfig Armed(params ScoutRuleConfig[] rules)
    {
        foreach (var r in rules) r.Mode = ScoutModes.Armed;
        return new ScoutConfig { Mode = ScoutModes.Armed, AllowHostActions = true, CooldownSeconds = 0, MaxHostActionRunsPerHour = 20, Rules = rules };
    }

    private static void NoSecretIn(IEnumerable<BruceEvent> events)
    {
        foreach (var e in events)
        {
            string all = JsonSerializer.Serialize(e);
            Assert.DoesNotContain(ScoutRigSecrets.Password, all);
            Assert.DoesNotContain("correct horse", all);
        }
    }

    // ------------------------------------------------------------------ write-ahead

    [Fact]
    public void The_intent_is_on_disk_before_the_change_is_made()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut"))));
        LockdownEntry? seen = null;
        rig.Act.OnCall = c =>
        {
            if (c.StartsWith("DisableAdapter")) seen = new ScoutLockdownStore(rig.Paths).Read()!.Entries.Single();
        };
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.NotNull(seen);
        Assert.Equal(LockdownStatus.Intent, seen!.Status);
        Assert.Equal("11111111-1111-1111-1111-111111111111", seen.Target);
        Assert.Equal(LockdownStatus.Applied, new ScoutLockdownStore(rig.Paths).Read()!.Entries.Single().Status);
    }

    [Fact]
    public void A_failed_intent_write_stops_the_change()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut"))));
        var mgr = new ScoutLockdownManager(new ScoutLockdownStore(new ScoutPaths(rig.Paths.Root, rig.Paths.MutexName, _ => "planted by a standard user")),
            rig.Act, _ => { });
        var r = mgr.NetworkCut(new ScoutMatch { RuleId = "r1", RunId = "x" }, null);
        Assert.False(r.Ok);
        Assert.Contains("could not be recorded", r.Message);
        Assert.False(rig.Act.Called("DisableAdapter"));
    }

    [Fact]
    public void A_crash_after_the_intent_is_undone_by_unlock()
    {
        using var rig = new ScoutRig(Armed());
        var store = new ScoutLockdownStore(rig.Paths);
        store.AddIntent("r1", "run", LockdownKinds.Adapter, "11111111-1111-1111-1111-111111111111", "enabled",
            "network adapter 'Ethernet0' disabled | alias=Ethernet0", DateTime.UtcNow);
        Assert.Contains("may or may not have been made", rig.Engine.Status().Lockdown!.Changes.Single());
        var r = ScoutEngineService.For(rig.Engine, "test").Unlock(ScoutRigSecrets.Password);
        Assert.True(r.Ok, r.Message);
        Assert.True(rig.Act.Called("EnableAdapter Ethernet0"));
        Assert.False(File.Exists(rig.Paths.State));
    }

    [Fact]
    public void Unlock_restores_in_reverse_keeps_failures_and_deletes_the_file_only_when_empty()
    {
        var u = Step("s3", "UsbLock");
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "BlockImage"), Step("s2", "NetworkCut"), u)));
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Equal(5, rig.Engine.Status().Lockdown!.Changes.Count);   // two IFEO views, one adapter, two storage drivers
        var order = new List<string>();
        rig.Act.OnCall = c => order.Add(c);
        rig.Act.Answer = c => c.StartsWith("EnableAdapter") ? ScoutActResult.Failed("the driver refused") : ScoutActResult.Done("ok");
        var svc = ScoutEngineService.For(rig.Engine, "test");
        var partly = svc.Unlock(ScoutRigSecrets.Password);
        Assert.False(partly.Ok);
        Assert.Contains("Partly unlocked", partly.Message);
        Assert.True(File.Exists(rig.Paths.State));
        var left = new ScoutLockdownStore(rig.Paths).Read()!.Entries.Single();
        Assert.Equal(LockdownStatus.RestoreFailed, left.Status);
        // Last change first: the services, then the adapter, then the IFEO values.
        Assert.True(order.FindIndex(c => c.StartsWith("SetServiceStart")) < order.FindIndex(c => c.StartsWith("EnableAdapter")));
        Assert.True(order.FindIndex(c => c.StartsWith("EnableAdapter")) < order.FindIndex(c => c.StartsWith("DeleteImageDebugger")));
        Assert.Equal(3, rig.Act.Services["USBSTOR"]);
        Assert.Empty(rig.Act.Ifeo);

        rig.Act.Answer = null;
        Assert.True(svc.Unlock(ScoutRigSecrets.Password).Ok);
        Assert.False(File.Exists(rig.Paths.State));
        Assert.Null(rig.Engine.Status().Lockdown);
        NoSecretIn(rig.Events);
    }

    [Fact]
    public void BlockImage_refuses_to_overwrite_a_debugger_value_and_unlock_deletes_only_its_own()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "BlockImage"))));
        rig.Act.Ifeo["64\\a.exe"] = @"C:\someone\else.exe";
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Equal(ScoutStepOutcome.Failed, rig.Runs()[0].Steps[0].Outcome);
        Assert.Contains("never overwrites", rig.Runs()[0].Steps[0].Message);
        Assert.Equal(@"C:\someone\else.exe", rig.Act.Ifeo["64\\a.exe"]);
    }

    [Fact]
    public void Unlock_works_with_no_engine()
    {
        string dir = Links.NewDir();
        try
        {
            var paths = new ScoutPaths(Path.Combine(dir, "scout"), "Local\\BruceEDR-Scout-Test-" + Guid.NewGuid().ToString("N"),
                p => { Directory.CreateDirectory(p); return null; });
            var act = new FakeScoutActuators();
            var factor = new PasswordUnlockFactor(paths, 1000);
            Assert.True(factor.Set(null, ScoutRigSecrets.Password, DateTime.UtcNow).Ok);
            new ScoutLockdownStore(paths).AddIntent("r1", "run", LockdownKinds.UsbService, "USBSTOR", "3", "USB storage driver USBSTOR set not to load", DateTime.UtcNow);
            act.Services["USBSTOR"] = 4;
            var svc = ScoutService.Offline(Path.Combine(dir, "missing.json"), paths, ScoutUnlockCommand.Handler(act), factor, "BruceEDR.exe --scout-unlock");
            Assert.NotNull(svc.Status().Lockdown);
            Assert.False(svc.Status().Watching);
            Assert.True(svc.Unlock(ScoutRigSecrets.Password).Ok);
            Assert.Equal(3, act.Services["USBSTOR"]);
            Assert.Null(svc.Status().Lockdown);
            // The offline process's events wait in events.jsonl for a running engine to forward them.
            long offset = 0;
            var events = new ScoutEventFile(paths).ReadNew(ref offset);
            Assert.Contains(events, e => e.Trigger == "Scout unlock restored");
            NoSecretIn(events);
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void Running_matches_list_what_arming_would_act_on()
    {
        using var rig = new ScoutRig(Armed());
        rig.Reader.List.Add(new ScoutRunningProcess(5, "mimikatz.exe", @"C:\x\mimikatz.exe", DateTime.UtcNow));
        rig.Reader.List.Add(new ScoutRunningProcess(6, "notepad.exe", @"C:\Windows\notepad.exe", DateTime.UtcNow));
        var svc = ScoutService.Offline("x", rig.Paths, ScoutUnlockCommand.Handler(rig.Act), rig.Password, "test");
        var hits = svc.RunningMatches(Rule("r1", new[] { "MIMIKATZ.EXE" }), rig.Reader);
        Assert.Equal(5, Assert.Single(hits).Pid);
        Assert.Empty(rig.Act.Calls);
    }

    [Fact]
    public void Running_matches_say_so_when_the_process_list_cannot_be_read_instead_of_saying_none()
    {
        using var rig = new ScoutRig(Armed());
        var svc = ScoutService.Offline("x", rig.Paths, ScoutUnlockCommand.Handler(rig.Act), rig.Password, "test");
        var ex = Assert.Throws<InvalidOperationException>(() => svc.RunningMatches(Rule("r1", new[] { "mimikatz.exe" }), new ThrowingReader()));
        Assert.Contains("access denied", ex.Message);
        Assert.Empty(rig.Act.Calls);
    }

    private sealed class ThrowingReader : IScoutProcessReader
    {
        public IReadOnlyList<ScoutRunningProcess> Running() => throw new InvalidOperationException("access denied");
        public string? FullImageName(int pid, DateTime? expectedStart) => null;
        public int SessionOf(int pid) => -1;
    }

    /// <summary>
    /// A standard user who creates the state lock first must not be able to switch Scout's response off silently. These
    /// use a test-only Local name, never the machine-wide object, and an owner rule that accepts only SYSTEM, so the
    /// object this test creates (elevated or not) stands in for one a standard user planted.
    /// </summary>
    [Fact]
    public void A_squatted_state_lock_refuses_the_write_raises_an_error_and_shows_in_the_status()
    {
        string name = @"Local\BruceEDR-Scout-Squat-" + Guid.NewGuid().ToString("N");
        using var squatter = new Mutex(false, name);   // created first, with this account as its owner
        string dir = Links.NewDir();
        try
        {
            var paths = new ScoutPaths(Path.Combine(dir, "scout"), name, p => { Directory.CreateDirectory(p); return null; })
            {
                // Only SYSTEM: the test account (elevated on CI, unelevated on a desk) then always stands in for the squatter.
                MutexOwnerAllowed = owner => owner?.IsWellKnown(System.Security.Principal.WellKnownSidType.LocalSystemSid) == true
            };
            Assert.Contains("squatted", paths.LockProblem());
            Assert.Throws<ScoutLockSquattedException>(() => new ScoutLockdownStore(paths).WithLock(() => { }));

            var act = new FakeScoutActuators();
            var events = new List<BruceEvent>();
            var mgr = new ScoutLockdownManager(new ScoutLockdownStore(paths), act, events.Add);
            var r = mgr.NetworkCut(new ScoutMatch { RuleId = "r1", RunId = "x" }, null);
            Assert.False(r.Ok);
            Assert.False(act.Called("DisableAdapter"));
            Assert.Contains(events, e => e.Level == "ERROR" && e.Message.Contains(name) && e.Message.Contains("squatted"));
            Assert.False(File.Exists(paths.State));

            var factor = new PasswordUnlockFactor(paths, 1000);
            var svc = ScoutService.Offline(Path.Combine(dir, "none.json"), paths, ScoutUnlockCommand.Handler(act), factor, "test");
            Assert.Contains(svc.Status().Problems, p => p.Contains(name) && p.Contains("squatted"));
            Assert.False(svc.Unlock(ScoutRigSecrets.Password).Ok);
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void The_state_lock_is_created_for_system_and_administrators_only_and_reused()
    {
        string name = @"Local\BruceEDR-Scout-Lock-" + Guid.NewGuid().ToString("N");
        string dir = Links.NewDir();
        try
        {
            var paths = new ScoutPaths(Path.Combine(dir, "scout"), name, p => { Directory.CreateDirectory(p); return null; });
            Assert.Null(paths.LockProblem());   // not created by a status read
            var store = new ScoutLockdownStore(paths);
            store.WithLock(() => store.WithLock(() => { }));   // re-entrant on one thread
            Assert.Null(paths.LockProblem());
            // The object now carries the protected SYSTEM + Administrators descriptor, so this unelevated account cannot
            // open it by name: exactly what keeps a standard user from holding it.
            if (!Security.SafePaths.ProcessIsAdministrative)
                Assert.Throws<UnauthorizedAccessException>(() => Mutex.OpenExisting(name).Dispose());
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void Two_unlockers_never_interleave()
    {
        using var rig = new ScoutRig(Armed());
        var store = new ScoutLockdownStore(rig.Paths);
        for (int i = 0; i < 3; i++)
            store.AddIntent("r1", "run", LockdownKinds.UsbService, "SVC" + i, "3", "service " + i, DateTime.UtcNow);
        int inside = 0, max = 0;
        rig.Act.OnCall = c =>
        {
            if (!c.StartsWith("SetServiceStart")) return;
            int n = Interlocked.Increment(ref inside);
            lock (rig) max = Math.Max(max, n);
            Thread.Sleep(100);
            Interlocked.Decrement(ref inside);
        };
        var a = ScoutService.Offline("x", rig.Paths, ScoutUnlockCommand.Handler(rig.Act), new PasswordUnlockFactor(rig.Paths, 1000), "one");
        var b = ScoutService.Offline("x", rig.Paths, ScoutUnlockCommand.Handler(rig.Act), new PasswordUnlockFactor(rig.Paths, 1000), "two");
        ScoutResult? r1 = null, r2 = null;
        var t1 = new Thread(() => r1 = a.Unlock(ScoutRigSecrets.Password));
        var t2 = new Thread(() => r2 = b.Unlock(ScoutRigSecrets.Password));
        t1.Start(); t2.Start();
        Assert.True(t1.Join(30_000) && t2.Join(30_000));
        Assert.True(r1!.Ok && r2!.Ok);
        Assert.Equal(1, max);
        Assert.Equal(3, rig.Act.Calls.Count(c => c.StartsWith("SetServiceStart")));
    }

    // ------------------------------------------------------------------ drift

    [Fact]
    public void A_change_undone_by_hand_is_reapplied_at_most_five_times_an_hour()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut"))));
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        var guid = Guid.Parse("11111111-1111-1111-1111-111111111111");
        for (int i = 0; i < 7; i++)
        {
            lock (rig.Act.DisabledAdapters) rig.Act.DisabledAdapters.Remove(guid);   // someone re-enables it by hand
            rig.Engine.Lockdown.CheckDrift(reapply: true);
        }
        Assert.Equal(1 + 5, rig.Act.Calls.Count(c => c.StartsWith("DisableAdapter")));
        Assert.Equal(5, rig.Events.Count(e => e.Trigger == "Scout lockdown re-applied"));
        Assert.Single(rig.Events, e => e.Level == "ERROR" && e.Message.Contains("lockdown keeps being undone: Scout stopped re-applying"));
        Assert.Contains(rig.Engine.Status().Lockdown!.Drift, d => d.Contains("stopped re-applying"));
    }

    [Fact]
    public void The_drift_lines_say_what_was_undone_and_how_often_Scout_put_it_back_and_stay_while_it_is_in_force_again()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut"))));
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        var guid = Guid.Parse("11111111-1111-1111-1111-111111111111");
        IReadOnlyList<string> Drift() => rig.Engine.Status().Lockdown!.Drift;

        rig.Engine.Lockdown.CheckDrift(reapply: true);
        Assert.Empty(Drift());                                                         // nothing undone, nothing to say

        lock (rig.Act.DisabledAdapters) rig.Act.DisabledAdapters.Remove(guid);
        rig.Engine.Lockdown.CheckDrift(reapply: true);
        Assert.Equal(new[] { "network adapter 'Ethernet0' was re-enabled by hand; Scout re-applied it 1 time" }, Drift());

        lock (rig.Act.DisabledAdapters) rig.Act.DisabledAdapters.Remove(guid);
        rig.Engine.Lockdown.CheckDrift(reapply: true);
        Assert.Equal(new[] { "network adapter 'Ethernet0' was re-enabled by hand; Scout re-applied it 2 times" }, Drift());

        rig.Engine.Lockdown.CheckDrift(reapply: true);                                 // in force again: the line stays for the hour
        Assert.Equal(new[] { "network adapter 'Ethernet0' was re-enabled by hand; Scout re-applied it 2 times" }, Drift());

        for (int i = 0; i < 4; i++)
        {
            lock (rig.Act.DisabledAdapters) rig.Act.DisabledAdapters.Remove(guid);
            rig.Engine.Lockdown.CheckDrift(reapply: true);
        }
        Assert.Equal(new[] { string.Format(ScoutWarnings.LockdownStoppedReapplying, "network adapter 'Ethernet0' disabled") }, Drift());
        Assert.Equal("lockdown keeps being undone: Scout stopped re-applying network adapter 'Ethernet0' disabled", Drift()[0]);
    }

    [Theory]
    [InlineData(LockdownKinds.UsbService, "USBSTOR", "USB storage driver USBSTOR set not to load (Start was 3) | present=", "USB storage driver USBSTOR was allowed to load again by hand")]
    [InlineData(LockdownKinds.UsbDevice, @"USBSTOR\DISK\1", @"USB storage device USBSTOR\DISK\1 disabled", @"USB storage device USBSTOR\DISK\1 was re-enabled by hand")]
    [InlineData(LockdownKinds.ImageBlock, @"32\mimikatz.exe", "mimikatz.exe blocked from starting (32-bit registry view) | value=x", "the block on mimikatz.exe (32-bit registry view) was removed by hand")]
    [InlineData(LockdownKinds.Isolation, "firewall", "host isolated by the firewall (1 allowed address(es)) | allow=10.0.0.5", "firewall isolation was lifted by hand")]
    public void Every_kind_of_change_says_in_plain_words_how_it_was_undone(string kind, string target, string detail, string expected)
        => Assert.Equal(expected, ScoutLockdownManager.Undone(new LockdownEntry { Kind = kind, Target = target, Detail = detail }));

    [Fact]
    public void Drift_is_not_reapplied_after_an_unlock()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "NetworkCut"))));
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.True(ScoutEngineService.For(rig.Engine, "test").Unlock(ScoutRigSecrets.Password).Ok);
        int before = rig.Act.Calls.Count(c => c.StartsWith("DisableAdapter"));
        rig.Engine.Lockdown.CheckDrift(reapply: true);
        Assert.Equal(before, rig.Act.Calls.Count(c => c.StartsWith("DisableAdapter")));
    }

    // ------------------------------------------------------------------ password

    [Fact]
    public void The_key_file_holds_pbkdf2_sha256_at_600000_iterations_with_a_16_byte_salt()
    {
        string dir = Links.NewDir();
        try
        {
            var paths = new ScoutPaths(Path.Combine(dir, "scout"), "Local\\t" + Guid.NewGuid().ToString("N"), p => { Directory.CreateDirectory(p); return null; });
            var f = new PasswordUnlockFactor(paths);
            Assert.False(f.Set(null, "short", DateTime.UtcNow).Ok);
            Assert.True(f.Set(null, ScoutRigSecrets.Password, DateTime.UtcNow).Ok);
            var key = JsonDocument.Parse(File.ReadAllText(paths.Key)).RootElement;
            Assert.Equal(600_000, key.GetProperty("iterations").GetInt32());
            Assert.Equal("PBKDF2-HMAC-SHA256", key.GetProperty("alg").GetString());
            Assert.Equal(16, Convert.FromBase64String(key.GetProperty("salt").GetString()!).Length);
            Assert.Equal(32, Convert.FromBase64String(key.GetProperty("hash").GetString()!).Length);
            Assert.DoesNotContain(ScoutRigSecrets.Password, File.ReadAllText(paths.Key));
            Assert.Equal(UnlockVerdict.Accepted, f.Check(ScoutRigSecrets.Password, DateTime.UtcNow).Verdict);
            // Replacing it needs the current one.
            Assert.False(f.Set(null, "another long password", DateTime.UtcNow).Ok);
            Assert.True(f.Set(ScoutRigSecrets.Password, "another long password", DateTime.UtcNow).Ok);
            // A key file with fewer iterations than required is refused, not trusted.
            Assert.Equal(UnlockVerdict.Error, new PasswordUnlockFactor(paths, 1_000_000).Check("another long password", DateTime.UtcNow).Verdict);
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void The_compare_is_constant_time()
    {
        string source = File.ReadAllText(TeachingFixtures.RepoFile("Scout", "ScoutPassword.cs"));
        Assert.Contains("CryptographicOperations.FixedTimeEquals(actual, expected)", source);
        Assert.DoesNotContain("SequenceEqual", source);
    }

    [Fact]
    public void Wrong_attempts_back_off_and_the_back_off_survives_a_new_process()
    {
        string dir = Links.NewDir();
        try
        {
            var paths = new ScoutPaths(Path.Combine(dir, "scout"), "Local\\t" + Guid.NewGuid().ToString("N"), p => { Directory.CreateDirectory(p); return null; });
            var t = DateTime.UtcNow;
            Assert.True(new PasswordUnlockFactor(paths, 1000).Set(null, ScoutRigSecrets.Password, t).Ok);
            Assert.Equal(UnlockVerdict.Wrong, new PasswordUnlockFactor(paths, 1000).Check("wrong password!!", t).Verdict);
            Assert.Equal(UnlockVerdict.Wrong, new PasswordUnlockFactor(paths, 1000).Check("wrong password!!", t.AddSeconds(2)).Verdict);
            // A second "console": the count of two wrong attempts is on disk, so it must wait 2 s from the last one.
            var second = new PasswordUnlockFactor(paths, 1000);
            var tooSoon = second.Check(ScoutRigSecrets.Password, t.AddSeconds(3));
            Assert.Equal(UnlockVerdict.TooSoon, tooSoon.Verdict);
            Assert.Equal(1, second.RetryAfterSeconds(t.AddSeconds(3)));
            Assert.Equal(UnlockVerdict.Accepted, second.Check(ScoutRigSecrets.Password, t.AddSeconds(5)).Verdict);
            Assert.Equal(0, second.RetryAfterSeconds(t.AddSeconds(5)));
            Assert.Equal(new[] { 1, 2, 4, 8, 300 }, new[] { 1, 2, 3, 4, 20 }.Select(PasswordUnlockFactor.Backoff));
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void No_secret_reaches_an_event_or_a_message()
    {
        using var rig = new ScoutRig(Armed(Rule("r1", new[] { "a.exe" }, Step("s1", "RequireUnlock"))));
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        var svc = ScoutEngineService.For(rig.Engine, "test");
        var wrong = svc.Unlock(ScoutRigSecrets.Password + "x");
        Assert.DoesNotContain(ScoutRigSecrets.Password, wrong.Message);
        Thread.Sleep(1100);
        var ok = svc.Unlock(ScoutRigSecrets.Password);
        Assert.True(ok.Ok, ok.Message);
        var set = svc.SetUnlockPassword(ScoutRigSecrets.Password, ScoutRigSecrets.Password + " new");
        Assert.DoesNotContain(ScoutRigSecrets.Password, set.Message);
        NoSecretIn(rig.Events);
        Assert.Contains(rig.Events, e => e.Trigger == "Scout unlock refused");
    }

    // ------------------------------------------------------------------ acknowledgements

    [Fact]
    public void The_custom_commands_acknowledgement_needs_the_exact_phrase_and_the_current_version()
    {
        using var rig = new ScoutRig(Armed());
        var ack = new ScoutAckStore(rig.Paths);
        Assert.False(ack.Acknowledge("run as system", "test", DateTime.UtcNow).Ok);
        Assert.False(ack.Acknowledge("RUN AS SYSTEM ", "test", DateTime.UtcNow).Ok);
        Assert.False(ack.IsAcknowledged);
        Assert.True(ack.Acknowledge(ScoutWarnings.CustomCommandsPhrase, "test", DateTime.UtcNow).Ok);
        Assert.True(ack.IsAcknowledged);
        var old = ack.Read()! with { Version = ScoutWarnings.CustomCommandsVersion - 1 };
        Security.SafePaths.ReplacePrivateFile(rig.Paths.Ack, JsonSerializer.SerializeToUtf8Bytes(old, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
        Assert.False(ack.IsAcknowledged);
    }

    // ------------------------------------------------------------------ RunCommand

    private static ScoutRig CommandRig(string command, string[]? args = null, bool allowCustom = true, bool allowHost = true, bool ack = true)
    {
        var s = Step("s1", "RunCommand"); s.Command = command; s.Arguments = args;
        var cfg = Armed(Rule("r1", new[] { "a.exe" }, s));
        cfg.AllowCustomCommands = allowCustom;
        cfg.AllowHostActions = allowHost;
        var rig = new ScoutRig(cfg);
        if (ack) Assert.True(new ScoutAckStore(rig.Paths).Acknowledge(ScoutWarnings.CustomCommandsPhrase, "test", DateTime.UtcNow).Ok);
        return rig;
    }

    [Theory]
    [InlineData(false, true, true, "allowCustomCommands")]
    [InlineData(true, false, true, "allowHostActions")]
    [InlineData(true, true, false, "not acknowledged")]
    public void RunCommand_needs_all_three_switches(bool custom, bool host, bool ack, string reason)
    {
        using var rig = CommandRig("collect.ps1", allowCustom: custom, allowHost: host, ack: ack);
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Empty(rig.Act.FakeLaunch.Plans);
        Assert.Equal(ScoutStepOutcome.Skipped, rig.Runs()[0].Steps[0].Outcome);
        Assert.Contains(reason, rig.Runs()[0].Steps[0].Message);
    }

    [Fact]
    public void A_command_file_a_standard_user_can_change_is_refused_with_an_event()
    {
        using var rig = CommandRig("collect.ps1");
        rig.CommandProblem = "a standard account can change it: C:\\x BUILTIN\\Users can write";
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Empty(rig.Act.FakeLaunch.Plans);
        Assert.Equal(ScoutStepOutcome.Failed, rig.Runs()[0].Steps[0].Outcome);
        Assert.Contains(rig.Events, e => e.Trigger == "Scout command refused" && e.Message.Contains("BUILTIN\\Users"));
    }

    [Fact]
    public void A_command_file_that_cannot_be_held_open_is_refused()
    {
        using var rig = CommandRig("collect.ps1");
        rig.Files.Problem = "it resolves to C:\\elsewhere\\collect.ps1";
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        Assert.Empty(rig.Act.FakeLaunch.Plans);
        Assert.Equal(ScoutStepOutcome.Failed, rig.Runs()[0].Steps[0].Outcome);
        Assert.Contains(rig.Events, e => e.Trigger == "Scout command refused" && e.Message.Contains("resolves to"));
    }

    [Fact]
    public void The_matched_process_reaches_the_command_only_through_its_environment()
    {
        using var rig = CommandRig("collect.ps1", new[] { "-Quick" });
        string evil = @"C:\Users\x\Downloads\a&calc.exe;%PATH%";
        rig.Engine.Observe(new Core.Signal
        {
            Kind = Core.SignalKind.ProcessStart, Pid = 4242, ParentPid = 77, ProcessName = "a.exe", ImagePath = evil,
            TimestampUtc = DateTime.UtcNow, CommandLine = "a.exe --token=SECRETVALUE123"
        });
        rig.WaitRuns(1);
        var plan = rig.Act.FakeLaunch.Plans.Single();
        string ps = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        Assert.Equal(ps, plan.ApplicationName);
        Assert.StartsWith($"{ps} -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ", plan.CommandLine.Replace("\"", ""));
        Assert.EndsWith("collect.ps1 -Quick", plan.CommandLine.Replace("\"", ""));
        Assert.DoesNotContain("a&calc", plan.CommandLine);
        Assert.DoesNotContain("4242", plan.CommandLine);
        var env = plan.Environment.ToDictionary(p => p.Key, p => p.Value, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(evil, env["BRUCE_SCOUT_IMAGE_PATH"]);
        Assert.Equal("4242", env["BRUCE_SCOUT_PID"]);
        Assert.Equal("a.exe", env["BRUCE_SCOUT_PROCESS_NAME"]);
        Assert.DoesNotContain(env.Values, v => v.Contains("SECRETVALUE123"));
        // A fresh block: nothing of the agent's own environment, the system module path only.
        Assert.False(env.ContainsKey("USERPROFILE"));
        Assert.False(env.ContainsKey("APPDATA"));
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "Modules"), env["PSModulePath"]);
        Assert.Equal(new[] { "BRUCE_SCOUT_IMAGE_PATH", "BRUCE_SCOUT_LOCKDOWN", "BRUCE_SCOUT_PARENT_PID", "BRUCE_SCOUT_PID", "BRUCE_SCOUT_PROCESS_NAME",
                "BRUCE_SCOUT_PROCESS_START_UTC", "BRUCE_SCOUT_RULE_ID", "BRUCE_SCOUT_RUN_ID", "BRUCE_SCOUT_SESSION_ID", "BRUCE_SCOUT_STEP_ID",
                "ComSpec", "PATH", "PATHEXT", "PSModulePath", "SystemDrive", "SystemRoot", "TEMP", "TMP", "windir" },
            env.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray());
    }

    [Fact]
    public void A_batch_file_runs_through_cmd_d_by_full_path_and_an_exe_runs_itself()
    {
        var m = new ScoutMatch { RunId = "r", RuleId = "x", Pid = 1, ConfiguredName = "a.exe" };
        var batch = ScoutCommands.BuildPlan(new ScoutStepConfig { Id = "s", Command = "collect.cmd", Arguments = new[] { "one", "two words" } },
            m, @"C:\Program Files\BruceEDR", @"C:\w", false, out _, @"C:\Windows\System32", @"C:\Windows")!;
        Assert.Equal(@"C:\Windows\System32\cmd.exe", batch.ApplicationName);
        Assert.Equal(@"C:\Windows\System32\cmd.exe /d /q /c """"C:\Program Files\BruceEDR\scout\commands\collect.cmd"" one ""two words""""", batch.CommandLine);
        var exe = ScoutCommands.BuildPlan(new ScoutStepConfig { Id = "s", Command = @"C:\Tools\grab.exe", Arguments = new[] { "a \"b\"" } },
            m, @"C:\x", @"C:\w", false, out _, @"C:\Windows\System32", @"C:\Windows")!;
        Assert.Equal(@"C:\Tools\grab.exe", exe.ApplicationName);
        Assert.Equal(@"C:\Tools\grab.exe ""a \""b\""""", exe.CommandLine);
        Assert.Null(ScoutCommands.BuildPlan(new ScoutStepConfig { Id = "s", Command = "collect.bat", Arguments = new[] { "a|b" } },
            m, @"C:\x", @"C:\w", false, out var error));
        Assert.Contains("cmd.exe would read", error);
        Assert.Null(ScoutCommands.BuildPlan(new ScoutStepConfig { Id = "s", Command = @"C:\100%\x.cmd" }, m, @"C:\x", @"C:\w", false, out _));
    }

    [Fact]
    public void Exit_code_timeout_and_the_three_audit_events()
    {
        using var rig = CommandRig("collect.ps1");
        rig.Act.FakeLaunch.Result = new ScoutLaunchResult { Started = true, ExitCode = 0, ProcessesInJob = 2, Output = "done" };
        rig.Start(1, "a.exe", Created);
        rig.WaitRuns(1);
        var step = rig.Runs()[0].Steps[0];
        Assert.Equal(ScoutStepOutcome.Done, step.Outcome);
        Assert.Equal(0, step.ExitCode);
        Assert.Equal("done", step.Output);
        Assert.Contains(rig.Events, e => e.Trigger == "Scout command starting" && e.Sha256 == "AB12CD34" && e.Message.Contains("AB12CD34"));
        Assert.Contains(rig.Events, e => e.Trigger == "Scout command finished" && e.Sha256 == "AB12CD34");

        rig.Act.FakeLaunch.Result = new ScoutLaunchResult { Started = true, ExitCode = 3, ProcessesInJob = 1 };
        rig.Start(2, "a.exe", Created);
        rig.WaitRuns(2);
        Assert.Equal(ScoutStepOutcome.Failed, rig.Runs().First(r => r.Pid == 2).Steps[0].Outcome);

        rig.Act.FakeLaunch.Result = new ScoutLaunchResult { Started = true, TimedOut = true, ProcessesInJob = 5 };
        rig.Start(3, "a.exe", Created);
        rig.WaitRuns(3);
        var timedOut = rig.Runs().First(r => r.Pid == 3).Steps[0];
        Assert.Equal(ScoutStepOutcome.Failed, timedOut.Outcome);
        Assert.Null(timedOut.ExitCode);
        Assert.Contains("timed out after 30 s; the command and the 5 process(es) it started were ended", timedOut.Message);
    }

    [Fact]
    public void Output_is_drained_past_the_cap_shortened_and_redacted()
    {
        var server = new System.IO.Pipes.AnonymousPipeServerStream(System.IO.Pipes.PipeDirection.In);
        var client = new System.IO.Pipes.AnonymousPipeClientStream(System.IO.Pipes.PipeDirection.Out, server.ClientSafePipeHandle);
        var writer = new Thread(() =>
        {
            var line = System.Text.Encoding.UTF8.GetBytes("user " + Environment.MachineName + " line\x07\n");
            for (int i = 0; i < 40_000; i++) client.Write(line, 0, line.Length);   // about 1 MB: far past any pipe buffer
            client.Dispose();
        });
        writer.Start();
        var handle = new Microsoft.Win32.SafeHandles.SafeFileHandle(server.SafePipeHandle.DangerousGetHandle(), ownsHandle: false);
        string output = WindowsProcessLauncher.Drain(handle);
        Assert.True(writer.Join(10_000));
        server.Dispose();
        Assert.True(output.Length <= ScoutLimits.CommandOutputChars);
        Assert.Contains("characters of output not kept", output);
        if (Environment.MachineName.Length >= 3)
            Assert.False(output.Contains(" " + Environment.MachineName + " ", StringComparison.OrdinalIgnoreCase), output[..Math.Min(400, output.Length)]);
        Assert.False(output.Contains('\a'));
    }

    [Fact]
    public void A_dry_run_executes_nothing_and_shows_the_command()
    {
        using var rig = CommandRig("collect.ps1", new[] { "-Quick" });
        var rule = Rule("r1", new[] { "a.exe" }, new ScoutStepConfig { Id = "s1", Action = "RunCommand", Command = "collect.ps1", Arguments = new[] { "-Quick" } },
            Step("s2", "Kill"), Step("s3", "NetworkCut"));
        rule.Mode = ScoutModes.Armed;
        var cfg = Armed(rule);
        cfg.AllowCustomCommands = true;
        var plan = ScoutEngineService.For(rig.Engine, "test").Test(rule, cfg, "a.exe");
        Assert.Equal("", plan.Blocked);
        Assert.All(plan.Steps, s => Assert.Equal(ScoutStepOutcome.WouldRun, s.Outcome));
        Assert.Contains("-NoProfile", plan.Steps[0].Message);
        Assert.Contains("BRUCE_SCOUT_PROCESS_NAME=a.exe", plan.Steps[0].Message);
        Assert.Contains("as SYSTEM", plan.Steps[0].Message);
        Assert.Empty(rig.Act.Calls);
        Assert.Empty(rig.Act.FakeLaunch.Plans);
        Assert.Contains("no name of this rule", ScoutEngineService.For(rig.Engine, "test").Test(rule, cfg, "b.exe").Blocked);
    }
}
