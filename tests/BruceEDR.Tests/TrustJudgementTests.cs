using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The trusted-publisher discount. A short-lived Microsoft program (schtasks, a reg.exe or cmd /c a script ran) has often
/// exited by the time its events are scored, and the live check, which reads the process by pid, then judged it
/// untrusted for good: the VM log shows schtasks.exe warning at 50 with no discount. Such a process is now judged by the
/// file its own events named, and only where no standard user could have put it, never by its pid. Pids and paths are
/// invented; nothing on this PC is opened.
/// </summary>
public sealed class TrustJudgementTests
{
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Reg = @"C:\Windows\System32\reg.exe";
    private const string Schtasks = @"C:\Windows\System32\schtasks.exe";
    private const string RunKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

    private static Sim WithScript()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), "powershell.exe -File C:\\ProgramData\\Vendor\\setup.ps1", trusted: true);
        return sim;
    }

    /// <summary>reg.exe started by the script, stopped, and only then its Run value scored (starts and stops are applied first).</summary>
    private static Sim RegExited(ImageStanding standing, string image = Reg)
    {
        var sim = WithScript();
        sim.Start(1001, 1000, "reg.exe", image, standing, "reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v VendorTray /d x /f");
        sim.At(2.0); sim.Stop(1001);
        sim.At(1.0); sim.Reg(1001, RunKey, "VendorTray");
        return sim;
    }

    [Fact]
    public void A_trusted_program_that_exited_before_its_event_was_scored_keeps_its_discount()
    {
        var sim = RegExited(SignedAdmin("Microsoft Windows", Reg));
        var snap = sim.Engine.SnapshotOne(1001)!;
        Assert.True(snap.Exited);
        Assert.True(snap.Trusted);                                         // the pid was never asked: it is not in the live trusted set
        Assert.Equal("A", sim.VerdictOf(1001, out int raw, out int eff));  // was a warn at 50
        Assert.Equal((50, 20), (raw, eff));
        Assert.Contains(snap.ReasonLog, r => r.RuleId == "builtin-trust-discount" && r.Text.Contains("judged by its file"));
    }

    [Fact]
    public void A_program_gone_before_the_live_check_could_read_it_is_judged_by_its_file()
    {
        // The VM log of 2026-12-09: schtasks /Create from a script, scored on its own start, gone when the engine asked.
        var sim = WithScript();
        sim.Gone.Add(1001);
        sim.Start(1001, 1000, "schtasks.exe", Schtasks, SignedAdmin("Microsoft Windows", Schtasks),
            "\"C:\\Windows\\system32\\schtasks.exe\" /Create /TN ScoutLab /TR C:\\lab\\scouttest.exe /SC ONCE /ST 23:59 /RU lab /IT /RL HIGHEST /F");
        Assert.Equal("A", sim.VerdictOf(1001, out int raw, out int eff));
        Assert.Equal((50, 20), (raw, eff));
        Assert.True(sim.Engine.SnapshotOne(1001)!.Trusted);
    }

    [Fact]
    public void A_file_a_standard_user_could_have_put_there_gets_no_discount_by_path()
    {
        string userCopy = @"C:\Users\alex\AppData\Local\Temp\reg.exe";
        var sim = RegExited(SignedUser("Microsoft Windows", userCopy), userCopy);
        Assert.False(sim.Engine.SnapshotOne(1001)!.Trusted);
        Assert.Equal("W", sim.VerdictOf(1001, out _, out _));
    }

    [Fact]
    public void A_publisher_nobody_trusts_gets_no_discount_by_path()
    {
        string tool = @"C:\Program Files\Vendor\reg.exe";
        var sim = RegExited(SignedAdmin("Vendor Inc", tool), tool);
        Assert.False(sim.Engine.SnapshotOne(1001)!.Trusted);
    }

    [Fact]
    public void A_process_known_only_by_its_name_is_not_judged_by_a_file()
    {
        // The kernel's process start names the file only; with nothing else seen, there is no file to judge.
        var sim = WithScript();
        sim.Start(1001, 1000, "reg.exe", "reg.exe", SignedAdmin("Microsoft Windows", "reg.exe"), "reg.exe add HKCU\\...\\Run");
        sim.At(2.0); sim.Stop(1001);
        sim.At(1.0); sim.Reg(1001, RunKey, "VendorTray");
        Assert.False(sim.Engine.SnapshotOne(1001)!.Trusted);
    }

    [Fact]
    public void The_load_of_its_main_image_names_the_file_and_the_discount_follows()
    {
        var sim = WithScript();
        sim.Start(1001, 1000, "reg.exe", "reg.exe", SignedAdmin("Microsoft Windows", Reg), "reg.exe add HKCU\\...\\Run");
        sim.At(2.0); sim.Stop(1001);
        sim.At(1.0); sim.Reg(1001, RunKey, "VendorTray");
        Assert.False(sim.Engine.SnapshotOne(1001)!.Trusted);              // nothing but a name to judge yet
        sim.At(1.1); sim.Load(1001, Reg);                                  // queued behind the stop as well
        Assert.True(sim.Engine.SnapshotOne(1001)!.Trusted);
        Assert.Equal("A", sim.VerdictOf(1001, out _, out _));
    }

    // ------------------------------------------------------------------ trust changes apply live (E17)

    private const string Agent = @"C:\Program Files\Vendor\Agent\agent.exe";

    /// <summary>An engine whose trusted-publisher list a test edits, as a config reload does, with the list's version.</summary>
    private sealed class Reloadable
    {
        public readonly HashSet<string> Publishers = new(StringComparer.OrdinalIgnoreCase) { "Microsoft Windows", "Microsoft Corporation" };
        public long Version = 1;
        public readonly DetectionEngine Engine;
        private readonly ManualClock _clock = new(new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc));

        public Reloadable(ImageStanding standing)
        {
            Engine = new DetectionEngine(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80, TrustDiscount = 30 },
                pid => pid == 1000 && standing.Signed && Publishers.Contains(standing.Publisher),
                new EngineDependencies
                {
                    Clock = _clock, Tree = new ProcessTree(_clock), Rules = ShippedRules(), ResolveProcessName = null,
                    Standing = (pid, known) => pid is 1000 or 0 ? standing : ImageStanding.Unknown,
                    TrustedPublisher = pub => Publishers.Contains(pub),
                    TrustVersion = () => Version,
                });
        }

        public void Feed(Signal s) => Engine.Ingest(s with { TimestampUtc = _clock.UtcNow });
    }

    /// <summary>The agent reads Chrome's saved logins (45) and writes its Run value (25): 70, a warning.</summary>
    private static Reloadable FlaggedAgent()
    {
        var rig = new Reloadable(SignedAdmin("Vendor Inc", Agent));
        rig.Feed(new Signal { Kind = SignalKind.ProcessStart, Pid = 1000, ParentPid = 700, ProcessName = "agent.exe", ImagePath = Agent });
        rig.Feed(new Signal { Kind = SignalKind.FileCreate, Pid = 1000, FilePath = @"C:\Users\alex\AppData\Local\Google\Chrome\User Data\Default\Login Data", Detail = "open" });
        rig.Feed(new Signal { Kind = SignalKind.RegistryWrite, Pid = 1000, RegistryKey = RunKey, RegistryValue = "Agent", Detail = "set-value" });
        return rig;
    }

    [Fact]
    public void Trusting_a_publisher_on_reload_discounts_its_running_programs_at_once()
    {
        var rig = FlaggedAgent();
        var before = rig.Engine.SnapshotOne(1000)!;
        Assert.Equal(70, before.Score);
        Assert.False(before.Trusted);

        rig.Publishers.Add("Vendor Inc");
        rig.Version++;
        var row = Assert.Single(rig.Engine.Snapshot(onlyContained: false), s => s.Pid == 1000);
        Assert.True(row.Trusted);
        Assert.Equal(40, row.VerdictScore);
        Assert.Single(row.ReasonLog, r => r.RuleId == "builtin-trust-discount");
    }

    [Fact]
    public void Taking_a_publisher_off_the_list_takes_its_discount_away()
    {
        var rig = FlaggedAgent();
        rig.Publishers.Add("Vendor Inc");
        rig.Version++;
        Assert.True(rig.Engine.Snapshot(onlyContained: false).Single(s => s.Pid == 1000).Trusted);

        rig.Publishers.Remove("Vendor Inc");
        rig.Version++;
        var row = rig.Engine.Snapshot(onlyContained: false).Single(s => s.Pid == 1000);
        Assert.False(row.Trusted);
        Assert.Equal(70, row.VerdictScore);
        Assert.DoesNotContain(row.ReasonLog, r => r.RuleId == "builtin-trust-discount");
        Assert.DoesNotContain(row.Reasons, r => r.Contains("Signed by a trusted publisher"));
    }

    [Fact]
    public void The_verifier_says_a_reload_changed_who_is_trusted_only_when_it_did()
    {
        var verifier = new AuthenticodeVerifier(new BruceEDR.Configuration.AllowlistConfig());
        long v0 = verifier.AllowlistVersion;
        verifier.UpdateAllowlist(new BruceEDR.Configuration.AllowlistConfig());                       // the same list again
        verifier.UpdateAllowlist(new BruceEDR.Configuration.AllowlistConfig { Publishers = new[] { "microsoft windows", "MICROSOFT CORPORATION" } });
        Assert.Equal(v0, verifier.AllowlistVersion);
        verifier.UpdateAllowlist(new BruceEDR.Configuration.AllowlistConfig { Publishers = new[] { "Microsoft Windows", "Microsoft Corporation", "Vendor Inc" } });
        Assert.NotEqual(v0, verifier.AllowlistVersion);
        long v1 = verifier.AllowlistVersion;
        verifier.UpdateAllowlist(new BruceEDR.Configuration.AllowlistConfig { Publishers = new[] { "Microsoft Windows", "Microsoft Corporation", "Vendor Inc" }, Thumbprints = new[] { "AB CD EF" } });
        Assert.NotEqual(v1, verifier.AllowlistVersion);
    }
}
