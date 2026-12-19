using System.Text.Json;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// #96: during an upgrade the Windows Installer service (<c>msiexec.exe /V</c>, SYSTEM, parent services.exe) opens every
/// process with full rights for its files-in-use check, LSASS included, and the outgoing agent warned. Its incidents
/// showed "Score 80" beside a listed "[-30] Signed by a trusted publisher". The verdict did use 50 (that is why it was a
/// warning and not a contain at 80); the counted score was what the snapshot carried. The snapshot now carries the
/// discount and the score the verdict used. 3.9.3 left the warning, because no exemption could then be exact; 3.11.1 lets
/// the one process that is exactly the installer service off the LSASS checks (InstallerServiceTests holds that). These
/// tests keep the arithmetic, shown on a process that still scores, and the look-alikes that must keep scoring.
/// </summary>
public sealed class InstallerLsassTests
{
    private const uint AllAccess = 0x001F_FFFF;   // what the installer asked for (Sysmon GrantedAccess 0x1fffff)
    private const int Lsass = 812, Services = 788, Installer = 6484;
    private const string Msiexec = @"C:\Windows\System32\msiexec.exe";
    private const string ServicesExe = @"C:\Windows\System32\services.exe";

    private static Sim Upgrade(Prof profile, string image, ImageStanding standing, int parent, bool trusted, bool serviceAccount,
                               string? commandLine = null)
    {
        var sim = new Sim(profile);
        sim.Names[Lsass] = "lsass.exe";
        sim.Start(Services, 672, "services.exe", ServicesExe, SignedAdmin("Microsoft Windows", ServicesExe), trusted: true, serviceAccount: true);
        sim.Start(4664, 4600, "explorer.exe", @"C:\Windows\explorer.exe", SignedAdmin("Microsoft Windows", @"C:\Windows\explorer.exe"), trusted: true);
        sim.Start(Installer, parent, "msiexec.exe", image, standing, commandLine ?? image + " /V", trusted: trusted, serviceAccount: serviceAccount);
        sim.Open(Installer, Lsass, AllAccess);
        return sim;
    }

    [Theory]
    [InlineData("aggressive")]
    [InlineData("neutral")]
    public void The_listed_trusted_signer_reduction_is_in_the_score_the_verdict_and_the_snapshot_give(string name)
    {
        var profile = name == "neutral" ? Neutral : Aggressive;
        // The genuine file under SYSTEM, started by services.exe, but not with the service switch: not the installer service
        // (that one scores nothing for LSASS now), so it still carries the 80 the arithmetic is shown on.
        var sim = Upgrade(profile, Msiexec, SignedAdmin("Microsoft Windows", Msiexec), Services, trusted: true, serviceAccount: true,
                          commandLine: Msiexec + @" /i C:\Users\lab\Downloads\setup.msi");

        var snap = sim.Engine.SnapshotOne(Installer)!;
        Assert.Equal(80, snap.Score);                                           // what was counted: the rule's 80
        Assert.Contains(snap.ReasonLog, r => r.RuleId == "lsass-handle-with-write-or-inject" && r.Points == 80);
        var discount = Assert.Single(snap.ReasonLog, r => r.RuleId == "builtin-trust-discount");
        Assert.Equal(-30, discount.Points);
        Assert.Contains("[-30] Signed by a trusted publisher", snap.Reasons);

        // The listed reduction is in the score the verdict used, and the snapshot says so.
        Assert.Equal(30, snap.TrustDiscount);
        Assert.Equal(50, snap.VerdictScore);
        Assert.Equal(snap.ReasonLog.Sum(r => r.Points), snap.VerdictScore);
        var verdict = Assert.Single(sim.Verdicts, v => v.Snapshot.Pid == Installer);
        Assert.Equal(Verdict.Warn, verdict.Verdict);                            // 50: a warning under both profiles, not a contain
        Assert.Equal(50, verdict.Snapshot.VerdictScore);

        // The control API's /profiles returns the snapshot as it is: the verdict's score is in it.
        string json = JsonSerializer.Serialize(snap);
        Assert.Contains("\"VerdictScore\":50", json);
        Assert.Contains("\"TrustDiscount\":30", json);
    }

    [Fact]
    public void A_program_nobody_trusted_has_no_discount_and_its_verdict_score_is_its_score()
    {
        const string Copy = @"C:\Users\lab\AppData\Local\Temp\msiexec.exe";
        var sim = Upgrade(Neutral, Copy, Unsigned(false, Copy), Services, trusted: false, serviceAccount: true);
        var snap = sim.Engine.SnapshotOne(Installer)!;
        Assert.Equal(0, snap.TrustDiscount);
        Assert.Equal(snap.Score, snap.VerdictScore);
    }

    public static TheoryData<string, string, int, bool, bool> LookAlikes => new()
    {
        // an unsigned file named msiexec.exe in a folder the user can write, started the way the service is
        { "unsigned copy in Temp", @"C:\Users\lab\AppData\Local\Temp\msiexec.exe", Services, false, true },
        // the genuine file, but started by the user's shell (the installer client, or something posing as the service)
        { "genuine file, another parent", Msiexec, 4664, true, false },
        // a Microsoft-signed copy in a user-writable folder, started by services.exe
        { "signed copy in a user folder", @"C:\Users\lab\Downloads\msiexec.exe", Services, true, true },
    };

    [Theory]
    [MemberData(nameof(LookAlikes))]
    public void No_installer_or_look_alike_is_excused_from_the_LSASS_rule(string what, string image, int parent, bool signed, bool serviceAccount)
    {
        foreach (var profile in new[] { Aggressive, Neutral })
        {
            var standing = signed ? SignedUser("Microsoft Windows", image) : Unsigned(false, image);
            var sim = Upgrade(profile, image, standing, parent, trusted: signed, serviceAccount: serviceAccount);
            var snap = sim.Engine.SnapshotOne(Installer)!;

            Assert.True(snap.Score == 80, $"{what}: counted {snap.Score}");     // the rule at full weight, nothing taken out
            Assert.Equal(signed ? 50 : 80, snap.VerdictScore);                  // only a valid trusted signature discounts
            var v = Assert.Single(sim.Verdicts, x => x.Snapshot.Pid == Installer);
            Assert.True(v.Verdict >= Verdict.Warn, what);
            if (!signed && profile == Neutral) Assert.Equal(Verdict.Quarantine, v.Verdict);   // 80 is the neutral contain score
        }
    }

    [Fact]
    public void The_handle_signal_carries_no_user_and_no_call_stack_so_the_exemption_is_built_from_the_start_and_from_Windows()
    {
        // Why the exemption is not read off the signal: the live process-access monitor reports the caller's pid, the target and
        // the rights, and nothing about who the caller runs as, where its file is, what it was started with or which code asked.
        // The identity is therefore made of what the process's own start carried (its command line) and what Windows says about
        // the process now (PlatformImages.IsInstallerService), never of a name the engine or a pack compares.
        string monitor = File.ReadAllText(TeachingFixtures.RepoFile("Monitoring", "ProcessAccessMonitor.cs"));
        int emit = monitor.IndexOf("_emit(new Signal", StringComparison.Ordinal);
        string signal = monitor[emit..monitor.IndexOf("});", emit, StringComparison.Ordinal)];
        Assert.DoesNotContain("User", signal);
        Assert.DoesNotContain("CallTrace", monitor);

        string engine = File.ReadAllText(TeachingFixtures.RepoFile("Detection", "DetectionEngine.cs"));
        Assert.DoesNotContain("\"msiexec", engine, StringComparison.OrdinalIgnoreCase);      // no name literal in the engine
        Assert.Contains("IdentifyInstallerService", engine);
    }

    [Fact]
    public void The_console_line_says_the_counted_score_and_the_verdict_score_when_a_discount_made_them_differ()
    {
        ProfileSnapshot Snap(bool trusted) => new()
        {
            Pid = 6484, ProcessName = "msiexec.exe", ImagePath = Msiexec, Score = 80, PeakScore = 80, Trusted = trusted,
            TrustDiscount = trusted ? 30 : 0, Contained = false, SuspendedByAnalyst = false, Terminated = false, Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(),
            FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow, StartedUtc = DateTime.UtcNow, StartSeen = true,
        };

        Assert.Equal("80 (verdict 50, after the trusted-signer discount of 30)", Logger.ScoreText(Snap(true)));
        Assert.Equal("80", Logger.ScoreText(Snap(false)));
    }
}
