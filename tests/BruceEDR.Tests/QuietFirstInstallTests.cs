using BruceEDR.Analysis;
using BruceEDR.Api;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// 3.11 "quiet out of the box": what ordinary software does on a new install no longer adds up to a verdict, while the
/// same behaviour from an unsigned program, or from a shell, script engine or proxy program, still scores in full. Each
/// test names the check it is about. Pids and paths are invented; nothing on this PC is opened.
/// </summary>
public sealed class QuietFirstInstallTests
{
    private const string Alex = @"C:\Users\alex";
    private const string Sync = @"C:\Program Files\Vendor\Sync\sync.exe";
    private const string UserSync = Alex + @"\AppData\Local\Vendor\Sync\sync.exe";
    private const string Implant = Alex + @"\AppData\Roaming\Updater\svc.exe";
    private const string Rundll = @"C:\Windows\System32\rundll32.exe";

    private static int PointsOf(Sim sim, int pid, string ruleId)
        => sim.Engine.SnapshotOne(pid)?.ReasonLog.Where(r => r.RuleId == ruleId).Sum(r => r.Points) ?? 0;

    /// <summary>Connections to each address every 60 s for 12 minutes, a second or two apart from each other.</summary>
    private static void Poll(Sim sim, int pid, params string[] addresses)
    {
        for (int i = 0; i < 12; i++)
            for (int a = 0; a < addresses.Length; a++) { sim.At(10 + i * 60 + a * 2 + (i % 3) * 0.5); sim.Net(pid, addresses[a]); }
    }

    // ------------------------------------------------------------------ beaconing (E1)

    [Fact]
    public void A_signed_program_installed_where_only_administrators_write_polling_on_a_schedule_is_not_scored_for_it()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "sync.exe", Sync, SignedAdmin("Vendor Inc", Sync));
        Poll(sim, 1000, "52.96.108.34", "13.107.42.14", "20.190.159.64");
        Assert.Equal(0, sim.Score(1000));                                  // was 120: 35 an address and 5 a flagged address
        var line = Assert.Single(sim.Engine.SnapshotOne(1000)!.ReasonLog, r => r.RuleId == "builtin-beacon");
        Assert.Equal(0, line.Points);
        Assert.Contains("installed where only administrators", line.Text);
    }

    [Fact]
    public void A_signed_program_in_a_folder_users_can_write_polling_on_a_schedule_scores_15_once()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "sync.exe", UserSync, SignedUser("Vendor Inc", UserSync));
        Poll(sim, 1000, "52.96.108.34", "13.107.42.14");
        Assert.Equal(15, PointsOf(sim, 1000, "builtin-beacon"));          // was 70
        Assert.Contains(sim.Engine.SnapshotOne(1000)!.ReasonLog, r => r.Points == 15 && r.Text.StartsWith("A signed program polling on a schedule", StringComparison.Ordinal));
    }

    [Fact]
    public void An_unsigned_program_polling_scores_the_full_beacon_once_however_many_addresses_it_polls()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "svc.exe", Implant, Unsigned(false, Implant));
        Poll(sim, 1000, "203.0.113.77");
        Assert.Equal(35, sim.Score(1000));                                 // the lone implant stays at 35 (decision D4)

        var many = new Sim(Neutral);
        many.Start(1000, 900, "svc.exe", Implant, Unsigned(false, Implant));
        Poll(many, 1000, "203.0.113.77", "198.51.100.9", "192.0.2.44");
        Assert.Equal(35, PointsOf(many, 1000, "builtin-beacon"));          // was 105: one process beaconing is one finding
    }

    [Fact]
    public void A_script_or_proxy_host_polling_scores_the_full_beacon_whoever_signed_it()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "rundll32.exe", Rundll, SignedAdmin("Microsoft Windows", Rundll), "rundll32.exe", trusted: true);
        Poll(sim, 1000, "203.0.113.77");
        Assert.Equal(35, PointsOf(sim, 1000, "builtin-beacon"));
    }

    [Fact]
    public void Every_beaconing_address_stays_marked_on_the_api_surface_after_the_first_has_scored()
    {
        var clock = new ManualClock(new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc));
        var surface = new ApiSurfaceInventory(clock);
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80, BeaconScore = 35 }, _ => false,
            new EngineDependencies
            {
                Clock = clock, Tree = new ProcessTree(clock), Beacons = new BeaconAnalyzer(clock, 6), Surface = surface,
                ResolveProcessName = null, Standing = (_, _) => Unsigned(false, Implant),
            });
        var start = clock.UtcNow;
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 1000, ParentPid = 900, ProcessName = "svc.exe", ImagePath = Implant, TimestampUtc = start });
        string[] addresses = { "203.0.113.77", "198.51.100.9", "192.0.2.44", "203.0.113.200" };
        for (int i = 0; i < 12; i++)
            for (int a = 0; a < addresses.Length; a++)
            {
                var at = start.AddSeconds(10 + i * 60 + a * 2);
                clock.Set(at);
                engine.Ingest(new Signal { Kind = SignalKind.NetworkConnect, Pid = 1000, RemoteAddress = addresses[a], RemotePort = 443, TimestampUtc = at });
            }
        Assert.Equal(4, surface.ForPid(1000).Count(e => e.Beaconing));
        Assert.Equal(35, engine.SnapshotOne(1000)!.ReasonLog.Where(r => r.RuleId == "builtin-beacon").Sum(r => r.Points));
    }

    // ------------------------------------------------------------------ collect, stage, send (E2)

    private const string Setup = Alex + @"\Downloads\VendorSetup.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    [Fact]
    public void A_connection_after_unpacking_an_archive_is_not_exfiltration_when_nothing_was_collected()
    {
        // Every installer, package manager and curl -o writes an archive into Temp and then connects.
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "VendorSetup.exe", Setup, SignedUser("Vendor Ltd", Setup));
        sim.File(1000, Alex + @"\AppData\Local\Temp\is-ABCDE.tmp\data1.cab", "create");
        sim.Net(1000, "93.184.216.34");
        Assert.Equal(0, PointsOf(sim, 1000, "builtin-exfil-chain"));       // was 45
    }

    [Fact]
    public void A_process_that_read_a_credential_store_then_staged_and_sent_still_scores_collect_stage_send()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), "powershell.exe -File loot.ps1", trusted: true);
        sim.File(1000, Alex + @"\AppData\Local\Google\Chrome\User Data\Default\Login Data");
        sim.File(1000, Alex + @"\AppData\Local\Temp\loot.zip", "create");
        sim.Net(1000, "203.0.113.50");
        Assert.Equal(45, PointsOf(sim, 1000, "builtin-exfil-chain"));
        Assert.Contains("collect", sim.Engine.SnapshotOne(1000)!.ReasonLog.Single(r => r.RuleId == "builtin-exfil-chain").Text);
    }

    [Fact]
    public void Collection_a_rule_counted_before_the_archive_also_opens_the_chain()
    {
        // Compress-Archive over the user's documents is collection (T1560.001); no credential store is read.
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps),
            "powershell.exe -Command Compress-Archive -Path C:\\Users\\alex\\Documents -DestinationPath C:\\Users\\alex\\AppData\\Local\\Temp\\docs.zip", trusted: true);
        sim.File(1000, Alex + @"\AppData\Local\Temp\docs.zip", "create");
        sim.Net(1000, "203.0.113.50");
        Assert.Equal(45, PointsOf(sim, 1000, "builtin-exfil-chain"));
    }

    // ------------------------------------------------------------------ archives in a staging folder (E3)

    private static int StagingPoints(Sim sim, int pid)
        => PointsOf(sim, pid, "builtin-archive-staged") + PointsOf(sim, pid, "archive-staged-in-temp");

    private static void ThreeArchives(Sim sim, int pid)
    {
        for (int i = 0; i < 3; i++) sim.File(pid, $@"{Alex}\AppData\Local\Temp\is-ABCDE.tmp\data{i}.cab", "create");
    }

    [Fact]
    public void A_signed_program_unpacking_several_archives_is_scored_for_staging_once_at_15()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "VendorSetup.exe", Setup, SignedUser("Vendor Ltd", Setup));
        ThreeArchives(sim, 1000);
        Assert.Equal(15, StagingPoints(sim, 1000));                        // was 90
        Assert.Equal(3, sim.Engine.SnapshotOne(1000)!.StagedArchives.Count);  // each one is still recorded for the vault
    }

    [Fact]
    public void An_unsigned_program_staging_several_archives_scores_30_once()
    {
        string tool = Alex + @"\Downloads\tool.exe";
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "tool.exe", tool, Unsigned(false, tool));
        ThreeArchives(sim, 1000);
        Assert.Equal(30, StagingPoints(sim, 1000));                        // was 90
        Assert.Equal(3, sim.Engine.SnapshotOne(1000)!.StagedArchives.Count);
    }

    [Fact]
    public void A_script_host_staging_archives_scores_30_once_whoever_signed_it()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), "powershell.exe -File pack.ps1", trusted: true);
        ThreeArchives(sim, 1000);
        Assert.Equal(30, StagingPoints(sim, 1000));
    }
}
