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

    // ------------------------------------------------------------------ a person browsing (E5)

    private const string ChromePf = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
    private const string ChromeUser = Alex + @"\AppData\Local\Google\Chrome\Application\chrome.exe";
    private const string EdgePf = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";

    /// <summary>Names a person visits on purpose, and names with the shapes the DNS rules look for.</summary>
    private static readonly string[] Visited =
    {
        "pastebin.com", "gofile.io", "demo-app.ngrok-free.app", "myhome.duckdns.org", "api.telegram.org",
        "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2.cdn.example.com", "0123456789abcdef0123456789abcdef.data.example.com",
        "qwrtzpkx.com",
    };

    private static Sim Resolving(string name, string image, ImageStanding standing, bool trusted = false)
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, name, image, standing, trusted: trusted);
        foreach (var d in Visited) { sim.Tick(60); sim.Dns(1000, d); }
        return sim;
    }

    [Fact]
    public void A_browser_resolving_the_names_its_user_visits_is_not_scored_for_them()
    {
        Assert.Equal(0, Resolving("chrome.exe", ChromePf, SignedAdmin("Google LLC", ChromePf)).Score(1000));          // was 170 and more
        Assert.Equal(0, Resolving("msedge.exe", EdgePf, SignedAdmin("Microsoft Corporation", EdgePf), trusted: true).Score(1000));
        Assert.Equal(0, Resolving("chrome.exe", ChromeUser, SignedUser("Google LLC", ChromeUser)).Score(1000));       // a per-user install
    }

    [Fact]
    public void A_program_that_only_has_a_browser_name_still_scores_for_them()
    {
        string fake = Alex + @"\AppData\Local\Temp\chrome.exe";
        var sim = Resolving("chrome.exe", fake, Unsigned(false, fake));
        Assert.Equal(40, PointsOf(sim, 1000, "paste-service-contact"));
        Assert.Equal(50, PointsOf(sim, 1000, "anonymous-file-drop-service"));
        Assert.True(PointsOf(sim, 1000, "dns-dynamic-dns-provider") > 0);
        Assert.Equal(50, PointsOf(sim, 1000, "webhook-messaging-c2"));
    }

    [Fact]
    public void A_script_host_resolving_them_still_scores_and_command_lines_are_judged_as_before()
    {
        var sim = Resolving("powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), trusted: true);
        Assert.Equal(40, PointsOf(sim, 1000, "paste-service-contact"));
        Assert.Equal(50, PointsOf(sim, 1000, "webhook-messaging-c2"));

        // A browser started with a paste address on its command line is the command-line branch, which is unchanged.
        var cmdline = new Sim(Neutral);
        cmdline.Start(1000, 900, "chrome.exe", ChromePf, SignedAdmin("Google LLC", ChromePf), "chrome.exe https://pastebin.com/raw/abc123");
        Assert.Equal(40, PointsOf(cmdline, 1000, "paste-service-contact"));
    }

    // ------------------------------------------------------------------ autostart (E7)

    private const string RunKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

    [Fact]
    public void A_signed_program_writing_its_own_run_value_scores_25()
    {
        string spotify = Alex + @"\AppData\Roaming\Spotify\Spotify.exe";
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "Spotify.exe", spotify, SignedUser("Spotify AB", spotify));
        sim.Reg(1000, RunKey, "Spotify");
        Assert.Equal(25, sim.Score(1000));                                 // was 40
    }

    [Fact]
    public void An_unsigned_program_still_scores_40_and_a_shell_or_reg_exe_50_for_a_run_value()
    {
        string tool = Alex + @"\AppData\Roaming\Updater\svc.exe";
        var unsigned = new Sim(Neutral);
        unsigned.Start(1000, 900, "svc.exe", tool, Unsigned(false, tool));
        unsigned.Reg(1000, RunKey, "Updater");
        Assert.Equal(40, unsigned.Score(1000));

        var shell = new Sim(Neutral);
        shell.Start(1000, 900, "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), "powershell.exe -File x.ps1", trusted: true);
        shell.Reg(1000, RunKey, "Updater");
        Assert.Equal(50, PointsOf(shell, 1000, "run-key-write-from-lolbin"));

        const string reg = @"C:\Windows\System32\reg.exe";
        var regExe = new Sim(Neutral);
        regExe.Start(1000, 900, "reg.exe", reg, SignedAdmin("Microsoft Windows", reg), "reg.exe add HKCU\\...\\Run", trusted: true);
        regExe.Reg(1000, RunKey, "Updater");
        Assert.Equal(50, regExe.Score(1000));
    }

    // ------------------------------------------------------------------ default C2 ports (E8)

    [Fact]
    public void Game_and_development_server_ports_are_not_c2_defaults()
    {
        string game = @"C:\Program Files (x86)\Steam\steamapps\common\Terraria\Terraria.exe";
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "Terraria.exe", game, SignedUser("Re-Logic", game));
        sim.Net(1000, "203.0.113.10", 7777); sim.Net(1000, "198.51.100.20", 8081); sim.Net(1000, "198.51.100.21", 9001);
        Assert.Equal(0, sim.Score(1000));                                  // was 80 to 120
    }

    [Fact]
    public void A_c2_default_port_scores_once_per_process()
    {
        string tool = Alex + @"\AppData\Local\Temp\x.exe";
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "x.exe", tool, Unsigned(false, tool));
        sim.Net(1000, "203.0.113.90", 4444); sim.Net(1000, "203.0.113.91", 4444); sim.Net(1000, "203.0.113.92", 50050);
        Assert.Equal(40, PointsOf(sim, 1000, "c2-framework-default-port"));   // was 120
    }

    // ------------------------------------------------------------------ remote-control module names (E9)

    private const string UltraVnc = @"C:\Program Files\uvnc bvba\UltraVNC\winvnc.exe";

    [Fact]
    public void A_vnc_product_installed_by_it_loading_its_own_modules_is_not_scored()
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 700, "winvnc.exe", UltraVnc, SignedAdmin("uvnc bvba", UltraVnc), "winvnc.exe -service");
        sim.Load(1000, UltraVnc);
        sim.Load(1000, @"C:\Program Files\uvnc bvba\UltraVNC\vnchooks.dll");
        sim.Load(1000, @"C:\Program Files\uvnc bvba\UltraVNC\tightvnc-compat.dll");
        Assert.Equal(0, sim.Score(1000));                                  // was 50 to 100
    }

    [Fact]
    public void A_vnc_module_still_scores_in_a_program_that_is_not_installed()
    {
        string tool = Alex + @"\AppData\Roaming\Support\agent.exe";
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "agent.exe", tool, SignedUser("Remote Support Ltd", tool));
        sim.Load(1000, Alex + @"\AppData\Roaming\Support\vncsrv.dll");
        Assert.Equal(50, PointsOf(sim, 1000, "builtin-rat-module"));
    }

    [Theory]
    [InlineData("hvnc.dll")]                 // hidden VNC: its name contains "vnc", and the family name still scores
    [InlineData("quasar_core.dll")]
    [InlineData("asyncrat.dll")]
    [InlineData("meterpreter_x64.dll")]
    public void A_malware_family_module_scores_even_in_a_signed_installed_program(string module)
    {
        var sim = new Sim(Neutral);
        sim.Start(1000, 700, "winvnc.exe", UltraVnc, SignedAdmin("uvnc bvba", UltraVnc), "winvnc.exe -service");
        sim.Load(1000, @"C:\Program Files\uvnc bvba\UltraVNC\" + module);
        Assert.Equal(50, PointsOf(sim, 1000, "builtin-rat-module"));
    }

    // ------------------------------------------------------------------ archive utilities over user data (E10)

    [Theory]
    // creating or updating an archive of the user's data: collection
    [InlineData("7z.exe", "\"C:\\Program Files\\7-Zip\\7z.exe\" a C:\\Users\\lab\\Documents\\work-B\\docs.7z C:\\Users\\lab\\Documents\\work-B\\docs", 40)]
    [InlineData("7z.exe", "7z.exe u C:\\Backups\\docs.7z C:\\Users\\alex\\Documents", 40)]
    [InlineData("7za.exe", "C:\\Tools\\7za.exe a -tzip C:\\Users\\Public\\d.zip C:\\Users\\alex\\Desktop", 40)]
    [InlineData("7zg.exe", "\"C:\\Program Files\\7-Zip\\7zG.exe\" a -ad C:\\Users\\alex\\Pictures\\holiday.7z", 40)]
    [InlineData("rar.exe", "rar.exe a C:\\Temp\\b.rar C:\\Users\\alex\\Documents", 40)]
    [InlineData("winrar.exe", "\"C:\\Program Files\\WinRAR\\WinRAR.exe\" m -ibck C:\\Temp\\b.rar C:\\Users\\alex\\Desktop\\notes", 40)]
    [InlineData("tar.exe", "tar.exe -czf C:\\Temp\\out.tgz C:\\Users\\alex\\Documents", 40)]
    [InlineData("tar.exe", "tar -cf C:\\Temp\\out.tar -C C:\\Users\\alex\\Documents .", 40)]
    [InlineData("tar.exe", "tar czf C:\\Temp\\out.tgz C:\\Users\\alex\\Desktop", 40)]
    [InlineData("tar.exe", "C:\\Windows\\System32\\tar.exe --create -f C:\\Temp\\o.tar C:\\Users\\alex\\Downloads", 40)]
    [InlineData("tar.exe", "tar.exe -rf C:\\Temp\\o.tar C:\\Users\\alex\\.ssh\\id_ed25519", 40)]
    [InlineData("makecab.exe", "makecab.exe C:\\Users\\alex\\Documents\\a.docx C:\\Temp\\a.cab", 40)]
    // extracting, listing or testing an archive: not collection
    [InlineData("7z.exe", "\"C:\\Program Files\\7-Zip\\7z.exe\" x C:\\Users\\alex\\Downloads\\photos.zip -oC:\\Users\\alex\\Downloads\\photos", 0)]
    [InlineData("7z.exe", "7z.exe l C:\\Users\\alex\\Documents\\a.7z", 0)]
    [InlineData("7z.exe", "7z t C:\\Users\\alex\\Downloads\\a backup.7z", 0)]
    [InlineData("7zg.exe", "\"C:\\Program Files\\7-Zip\\7zG.exe\" x -o\"C:\\Users\\alex\\Downloads\\a\" -spe \"C:\\Users\\alex\\Downloads\\a.zip\"", 0)]
    [InlineData("winrar.exe", "\"C:\\Program Files\\WinRAR\\WinRAR.exe\" x -iext -ver -imon1 -- \"C:\\Users\\alex\\Downloads\\b.rar\" C:\\Users\\alex\\Downloads\\", 0)]
    [InlineData("tar.exe", "tar.exe -xf C:\\Users\\alex\\Downloads\\a.tar -C C:\\Users\\alex\\Documents\\x", 0)]
    [InlineData("tar.exe", "tar -xzvf C:\\Users\\alex\\Downloads\\a.tgz --exclude=cache", 0)]
    [InlineData("tar.exe", "tar tvf C:\\Users\\alex\\Downloads\\a.tar", 0)]
    public void An_archive_utility_over_user_data_scores_only_when_it_creates_or_updates_an_archive(string name, string cmd, int points)
    {
        string image = name.StartsWith("7z", StringComparison.OrdinalIgnoreCase) ? @"C:\Program Files\7-Zip\" + name : @"C:\Tools\" + name;
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, name, image, Unsigned(true, image), cmd);
        Assert.Equal(points, PointsOf(sim, 1000, "archive-utility-over-user-data"));
    }

    // ------------------------------------------------------------------ per-user COM registration (E11)

    private static void RegisterComServers(Sim sim, int pid)
    {
        for (int i = 0; i < 3; i++)
        {
            string key = $@"HKCU\Software\Classes\CLSID\{{0000000{i}-1111-2222-3333-444444444444}}\LocalServer32";
            sim.Reg(pid, key, null, "create-key");
            sim.Reg(pid, key, "", "set-value");
        }
    }

    [Fact]
    public void A_signed_per_user_updater_registering_its_own_com_servers_is_not_scored()
    {
        string updater = Alex + @"\AppData\Local\Google\Update\GoogleUpdate.exe";
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "GoogleUpdate.exe", updater, SignedUser("Google LLC", updater));
        RegisterComServers(sim, 1000);
        Assert.Equal(0, sim.Score(1000));                                  // was 50
    }

    [Fact]
    public void A_shell_a_registry_editor_or_an_unsigned_program_writing_a_per_user_com_server_still_scores()
    {
        const string reg = @"C:\Windows\System32\reg.exe";
        string tool = Alex + @"\AppData\Roaming\x\x.exe";
        foreach (var (name, image, standing) in new[]
        {
            ("powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps)),
            ("reg.exe", reg, SignedAdmin("Microsoft Windows", reg)),
            ("x.exe", tool, Unsigned(false, tool)),
        })
        {
            var sim = new Sim(Neutral);
            sim.Start(1000, 900, name, image, standing, trusted: standing.Signed);
            RegisterComServers(sim, 1000);
            Assert.True(PointsOf(sim, 1000, "com-hijack-user-hive") == 50, name);
        }
    }

    [Fact]
    public void Telegram_resolving_its_own_api_is_still_left_alone()
    {
        string tg = Alex + @"\AppData\Roaming\Telegram Desktop\Telegram.exe";
        var sim = new Sim(Neutral);
        sim.Start(1000, 900, "telegram.exe", tg, SignedUser("Telegram FZ-LLC", tg));   // as Telegram ships it; the name alone excuses nothing
        sim.Dns(1000, "api.telegram.org");
        Assert.Equal(0, PointsOf(sim, 1000, "webhook-messaging-c2"));
    }
}
