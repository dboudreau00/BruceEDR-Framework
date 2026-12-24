using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Intel;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>Ordinary software the built-in checks took for an attack, and beside each case the attack they must still see.</summary>
public sealed class SensorScoringTests
{
    private const string Tool = @"C:\Users\alex\AppData\Local\Temp\tool.exe";

    private static Sim With(Prof profile, string image)
    {
        var s = new Sim(profile);
        s.Start(4100, 3000, Path.GetFileName(image), image, Unsigned(false, image));
        return s;
    }

    private static int Points(Sim s, string rule, int pid = 4100)
        => s.Engine.SnapshotOne(pid)!.ReasonLog.Where(r => r.RuleId == rule).Sum(r => r.Points);

    // ------------------------------------------------------------------------------------------------------------ DNS

    [Theory]
    [InlineData("launcherwaitingroom-public-service-prod06.ol.epicgames.com|ecommerceintegration-public-service-ecomprod02.ol.epicgames.com|priceengine-public-service-ecomprod01.ol.epicgames.com")]
    [InlineData("3f2504e0-4f89-41d3-9a0c-0305e82c3301._msdcs.corp.example.com|9b2c1d7e-52aa-4c1f-8e3b-77d0a4f1c2b9._msdcs.corp.example.com|c56a4180-65aa-42ec-a945-5fd21dec0538._msdcs.corp.example.com")]
    [InlineData("_ldap._tcp.default-first-site-name._sites.dc._msdcs.corp.example.com")]
    public void Names_people_and_directories_make_are_not_a_tunnel(string names)
    {
        foreach (var profile in new[] { Neutral, Aggressive })
        {
            var s = With(profile, Tool);
            foreach (string name in names.Split('|')) s.Dns(4100, name);
            Assert.Equal(0, Points(s, "builtin-dns-tunnel"));
            Assert.Equal("A", s.VerdictOf(4100, out _, out _));
        }
    }

    [Fact]
    public void One_id_in_front_of_several_names_counts_once_and_new_data_in_each_name_every_time()
    {
        var one = With(Neutral, Tool);
        foreach (string service in new[] { "supabase.example", "functions.supabase.example", "storage.supabase.example" })
            one.Dns(4100, "qzxkvbnmwrtyplkjhgfd." + service);
        Assert.Equal(40, Points(one, "builtin-dns-tunnel"));

        var tunnel = With(Neutral, Tool);
        foreach (string data in new[] { "mzxw6ytboi7gk3tdn5sgs3tenfxgo4", "nbswy3dpeb3w64tmmqqho2dfojsq2i", "d41d8cd98f00b204e9800998ecf8427e" })
            tunnel.Dns(4100, data + ".t.example.com");
        Assert.True(tunnel.Score(4100) >= 120, string.Join(" | ", tunnel.Engine.SnapshotOne(4100)!.ReasonLog.Select(r => r.Points + " " + r.RuleId)));
        Assert.Equal("Q", tunnel.VerdictOf(4100, out _, out _));
    }

    // ------------------------------------------------------------------------------- registry, modules, credential stores

    [Theory]
    [InlineData("MitigationOptions", "set-value", 0)]
    [InlineData("MitigationAuditOptions", "set-value", 0)]
    [InlineData("DisableExceptionChainValidation", "set-value", 0)]
    [InlineData("", "create-key", 0)]
    [InlineData("Debugger", "set-value", 1)]
    [InlineData("GlobalFlag", "set-value", 1)]
    public void Exploit_protection_for_one_program_is_no_debugger_hook(string value, string action, int hook)
    {
        var s = With(Neutral, Tool);
        s.Reg(4100, @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\app.exe", value, action);
        Assert.Equal(hook == 1, s.Score(4100) > 0);
    }

    [Theory]
    [InlineData(@"C:\Users\alex\Downloads\tightvnc-2.8.85\tvnviewer.exe")]
    [InlineData(@"C:\Users\alex\AppData\Local\Temp\hvnc.dll")]
    public void One_loaded_file_is_one_remote_control_module(string file)
    {
        var s = With(Neutral, Tool);
        s.Load(4100, file);
        Assert.Equal(50, Points(s, "builtin-rat-module"));
    }

    [Theory]
    [InlineData(@"C:\Users\alex\Documents\Local Statements\june.docx", null)]
    [InlineData(@"C:\Users\alex\Documents\Login Database.accdb", null)]
    [InlineData(@"C:\Users\alex\Documents\wallet.data", null)]
    [InlineData(@"C:\Users\alex\AppData\Local\Google\Chrome\User Data\Default\Login Data", "login data")]
    [InlineData(@"C:\Users\alex\AppData\Local\Google\Chrome\User Data\Default\Login Data::$DATA", "login data")]
    [InlineData(@"C:\Users\alex\AppData\Local\Google\Chrome\User Data\Default\Login Data For Account", "login data")]
    [InlineData(@"C:\Users\alex\AppData\Local\Google\Chrome\User Data\Default\Login Data-journal", "login data")]
    [InlineData(@"C:\Users\alex\AppData\Local\Google\Chrome\User Data\Local State", "local state")]
    [InlineData(@"C:\Users\alex\AppData\Roaming\Electrum\wallets\default_wallet", @"\electrum\wallets\")]
    public void A_store_is_recognised_by_its_file_name_and_not_by_words_in_a_path(string path, string? artifact)
        => Assert.Equal(artifact, DetectionEngine.CredentialArtifactIn(path.ToLowerInvariant()));

    // ------------------------------------------------------------------------------------------------ rules that take away

    [Theory]
    [InlineData("")]
    [InlineData("\"T1555.003\"")]
    public void A_rule_that_takes_points_away_does_so_with_or_without_a_technique(string technique)
    {
        const string login = @"C:\Users\alex\AppData\Local\Google\Chrome\User Data\Default\Login Data";
        foreach (bool ordinaryFirst in new[] { false, true })
        {
            var rules = RuleEngine.ParseJson("{\"rules\":[{\"id\":\"allow-backup\",\"title\":\"Backup agent\",\"score\":-10,\"oncePerProcess\":true,\"techniques\":[" +
                technique + "],\"kinds\":[\"FileCreate\"],\"detection\":[{\"all\":[{\"field\":\"processName\",\"op\":\"equals\",\"value\":\"tool.exe\"}]}]}]}", "test");
            var clock = new ManualClock(new DateTime(2026, 12, 23, 12, 0, 0, DateTimeKind.Utc));
            var engine = new DetectionEngine(new EngineOptions(), _ => false, new EngineDependencies { Clock = clock, Rules = new RuleEngine(rules), ResolveProcessName = _ => null });
            void File(string path) => engine.Ingest(new Signal { Kind = SignalKind.FileCreate, Pid = 4100, ProcessName = "tool.exe", FilePath = path, Detail = "open", TimestampUtc = clock.UtcNow });
            engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 4100, ProcessName = "tool.exe", ImagePath = Tool, TimestampUtc = clock.UtcNow });
            if (ordinaryFirst) File(@"C:\Users\alex\note.txt");
            File(login);
            var log = engine.SnapshotOne(4100)!.ReasonLog;
            Assert.Equal(35, log.Where(r => r.RuleId == "builtin-credential-store").Sum(r => r.Points));
            Assert.Equal(-10, log.Where(r => r.RuleId == "allow-backup").Sum(r => r.Points));
        }
    }

    // ------------------------------------------------------------------------------------------- a program and its helpers

    [Fact]
    public void A_false_browser_that_starts_the_real_one_and_writes_into_it_is_not_its_helper()
    {
        const string real = @"C:\Program Files\Google\Chrome\Application\chrome.exe", fake = @"C:\Users\alex\AppData\Local\Temp\chrome.exe";
        var s = new Sim(Neutral);
        s.StartLive(4100, 3000, "chrome.exe", fake, Unsigned(false, fake));
        s.StartLive(4200, 4100, "chrome.exe", real, SignedAdmin("Google LLC", real));
        s.Open(4100, 4200, 0x1FFFFF);
        Assert.Equal(25, s.Score(4100));

        // The real one with its own helpers, and a program whose file cannot be learned, stay quiet.
        s.StartLive(5100, 3000, "chrome.exe", real, SignedUser("Google LLC", real));
        s.StartLive(5200, 5100, "chrome.exe", real, SignedUser("Google LLC", real));
        s.Open(5100, 5200, 0x1FFFFF);
        Assert.Equal(0, s.Score(5100));
        s.StartLive(6100, 3000, "app.exe", "", ImageStanding.Unknown);
        s.StartLive(6200, 6100, "app.exe", "", ImageStanding.Unknown);
        s.Open(6100, 6200, 0x1FFFFF);
        Assert.Equal(0, s.Score(6100));
    }

    // ------------------------------------------------------------------------------------------------------ indicator feeds

    [Theory]
    [InlineData("44d88612fea8a8f36de82e1278abb02f", "intel-hash")]
    [InlineData("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "intel-hash")]
    [InlineData("url:/gate.php?id=", "intel-url")]
    public void Every_kind_of_line_the_feed_guide_shows_is_compared(string line, string rule)
    {
        var feed = IocFeed.Parse(new[] { line }, "guide");
        Assert.Equal(1, feed.Count);
        var clock = new ManualClock(new DateTime(2026, 12, 23, 12, 0, 0, DateTimeKind.Utc));
        var engine = new DetectionEngine(new EngineOptions(), _ => false, new EngineDependencies
        {
            Clock = clock, ResolveProcessName = _ => null, IntelProvider = () => feed,
            ImageHash = _ => "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F", ImageMd5 = _ => "44D88612FEA8A8F36DE82E1278ABB02F",
        });
        for (int i = 0; i < 2; i++)
            engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 4100, ProcessName = "tool.exe", ImagePath = Tool,
                                       CommandLine = "tool.exe http://203.0.113.9/GATE.php?id=7", TimestampUtc = clock.UtcNow });
        Assert.Equal(60, engine.SnapshotOne(4100)!.ReasonLog.Where(r => r.RuleId == rule).Sum(r => r.Points));

        engine.Ingest(new Signal { Kind = SignalKind.ScriptContent, Pid = 4300, ProcessName = "powershell.exe",
                                   ScriptText = "iwr http://203.0.113.9/gate.php?id=7", Detail = "amsi", TimestampUtc = clock.UtcNow });
        Assert.Equal(rule == "intel-url" ? 60 : 0, engine.SnapshotOne(4300)!.ReasonLog.Where(r => r.RuleId == rule).Sum(r => r.Points));
    }
}
