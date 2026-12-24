using BruceEDR.Core;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The false positives a Windows 11 VM showed on its first day with ordinary software installed, each next to the
/// attack the rule is there for. Sequences are the ones the VM recorded; signatures and install locations are the ones
/// those files had there.
/// </summary>
public sealed class FirstInstallFixTests
{
    private const uint FullAccess = 0x001F_0FFF;
    private const string Discord = @"C:\Users\lab\AppData\Local\Discord\app-1.0.9271\Discord.exe";

    // ===================================================== a program's own helper opening its siblings

    /// <summary>Discord's main process, its crashpad handler and three other helpers, all the same file.</summary>
    private static Sim DiscordLaunch(Prof profile, ImageStanding standing, string image = Discord)
    {
        var sim = new Sim(profile);
        sim.Start(3788, 4664, "Discord.exe", image, standing);
        sim.Start(3248, 3788, "Discord.exe", image, standing, "Discord.exe --type=crashpad-handler");
        sim.Start(7760, 3788, "Discord.exe", image, standing, "Discord.exe --type=utility");
        sim.Start(6288, 3788, "Discord.exe", image, standing, "Discord.exe --type=gpu-process");
        sim.Start(7628, 3788, "Discord.exe", image, standing, "Discord.exe --type=renderer");
        return sim;
    }

    [Theory]
    [InlineData("aggressive")]
    [InlineData("neutral")]
    public void A_signed_crash_handler_opening_the_other_helpers_of_its_own_program_is_not_scored(string profile)
    {
        var sim = DiscordLaunch(profile == "neutral" ? Neutral : Aggressive, SignedUser("Discord Inc.", Discord));
        foreach (int sibling in new[] { 7760, 7628, 6288 }) sim.Open(3248, sibling, FullAccess);
        Assert.Equal(0, sim.Score(3248));               // was 75 in both profiles: 25 per sibling
    }

    [Fact]
    public void The_crash_handler_may_open_the_program_it_watches_and_no_other()
    {
        var sim = DiscordLaunch(Aggressive, SignedUser("Discord Inc.", Discord));
        sim.Start(5000, 4664, "notepad.exe", @"C:\Windows\System32\notepad.exe", SignedAdmin("Microsoft Windows", @"C:\Windows\System32\notepad.exe"));
        sim.Open(3248, 3788, FullAccess);               // the main process, which started it to be watched
        Assert.Equal(0, sim.Score(3248));
        sim.Open(3248, 5000, FullAccess);               // another program
        Assert.Equal(25, sim.Score(3248));

        sim.Open(7628, 3788, FullAccess);               // a renderer watches nobody: opening the main process is an escape
        Assert.Equal(25, sim.Score(7628));

        const string Tool = @"C:\Users\lab\AppData\Local\Temp\tool.exe";
        var unsigned = DiscordLaunch(Aggressive, Unsigned(false, Tool), Tool);
        unsigned.Open(3248, 3788, FullAccess);
        Assert.Equal(25, unsigned.Score(3248));
    }

    [Fact]
    public void An_unsigned_program_cannot_excuse_itself_by_starting_copies_of_itself()
    {
        const string Tool = @"C:\Users\lab\AppData\Local\Temp\tool.exe";
        var sim = DiscordLaunch(Aggressive, Unsigned(false, Tool), Tool);
        foreach (int sibling in new[] { 7760, 7628, 6288 }) sim.Open(3248, sibling, FullAccess);
        Assert.Equal(75, sim.Score(3248));
    }

    [Fact]
    public void A_sibling_running_a_different_file_is_not_the_programs_own_helper()
    {
        var sim = DiscordLaunch(Aggressive, SignedUser("Discord Inc.", Discord));
        const string Other = @"C:\Users\lab\AppData\Local\Temp\Discord.exe";
        sim.Start(7900, 3788, "Discord.exe", Other, SignedUser("Discord Inc.", Other));
        sim.Open(3248, 7900, FullAccess);
        Assert.Equal(25, sim.Score(3248));
    }

    // ===================================================== Windows' own tools reading LSASS

    private const int Lsass = 700;
    private const string TaskMgr = @"C:\Windows\System32\Taskmgr.exe";
    private const string Mrt = @"C:\Windows\System32\MRT.exe";

    [Theory]
    [InlineData("aggressive")]
    [InlineData("neutral")]
    public void Task_Manager_and_the_removal_tool_reading_LSASS_are_not_credential_dumps(string profile)
    {
        var sim = new Sim(profile == "neutral" ? Neutral : Aggressive);
        sim.Names[Lsass] = "lsass.exe";
        sim.Start(5100, 900, "Taskmgr.exe", TaskMgr, SignedAdmin("Microsoft Windows", TaskMgr), "Taskmgr.exe /4", trusted: true);
        sim.Open(5100, Lsass, 0x1410);
        sim.Start(8948, 8304, "MRT.exe", Mrt, SignedAdmin("Microsoft Windows", Mrt), "MRT.exe /Q /W", trusted: true, serviceAccount: true);
        sim.Open(8948, Lsass, 0x1410);
        sim.Open(8948, Lsass, 0x0418);
        sim.Net(8948, "48.211.71.201");

        Assert.Equal(0, sim.Score(5100));               // was 60
        Assert.Equal(0, sim.Score(8948));               // was 200
    }

    [Fact]
    public void A_copy_of_Task_Manager_elsewhere_or_the_removal_tool_run_by_a_user_still_scores()
    {
        const string Copy = @"C:\Users\lab\AppData\Local\Temp\Taskmgr.exe";
        var sim = new Sim(Aggressive);
        sim.Names[Lsass] = "lsass.exe";
        sim.Start(5100, 900, "Taskmgr.exe", Copy, Unsigned(false, Copy));
        sim.Open(5100, Lsass, 0x1410);
        Assert.Equal(70, sim.Score(5100));
        Assert.Equal("Q", sim.VerdictOf(5100, out _, out _));

        // Not under a service account: not the instance Windows Update runs.
        sim.Start(8948, 900, "MRT.exe", Mrt, SignedAdmin("Microsoft Windows", Mrt), "MRT.exe", trusted: true);
        sim.Open(8948, Lsass, 0x1410);
        Assert.Equal(70, sim.Score(8948));
    }

    [Fact]
    public void Genuine_Task_Manager_asking_LSASS_for_rights_that_change_it_is_still_scored()
    {
        var sim = new Sim(Aggressive);
        sim.Names[Lsass] = "lsass.exe";
        sim.Start(5100, 900, "Taskmgr.exe", TaskMgr, SignedAdmin("Microsoft Windows", TaskMgr), trusted: true);
        sim.Open(5100, Lsass, 0x0C3A);                  // CREATE_THREAD | VM_OPERATION | VM_WRITE | VM_READ
        Assert.True(sim.Score(5100) >= 60);
    }

    // ===================================================== a signed program's own storage, under both profiles

    private const string ChromeData = @"C:\Users\lab\AppData\Local\Google\Chrome\User Data";

    public static TheoryData<string, string, string, bool, string[]> OwnStores => new()
    {
        // Steam's web helper, signed by Valve, in a Steam folder the user can write (as on the VM).
        { @"C:\Program Files (x86)\Steam\bin\cef\cef.win64\steamwebhelper.exe", "Valve Corp.", "steamwebhelper.exe", false,
          new[] { @"C:\Users\lab\AppData\Local\Steam\htmlcache\Local State", @"C:\Users\lab\AppData\Local\Steam\htmlcache\Default\Cookies-journal",
                  @"C:\Users\lab\AppData\Local\Steam\htmlcache\Default\Login Data", @"C:\Users\lab\AppData\Local\Steam\htmlcache\Default\Network\Cookies" } },
        // Discord, per user, signed by Discord Inc.
        { Discord, "Discord Inc.", "Discord.exe", false,
          new[] { @"C:\Users\lab\AppData\Roaming\discord\Cookies-journal", @"C:\Users\lab\AppData\Roaming\discord\Network\Cookies",
                  @"C:\Users\lab\AppData\Roaming\discord\Local State", @"C:\Users\lab\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb" } },
        // Chrome's updater, run as SYSTEM, on Chrome's store in the system profile.
        { @"C:\Program Files\Google\Chrome\Application\158.0.8127.108\os_update_handler.exe", "Google LLC", "os_update_handler.exe", true,
          new[] { @"C:\Windows\system32\config\systemprofile\AppData\Local\Google\Chrome\User Data\Local State" } },
        // VS Code, installed for all users, on its own AppData\Roaming\Code.
        { @"C:\Program Files\Microsoft VS Code\Code.exe", "Microsoft Corporation", "Code.exe", true,
          new[] { @"C:\Users\lab\AppData\Roaming\Code\Local State", @"C:\Users\lab\AppData\Roaming\Code\Cookies-journal",
                  @"C:\Users\lab\AppData\Roaming\Code\Network\Cookies" } },
        // Chrome itself, installed per user.
        { @"C:\Users\lab\AppData\Local\Google\Chrome\Application\chrome.exe", "Google LLC", "chrome.exe", false,
          new[] { ChromeData + @"\Local State", ChromeData + @"\Default\Login Data", ChromeData + @"\Default\Network\Cookies" } },
    };

    [Theory]
    [MemberData(nameof(OwnStores))]
    public void A_signed_program_reading_its_own_store_is_not_flagged_under_aggressive_either(
        string image, string publisher, string name, bool adminOnly, string[] files)
    {
        var sim = new Sim(Aggressive);
        sim.Start(1000, 900, name, image, new ImageStanding(true, publisher, adminOnly, false, image));
        foreach (var f in files) sim.File(1000, f);
        Assert.Equal(0, sim.Score(1000));               // was 40 to 125 on the VM, under aggressive
    }

    [Fact]
    public void An_unsigned_chrome_exe_in_Temp_reading_Chromes_stores_is_a_stealer_not_the_browser()
    {
        foreach (var profile in new[] { Aggressive, Neutral })
        {
            const string Fake = @"C:\Users\lab\AppData\Local\Temp\chrome.exe";
            var sim = new Sim(profile);
            sim.Start(1000, 900, "chrome.exe", Fake, Unsigned(false, Fake));
            sim.File(1000, ChromeData + @"\Default\Login Data");
            sim.File(1000, ChromeData + @"\Default\Network\Cookies");
            sim.File(1000, ChromeData + @"\Local State");
            Assert.Equal(125, sim.Score(1000));         // was 0 in both: the exclusions went by process name
            Assert.Equal("Q", sim.VerdictOf(1000, out _, out _));
        }
    }

    [Fact]
    public void Only_the_vendors_signature_owns_a_browser_or_Discord_store()
    {
        // Signed by somebody, placed where per-user Chrome lives: still not Chrome.
        const string Planted = @"C:\Users\lab\AppData\Local\Google\Chrome\Application\chrome.exe";
        var sim = new Sim(Aggressive);
        sim.Start(1000, 900, "chrome.exe", Planted, SignedUser("Cheap Certificates Ltd", Planted));
        sim.File(1000, ChromeData + @"\Default\Login Data");
        Assert.Equal(45, sim.Score(1000));

        // Discord's genuine program reading Chrome's store is not reading its own.
        sim.Start(1001, 900, "Discord.exe", Discord, SignedUser("Discord Inc.", Discord));
        sim.File(1001, ChromeData + @"\Default\Network\Cookies");
        Assert.Equal(40, sim.Score(1001));
    }

    // ===================================================== traffic from a flagged process

    [Fact]
    public void One_warn_level_observation_does_not_become_contain_through_ordinary_connections()
    {
        // What happened to Discord and VS Code on the VM: one 40-point store read, then the program's own traffic.
        const string Tool = @"C:\Users\lab\AppData\Local\Programs\Example\example.exe";
        var sim = new Sim(Aggressive);
        sim.Start(1000, 900, "example.exe", Tool, Unsigned(false, Tool));
        sim.File(1000, ChromeData + @"\Default\Network\Cookies");
        foreach (var ip in new[] { "162.159.137.232", "34.126.226.51", "162.159.133.234", "150.171.110.24" }) sim.Net(1000, ip);
        Assert.Equal(55, sim.Score(1000));              // was 85, contain: 15 for each of three addresses
        Assert.Equal("W", sim.VerdictOf(1000, out _, out _));
    }

    // ===================================================== a vendor's own telemetry host

    [Theory]
    [InlineData("idt-1lxnfb-mxdb1p3q.loc-en-us.chk-webapp.res-ok.dur-0.v1.dc-telemetry.net")]
    [InlineData("idt-x58gv4-mxdb4b8u.loc-en-us.chk-webapp.res-ok.dur-0.v1.dc-telemetry.net")]
    public void A_generated_subdomain_of_a_vendors_own_domain_is_not_a_generated_domain(string name)
    {
        Assert.False(Detection.DomainAnalysis.Analyze(name).LikelyDga);   // was 0.79 and 0.78

        var sim = new Sim(Aggressive);
        sim.Start(8700, 728, "Discord.exe", Discord, SignedUser("Discord Inc.", Discord), "Discord.exe --type=utility");
        sim.Dns(8700, name);
        Assert.Equal(0, sim.Score(8700));               // was 25
    }

    [Theory]
    [InlineData("qzxjvbwmkrtn.duckdns.org")]            // a customer-chosen label under a dynamic-DNS provider
    [InlineData("xwzvbnmqrtplk.com")]                   // a generated registrable domain
    [InlineData("cdn.kq3v9z7wxr.com")]                  // a generated registrable domain with a subdomain
    public void Generated_domains_and_generated_dynamic_DNS_names_still_are(string name)
        => Assert.True(Detection.DomainAnalysis.Analyze(name).LikelyDga);

    // ===================================================== a trusted publisher's program in a folder users can write

    private const string SteamWeb = @"C:\Program Files (x86)\Steam\bin\cef\cef.win64\steamwebhelper.exe";

    [Fact]
    public void The_image_layout_of_a_trusted_publishers_program_is_its_own_wherever_it_is_installed()
    {
        var sim = new Sim(Aggressive);
        sim.TrustedPublishers.Add("Valve Corp.");
        sim.Start(8776, 1904, "steamwebhelper.exe", SteamWeb, SignedUser("Valve Corp.", SteamWeb));
        sim.Imports(8776, "ReadProcessMemory", "CreateToolhelp32Snapshot", "WriteProcessMemory", "VirtualAllocEx");
        Assert.Equal(0, sim.Score(8776));               // was 15: Steam's folder is writable by its users
    }

    [Fact]
    public void Only_the_layout_relief_reaches_a_user_writable_folder_and_only_for_a_trusted_publisher()
    {
        var sim = new Sim(Aggressive);
        sim.Start(8776, 1904, "steamwebhelper.exe", SteamWeb, SignedUser("Valve Corp.", SteamWeb));
        sim.Imports(8776, "ReadProcessMemory", "CreateToolhelp32Snapshot", "WriteProcessMemory", "VirtualAllocEx");
        Assert.Equal(15, sim.Score(8776));              // Valve is not on the list on a first install

        var trusted = new Sim(Aggressive);
        trusted.TrustedPublishers.Add("Valve Corp.");
        trusted.Start(8776, 1904, "steamwebhelper.exe", SteamWeb, SignedUser("Valve Corp.", SteamWeb));
        trusted.Start(2000, 4, "game.exe", @"D:\Games\game.exe", Unsigned(false, @"D:\Games\game.exe"));
        trusted.Open(8776, 2000, FullAccess);           // writing into another program: a DLL planted beside it could
        Assert.Equal(25, trusted.Score(8776));
    }

    // ===================================================== modelled: hosting platforms, paste sites, COM registration

    [Fact]
    public void A_browser_installed_per_user_is_not_scored_for_GitHub_and_web_hosting_names()
    {
        const string Chrome = @"C:\Users\lab\AppData\Local\Google\Chrome\Application\chrome.exe";
        var sim = new Sim(Aggressive);
        sim.Start(1000, 900, "chrome.exe", Chrome, SignedUser("Google LLC", Chrome));
        foreach (var d in new[] { "raw.githubusercontent.com", "avatars.githubusercontent.com", "camo.githubusercontent.com",
                                  "my-portfolio.vercel.app", "docs-site.netlify.app", "status-page.herokuapp.com",
                                  "api.workers.dev", "blog.pages.dev", "app.onrender.com" })
            sim.Dns(1000, d);
        Assert.Equal(0, sim.Score(1000));               // was 180: 20 for each as "dynamic DNS"

        // 3.11: a person's browser opening a dynamic-DNS address is not scored for it either; a program that only has the
        // browser's name still is.
        sim.Dns(1000, "c2-node.duckdns.org");
        Assert.Equal(0, sim.Score(1000));
        string lookAlike = @"C:\Users\lab\AppData\Local\Temp\chrome.exe";
        var copy = new Sim(Aggressive);
        copy.Start(1000, 900, "chrome.exe", lookAlike, Unsigned(false, lookAlike));
        copy.Dns(1000, "c2-node.duckdns.org");
        Assert.True(copy.Score(1000) >= 20);
    }

    [Fact]
    public void An_installed_browser_resolving_a_paste_site_again_and_again_is_not_scored_for_it()
    {
        const string Chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        var sim = new Sim(Aggressive);
        sim.Start(1000, 900, "chrome.exe", Chrome, SignedAdmin("Google LLC", Chrome));
        for (int i = 0; i < 4; i++) { sim.At(i * 75); sim.Dns(1000, "pastebin.com"); }
        Assert.Equal(0, sim.Score(1000));               // was 160: 40 per lookup; then 40 once; 3.11 the browser is not scored
    }

    [Fact]
    public void A_per_user_updater_registering_COM_servers_is_scored_once_and_not_for_creating_keys()
    {
        // Unsigned: since 3.11 a signed program registering its own COM servers is not scored at all (QuietFirstInstallTests).
        const string Updater = @"C:\Users\lab\AppData\Local\Vendor\Update\Update.exe";
        var sim = new Sim(Aggressive);
        sim.Start(1000, 900, "Update.exe", Updater, Unsigned(false, Updater));
        for (int i = 0; i < 3; i++)
        {
            string key = $@"HKCU\Software\Classes\CLSID\{{0000000{i}-1111-2222-3333-444444444444}}\LocalServer32";
            sim.Reg(1000, key, null, "create-key");
            Assert.Equal(i == 0 ? 0 : 50, sim.Score(1000));
            sim.Reg(1000, key, "", "set-value");
        }
        Assert.Equal(50, sim.Score(1000));              // was 300: 50 for every key created and every value set
    }
}
