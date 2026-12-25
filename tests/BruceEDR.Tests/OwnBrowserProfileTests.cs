using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// A browser nobody signed (Chromium itself, a portable build) reads its own passwords and cookies at every start. That warns and never
/// contains it; one step further and everything counts. And the owner's own words for it: this program, this folder.
/// </summary>
public sealed class OwnBrowserProfileTests : IDisposable
{
    private const string Local = @"C:\Users\alex\AppData\Local\";
    private const string Own = Local + @"Chromium\User Data\";
    private const string Chrome = Local + @"Google\Chrome\User Data\";
    private const string Installed = Local + @"Chromium\Application\chrome.exe";
    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const int Pid = 4000;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-own-" + Guid.NewGuid().ToString("N"));

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private static Sim Browser(string image = Installed, string cmd = "", Prof? profile = null)
    {
        var sim = new Sim(profile ?? Neutral);
        sim.Start(Pid, 3000, Path.GetFileName(image), image, Unsigned(image.StartsWith(@"C:\Program Files"), image), cmd);
        return sim;
    }

    private static void ReadProfile(Sim sim, string profile = Own)
    {
        sim.File(Pid, profile + "Local State");
        sim.File(Pid, profile + @"Default\Login Data");
        sim.File(Pid, profile + @"Default\Network\Cookies");
        sim.File(Pid, profile + @"Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log");
    }

    private static bool Contained(Sim sim) => sim.Verdicts.Any(v => v.Verdict == Verdict.Quarantine);
    private static IReadOnlyList<string> Reasons(Sim sim) => sim.Engine.SnapshotOne(Pid)!.Reasons;

    // ------------------------------------------------------------------ what looks like an own profile

    [Theory]
    [InlineData(Installed, "", Own)]
    [InlineData(@"C:\Program Files\Chromium\Application\chrome.exe", "", Own)]
    [InlineData(@"D:\Tools\Chromium\chromium.exe", "", Own)]
    [InlineData(@"C:\Users\alex\Downloads\ungoogled-chromium_131.0.1_windows_x64\chrome.exe", "", Own)]
    [InlineData(@"D:\Tools\chrome-win\chrome.exe", "", Own)]
    [InlineData(Local + @"Thorium\Application\thorium.exe", "", Local + @"Thorium\User Data\")]
    [InlineData(@"D:\Tools\cb\chrome.exe", @"""D:\Tools\cb\chrome.exe"" --user-data-dir=D:\Tools\cb\work", @"D:\Tools\cb\work\")]
    [InlineData(@"D:\Tools\cb\chrome.exe", @"chrome.exe ""--user-data-dir=D:\Tools\cb\My Data"" --type=utility", @"D:\Tools\cb\My Data\")]
    [InlineData(@"D:\Tools\cb\chrome.exe", @"chrome.exe --user-data-dir=""D:\Tools\cb\My Data""", @"D:\Tools\cb\My Data\")]
    [InlineData(@"D:\Tools\cb\chrome.exe", @"chrome.exe --user-data-dir=C:\Users\alex\AppData\Local\Temp\test-1", Local + @"Temp\test-1\")]
    public void Reading_only_the_own_profile_warns_and_never_contains(string image, string cmd, string profile)
    {
        foreach (var level in new[] { Neutral, Aggressive })
        {
            var sim = Browser(image, cmd, level);
            // By name, the neutral profile already leaves a program its own folder when no browser vendor's rules cover it.
            if (level.OwnStores && profile.Contains("Thorium")) continue;
            ReadProfile(sim, profile);
            ReadProfile(sim, profile);
            Assert.False(Contained(sim));
            Assert.Equal(level.Warn, sim.Score(Pid));
            Assert.Contains(sim.Verdicts, v => v.Verdict == Verdict.Warn);
            Assert.Contains(Reasons(sim), r => r.Contains("own profile, " + profile.TrimEnd('\\') + ". Reading only that"));
        }
    }

    [Fact]
    public void What_a_browser_does_all_day_does_not_turn_its_own_profile_into_a_containment()
    {
        var sim = Browser();
        ReadProfile(sim);
        sim.Dns(Pid, "xkqjzvwpqhtrbn.com");
        for (int i = 0; i < 12; i++) { sim.At(100 + i * 60); sim.Net(Pid, "93.184.216.34"); sim.Net(Pid, "93.184.216." + (40 + i)); }
        Assert.Contains(sim.Engine.SnapshotOne(Pid)!.ReasonLog, r => r.RuleId == "builtin-beacon" && r.Points > 0);
        Assert.False(Contained(sim));
        Assert.InRange(sim.Score(Pid), 50, 79);
        // The names a browser's memory holds because it is a browser.
        Assert.DoesNotContain(sim.Engine.ApplyMemoryHits(Pid, new[] { "encrypted_key", "setwindowshookex", "getasynckeystate", "keybd_event" }), r => r.Verdict == Verdict.Quarantine);
    }

    [Theory]
    [InlineData("telegram")]
    [InlineData("onion")]
    [InlineData("chrome")]          // another browser, by a rule that is spent already
    [InlineData("firefox")]
    [InlineData("second-profile")]
    [InlineData("archive")]
    [InlineData("run-key")]
    [InlineData("memory")]
    public void Anything_else_suspicious_counts_the_own_profile_in_full(string what)
    {
        var sim = Browser(cmd: @"chrome.exe --user-data-dir=C:\Users\alex\AppData\Local\Temp\work");
        ReadProfile(sim);
        Assert.False(Contained(sim));
        switch (what)
        {
            case "chrome": sim.File(Pid, Chrome + @"Default\Login Data"); break;
            case "firefox": sim.File(Pid, @"C:\Users\alex\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\key4.db"); break;
            case "second-profile": sim.File(Pid, Local + @"Temp\work\Local State"); break;
            case "telegram": sim.Dns(Pid, "api.telegram.org"); break;
            case "onion": sim.Dns(Pid, "abcdefghij.onion"); break;
            case "archive": sim.File(Pid, Local + @"Temp\out.zip", "create"); break;
            case "run-key": sim.Reg(Pid, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Updater"); break;
            case "memory": foreach (var r in sim.Engine.ApplyMemoryHits(Pid, new[] { @"chrome\user data" })) sim.Verdicts.Add(r); break;
        }
        Assert.True(Contained(sim));
        Assert.True(sim.Score(Pid) >= 125);
        Assert.Contains(Reasons(sim), r => r.Contains("Counted in full now"));
    }

    [Theory]
    [InlineData("invoice.pdf")]
    [InlineData("a.docx")]
    [InlineData("a.csv")]
    public void A_document_in_Temp_adds_its_points_and_ends_nothing(string file)
    {
        var sim = Browser();
        ReadProfile(sim);
        sim.File(Pid, Local + @"Temp\" + file, "create");
        Assert.Equal(65, sim.Score(Pid));
        Assert.False(Contained(sim));
        sim.Dns(Pid, "pastebin.com");      // ordinary browsing too
        Assert.False(Contained(sim));
    }

    [Fact]
    public void Something_suspicious_before_it_leaves_nothing_limited()
    {
        var sim = Browser();
        sim.File(Pid, Local + @"Temp\out.zip", "create");
        ReadProfile(sim);
        Assert.True(Contained(sim));
    }

    [Theory]
    [InlineData(Local + @"Temp\chrome.exe", "", Own)]                                                          // a name, no folder
    [InlineData(Installed, "", Chrome)]                                                                          // a signed vendor's store
    [InlineData(Local + @"Google\Chrome\Application\chrome.exe", "", Chrome)]
    [InlineData(Local + @"Google\Chrome SxS\Application\chrome.exe", "", Local + @"Google\Chrome SxS\User Data\")]
    [InlineData(Local + @"Yandex\YandexBrowser\Application\browser.exe", "", Local + @"Yandex\YandexBrowser\User Data\")]
    [InlineData(Local + @"Temp\x.exe", @"x.exe --user-data-dir=C:\Users\alex\AppData\Local\Google\Chrome\User Data", Chrome)]
    [InlineData(Local + @"Temp\x.exe", @"x.exe ""--user-data-dir=C:\Users\alex\AppData\Local\Thorium\User Data""", Local + @"Thorium\User Data\")]
    [InlineData(Local + @"Temp\x.exe", @"x.exe --user-data-dir=C:\", Own)]
    [InlineData(Local + @"Temp\x.exe", @"x.exe --user-data-dir=C:\Users\alex", Own)]
    [InlineData(Local + @"Temp\x.exe", @"x.exe --user-data-dir=C:\Users\alex\AppData\Local\Temp\a --user-data-dir=D:\b", Local + @"Temp\a\")]
    // A profile that was there before, whoever's it is: the caller writes the command line.
    [InlineData(Local + @"Temp\x\stealer.exe", @"stealer.exe --user-data-dir=D:\ChromeProfile", @"D:\ChromeProfile\")]
    [InlineData(@"D:\stealer.exe", @"stealer.exe --user-data-dir=D:\ChromeProfile", @"D:\ChromeProfile\")]
    [InlineData(@"D:\Downloads\stealer.exe", @"stealer.exe --user-data-dir=D:\Downloads\ChromeProfile", @"D:\Downloads\ChromeProfile\")]
    [InlineData(@"C:\Users\alex\stealer.exe", @"stealer.exe --user-data-dir=C:\Users\alex\ChromeProfile", @"C:\Users\alex\ChromeProfile\")]
    [InlineData(Local + @"Temp\x.exe", @"x.exe --user-data-dir=C:\Users\alex\AppData\Local\Chromium\User Data", Own)]
    [InlineData(@"C:\Users\chromium\Downloads\x.exe", "", @"C:\Users\chromium\AppData\Local\Chromium\User Data\")]
    [InlineData(@"D:\Chromium\python.exe", "", Own)]                                                           // runs any script
    public void Nothing_else_is_an_own_profile(string image, string cmd, string profile)
    {
        var sim = Browser(image, cmd);
        ReadProfile(sim, profile);
        Assert.True(Contained(sim));
    }

    // ------------------------------------------------------------------ this program, this folder

    private static bool AdminOnly(string path) => path.StartsWith(@"C:\Program Files\", StringComparison.OrdinalIgnoreCase);

    private static DetectionExceptionConfig Entry(string path = Installed, string sha = "", string signer = "Vendor", string folder = Own,
                                                  string rule = "credential-stores") =>
        new() { Rule = rule, Path = path, Sha256 = sha, Signer = signer, Folder = folder };

    private static DetectionExceptionList Compiled(string image, string folder = Own)
    {
        var list = DetectionExceptionList.Compile(new[] { Entry(image, signer: "", folder: folder) }, _ => true);
        Assert.Equal(1, list.Count);
        return list;
    }

    [Theory]
    [InlineData("", "must also name the folder")]
    [InlineData(@"%LOCALAPPDATA%\Chromium\User Data", "Write the full path instead")]
    [InlineData(@"Chromium\User Data", "is not the full path of a folder")]
    [InlineData(@"C:\Users\*\AppData\Local\Chromium", "is not the full path of a folder")]
    [InlineData(@"C:\", "holds the data of many programs")]
    [InlineData(@"C:\Users\alex", "holds the data of many programs")]
    [InlineData(@"C:\Users\alex\AppData\Local\", "holds the data of many programs")]
    [InlineData(@"C:/Users/alex/AppData/Roaming", "holds the data of many programs")]
    [InlineData(@"C:\Users\ALEX~1\AppData\Local\Chromium\User Data", "Write the long name")]
    [InlineData(@"C:\Users\alex\AppData\Local\Chromium\..", "holds the data of many programs")]
    public void The_folder_must_be_one_programs_own(string folder, string why)
        => Assert.Contains(why, DetectionExceptionList.Problem(Entry(folder: folder), AdminOnly));

    [Fact]
    public void It_is_held_to_the_same_trust_as_any_exception()
    {
        Assert.Null(DetectionExceptionList.Problem(Entry(), AdminOnly));
        Assert.Null(DetectionExceptionList.Problem(Entry(signer: "", sha: Hash), AdminOnly));
        Assert.Null(DetectionExceptionList.Problem(Entry(@"C:\Program Files\Chromium\chrome.exe", signer: ""), AdminOnly));
        Assert.Contains("a standard user can write", DetectionExceptionList.Problem(Entry(signer: ""), AdminOnly));
        Assert.Contains("runs whatever script", DetectionExceptionList.Problem(Entry(@"C:\Program Files\Python\python.exe"), AdminOnly));
        Assert.Contains("goes only with the rule credential-stores", DetectionExceptionList.Problem(Entry(rule: "builtin-beacon"), AdminOnly));
        var byHash = DetectionExceptionList.Compile(new[] { Entry("", sha: Hash, signer: "") }, AdminOnly);
        var host = new ExceptionSubject { ProcessName = "python.exe", ImagePath = @"C:\Python\python.exe", Sha256 = () => Hash };
        Assert.Null(byHash.FindForStore(host, Own + "Local State"));
    }

    [Theory]
    [InlineData(Own + "Local State", true)]
    [InlineData(@"C:\Users\alex\AppData\Local\Chromium\User Data2\Local State", false)]
    [InlineData(Own + @"..\..\Google\Chrome\User Data\Local State", false)]
    [InlineData(Chrome + "Local State", false)]
    public void It_covers_files_below_the_folder_only(string file, bool covered)
    {
        var subject = new ExceptionSubject { ProcessName = "chrome.exe", ImagePath = Installed };
        Assert.Equal(covered, Compiled(Installed).FindForStore(subject, file) is not null);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]    // the built-in check alone
    public void That_pair_is_quiet_and_the_same_rules_count_for_any_other_folder(bool packs)
    {
        if (packs)
        {
            var sim = Browser();
            sim.Exceptions = Compiled(Installed);
            ReadProfile(sim);
            Assert.Equal(0, sim.Score(Pid));
            Assert.Empty(sim.Verdicts);
            Assert.Contains(Reasons(sim), r => r.Contains("Not counted: your exception for credential-stores on this program below"));
            ReadProfile(sim, Chrome);
            Assert.True(Contained(sim));
            return;
        }
        var list = Compiled(Installed);
        var engine = new DetectionEngine(new EngineOptions(), _ => false, new EngineDependencies { ExceptionsProvider = () => list });
        void Feed(SignalKind kind, string file = "") => engine.Ingest(new Signal
        { Kind = kind, Pid = Pid, ProcessName = "chrome.exe", ImagePath = Installed, FilePath = file, Detail = "open", TimestampUtc = DateTime.UtcNow });
        Feed(SignalKind.ProcessStart);
        Feed(SignalKind.FileCreate, Own + @"Default\Login Data");
        Assert.Equal(0, engine.SnapshotOne(Pid)!.Score);
        Feed(SignalKind.FileCreate, Chrome + @"Default\Login Data");
        Assert.Equal(35, engine.SnapshotOne(Pid)!.Score);
    }

    [Fact]
    public void Added_while_the_browser_runs_it_takes_back_what_that_folder_gave_and_nothing_else()
    {
        var sim = Browser();
        ReadProfile(sim);
        sim.Exceptions = Compiled(Installed);
        sim.File(Pid, @"C:\Users\alex\Documents\a.txt");
        Assert.Equal(0, sim.Score(Pid));
        ReadProfile(sim);
        Assert.Equal(0, sim.Score(Pid));
        ReadProfile(sim, Chrome);
        Assert.True(Contained(sim));

        var thief = Browser();
        ReadProfile(thief);
        thief.File(Pid, @"C:\Users\alex\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\key4.db");
        int before = thief.Score(Pid);
        thief.Exceptions = Compiled(Installed);
        thief.File(Pid, @"C:\Users\alex\Documents\a.txt");
        Assert.True(before >= 125);
        Assert.Equal(45, thief.Score(Pid));
    }

    [Fact]
    public void It_frees_every_rule_that_described_the_same_file()
    {
        // A second pack with the same rule under another id, as a Sigma copy is.
        const string copy = "{\"rules\":[{\"id\":\"login-copy\",\"title\":\"t\",\"severity\":\"high\",\"score\":40,\"kinds\":[\"FileCreate\"],\"techniques\":[\"T1555.003\"]," +
            "\"detection\":[{\"all\":[{\"field\":\"fileName\",\"op\":\"equals\",\"value\":\"Login Data\"}]}],\"falsePositives\":[\"x\"]}]}";
        string winner = copy.Replace("login-copy", "login-winner").Replace(":40", ":45");
        var rules = new RuleEngine(RuleSet.Of(RuleEngine.ParseJson(copy, "a.json").Rules.Concat(RuleEngine.ParseJson(winner, "b.json").Rules).ToArray()));
        var list = DetectionExceptionList.Empty;
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 50, QuarantineThreshold = 80 }, _ => false, new EngineDependencies { Rules = rules, ExceptionsProvider = () => list });
        void Read(string file) => engine.Ingest(new Signal
        { Kind = SignalKind.FileCreate, Pid = Pid, ProcessName = "chrome.exe", ImagePath = Installed, FilePath = file, Detail = "open", TimestampUtc = DateTime.UtcNow });
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = Pid, ProcessName = "chrome.exe", ImagePath = Installed, TimestampUtc = DateTime.UtcNow });
        Read(Own + @"Default\Login Data");
        Assert.Equal(45, engine.SnapshotOne(Pid)!.Score);
        list = Compiled(Installed);
        Read(@"C:\Users\alex\Documents\a.txt");
        Assert.Equal(0, engine.SnapshotOne(Pid)!.Score);
        Read(Chrome + @"Default\Login Data");
        Assert.Equal(45, engine.SnapshotOne(Pid)!.Score);
    }

    [Theory]
    [InlineData(false)]     // the other store is read after the exception
    [InlineData(true)]      // or was read before it, and not counted then
    public void A_signed_installed_program_is_still_counted_once_for_another_folder(bool before)
    {
        const string agent = @"C:\Program Files\Vendor\agent.exe", data = @"C:\ProgramData\Lab\Chromium\User Data\";
        var sim = new Sim(Neutral);
        sim.Start(Pid, 3000, "agent.exe", agent, SignedAdmin("Vendor Ltd", agent));
        sim.File(Pid, data + @"Default\Login Data");
        Assert.Equal(45, sim.Score(Pid));
        if (before) sim.File(Pid, Chrome + "Local State");
        Assert.Equal(45, sim.Score(Pid));
        sim.Exceptions = Compiled(agent, data);
        sim.File(Pid, @"C:\Users\alex\Documents\a.txt");
        Assert.Equal(before ? 40 : 0, sim.Score(Pid));
        if (!before) sim.File(Pid, Chrome + "Local State");
        Assert.Equal(40, sim.Score(Pid));
        sim.File(Pid, Chrome + @"Default\Login Data");
        Assert.Equal(40, sim.Score(Pid));      // once, as before
    }

    [Fact]
    public void An_exception_for_one_rule_leaves_the_others_their_room()
    {
        var sim = Browser();
        ReadProfile(sim);
        sim.Exceptions = DetectionExceptionList.Compile(new[] { new DetectionExceptionConfig { Rule = "chromium-local-state-key-access", Path = Installed } }, _ => true);
        sim.File(Pid, @"C:\Users\alex\Documents\a.txt");
        Assert.Equal(50, sim.Score(Pid));     // the password and cookie rules still warn
        Assert.False(Contained(sim));
    }

    // ------------------------------------------------------------------ the dialog

    [Fact]
    public void The_dialog_offers_the_folder_first_and_writes_the_entry()
    {
        Directory.CreateDirectory(_dir);
        string config = Path.Combine(_dir, "bruce.config.json");
        ConfigLoader.Save(new BruceConfig(), config);
        var sim = Browser();
        ReadProfile(sim);
        var log = sim.Engine.SnapshotOne(Pid)!.ReasonLog;
        var target = new ExceptionTarget
        {
            ProcessName = "chrome.exe", ImagePath = Installed, Score = sim.Score(Pid), WarnAt = 50,
            Reasons = log.Select(r => (r.RuleId, r.Points, r.Text)).ToArray(),
            StoreRules = log.Where(r => DetectionExceptionList.IsAboutStores(r.RuleId, r.Text, r.Techniques)).Select(r => r.RuleId).ToArray(),
        };
        var editor = new RuleExceptionEditor(target, config, new GuiAllowTests.FakeFacts { Hash = Hash }, DateTime.Now);
        Assert.Equal("credential-stores", editor.SelectedRule!.RuleId);
        Assert.True(editor.NeedsFolder);
        Assert.Equal(Own.TrimEnd('\\'), editor.Folder);
        Assert.True(editor.CanSave, editor.Problem);
        Assert.Equal(0, editor.RemainingScore);

        editor.Folder = Local;
        Assert.Contains("holds the data of many programs", editor.Problem);
        editor.Folder = Chrome;
        Assert.True(editor.CanSave);
        editor.Folder = Own;
        Assert.True(editor.Save(), editor.Problem);
        Assert.Contains("may read the credential stores below", editor.SavedMessage);
        var saved = Assert.Single(ExceptionFile.Read(config));
        Assert.Equal(("credential-stores", Own.TrimEnd('\\'), Hash), (saved.Rule, saved.Folder.TrimEnd('\\'), saved.Sha256));
        Assert.Contains("only below " + Own.TrimEnd('\\'), new ExceptionRow(saved, AdminOnly).Narrowing);

        editor.SelectedRule = editor.Rules.First(r => r.RuleId != "credential-stores");
        Assert.False(editor.NeedsFolder);
        Assert.Equal("", editor.Build().Folder);

        // A folder that does not fit, in a file that has to be written anew: both are said.
        File.WriteAllBytes(config, new byte[] { (byte)'{', (byte)'/', (byte)'/', 0xE9, (byte)'\n', (byte)'}' });
        var wrong = new RuleExceptionEditor(target, config, new GuiAllowTests.FakeFacts { Hash = Hash }, DateTime.Now) { Folder = Chrome };
        Assert.True(wrong.Save(), wrong.Problem);
        Assert.Contains("no store chrome.exe was scored for is below that folder", wrong.SavedMessage);
        Assert.Contains("written anew", wrong.SavedMessage);
    }

    [Fact]
    public void A_name_the_log_left_out_is_put_back_and_a_script_host_is_never_offered_the_folder()
    {
        const string text = @"This looks like the program's own profile, C:\Users\<user>\AppData\Local\Chromium\User Data. Reading only that adds at most 50 points";
        ExceptionTarget Target(string name, string image) => new()
        {
            ProcessName = name, ImagePath = image, Score = 50, WarnAt = 50, StoreRules = new[] { "browser-login-data-access" },
            Reasons = new[] { ("builtin-own-profile", 0, text), ("browser-login-data-access", 45, "Non-browser process [filePath=C:\\x]"), ("builtin-beacon", 35, "x") },
        };
        var editor = new RuleExceptionEditor(Target("chrome.exe", Installed), Path.Combine(_dir, "none.json"), new GuiAllowTests.FakeFacts { Hash = Hash }, DateTime.Now);
        Assert.StartsWith(@"C:\Users\", editor.Folder);
        Assert.EndsWith(@"\AppData\Local\Chromium\User Data", editor.Folder);
        Assert.DoesNotContain("<", editor.Folder);
        var host = new RuleExceptionEditor(Target("python.exe", @"C:\Program Files\Python\python.exe"), Path.Combine(_dir, "none.json"), new GuiAllowTests.FakeFacts(), DateTime.Now);
        Assert.DoesNotContain(host.Rules, r => r.RuleId == "credential-stores");
    }

    [Fact]
    public void A_refused_folder_is_named_by_the_checks()
    {
        var cfg = new BruceConfig();
        cfg.Detection.Exceptions = new[] { Entry(folder: Local) };
        var found = Assert.Single(Hosting.PolicyRefusals.Of(cfg, Path.GetTempPath(), AdminOnly), f => f.Text.StartsWith("exceptions:"));
        Assert.Contains("credential-stores", found.Text);
        Assert.Contains("holds the data of many programs", found.Text);
    }
}
