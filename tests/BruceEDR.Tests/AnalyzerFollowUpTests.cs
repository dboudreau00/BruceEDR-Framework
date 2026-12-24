using System.Globalization;
using BruceEDR.Analysis;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Intel;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// Names, paths, files and timings the analysers used to judge wrongly: each test holds the ordinary case that must stay quiet beside
/// the one that must still be seen.
/// </summary>
public sealed class AnalyzerFollowUpTests
{
    private static readonly DateTime T0 = new(2026, 12, 1, 9, 0, 0, DateTimeKind.Utc);
    private const string Roaming = @"C:\Users\u\AppData\Roaming\";
    private const string Local = @"C:\Users\u\AppData\Local\";

    // ===================================================== a program called like a browser

    [Theory]
    [InlineData("Brave-Browser.exe", Local + @"BraveSoftware\Brave-Browser\User Data\Default\Login Data")]
    [InlineData("Opera Stable.exe", Roaming + @"Opera Software\Opera Stable\Login Data")]
    [InlineData("Opera GX Stable.exe", Roaming + @"Opera Software\Opera GX Stable\Login Data")]
    [InlineData("YandexBrowser.exe", Local + @"Yandex\YandexBrowser\User Data\Default\Ya Passman Data")]
    [InlineData("Profile 1.exe", Local + @"Google\Chrome\User Data\Profile 1\Login Data")]
    [InlineData("Profile 1.exe", Local + @"Yandex\YandexBrowser\User Data\Profile 1\Login Data")]
    [InlineData("ab12cd34.default-release.exe", Roaming + @"Mozilla\Firefox\Profiles\ab12cd34.default-release\logins.json")]
    public void A_name_alone_never_owns_a_browsers_store(string process, string store)
        => Assert.False(OwnStores.IsOwn(process, @"C:\Users\u\AppData\Local\Temp\" + process, store));

    [Theory]
    [InlineData("seamonkey.exe", Roaming + @"Mozilla\SeaMonkey\Profiles\x.default\cookies.sqlite")]   // unsigned, and its own folder
    [InlineData("librewolf.exe", Roaming + @"librewolf\Profiles\x.default\cookies.sqlite")]
    [InlineData("Example Bot.exe", @"C:\Users\discord\AppData\Roaming\Example Bot\Network\Cookies")]   // the user is called discord
    public void An_unsigned_program_still_owns_a_folder_that_is_no_pinned_browsers(string process, string store)
        => Assert.True(OwnStores.IsOwn(process, "", store));

    [Theory]
    [InlineData(@"C:\Users\u\AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe", "Brave Software, Inc.", Local + @"BraveSoftware\Brave-Browser\User Data\Default\Login Data")]
    [InlineData(@"D:\Portable\Brave\brave.exe", "Brave Software, Inc.", Local + @"BraveSoftware\Brave-Browser\User Data\Default\Login Data")]
    [InlineData(@"C:\Users\u\AppData\Local\Programs\Opera\opera.exe", "Opera Norway AS", Roaming + @"Opera Software\Opera Stable\Login Data")]
    [InlineData(@"C:\Users\u\AppData\Local\Vivaldi\Application\vivaldi.exe", "Vivaldi Technologies AS", Local + @"Vivaldi\User Data\Default\Login Data")]
    [InlineData(@"C:\Users\u\AppData\Local\Yandex\YandexBrowser\Application\browser.exe", "YANDEX LLC", Local + @"Yandex\YandexBrowser\User Data\Default\Login Data")]
    public void The_signed_browser_owns_its_store_wherever_it_is_installed(string image, string publisher, string store)
        => Assert.True(OwnStores.IsImageOwn(image, publisher, store));

    [Theory]
    [InlineData("discord")]
    [InlineData("vivaldi")]
    [InlineData("exodus")]
    public void A_user_called_like_a_pinned_program_changes_nothing_for_the_other_programs(string user)
    {
        string profile = @"C:\Users\" + user;
        Assert.True(OwnStores.IsImageOwn(profile + @"\AppData\Local\Slack\slack.exe", "Slack Technologies, LLC", profile + @"\AppData\Roaming\Slack\Network\Cookies"));
        Assert.True(OwnStores.IsImageOwn(profile + @"\Tools\Portable App\app.exe", "Vendor", profile + @"\Tools\Portable App\Cookies"));
        // The program of that name does not own the whole profile either, and a pinned store below it stays its vendor's.
        Assert.False(OwnStores.IsImageOwn(profile + @"\AppData\Local\Discord\app-1\" + user + ".exe", "Discord Inc.", profile + @"\AppData\Roaming\Slack\Network\Cookies"));
        Assert.False(OwnStores.IsImageOwn(profile + @"\AppData\Local\discord\x.exe", "Someone Else", profile + @"\AppData\Roaming\discord\Local Storage\leveldb\1.ldb"));
        Assert.False(OwnStores.IsImageOwn(@"D:\Google\Chrome\x.exe", "Someone Else", @"D:\Google\Chrome\User Data\Default\Login Data"));
    }

    private const string Edge = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";

    [Theory]
    [InlineData("--gpu-launcher=\"powershell Add-MpPreference -ExclusionPath C:\\\"", true)]
    [InlineData("--GPU-Launcher=\"wmic shadowcopy delete\"", true)]
    [InlineData("\"--renderer-cmd-prefix=powershell Add-MpPreference -ExclusionPath C:\\\"", true)]
    [InlineData("--utility-cmd-prefix=\"wmic shadowcopy delete\"", true)]
    [InlineData("--single-argument https://search.example/?q=wmic+shadowcopy+delete+-gpu-launcher=x&p=Add-MpPreference%20-ExclusionPath", false)]
    [InlineData("--profile-directory=Default \"https://search.example/?q=wmic shadowcopy delete\"", false)]
    public void A_browser_is_let_off_for_a_link_and_not_for_a_command_it_is_told_to_start(string arguments, bool scored)
    {
        Assert.Equal(scored, ProgramHosts.StartsAnother("\"" + Edge + "\" " + arguments));
        var sim = new Sim(Neutral);
        sim.Start(4100, 900, "msedge.exe", Edge, new ImageStanding(true, "Microsoft Corporation", true, false, Edge), "\"" + Edge + "\" " + arguments);
        Assert.Equal(scored, sim.Score(4100) > 0);
    }

    [Theory]
    [InlineData("Brave-Browser.exe", @"BraveSoftware\Brave-Browser\User Data\Default\Login Data")]
    [InlineData("YandexBrowser.exe", @"Yandex\YandexBrowser\User Data\Default\Login Data")]
    public void Under_the_neutral_profile_such_a_program_scores_as_much_as_any_other_name(string name, string store)
    {
        int Points(string process)
        {
            string image = Local + @"Temp\" + process;
            var s = new Sim(Neutral);
            s.StartLive(4100, 900, process, image, Unsigned(false, image), process);
            s.File(4100, Local + store);
            return s.Engine.SnapshotOne(4100)?.Score ?? 0;
        }
        int other = Points("upd.exe");
        Assert.True(other > 0);
        Assert.Equal(other, Points(name));
    }

    // ===================================================== program files

    private const uint Rx = AnalysisPeBuilder.ScnCode | AnalysisPeBuilder.ScnExecute | AnalysisPeBuilder.ScnRead;
    private const uint Rwx = Rx | AnalysisPeBuilder.ScnWrite;

    [Fact]
    public void A_debug_build_with_incremental_linking_is_not_called_packed()
    {
        var b = new AnalysisPeBuilder(is64: true)
            .AddSection(".textbss", Array.Empty<byte>(), Rwx | AnalysisPeBuilder.ScnUninitData, virtualSize: 0x10000)
            .AddSection(".text", AnalysisPeBuilder.Fill(0x1000, 0x90), Rx);
        b.EntryPointRva = 0x11000;

        Assert.Empty(FileAnalyzer.AnalyzeBytes(b.Build(), "app.exe").PackerIndicators);
    }

    [Fact]
    public void A_packer_that_borrows_that_section_name_keeps_every_indicator()
    {
        // The hole it unpacks into is renamed; the stub beside it, or the entry point inside it, still says what it is.
        var renamed = new AnalysisPeBuilder(is64: true)
            .AddSection(".textbss", Array.Empty<byte>(), Rwx, virtualSize: 0x10000)
            .AddSection(".text", AnalysisPeBuilder.Ramp(0x1000), Rwx);
        renamed.EntryPointRva = 0x11000;
        var found = FileAnalyzer.AnalyzeBytes(renamed.Build(), "x.exe").PackerIndicators;
        Assert.Contains(found, s => s.Contains("'.textbss' has no file data"));
        Assert.Contains(found, s => s.Contains("'.textbss' is both writable and executable"));

        var inside = new AnalysisPeBuilder(is64: true)
            .AddSection(".textbss", Array.Empty<byte>(), Rwx, virtualSize: 0x10000)
            .AddSection(".text", AnalysisPeBuilder.Fill(0x1000, 0x90), Rx);
        Assert.NotEmpty(FileAnalyzer.AnalyzeBytes(inside.Build(), "x.exe").PackerIndicators);

        var withData = new AnalysisPeBuilder(is64: true)
            .AddSection(".textbss", AnalysisPeBuilder.Fill(0x1000, 0x90), Rwx)
            .AddSection(".text", AnalysisPeBuilder.Fill(0x1000, 0x90), Rx);
        withData.EntryPointRva = 0x2000;
        Assert.NotEmpty(FileAnalyzer.AnalyzeBytes(withData.Build(), "x.exe").PackerIndicators);
    }

    /// <summary>A file whose section headers all point at the same bytes.</summary>
    private static byte[] Overlapping(int sections, int size)
    {
        var b = new byte[size];
        for (int i = 0x2000; i < size; i++) b[i] = (byte)(i * 31 + (i >> 8));
        void W16(int o, int v) { b[o] = (byte)v; b[o + 1] = (byte)(v >> 8); }
        void W32(int o, uint v) { W16(o, (int)(v & 0xFFFF)); W16(o + 2, (int)(v >> 16)); }
        b[0] = (byte)'M'; b[1] = (byte)'Z'; W32(0x3C, 0x80); b[0x80] = (byte)'P'; b[0x81] = (byte)'E';
        const int coff = 0x84, opt = coff + 20, sec = opt + 0xF0;
        W16(coff, 0x8664); W16(coff + 2, sections); W16(coff + 16, 0xF0); W16(coff + 18, 0x22);
        W16(opt, 0x20B); W32(opt + 16, 0x1000); W32(opt + 60, 0x2000);
        for (int i = 0; i < sections; i++)
        {
            int h = sec + i * 40;
            b[h] = (byte)'s';
            W32(h + 8, 0x1000); W32(h + 12, (uint)(0x1000 + i * 0x1000)); W32(h + 16, (uint)(size - 0x2000)); W32(h + 20, 0x2000);
            W32(h + 36, Rx);
        }
        return b;
    }

    [Fact]
    public void Section_headers_over_the_same_bytes_are_not_all_measured_and_the_file_says_so()
    {
        var one = FileAnalyzer.AnalyzeBytes(Overlapping(1, 0x20000), "x.exe");
        Assert.DoesNotContain(one.PackerIndicators, s => s.Contains("same file bytes"));

        Assert.True(one.Valid);
        var many = FileAnalyzer.AnalyzeBytes(Overlapping(96, 0x20000), "x.exe");
        Assert.Equal(96, many.Sections.Count);
        Assert.InRange(many.Sections.Count(s => s.Entropy > 0), 1, 2);   // two passes over the file at most
        Assert.True(many.Valid);   // the engine judges nothing about a file that failed to parse
        // Not measuring must not be a way to look plain: the overlap is itself reported.
        Assert.Contains(many.PackerIndicators, s => s.Contains("same file bytes"));
    }

    // ===================================================== names

    [Theory]
    [InlineData("WIN-8J2KQ4VX7ZT")]
    [InlineData("WIN-8J2KQ4VX7ZT.lan")]
    [InlineData("win-qzxkvbtr4gh.home.arpa")]
    [InlineData("win-qzxkvbtr4gh.internal")]
    [InlineData("DESKTOP-QZXKVBT.localdomain")]
    [InlineData("LAPTOP-QZXKVBTR")]
    public void A_default_Windows_computer_name_on_the_local_network_is_not_a_generated_domain(string name)
        => Assert.False(DomainAnalysis.Analyze(name).LikelyDga);

    [Theory]
    [InlineData("win-qzxkvbtr4gh.com")]         // the same shape, registered
    [InlineData("win-qzxkvbtr4gh.duckdns.org")]
    [InlineData("qzxjvbwmkrtn.lan")]            // not the shape of a default name
    [InlineData("win-qzxkvbtr4ghx.lan")]        // one character too many
    public void The_shape_of_a_default_name_excuses_nothing_else(string name)
        => Assert.True(DomainAnalysis.Analyze(name).LikelyDga, name);

    private static readonly string[] Words =
    {
        "почта", "новости", "погода", "недвижимость", "автомобили", "магазин", "доставка", "строительство", "образование", "здоровье",
        "знакомства", "путешествия", "объявления", "электроника", "münchen", "störungsdienst", "gründungsberatung", "versicherungsbüro",
        "bäckerei-müller", "köln-marathon", "überraschungsgeschenk", "crèmebrûlée", "españolas", "são-paulo-turismo", "żółwiowa", "北京大学出版社",
        "東京都交通局案内", "ελληνικάνέα", "ข่าววันนี้ล่าสุด", "أخبارالعالم", "חדשותהיום", "한국관광공사안내", "カフェテラス東京",
    };

    [Fact]
    public void Ordinary_words_in_other_alphabets_are_not_generated_domains()
    {
        var idn = new IdnMapping();
        var flagged = Words.Where(w => DomainAnalysis.Analyze(idn.GetAscii(w) + ".com").LikelyDga).ToList();
        Assert.True(flagged.Count == 0, string.Join(", ", flagged));
        Assert.All(Words, w => Assert.True(DomainAnalysis.Analyze(idn.GetAscii(w) + ".com").IsPunycode));
    }

    [Theory]
    [InlineData("qzxjvbwmkrtñ")]            // one accent does not hide it
    [InlineData("xwzvbnmqrtplкk")]          // nor one letter of another alphabet
    [InlineData("xwzvbж北nmqrtplk")]        // nor several
    public void A_generated_label_written_with_other_letters_is_still_one(string label)
    {
        string name = new IdnMapping().GetAscii(label) + ".com";
        Assert.True(DomainAnalysis.Analyze(name).LikelyDga, name);
    }

    [Fact]
    public void An_xn_label_that_is_no_encoded_name_is_judged_as_it_is_written()
    {
        // Random letters behind xn-- mostly decode to nothing, or to a jumble of alphabets nobody registers. The rest are a few
        // characters of one alphabet, which no letter statistics can tell from a short name.
        var rng = new Random(20261201);
        int flagged = 0, asPlain = 0;
        for (int i = 0; i < 300; i++)
        {
            string label = "xn--" + new string(Enumerable.Range(0, 14).Select(_ => "abcdefghijklmnopqrstuvwxyz0123456789"[rng.Next(36)]).ToArray());
            if (DomainAnalysis.Analyze(label + ".com").LikelyDga) flagged++;
            if (DomainAnalysis.Analyze(label.Replace("xn--", "xq--") + ".com").LikelyDga) asPlain++;
        }
        Assert.True(flagged >= asPlain * 3 / 4, $"{flagged} of 300 flagged, {asPlain} without the prefix");
    }

    // ===================================================== feeds

    [Fact]
    public void A_feed_takes_a_domain_under_an_encoded_ending_in_both_spellings()
    {
        var feed = Feed("xn--e1afmkfd.xn--p1ai\nпочта.рф\nмагазин.com\n*.xn--90ais\n");
        Assert.NotNull(feed.MatchDomain("xn--e1afmkfd.xn--p1ai"));
        Assert.NotNull(feed.MatchDomain("cdn.XN--E1AFMKFD.xn--p1ai."));
        Assert.NotNull(feed.MatchDomain(new IdnMapping().GetAscii("почта.рф")));
        Assert.NotNull(feed.MatchDomain("почта.рф"));
        Assert.NotNull(feed.MatchDomain(new IdnMapping().GetAscii("магазин.com")));
        Assert.Null(feed.MatchDomain("other.xn--p1ai"));
        Assert.Null(feed.MatchDomain("рф"));
        Assert.Null(feed.MatchDomain("a.xn--90ais"));   // an ending alone would cover a whole country
    }

    [Theory]
    [InlineData("1.2.3")]
    [InlineData("example.c0m")]
    [InlineData("example.xn--")]
    [InlineData("example.xn--p1ai-")]
    [InlineData("example.xn-p1ai")]
    [InlineData("почта рф")]
    [InlineData("отчёт")]
    public void A_line_that_is_no_domain_is_still_refused(string line)
    {
        var warnings = new List<string>();
        Assert.Equal(0, Feed(line + "\n", warnings).Count);
        Assert.Contains(warnings, w => w.Contains("unrecognised indicator"));
    }

    private static IocFeed Feed(string text, List<string>? warnings = null)
    {
        string dir = Path.Combine(Path.GetTempPath(), "bruce-feed-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "feed.txt"), text);
            return IocFeed.LoadDirectory(dir, m => warnings?.Add(m));
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch { } }
    }

    // ===================================================== check-ins of several connections

    private static BeaconVerdict Judge(IEnumerable<double> seconds)
    {
        var a = new BeaconAnalyzer(new ManualClock(T0));
        foreach (double s in seconds) a.Observe(4200, "203.0.113.9:443", T0.AddSeconds(s));
        return a.AnalyzeEndpoint(4200, "203.0.113.9:443")!;
    }

    /// <summary>Whether any prefix of the series is called a beacon, which is how the engine asks: after every connection.</summary>
    private static bool EverABeacon(IEnumerable<double> seconds)
    {
        var a = new BeaconAnalyzer(new ManualClock(T0));
        foreach (double s in seconds)
        {
            a.Observe(4201, "203.0.113.9:443", T0.AddSeconds(s));
            if (a.AnalyzeEndpoint(4201, "203.0.113.9:443")!.IsBeaconing) return true;
        }
        return false;
    }

    private static IEnumerable<double> CheckIns(int count, int connections, Func<double> gap)
    {
        double at = 0;
        for (int i = 0; i < count; i++)
        {
            for (int k = 0; k < connections; k++) yield return at + k * 0.2;
            at += gap();
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(6)]
    public void A_schedule_is_seen_however_many_connections_a_check_in_opens(int connections)
    {
        var v = Judge(CheckIns(14, connections, () => 60));
        Assert.True(v.IsBeaconing, v.Explanation);
        Assert.InRange(v.MedianInterval.TotalSeconds, 59.5, 60.5);
        Assert.Equal(14 * connections, v.Connections);
    }

    [Fact]
    public void The_usual_sleep_jitter_does_not_hide_such_a_schedule()
    {
        var rng = new Random(7);
        Assert.True(EverABeacon(CheckIns(40, 2, () => 60 * (0.8 + 0.4 * rng.NextDouble()))));
    }

    [Theory]
    [InlineData(0.1, 1500)]    // ten connections a second, without a pause
    [InlineData(0.9, 250)]
    public void A_steady_stream_is_one_burst_not_a_schedule(double gap, int count)
        => Assert.False(EverABeacon(Enumerable.Range(0, count).Select(i => i * gap)));

    [Fact]
    public void Bursts_at_irregular_or_human_times_stay_quiet()
    {
        // A page, a chat window or an updater opens four connections at once whenever someone uses it. Seventy such processes of
        // each kind for a hundred visits: next to none may look like a schedule by chance.
        var rng = new Random(11);
        double Normal() => Math.Sqrt(-2 * Math.Log(1 - rng.NextDouble())) * Math.Cos(2 * Math.PI * rng.NextDouble());
        var kinds = new (string Name, Func<double> Gap)[]
        {
            ("random arrivals", () => 2 - 90 * Math.Log(1 - rng.NextDouble())),
            ("someone reading", () => 2 + Math.Exp(3.7 + Normal())),
            ("quick clicks and long breaks", () => rng.Next(4) == 0 ? 600 + 3000 * rng.NextDouble() : 3 + 40 * rng.NextDouble()),
        };
        foreach (var (name, gap) in kinds)
        {
            int called = Enumerable.Range(0, 70).Count(_ => EverABeacon(CheckIns(60, 4, gap)));
            Assert.True(called <= 2, $"{name}: {called} of 70 called a beacon");
        }
    }

    // ===================================================== watchlist paths and exceptions

    private static (Watchlist List, List<string> Errors) Watch(string value, string match = "path", string action = "quarantine")
    {
        var errors = new List<string>();
        var list = Watchlist.Compile(new[] { new WatchlistEntryConfig { Match = match, Value = value, Action = action } }, errors.Add);
        return (list, errors);
    }

    [Theory]
    [InlineData("C:/Tools/nc.exe", @"C:\Tools\nc.exe")]
    [InlineData("tools/nc.exe", @"C:\Tools\nc.exe")]
    [InlineData(@"C:\\Tools\\nc.exe", @"C:\Tools\nc.exe")]        // backslashes doubled once too often in the JSON
    [InlineData("\"C:\\Tools\\nc.exe\"", @"C:\Tools\nc.exe")]     // copied with its quotes
    [InlineData(@"C:\Tools\100%_50%.exe", @"C:\Tools\100%_50%.exe")]
    [InlineData("//server/share/nc.exe", @"\\server\share\nc.exe")]
    public void A_watchlist_path_matches_however_it_was_typed(string value, string image)
    {
        var (list, errors) = Watch(value);
        Assert.Empty(errors);
        Assert.NotNull(list.Match("nc.exe", image, "", null));
    }

    [Fact]
    public void A_variable_that_is_the_same_for_every_user_is_expanded()
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        foreach (string variable in new[] { "%SystemRoot%", "%windir%", "%SYSTEMROOT%" })
        {
            var (list, errors) = Watch(variable + @"\Temp\nc.exe");
            Assert.Empty(errors);
            Assert.NotNull(list.Match("nc.exe", windows + @"\Temp\nc.exe", "", null));
        }
        var (data, _) = Watch(@"%ProgramData%\Vendor\tool.exe", action: "allow");
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Assert.Equal(WatchAction.Allow, data.Match("tool.exe", programData + @"\Vendor\tool.exe", "", null)?.Action);
    }

    [Theory]
    [InlineData(@"%TEMP%\dropper.exe", "%TEMP%")]
    [InlineData("%LocalAppData%/x/dropper.exe", "%LocalAppData%")]
    [InlineData(@"%USERPROFILE%\Downloads\dropper.exe", "%USERPROFILE%")]
    [InlineData(@"%NoSuchVariableHere%\dropper.exe", "%NoSuchVariableHere%")]
    [InlineData(@"C:\Tools\..\x\nc.exe", "..")]
    [InlineData(@"C:\Tools\a|b.exe", "|")]
    public void A_watchlist_path_that_could_never_match_is_refused_in_plain_words(string value, string named)
    {
        var (list, errors) = Watch(value);
        Assert.Equal(0, list.Count);
        string error = Assert.Single(errors);
        Assert.Contains(named, error);
        Assert.Contains("full path", error);
    }

    [Fact]
    public void A_command_line_entry_keeps_its_slashes_and_percent_signs()
    {
        var (list, errors) = Watch("/c echo %TEMP%", match: "cmdline");
        Assert.Empty(errors);
        Assert.NotNull(list.Match("cmd.exe", @"C:\Windows\System32\cmd.exe", "cmd.exe /c echo %TEMP%", null));
    }

    [Fact]
    public void An_exception_with_a_per_user_variable_is_refused_and_one_with_a_machine_variable_is_not()
    {
        DetectionExceptionConfig For(string path, string parent = "") => new()
            { Rule = "builtin-beacon", Path = path, Signer = "Vendor Inc", Parent = parent, ParentSigner = parent.Length > 0 ? "Vendor Inc" : "" };

        string? user = DetectionExceptionList.Problem(For(@"%LOCALAPPDATA%\Vendor\app.exe"), _ => true);
        Assert.Contains("%LOCALAPPDATA%", user);
        Assert.Contains("full path", user);
        Assert.Contains("%APPDATA%", DetectionExceptionList.Problem(For(@"C:\Vendor\app.exe", @"%APPDATA%\Vendor\up.exe"), _ => true));

        Assert.Null(DetectionExceptionList.Problem(For(@"%ProgramFiles%\Vendor\app.exe"), _ => true));
        var list = DetectionExceptionList.Compile(new[] { For(@"%ProgramFiles%\Vendor\app.exe"), For(@"%TEMP%\app.exe") }, _ => true);
        Assert.Equal(1, list.Count);
    }

    // ===================================================== strings in memory

    [Fact]
    public void Every_string_is_found_at_the_edges_and_in_both_encodings_in_a_large_buffer()
    {
        var matcher = new PatternMatcher(IocDatabase.MemoryStringIocs);
        var buffer = new byte[8 << 20];
        for (int i = 0; i < buffer.Length; i++) buffer[i] = (byte)(i * 7 + (i >> 9));
        Assert.Empty(matcher.FindAll(buffer));

        void Put(byte[] what, int at) => what.CopyTo(buffer, at);
        Put(System.Text.Encoding.ASCII.GetBytes("ENCRYPTED_KEY"), 0);
        Put(System.Text.Encoding.Unicode.GetBytes(@"Chrome\User Data"), 4_000_001);
        var last = System.Text.Encoding.ASCII.GetBytes("Select * From Logins");
        Put(last, buffer.Length - last.Length);

        Assert.Equal(new[] { @"chrome\user data", "encrypted_key", "select * from logins" }, matcher.FindAll(buffer).Order(StringComparer.Ordinal));
        Assert.Equal((byte)'E', buffer[0]);   // the caller's buffer is not changed
    }

    private const uint Image = 0x1000000, Mapped = 0x40000, Private = 0x20000;

    [Fact]
    public void Executable_memory_that_is_no_program_file_is_scanned_first_and_plain_data_last()
    {
        var regions = new (string Name, uint Protect, uint Type)[]
        {
            ("mapped writable", 0x04, Mapped), ("heap", 0x04, Private), ("private read-only", 0x02, Private),
            ("written page of a program file", 0x04, Image), ("shellcode", 0x20, Private), ("mapped code", 0x40, Mapped),
        };
        Assert.Equal(new[] { "shellcode", "mapped code", "written page of a program file", "heap", "mapped writable", "private read-only" },
                     regions.OrderBy(r => ScanRegions.Rank(r.Protect, r.Type)).Select(r => r.Name));
    }

    [Fact]
    public void A_scan_that_met_its_limit_says_how_much_it_read()
    {
        // The first 64 KB are executable or written program pages, so the string, which is in this process's heap, is not in them.
        var scanner = new MemoryScanner(new[] { "bruce-" + Guid.NewGuid().ToString("N") }, maxTotalBytes: 64 << 10);
        scanner.Scan(Environment.ProcessId, out string? cutShort);
        Assert.NotNull(cutShort);
        Assert.StartsWith("it read 0 of ", cutShort);
    }

    private sealed class ShortScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
        public IReadOnlyList<string> Scan(int pid, out string? cutShort) { cutShort = ScanRegions.CutShort(256L << 20, 900L << 20); return Scan(pid); }
    }

    private sealed class Sink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
    }

    [Fact]
    public void The_log_says_when_a_process_was_only_read_in_part()
    {
        const int Pid = 91_006;
        var sink = new Sink();
        var log = new Logger(sink);
        var engine = new DetectionEngine(new EngineOptions(), _ => false, new EngineDependencies { ResolveProcessName = null });
        using var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new ShortScanner(), log,
            new BruceHostOptions { StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true, RefuseContainment = _ => null });
        host.Start();
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = Pid, ProcessName = "loot.exe", ImagePath = @"C:\NoSuch\loot.exe", TimestampUtc = DateTime.UtcNow });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = Pid, ProcessName = "loot.exe", TimestampUtc = DateTime.UtcNow,
                                 FilePath = Local + @"Google\Chrome\User Data\Default\Login Data" });

        Assert.True(SpinWait.SpinUntil(() => sink.All().Any(e => e.Message.Contains("cut short")), 20_000));
        string line = sink.All().First(e => e.Message.Contains("cut short")).Message;
        Assert.Contains("91006", line);
        Assert.Contains("256 of 900 MB", line);
    }

    [Fact]
    public void A_scan_that_has_found_everything_was_not_cut_short()
    {
        string label = "bruce-" + Guid.NewGuid().ToString("N");
        var scanner = new MemoryScanner(new[] { label });
        byte[] held = GC.AllocateArray<byte>(1 << 20, pinned: true);
        System.Text.Encoding.ASCII.GetBytes(label.ToUpperInvariant()).CopyTo(held, 5000);
        var hits = scanner.Scan(Environment.ProcessId, out string? cutShort);
        GC.KeepAlive(held);
        if (hits.Count == 0) Assert.NotNull(cutShort);   // a test host too large for the limits says so
        else { Assert.Equal(label, Assert.Single(hits)); Assert.Null(cutShort); }
    }
}
