using System.Collections.Concurrent;
using BruceEDR.Core;
using BruceEDR.Monitoring;
using BruceEDR.Native;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// A file opened by its short 8.3 name reaches the rules under its long name. The names come from a stand-in, except in the one test
/// that asks Windows about a folder of its own.
/// </summary>
public sealed class ShortNamesTests : IDisposable
{
    private const string Chrome = @"C:\Users\alex\AppData\Local\Google\Chrome\";
    private const string Roaming = @"C:\Users\alex\AppData\Roaming\Microsoft\Windows\";

    private readonly ConcurrentQueue<Signal> _out = new();
    private readonly ConcurrentQueue<string> _asked = new();
    private readonly ConcurrentQueue<string> _warnings = new();
    private readonly List<ShortNames> _all = new();
    private long _now = 1_000_000;
    public void Dispose() { foreach (var n in _all) n.Dispose(); }

    private sealed class Sink(ConcurrentQueue<string> warnings) : IEventSink
    {
        public void Emit(BruceEvent e) { if (e.Level == "WARN") warnings.Enqueue(e.Message); }
        public void Dispose() { }
    }

    private ShortNames New(Func<string, string?> longName)
    {
        var names = new ShortNames(_out.Enqueue, new Logger(new Sink(_warnings), TextWriter.Null, null), p => { _asked.Enqueue(p); return longName(p); }, selfPid: 77,
            programOf: pid => pid == 5000 ? @"C:\flood\decoy.exe" : null, now: () => _now);
        _all.Add(names);
        return names;
    }

    private static Signal Open(string path, int pid = 4000, string detail = "open") => new() { Kind = SignalKind.FileCreate, Pid = pid, FilePath = path, Detail = detail };

    private static string? Known(string path) => path switch
    {
        Chrome + @"USERDA~1\Default\LOGIND~1" => Chrome + @"User Data\Default\Login Data",
        Chrome + "USERDA~1" => Chrome + "User Data",
        Roaming + "STARTM~1" => Roaming + "Start Menu",
        _ => null
    };

    /// <summary>As the monitor does it: what is not taken goes on as it came.</summary>
    private void Pass(ShortNames names, Signal s) { if (!names.Take(s)) _out.Enqueue(s); }

    private bool Got(int count) => SpinWait.SpinUntil(() => _out.Count >= count, 60_000);

    [Theory]
    [InlineData(Chrome + @"USERDA~1\Default\LOGIND~1", Chrome + @"User Data\Default\Login Data", "open")]
    [InlineData(Roaming + @"STARTM~1\Programs\Startup\update.lnk", Roaming + @"Start Menu\Programs\Startup\update.lnk", "create")]
    public void A_short_name_is_scored_as_the_long_one(string opened, string file, string detail)
    {
        int Score(string path)
        {
            const string temp = @"C:\Users\alex\AppData\Local\Temp\x.exe";
            var sim = new Sim(Neutral);
            sim.Start(4000, 3000, "x.exe", temp, Unsigned(false, temp));
            sim.Engine.Ingest(Open(path, detail: detail) with { TimestampUtc = sim.Engine.SnapshotOne(4000)!.StartedUtc.AddSeconds(1) });
            return sim.Score(4000);
        }

        Assert.True(New(Known).Take(Open(opened, detail: detail)));
        Assert.True(Got(1));
        string seen = Assert.Single(_out).FilePath!;
        Assert.Equal(file, seen);
        Assert.True(Score(seen) > Score(opened), "the long name scores no more than the short one, so this shows nothing");
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\Microsoft-Windows-Package~31bf3856ad364e35~amd64~~10.0.26100.1.cat")]
    [InlineData(@"C:\Users\alex\Documents\~$report.docx")]
    [InlineData(@"C:\Users\alex\notes.txt~")]
    [InlineData(@"C:\Users\alex\file~1.backup")]
    [InlineData(@"C:\Users\alex\longer-name~1.txt")]
    [InlineData(@"\\server\share\USERDA~1\x")]
    [InlineData(@"\Device\Mup\server\share\USERDA~1\x")]
    [InlineData(@"C:\Users\alex\plain.txt")]
    [InlineData("")]
    public void Other_names_and_other_computers_are_never_asked_about(string path)
    {
        Assert.False(New(_ => throw new InvalidOperationException()).Take(Open(path)));
        Assert.Empty(_asked);
    }

    [Theory]
    [InlineData(77, "open")]    // the agent: its lookup opens folders, which would bring the next one
    [InlineData(4, "open")]
    [InlineData(0, "open")]
    [InlineData(4000, "dir")]
    public void The_agent_itself_the_system_and_folders_are_left_alone(int pid, string detail)
    {
        Assert.False(New(Known).Take(Open(Chrome + @"USERDA~1\x", pid, detail)));
        Assert.Empty(_asked);
    }

    [Fact]
    public void A_file_that_is_gone_is_seen_with_the_long_names_of_its_folders()
    {
        Assert.True(New(Known).Take(Open(Chrome + @"USERDA~1\Default\GONEFI~1::$DATA")));
        Assert.True(Got(1));
        Assert.Equal(Chrome + @"User Data\Default\GONEFI~1::$DATA", Assert.Single(_out).FilePath);
        Assert.Equal(2, _asked.Count);
    }

    [Fact]
    public void A_name_nobody_can_resolve_is_handed_on_as_it_came()
    {
        Assert.True(New(_ => null).Take(Open(@"C:\X~1\Y~1.TXT")));
        Assert.True(Got(1));
        Assert.Equal(@"C:\X~1\Y~1.TXT", Assert.Single(_out).FilePath);
    }

    [Fact]
    public void A_folder_is_asked_about_once_for_many_files()
    {
        var names = New(Known);
        for (int i = 0; i < 50; i++) Assert.True(names.Take(Open(Roaming + $@"STARTM~1\file{i}.txt")));
        Assert.True(Got(50));
        Assert.Single(_asked);
    }

    [Fact]
    public void A_program_that_floods_short_names_neither_waits_nor_takes_the_places_of_another()
    {
        using var hold = new ManualResetEventSlim(false);
        var names = New(p => { hold.Wait(60_000); return Known(p); });
        int left = 0;
        for (int i = 0; i < 5_000; i++) if (!names.Take(Open($@"C:\flood\A{i % 1000}~1", pid: 5000))) left++;
        Assert.Equal(5_000 - 5 * ShortNames.MaxLookupsPerProcess, left);   // each of the 64 names it got a place for was opened five times

        Assert.True(names.Take(Open(Chrome + @"USERDA~1\Default\LOGIND~1", pid: 6000)));
        hold.Set();
        Assert.True(SpinWait.SpinUntil(() => _out.Any(s => s.Pid == 6000), 60_000));
        Assert.Equal(Chrome + @"User Data\Default\Login Data", _out.Single(s => s.Pid == 6000).FilePath);
        string warning = Assert.Single(_warnings);
        Assert.Contains("the rules saw them under the short name", warning);
        Assert.Contains(@"C:\flood\decoy.exe (pid 5000): 4680", warning);
        // The engine hears of it once, and of the innocent one never.
        Assert.Equal(5000, Assert.Single(_out, s => s.Detail == ShortNames.FloodDetail).Pid);
    }

    [Fact]
    public void Programs_that_each_stay_below_their_share_cannot_take_every_place()
    {
        using var hold = new ManualResetEventSlim(false);
        var names = New(p => { hold.Wait(60_000); return Known(p); });
        // Nine programs, 63 names each: one below the share, and more than there are places.
        for (int i = 0; i < 63; i++)
            for (int pid = 5000; pid < 5009; pid++) Pass(names, Open($@"C:\flood\{(char)('A' + pid - 5000)}{i}~1", pid));
        for (int pid = 6000; pid < 6020; pid++)
            Assert.True(names.Take(Open(Chrome + $@"P{pid}~1\LOGIND~1", pid)), $"{pid} found no place");
        Assert.True(names.Take(Open(Chrome + @"USERDA~1\Default\LOGIND~1", pid: 7000)));
        hold.Set();
        Assert.True(SpinWait.SpinUntil(() => _out.Any(s => s.Pid == 7000), 60_000));
        Assert.Equal(Chrome + @"User Data\Default\Login Data", _out.Single(s => s.Pid == 7000).FilePath);
        Assert.True(SpinWait.SpinUntil(() => _out.Count(s => s.Detail == "open") == 9 * 63 + 21, 60_000));   // nothing is lost, and nothing twice

        // The log names the ones that filled it, never the ones that came to it full. The engine hears of none: each kept to its share.
        Assert.DoesNotContain(_out, s => s.Detail == ShortNames.FloodDetail);
        Assert.All(_warnings, w => Assert.DoesNotMatch(@"\(pid [67]\d{3}\)", w));
        Assert.Contains("(pid 500", Assert.Single(_warnings));
    }

    [Fact]
    public void Two_programs_with_a_busy_folder_each_leave_room_for_the_events_of_a_third()
    {
        using var hold = new ManualResetEventSlim(false);
        var names = New(p => { hold.Wait(60_000); return Known(p); });
        for (int pid = 5000; pid < 5004; pid++)
            for (int i = 0; i < 448; i++) Pass(names, Open($@"C:\B{pid}~1\file{i}", pid));
        Assert.True(names.Take(Open(Chrome + @"USERDA~1\Default\LOGIND~1", pid: 7000)));
        hold.Set();
        Assert.True(SpinWait.SpinUntil(() => _out.Count == 4 * 448 + 1, 60_000));
        Assert.Contains(_out, s => s.Pid == 7000 && s.FilePath == Chrome + @"User Data\Default\Login Data");
        Assert.DoesNotContain(_out, s => s.Detail == ShortNames.FloodDetail);   // one name each is no flood
    }

    [Fact]
    public void A_name_another_program_waits_for_is_not_given_up()
    {
        using var hold = new ManualResetEventSlim(false);
        var names = New(p => { hold.Wait(60_000); return Known(p); });
        names.Take(Open(@"C:\first\F~1", 4999));                                         // what the worker hangs on
        const string store = Chrome + @"USERDA~1\Default\LOGIND~1";
        Assert.True(names.Take(Open(store, 5000)));                                       // the helper asks first
        Assert.True(names.Take(Open(store, 7000)));                                       // the other one waits on its lookup
        for (int i = 0; i < 62; i++) Assert.True(names.Take(Open($@"C:\h\H{i}~1", 5000)));
        for (int pid = 5001; pid < 5010; pid++)
            for (int i = 0; i < 60; i++) Pass(names, Open($@"C:\flood\{(char)('A' + pid - 5001)}{i}~1", pid));
        for (int pid = 6000; pid < 6010; pid++) Assert.True(names.Take(Open($@"C:\n\N{pid - 6000}~1", pid)));
        Assert.DoesNotContain(_out, s => s.FilePath == store);
        Assert.Contains(_out, s => s.Pid == 5000);                                        // it did give up others
        hold.Set();
        Assert.True(SpinWait.SpinUntil(() => _out.Any(s => s.Pid == 7000), 60_000));
        Assert.EndsWith(@"\Login Data", _out.Single(s => s.Pid == 7000).FilePath);
    }

    [Fact]
    public void The_programs_take_turns()
    {
        using var hold = new ManualResetEventSlim(false);
        var names = New(p => { hold.Wait(60_000); return null; });
        for (int i = 0; i < 60; i++) names.Take(Open($@"C:\flood\A{i}~1", 5000));
        names.Take(Open(@"C:\other\B~1", 6000));
        hold.Set();
        Assert.True(Got(61));
        Assert.InRange(_out.ToList().FindIndex(s => s.Pid == 6000), 0, 3);
    }

    [Fact]
    public void Any_number_of_programs_leaves_it_bounded_and_working()
    {
        using var hold = new ManualResetEventSlim(false);
        var names = New(p => { hold.Wait(60_000); return Known(p); });
        int waiting = 0;
        for (int pid = 10_000; pid < 13_000; pid++) if (names.Take(Open($@"C:\m\M{pid - 10_000}~1", pid))) waiting++;
        Assert.InRange(waiting, ShortNames.MaxWaiting, ShortNames.MaxWaiting + 1);
        hold.Set();
        Assert.True(Got(waiting));
        Assert.True(names.Take(Open(Chrome + @"USERDA~1\Default\LOGIND~1", pid: 7000)));
        Assert.True(SpinWait.SpinUntil(() => _out.Any(s => s.Pid == 7000), 60_000));
    }

    [Fact]
    public void Many_files_in_one_short_named_folder_wait_for_the_one_lookup()
    {
        using var hold = new ManualResetEventSlim(false);
        var names = New(p => { hold.Wait(60_000); return Known(p); });
        for (int i = 0; i < 300; i++) Assert.True(names.Take(Open(Roaming + $@"STARTM~1\file{i}.txt", detail: "create")));
        hold.Set();
        Assert.True(Got(300));
        Assert.All(_out, s => Assert.StartsWith(Roaming + "Start Menu", s.FilePath));
        Assert.Single(_asked);
        Assert.Empty(_warnings);
    }

    [Fact]
    public void More_files_in_one_folder_than_can_wait_are_not_held_against_the_program()
    {
        using var hold = new ManualResetEventSlim(false);
        var names = New(p => { hold.Wait(60_000); return Known(p); });
        for (int i = 0; i < 2_000; i++) names.Take(Open($@"C:\Users\LONGNA~1\AppData\Local\Temp\file{i}.txt"));
        Assert.DoesNotContain(_out, s => s.Detail == ShortNames.FloodDetail);
        Assert.True(names.Take(Open(Chrome + @"USERDA~1\Default\LOGIND~1", pid: 6000)));   // and others still have room
    }

    [Fact]
    public void An_old_answer_is_used_while_a_new_one_is_fetched_and_a_failed_lookup_is_remembered_for_a_moment()
    {
        var names = New(Known);
        Assert.True(names.Take(Open(Roaming + @"STARTM~1\a.txt")));
        Assert.True(Got(1));
        using var hold = new ManualResetEventSlim(false);
        Interlocked.Add(ref _now, 60_000);
        for (int i = 0; i < 100; i++) Assert.True(names.Take(Open(Roaming + @"STARTM~1\b.txt")));
        Assert.Equal(101, _out.Count);   // none of them had to wait
        Assert.All(_out, s => Assert.StartsWith(Roaming + "Start Menu", s.FilePath));
        Assert.True(SpinWait.SpinUntil(() => _asked.Count == 2, 60_000));

        Assert.True(names.Take(Open(@"C:\D0~1\x")));
        Assert.True(Got(102));
        for (int i = 0; i < 100; i++) Assert.True(names.Take(Open(@"C:\D0~1\x")));
        Assert.Equal(1, _asked.Count(p => p == @"C:\D0~1"));
        Interlocked.Add(ref _now, 3_000);
        Assert.True(names.Take(Open(@"C:\D0~1\x")));
        Assert.True(SpinWait.SpinUntil(() => _asked.Count(p => p == @"C:\D0~1") == 2, 60_000));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(100)]
    [InlineData(5_000)]
    public void Decoys_do_not_hide_a_store(int decoys)
    {
        using var hold = new ManualResetEventSlim(false);
        var names = New(p => { hold.Wait(60_000); return Known(p); });
        void Pass(string path) { var s = Open(path); if (!names.Take(s)) _out.Enqueue(s); }
        for (int i = 0; i < decoys; i++) Pass($@"C:\D{i}~1\x");
        Pass(Chrome + @"USERDA~1\Default\LOGIND~1");
        hold.Set();
        Assert.True(SpinWait.SpinUntil(() => _out.Count(s => s.Detail == "open") == decoys + 1, 60_000));

        const string temp = @"C:\Users\alex\AppData\Local\Temp\x.exe";
        var sim = new Sim(Neutral);
        sim.Start(4000, 3000, "x.exe", temp, Unsigned(false, temp));
        var at = sim.Engine.SnapshotOne(4000)!.StartedUtc.AddSeconds(1);
        foreach (var s in _out) sim.Engine.Ingest(s with { TimestampUtc = at });
        Assert.InRange(sim.Score(4000), decoys == 0 ? 45 : 60, 100);
        Assert.Contains(sim.Engine.SnapshotOne(4000)!.Reasons, r => r.StartsWith("[+45] Non-browser process touching a Chromium pass"));
    }

    [Fact]
    public void Too_many_short_names_score_once_and_alone_stay_below_a_warning()
    {
        const string tool = @"C:\Tools\old.exe";
        var sim = new Sim(Neutral);
        sim.Start(4000, 3000, "old.exe", tool, Unsigned(false, tool));
        var at = sim.Engine.SnapshotOne(4000)!.StartedUtc.AddSeconds(1);
        for (int i = 0; i < 3; i++)
            Assert.Empty(sim.Engine.Ingest(new Signal { Kind = SignalKind.FileCreate, Pid = 4000, Detail = ShortNames.FloodDetail, TimestampUtc = at.AddMinutes(i) }));
        Assert.Equal(20, sim.Score(4000));
        Assert.Equal("builtin-short-name-flood", Assert.Single(sim.Engine.SnapshotOne(4000)!.ReasonLog).RuleId);
    }

    [Theory]
    [InlineData(Chrome + @"USERDA~1\Default\LOGIND~1", Chrome + @"User Data\Default\Login Data")]
    [InlineData(Chrome + @"USERDA~1\LOCALS~1::$DATA", Chrome + @"User Data\Local State::$DATA")]
    [InlineData(Chrome + @"userda~2\Default\Network\Cookies", Chrome + @"User Data\Default\Network\Cookies")]
    [InlineData(@"C:\Users\LONGNA~1\AppData\Roaming\DISCOR~1\LOCALS~1\leveldb\1.ldb", @"C:\Users\LONGNA~1\AppData\Roaming\discordcanary\Local Storage\leveldb\1.ldb")]
    [InlineData(@"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\LOGINS~1.JSO", @"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\logins.json")]
    [InlineData(Roaming + @"STARTM~1\Programs\Startup\a.lnk", Roaming + @"Start Menu\Programs\Startup\a.lnk")]
    [InlineData(Chrome + @"USERDA~1\Default\LOCALE~1\NKBIHF~1\000003.log", Chrome + @"User Data\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log")]
    [InlineData(@"C:\Users\a\AppData\Roaming\OPERAS~1\OPERAS~1\LOGIND~1", @"C:\Users\a\AppData\Roaming\Opera Software\Opera Stable\Login Data")]
    [InlineData(@"C:\Users\a\AppData\Roaming\Opera Software\OPERAG~1\Default\LOGIND~1", @"C:\Users\a\AppData\Roaming\Opera Software\Opera GX Stable\Default\Login Data")]
    [InlineData(Roaming + @"COMLIB~1.JAX\x", Roaming + @"com.liberty.jaxx\x")]
    [InlineData(Roaming + @"TELEGR~1\tdata\key_datas", Roaming + @"Telegram Desktop\tdata\key_datas")]
    [InlineData(Roaming + @"Vendor\KEYSTO~1.JSO", Roaming + @"Vendor\keystore.json")]
    [InlineData(Roaming + @"Vendor\CREDEN~1.JSO", Roaming + @"Vendor\credentials.json")]
    // The form with a hash, only at the exact place of the store.
    [InlineData(Chrome + @"US3F2A~1\Default\LO1A2B~1", Chrome + @"User Data\Default\Login Data")]
    [InlineData(Chrome + @"User Data\LO1A2B~1", Chrome + @"User Data\Local State")]
    [InlineData(Chrome + @"User Data\Default\LO1A2B~1\leveldb\1.ldb", Chrome + @"User Data\Default\Local Storage\leveldb\1.ldb")]
    [InlineData(Chrome + @"User Data\Default\LO1A2B~1\EJBALB~1\1.log", Chrome + @"User Data\Default\Local Extension Settings\ejbalbakoplchlghecdalmeeeajnimhm\1.log")]
    [InlineData(@"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\CO12AB~1.SQL", @"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\cookies.sqlite")]
    [InlineData(Chrome + @"User Data\Default\Cache\LO1A2B~1", null)]
    [InlineData(@"C:\Users\a\AppData\Local\Vendor\LO1A2B~1", null)]
    [InlineData(@"C:\Users\a\AppData\Local\Vendor\US1A2B~1\x", null)]
    [InlineData(@"C:\Users\a\Documents\KEYSTO~1.JSO", null)]
    [InlineData(@"C:\Users\a\Documents\LOGIND~1", null)]
    [InlineData(@"C:\Users\a\AppData\Local\Vendor\LOCALS~1", null)]
    [InlineData(@"C:\Users\a\AppData\Local\Temp\ABCDEF~1", null)]
    public void A_store_is_known_by_its_short_name_only_where_it_belongs(string path, string? expected)
        => Assert.Equal(expected, ShortNames.StoreName(path));

    [Fact]
    public void Windows_gives_the_long_name_of_a_short_one()
    {
        string dir = Path.Combine(Path.GetTempPath(), "bruce-short-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string file = Path.Combine(dir, "Login Data of a test.txt");
            File.WriteAllText(file, "x");
            Assert.Equal(new FileInfo(file).Name, Path.GetFileName(ShortNames.LongName(file)));
            Assert.Null(ShortNames.LongName(Path.Combine(dir, "GONEFI~1")));
            string alias = Path.Combine(dir, "LOGIND~1.TXT");
            if (File.Exists(alias)) Assert.Equal(new FileInfo(file).Name, Path.GetFileName(ShortNames.LongName(alias)));   // a drive may keep no short names
        }
        finally { Directory.Delete(dir, recursive: true); }
    }
}
