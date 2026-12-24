using System.IO.Compression;
using System.Text;
using BruceEDR.Replay;
using Xunit;
using static BruceEDR.Tests.SysmonFixture;

namespace BruceEDR.Tests;

/// <summary>
/// A recording is a file someone hands the analyst. What is wrong with it may cost that file a warning, or the one event: never the
/// program that opened it (the desktop app can be the engine that monitors this PC), and never the good events beside it.
/// </summary>
public sealed class WindowsEventReplayLimitsTests : IDisposable
{
    private const string Tool = @"C:\Tools\a.exe";
    private readonly string _dir = Directory.CreateTempSubdirectory("bruce-limits-").FullName;

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { /* a temp folder */ } }

    private string Zip(params (string Name, string Text)[] entries)
    {
        string path = Path.Combine(_dir, System.Guid.NewGuid().ToString("N") + ".zip");
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var (name, text) in entries)
            using (var w = new StreamWriter(zip.CreateEntry(name, CompressionLevel.SmallestSize).Open())) w.Write(text);
        return path;
    }

    // ---------------------------------------------------------------- XML that nests without end

    /// <summary>A Sysmon process start whose Image holds <paramref name="depth"/> elements, one inside the other.</summary>
    private static string Nested(int depth)
        => "<Event><System><Provider Name=\"Microsoft-Windows-Sysmon\"/><EventID>1</EventID></System><EventData><Data Name=\"Image\">" +
           string.Concat(Enumerable.Repeat("<a>", depth)) + "x" + string.Concat(Enumerable.Repeat("</a>", depth)) + "</Data></EventData></Event>";

    [Theory]
    [InlineData(2_000)]
    [InlineData(60_000)]
    public void Xml_That_Nests_Too_Deep_Costs_A_Warning_And_Keeps_The_Events_Before_It(int depth)
    {
        // Reading the text of such a tree calls itself once per level, and a stack overflow ends the process: no catch helps.
        var loaded = ReplayLoader.Load(Zip(("sysmon.xml", "<Events>" + Start(0, 500, 400, Tool, "a.exe", 1) + Nested(depth) + "</Events>")));

        var warning = Assert.Single(loaded.Warnings);
        Assert.Contains("nest", warning);
        Assert.Contains("the 1 event(s) before it were read", warning);
        Assert.Contains(loaded.Scenario.Events, e => e.Signal.Pid == 500);
        Assert.Equal(1, loaded.Import!.EventsRead);
    }

    // ---------------------------------------------------------------- one computer

    private static string On(string computer, string ev) => ev.Replace("LAB-PC.example.test", computer);

    [Fact]
    public void A_Recording_Of_Several_Computers_Replays_One_And_Counts_The_Rest()
    {
        const string word = @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", shell = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        // On WS5 pid 3120 is Word. On WS6 it is a management agent, which runs a script there. The domain controller only logs logons.
        var events = new List<string>
        {
            On("WS5.example.test", Start(0, 3120, 1044, word, "WINWORD.EXE /n minutes.docx", 2)),
            On("WS6.example.test", Start(1000, 4816, 3120, shell, @"powershell.exe -File C:\ProgramData\Contoso\inventory.ps1", 77)),
            On("WS6", Net(2000, 4816, shell, 77, "203.0.113.20", 443))
        };
        for (int i = 0; i < 5; i++) events.Add(On("DC1.example.test", SysmonFixture.Security(4624, 100 + i, D("TargetUserName", "student"))));
        var import = Read(events);

        Assert.Empty(import.Warnings);
        Assert.Equal(new[] { 4816, 4816 }, import.Scenario.Events.Select(e => e.Signal.Pid));   // WS6 and WS6.example.test are one computer
        Assert.Equal(8, import.EventsRead);
        var other = Assert.Single(import.Skipped);
        Assert.Equal(6, other.Value);
        Assert.StartsWith("an event of another computer (DC1, WS5)", other.Key);
        Assert.Contains("WS6", other.Key);
        var run = TeachingFixtures.Replay(import.Scenario, TeachingFixtures.ShippedRules());
        Assert.DoesNotContain(run.Engine.SnapshotOne(4816)!.ReasonLog, r => r.RuleId == "lolbin-office-parent");
        Assert.Empty(run.Verdicts);
    }

    [Fact]
    public void Computers_Named_By_Address_Are_Told_Apart_And_An_Event_Without_A_Computer_Stays()
    {
        var import = Read(new[]
        {
            On("10.0.0.5", Start(0, 500, 400, Tool, "a.exe", 1)), On("10.0.0.6", Start(1000, 600, 400, Tool, "a.exe", 2)),
            On("10.0.0.6", Net(2000, 600, Tool, 2, "203.0.113.20", 443)), On("", Net(3000, 600, Tool, 2, "203.0.113.21", 443))
        });
        Assert.Equal(new[] { 600, 600, 600 }, import.Scenario.Events.Select(e => e.Signal.Pid));
        Assert.Equal(1, import.SkippedCount);
    }

    // ---------------------------------------------------------------- thirty days

    private static string FlatStart(int pid, string time) =>
        "{\"@timestamp\":\"" + time + "\",\"EventID\":4688,\"Channel\":\"Security\",\"SourceName\":\"Microsoft-Windows-Security-Auditing\",\"Hostname\":\"LAB-PC\"," +
        "\"NewProcessId\":\"0x" + pid.ToString("x") + "\",\"NewProcessName\":\"C:\\\\Tools\\\\a.exe\",\"ProcessId\":\"0x190\"}";

    private static WindowsEventImport ReadLines(params string[] lines)
        => WindowsEventReplay.ReadJson(new MemoryStream(Encoding.UTF8.GetBytes(string.Join("\n", lines))), "x");

    [Fact]
    public void One_Old_Event_Does_Not_Squeeze_The_Recording_Into_One_Instant()
    {
        var import = ReadLines(FlatStart(400, "2025-12-01T00:00:00Z"), FlatStart(500, "2026-03-04T14:00:00Z"),
                               FlatStart(501, "2026-03-04T15:00:00Z"), FlatStart(502, "2026-03-04T20:00:00Z"));
        Assert.Equal(new[] { (500, 0.0), (501, 1.0), (502, 6.0) }, import.Scenario.Events.Select(e => (e.Signal.Pid, e.At.TotalHours)));
        Assert.Empty(import.Warnings);
        var skipped = Assert.Single(import.Skipped);
        Assert.Equal(1, skipped.Value);
        Assert.Contains("more than 30 days", skipped.Key);
        Assert.Contains("2026-03-04", skipped.Key);
    }

    [Fact]
    public void Of_A_Log_Longer_Than_30_Days_The_Newest_Part_Is_Replayed_On_Its_Own_Clock()
    {
        // A VM whose Sysmon log goes back to the day of its snapshot, 60 days ago, and what was recorded in it today: the guide exports the whole log.
        const string rat = @"C:\Users\student\AppData\Roaming\ODUpd\odupd.exe";
        var old = Enumerable.Range(0, 40).Select(i => Start(i * 1000, 900 + i, 4, @"C:\Windows\System32\svchost.exe", "svchost.exe", 100 + i).Replace("2026-03-04", "2026-01-03"));
        var today = new List<string> { Start(0, 6620, 1044, rat, "odupd.exe", 1) };
        for (int i = 1; i <= 12; i++) today.Add(Net(i * 30_000 + i * 37, 6620, rat, 1, "203.0.113.50", 443));
        // And one event whose date is plainly wrong, a year ahead: it must not become the part that is replayed.
        string stray = Net(0, 6620, rat, 1, "203.0.113.50", 443).Replace("2026-03-04", "2027-03-04");

        var import = Read(old.Concat(today).Append(stray));

        Assert.Equal(13, import.Scenario.Events.Count);
        Assert.Equal(41, import.SkippedCount);
        Assert.Equal(13, import.Scenario.Events.Select(e => e.At).Distinct().Count());
        var rules = TeachingFixtures.Replay(import.Scenario, null).Engine.SnapshotOne(6620)!.ReasonLog.Select(r => r.RuleId);
        Assert.Contains("builtin-beacon", rules);
    }

    // ---------------------------------------------------------------- dates, bytes and lines no recording has

    [Theory]
    [InlineData("0001-01-01T00:00:00Z")]
    [InlineData("1601-01-01T00:00:00Z")]
    [InlineData("9999-12-31T23:59:59Z")]
    public void An_Impossible_Date_Costs_That_Event_A_Warning_And_Nothing_Else(string date)
    {
        var import = ReadLines(FlatStart(400, date), FlatStart(500, "2026-03-04T14:00:00Z"), FlatStart(501, "2026-03-04T15:00:00Z"));
        Assert.Equal(new[] { (500, 0.0), (501, 1.0) }, import.Scenario.Events.Select(e => (e.Signal.Pid, e.At.TotalHours)));
        Assert.Contains("no usable time", Assert.Single(import.Warnings));

        // The two clocks of a Sysmon event as far apart as the calendar allows: taking the difference off another event's time overflowed.
        string sysmon = System.Text.RegularExpressions.Regex.Replace(Start(0, 500, 400, Tool, "a.exe", 1), "UtcTime\">[^<]*<", "UtcTime\">" + date[..10] + " 00:00:00.000<");
        var both = Read(new[] { sysmon.Replace("2026-03-04", "9999-12-31"), Start(5, 501, 400, Tool, "a.exe", 2), SysmonFixture.Security(4624, 0) });
        Assert.Equal(new[] { 501 }, both.Scenario.Events.Select(e => e.Signal.Pid));
    }

    [Fact]
    public void The_Files_Of_One_Zip_Share_One_Budget()
    {
        string first = "<Events>" + Start(0, 500, 400, Tool, "a.exe", 1) + "</Events>", second = "<Events>" + Start(1000, 501, 400, Tool, "a.exe", 2) + "</Events>";
        string zip = Zip(("a.xml", first), ("b.xml", second), ("c.json", FlatStart(502, "2026-03-04T14:02:20Z")));

        Assert.Empty(WindowsEventReplay.LoadZip(zip, first.Length + second.Length + 1000).Warnings);   // each file is looked at twice and counted once
        var tight = WindowsEventReplay.LoadZip(zip, first.Length + second.Length / 2);
        Assert.Equal(new[] { 500 }, tight.Scenario.Events.Where(e => e.Signal.Pid < 502).Select(e => e.Signal.Pid));
        Assert.Contains(tight.Warnings, w => w.Contains("'b.xml'") && w.Contains("not read"));
    }

    [Fact]
    public void A_Line_Longer_Than_Any_Event_Is_Passed_Over_And_The_Lines_Around_It_Are_Read()
    {
        var import = ReadLines(FlatStart(500, "2026-03-04T14:00:00Z"), "{\"x\":\"" + new string('a', 17 * 1024 * 1024) + "\"}", FlatStart(501, "2026-03-04T14:00:01Z"));
        Assert.Equal(new[] { 500, 501 }, import.Scenario.Events.Select(e => e.Signal.Pid));
        Assert.Contains("line 2 is longer than", Assert.Single(import.Warnings));
    }

    [Fact]
    public void Half_A_Character_In_A_Json_Export_Costs_That_Event_Only()
    {
        // A script block cut in the middle of an emoji leaves one half of a surrogate pair, which .NET will not read as text.
        const string half = "{\"@timestamp\":\"2026-03-04T14:02:12Z\",\"EventID\":4104,\"Channel\":\"Microsoft-Windows-PowerShell/Operational\",\"ScriptBlockText\":\"half \\ud83d\"}";
        string[] lines = { FlatStart(500, "2026-03-04T14:02:11Z"), half, FlatStart(501, "2026-03-04T14:02:13Z") };

        var import = ReadLines(lines);
        Assert.Equal(new[] { 500, 501 }, import.Scenario.Events.Select(e => e.Signal.Pid));
        Assert.Contains("line 2", Assert.Single(import.Warnings));

        var array = ReadLines("[" + string.Join(",", lines) + "]");
        Assert.Equal(new[] { 500, 501 }, array.Scenario.Events.Select(e => e.Signal.Pid));
        Assert.Contains("event 2", Assert.Single(array.Warnings));

        string input = Path.Combine(_dir, "in.json");
        File.WriteAllLines(input, lines);
        var w = new StringWriter();
        Assert.True(BruceEDR.Hosting.ReplayConvert.Run(input, Path.Combine(_dir, "out.jsonl"), w) == 0, w.ToString());
    }
}
