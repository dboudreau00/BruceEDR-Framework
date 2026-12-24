using System.IO.Compression;
using System.Text;
using BruceEDR.Activity;
using BruceEDR.Core;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What the activity model keeps when it is full, what a saved run may hold, and what the process map draws when it is cut.</summary>
public sealed class ActivityFollowUpTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 11, 14, 12, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-actfu-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); } catch { }
    }

    private static Signal Start(int pid, int ppid, string name, double at, string? image = null, string cmd = "")
        => new()
        {
            Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = ppid, ProcessName = name,
            ImagePath = image ?? "", CommandLine = cmd, TimestampUtc = T0.AddSeconds(at)
        };

    private static Signal File_(SignalKind kind, int pid, string path, double at, string? detail = null)
        => new() { Kind = kind, Pid = pid, FilePath = path, Detail = detail, TimestampUtc = T0.AddSeconds(at) };

    private static Signal Net(string ip, double at)
        => new() { Kind = SignalKind.NetworkConnect, Pid = 10, RemoteAddress = ip, RemotePort = 443, TimestampUtc = T0.AddSeconds(at) };

    private static Signal Dns(string name, double at)
        => new() { Kind = SignalKind.DnsQuery, Pid = 10, Domain = name, TimestampUtc = T0.AddSeconds(at) };

    private string Write(string json)
    {
        Directory.CreateDirectory(_dir);
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            gz.Write(Encoding.UTF8.GetBytes(json));
        string path = Path.Combine(_dir, Guid.NewGuid().ToString("N") + SessionStore.Extension);
        File.WriteAllBytes(path, ms.ToArray());
        return path;
    }

    // ================================================================ the file cap

    [Fact]
    public void Removed_cache_files_go_before_deleted_renamed_and_new_documents()
    {
        var m = new ActivityModel(new ActivityModelOptions { MaxFiles = 100 });
        m.Observe(Start(10, 4, "a.exe", 0));
        for (int i = 0; i < 10; i++) m.Observe(File_(SignalKind.FileDelete, 10, $@"C:\Users\u\Documents\gone{i}.docx", 1 + i));
        for (int i = 0; i < 10; i++) m.Observe(File_(SignalKind.FileRename, 10, $@"C:\Users\u\Pictures\p{i}.jpg", 20 + i,
                                                     $@"C:\Users\u\Pictures\p{i}.jpg.locked"));
        m.Observe(File_(SignalKind.FileCreate, 10, @"C:\Users\u\Downloads\invoice.exe", 40, "create"));
        for (int i = 0; i < 400; i++)
        {
            string cache = $@"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Cache\f_{i:x6}";
            m.Observe(File_(SignalKind.FileCreate, 10, cache, 100 + i, "create"));
            m.Observe(File_(SignalKind.FileDelete, 10, cache, 100.5 + i));
        }
        var files = m.Snapshot().Files;

        Assert.Equal(10, files.Count(f => f.Deleted && !f.Noisy));
        Assert.Equal(20, files.Count(f => f.Renamed));   // each old and new name is a row
        Assert.Contains(files, f => f.Name == "invoice.exe");
    }

    [Theory]
    [InlineData(@"C:\Users\u\AppData\Local\Mozilla\Firefox\Profiles\x.default\cache2\entries\0A1B2C")]
    [InlineData(@"C:\Users\u\AppData\Local\Mozilla\Firefox\Profiles\x.default\cache2\doomed\1234567")]
    public void The_Firefox_cache_is_churn_like_the_other_browser_caches(string path)
    {
        var m = new ActivityModel();
        m.Observe(Start(10, 4, "firefox.exe", 0));
        m.Observe(File_(SignalKind.FileCreate, 10, path, 1, "create"));
        m.Observe(File_(SignalKind.FileDelete, 10, path, 60));

        Assert.True(m.Snapshot().Files.Single().Noisy);
    }

    // ================================================================ destinations, names and processes

    [Fact]
    public void A_new_destination_is_still_counted_and_listed_after_the_table_has_filled()
    {
        var m = new ActivityModel();
        m.Observe(Start(10, 4, "a.exe", 0));
        for (int i = 0; i < 4096; i++) { m.Observe(Net($"10.{i / 256}.{i % 256}.1", 1)); m.Observe(Dns($"h{i}.example", 1)); }
        for (int i = 0; i < 50; i++) { m.Observe(Net("203.0.113.9", 2)); m.Observe(Dns("new.example", 2)); }
        var s = m.Snapshot();

        Assert.Equal("203.0.113.9:443", s.Destinations[0].Name);
        Assert.Equal(50, s.Destinations[0].Count);
        Assert.Equal("new.example", s.Domains[0].Name);
        Assert.Equal("more than 4,096", InsightsData.DistinctText(s.DestinationCount, s.Destinations.Count));
        Assert.Equal("more than 4,096", InsightsData.DistinctText(s.DomainCount, s.Domains.Count));
    }

    [Fact]
    public void The_count_of_destinations_is_not_the_length_of_the_short_list_and_survives_a_save()
    {
        var m = new ActivityModel();
        m.Observe(Start(10, 4, "a.exe", 0));
        for (int i = 0; i < 1000; i++) m.Observe(Net($"10.{i / 256}.{i % 256}.1", 1));
        var back = SessionStore.Load(SessionStore.Save(_dir, m.Snapshot(), allowCurrentUserOwner: true));

        Assert.Equal(200, back.Destinations.Count);
        Assert.Equal("1,000", InsightsData.DistinctText(back.DestinationCount, back.Destinations.Count));
        // A file saved before the count was kept has 0 there: then the list is all there is to count.
        Assert.Equal("200", InsightsData.DistinctText(0, 200));
    }

    [Fact]
    public void The_processes_number_is_the_run_s_total_not_what_is_still_listed()
    {
        var m = new ActivityModel(new ActivityModelOptions { MaxProcesses = 40 });
        for (int i = 0; i < 120; i++)
        {
            m.Observe(Start(100 + i, 1, "x.exe", i));
            m.Observe(new Signal { Kind = SignalKind.ProcessStop, Pid = 100 + i, TimestampUtc = T0.AddSeconds(i + 0.5) });
        }
        var s = m.Snapshot();

        Assert.True(s.Processes.Count < 120);
        Assert.Equal(120, InsightsData.ProcessCount(s));
    }

    [Fact]
    public void The_lifetime_chart_says_when_it_leaves_processes_out()
    {
        Assert.Equal("", InsightsData.LifetimeNote(45, 45));
        Assert.Equal("45 of 46 processes: flagged first, then those that started during the run, longest running first.",
                     InsightsData.LifetimeNote(45, 46));
    }

    // ================================================================ what a saved run may hold

    [Fact]
    public void A_run_with_very_long_command_lines_can_be_opened_after_it_is_saved()
    {
        var m = new ActivityModel();
        for (int i = 0; i < 40; i++) m.Observe(Start(100 + i, 4, "cl.exe", i, cmd: "cl.exe " + new string('<', 30_000)));
        const long cap = 128 * 1024;

        var path = SessionStore.Save(_dir, m.Snapshot(), allowCurrentUserOwner: true, maxUnpackedBytes: cap);
        var back = SessionStore.Load(path, cap);

        var compilers = back.Processes.Where(p => p.Name == "cl.exe").ToList();
        Assert.Equal(40, compilers.Count);
        Assert.All(compilers, p => Assert.StartsWith("cl.exe <", p.CommandLine));
        Assert.All(compilers, p => Assert.EndsWith(SessionStore.CutMark, p.CommandLine));
    }

    [Fact]
    public void A_saved_command_line_is_cut_at_the_limit_and_an_ordinary_one_is_left_whole()
    {
        var m = new ActivityModel();
        m.Observe(Start(100, 4, "a.exe", 0, cmd: "a.exe " + new string('x', 30_000)));
        m.Observe(Start(101, 4, "b.exe", 1, cmd: "b.exe -run"));
        var back = SessionStore.Load(SessionStore.Save(_dir, m.Snapshot(), allowCurrentUserOwner: true));

        Assert.Equal(SessionStore.MaxSavedCommandLine + SessionStore.CutMark.Length, back.Processes.Single(p => p.Name == "a.exe").CommandLine.Length);
        Assert.Equal("b.exe -run", back.Processes.Single(p => p.Name == "b.exe").CommandLine);
    }

    [Theory]
    [InlineData("{\"series\":[{\"second\":253402300799,\"counts\":[1]}]}")]
    [InlineData("{\"series\":[{\"second\":-62135596800,\"counts\":[1]}]}")]
    [InlineData("{\"series\":[{\"second\":1,\"counts\":[2000000000,0,2000000000]}]}")]
    [InlineData("{\"series\":[{\"second\":1,\"counts\":[-1]}]}")]
    [InlineData("{\"processes\":[{\"id\":1,\"counts\":[-5]}]}")]
    [InlineData("{\"totals\":[-1]}")]
    [InlineData("{\"destinations\":[{\"name\":\"a\",\"count\":-1}]}")]
    [InlineData("{\"destinationCount\":-1}")]
    [InlineData("{\"startedUtc\":\"9999-12-31T23:59:59Z\"}")]
    [InlineData("{\"processes\":[{\"id\":1,\"startUtc\":\"9999-12-31T23:59:59Z\"}]}")]
    [InlineData("{\"files\":[{\"id\":1,\"events\":[{\"atUtc\":\"9999-12-31T23:59:59Z\"}]}]}")]
    public void A_session_with_a_time_or_a_count_no_run_can_have_is_refused(string json)
    {
        var ex = Assert.Throws<InvalidDataException>(() => SessionStore.Load(Write(json)));

        Assert.Contains("the session is damaged", ex.Message);
    }

    [Fact]
    public void A_session_with_an_impossibly_long_text_or_list_is_refused()
    {
        string text = "{\"processes\":[{\"id\":1,\"name\":\"" + new string('a', 200_000) + "\"}]}";
        string list = "{\"destinations\":[" + string.Join(",", Enumerable.Repeat("{\"name\":\"a\",\"count\":1}", 20_000)) + "]}";

        Assert.Contains("the session is damaged", Assert.Throws<InvalidDataException>(() => SessionStore.Load(Write(text))).Message);
        Assert.Contains("the session is damaged", Assert.Throws<InvalidDataException>(() => SessionStore.Load(Write(list))).Message);
    }

    [Fact]
    public void Adding_up_counts_for_the_chart_does_not_overflow()
    {
        var counts = Enumerable.Repeat(int.MaxValue, ActivityKinds.Count).ToArray();
        var snap = ActivitySnapshot.Empty with { Series = new[] { new SeriesPoint(100, counts), new SeriesPoint(101, counts) } };

        var bins = InsightsData.Bin(snap, 1);

        Assert.True(bins.Peak > 0);
        Assert.All(bins.Bins, b => Assert.All(b, n => Assert.True(n >= 0)));
    }

    // ================================================================ a process map that is cut

    [Theory]
    [InlineData(ProcessFilter.All)]
    [InlineData(ProcessFilter.Flagged)]
    public void A_cut_process_map_keeps_the_flagged_process_and_the_way_up_to_it(ProcessFilter filter)
    {
        var processes = new List<ProcessInfo> { new() { Id = 1, Pid = 1, Name = "explorer.exe", StartUtc = T0 } };
        for (int i = 0; i < 300; i++)
            processes.Add(new ProcessInfo { Id = 10 + i, Pid = 10 + i, ParentId = 1, Name = $"t{i}.exe", StartUtc = T0.AddSeconds(i), Score = 1 });
        processes.Add(new ProcessInfo { Id = 1000, Pid = 1000, ParentId = 1, Name = "winword.exe", StartUtc = T0.AddSeconds(400) });
        processes.Add(new ProcessInfo { Id = 1001, Pid = 1001, ParentId = 1000, Name = "cmd.exe", StartUtc = T0.AddSeconds(401) });
        processes.Add(new ProcessInfo
        {
            Id = 1002, Pid = 1002, ParentId = 1001, Name = "stealer.exe", StartUtc = T0.AddSeconds(402), Score = 95, Level = "threat",
            State = "Would contain"
        });
        var snap = ActivitySnapshot.Empty with { Processes = processes, StartedUtc = T0, EndedUtc = T0.AddSeconds(500) };

        var map = ProcessMapBuilder.Build(snap, new ProcessMapOptions { Filter = filter, MaxNodes = 100 });

        var drawn = map.Root.Walk(includeHidden: true).Select(n => n.Label).ToList();
        Assert.Contains("stealer.exe", drawn);
        Assert.Contains("cmd.exe", drawn);
        Assert.True(map.Shown <= 100);
    }
}
