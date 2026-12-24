using System.IO.Compression;
using System.Text;
using BruceEDR.Activity;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Saved sessions and traces the desktop app is asked to open.</summary>
public sealed partial class StrictInputTests
{
    // ================================================================ damaged saved sessions

    private static byte[] Gz(string json)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            gz.Write(Encoding.UTF8.GetBytes(json));
        return ms.ToArray();
    }

    private string WriteSession(string json)
    {
        string path = Path.Combine(TempDir(), "s" + SessionStore.Extension);
        File.WriteAllBytes(path, Gz(json));
        return path;
    }

    /// <summary>Every view builder the desktop app calls on a session it has opened.</summary>
    private static void DrawEverything(ActivitySnapshot snap)
    {
        ProcessMapBuilder.Build(snap);
        FileMapBuilder.Build(snap);
        InsightsData.Bin(snap, 60);
        InsightsData.Lifetimes(snap, 20);
        InsightsData.FileFates(snap);
        InsightsData.TopProcesses(snap, default, 10);
        InsightsData.Extensions(snap, 10);
        InsightsData.Heatmap(snap, 40);
    }

    [Fact]
    public void A_side_file_that_is_far_too_large_is_not_read_and_the_run_is_listed_by_its_file_name()
    {
        string path = WriteSession("{}");
        File.WriteAllText(path + ".meta.json", "{\"name\":\"from the side file\"}");
        Assert.Equal("from the side file", Assert.Single(SessionStore.List(Path.GetDirectoryName(path)!)).Name);

        File.WriteAllText(path + ".meta.json", "{\"name\":\"from the side file\"" + new string(' ', SessionStore.MaxMetaBytes) + "}");
        Assert.StartsWith("s.", Assert.Single(SessionStore.List(Path.GetDirectoryName(path)!)).Name);
    }

    [Theory]
    [InlineData("{\"name\":null}")]
    [InlineData("{\"processes\":null}")]
    [InlineData("{\"processes\":[null]}")]
    [InlineData("{\"processes\":[{\"id\":1,\"name\":null,\"image\":null,\"commandLine\":null,\"reasons\":null,\"counts\":null}]}")]
    [InlineData("{\"files\":[null]}")]
    [InlineData("{\"files\":[{\"id\":1,\"path\":null,\"name\":null,\"events\":[null]}]}")]
    [InlineData("{\"series\":[null,{\"second\":1,\"counts\":null}]}")]
    [InlineData("{\"destinations\":[null,{\"name\":null,\"count\":1}],\"domains\":null,\"totals\":null}")]
    public void A_session_with_nulls_where_a_list_or_name_belongs_loads_filled_in_and_every_view_can_draw_it(string json)
    {
        var snap = SessionStore.Load(WriteSession(json));

        Assert.NotNull(snap.Name);
        DrawEverything(snap);
    }

    [Theory]
    [InlineData("{\"processes\":[{\"id\":1},{\"id\":1}]}", "two processes have the id 1")]
    [InlineData("{\"files\":[{\"id\":7},{\"id\":7}]}", "two files have the id 7")]
    public void A_session_whose_ids_collide_is_refused_with_a_reason_the_views_can_show(string json, string reason)
    {
        var ex = Assert.Throws<InvalidDataException>(() => SessionStore.Load(WriteSession(json)));

        Assert.Contains(reason, ex.Message);
        Assert.Contains("damaged", ex.Message);
    }

    [Fact]
    public void A_session_that_unpacks_past_the_cap_is_refused_before_it_is_all_read()
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            gz.Write(Encoding.UTF8.GetBytes("{\"name\":\""));
            var chunk = Encoding.UTF8.GetBytes(new string('A', 1 << 20));
            for (int i = 0; i < 8; i++) gz.Write(chunk);   // 8 MB of 'A' from a few KB of file
            gz.Write(Encoding.UTF8.GetBytes("\"}"));
        }
        string path = Path.Combine(TempDir(), "bomb" + SessionStore.Extension);
        File.WriteAllBytes(path, ms.ToArray());

        var ex = Assert.Throws<InvalidDataException>(() => SessionStore.Load(path, maxUnpackedBytes: 1 << 20));

        Assert.Contains("unpacks to more than 1 MB", ex.Message);
        Assert.True(SessionStore.MaxUnpackedBytes >= 32L * 1024 * 1024, "a real session must still fit");
    }

    [Fact]
    public void A_session_that_was_saved_by_the_agent_still_loads_and_draws()
    {
        string dir = TempDir();
        var model = new ActivityModel();
        model.Observe(new Signal { Kind = SignalKind.ProcessStart, Pid = 10, ProcessName = "a.exe", ImagePath = @"C:\t\a.exe",
                                   TimestampUtc = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc) });
        string saved = SessionStore.Save(dir, model.Snapshot(), keep: 5, label: "check", allowCurrentUserOwner: true);

        var loaded = SessionStore.Load(saved);

        Assert.Single(loaded.Processes);
        DrawEverything(loaded);
    }

    [Fact]
    public void Opening_a_trace_with_no_readable_line_is_refused_with_the_parser_s_reasons_not_shown_as_an_empty_run()
    {
        string path = Path.Combine(TempDir(), "bad.jsonl");
        File.WriteAllText(path, "!!!\n{{\n[1]\n");

        var ex = Assert.Throws<InvalidDataException>(() => SessionStore.FromTrace(path));

        Assert.Contains("no usable lines", ex.Message);
        Assert.Contains("line 1", ex.Message);
    }
}
