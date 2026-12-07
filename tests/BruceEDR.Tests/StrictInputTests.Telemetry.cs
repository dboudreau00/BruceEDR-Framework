using System.IO.Compression;
using System.Text;
using BruceEDR.Activity;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The files the agent writes: the incident log and the audit chain.</summary>
public sealed partial class StrictInputTests
{
    // ================================================================ F-13: the incident log path

    [Fact]
    public void An_incident_log_path_that_is_a_folder_is_refused_when_the_sink_is_built()
    {
        // What telemetry.jsonlPath "" resolves to: the agent's own folder.
        var ex = Assert.Throws<IOException>(() => new JsonlSink(TempDir()));

        Assert.Contains("is a folder", ex.Message);
    }

    [Fact]
    public void An_incident_log_in_a_folder_that_does_not_exist_is_refused_when_the_sink_is_built()
    {
        string path = Path.Combine(TempDir(), "gone", "incidents.jsonl");

        var ex = Assert.Throws<IOException>(() => new JsonlSink(path));

        Assert.Contains("cannot be opened for writing", ex.Message);
        Assert.False(Directory.Exists(Path.GetDirectoryName(path)), "the sink must not create folders where it was not told to");
    }

    [Fact]
    public void An_incident_log_another_program_holds_open_is_refused_when_the_sink_is_built()
    {
        string path = Path.Combine(TempDir(), "incidents.jsonl");
        using var holder = new FileStream(path, FileMode.Create, FileAccess.ReadWrite, FileShare.None);

        Assert.Throws<IOException>(() => new JsonlSink(path));
    }

    [Fact]
    public void A_usable_incident_log_is_created_empty_and_takes_events()
    {
        string path = Path.Combine(TempDir(), "incidents.jsonl");

        var sink = new JsonlSink(path);
        Assert.True(File.Exists(path));
        Assert.Equal(0, new FileInfo(path).Length);

        sink.Emit(new BruceEvent { Level = "WARN", Category = "detection", Message = "first" });
        Assert.Contains("first", File.ReadAllText(path));
    }

    [Fact]
    public void An_event_after_a_torn_last_line_starts_a_line_of_its_own()
    {
        string path = Path.Combine(TempDir(), "incidents.jsonl");
        File.WriteAllText(path, "{\"ok\":1}\n{\"torn\":");

        new JsonlSink(path).Emit(new BruceEvent { Level = "WARN", Category = "detection", Message = "next" });

        string[] lines = File.ReadAllLines(path);
        Assert.Equal("{\"torn\":", lines[1]);
        using var doc = System.Text.Json.JsonDocument.Parse(lines[^1]);   // the new event stands alone and parses
        Assert.Contains("next", lines[^1]);
    }

    [Fact]
    public void A_start_up_with_an_unwritable_incident_path_says_so_in_the_event_feed_and_keeps_running()
    {
        var sink = new FeedSink();
        string dir = TempDir();
        string path = Path.Combine(dir, "bruce.config.json");
        File.WriteAllText(path, "{\"detection\":{\"enableRuleEngine\":false},\"intel\":{\"enabled\":false},\"response\":{\"useEncryptedVault\":false}," +
                                "\"telemetry\":{\"jsonlPath\":\"\",\"auditPath\":" + System.Text.Json.JsonSerializer.Serialize(Path.Combine(dir, "audit.log")) + "}}");

        using var comp = Composition.Build(path, sink);

        Assert.Contains(sink.Snapshot(), e => e.Level == "ERROR" && e.Message.Contains("incident log unavailable") && e.Message.Contains("is a folder"));
        Assert.NotNull(comp.Audit);   // the rest of the telemetry came up
    }

    // ================================================================ F-08: the audit chain after a corrupt line

    private static string NewAuditPath() => Path.Combine(Path.GetTempPath(), "bruce-audit-" + Guid.NewGuid().ToString("N") + ".log");

    private static void RemoveAudit(string path)
    {
        string dir = Path.GetDirectoryName(path)!;
        foreach (var f in Directory.GetFiles(dir, Path.GetFileName(path) + "*"))
            try { File.Delete(f); } catch { }
    }

    private static string[] Aside(string path)
        => Directory.GetFiles(Path.GetDirectoryName(path)!, Path.GetFileName(path) + ".corrupt-*");

    private static string WriteAudit(string path, int records)
    {
        var sink = new AuditLogSink(path);
        for (int i = 0; i < records; i++)
            sink.Emit(new BruceEvent { Level = "WARN", Category = "detection", Message = "marker-" + i + "-end" });
        return path;
    }

    [Fact]
    public void One_corrupt_line_in_the_audit_log_moves_the_records_after_it_aside_instead_of_deleting_them()
    {
        string path = NewAuditPath();
        try
        {
            WriteAudit(path, 10);
            var lines = File.ReadAllLines(path).ToList();
            lines[4] = "\0\0 corrupt \0";
            File.WriteAllLines(path, lines);
            string? alert = null;

            var reopened = new AuditLogSink(path, m => alert = m);

            // Records 0 to 3 are the chain now; the damaged line and records 5 to 9 are in the set-aside file, whole.
            Assert.Equal(4, File.ReadAllLines(path).Length);
            var aside = Assert.Single(Aside(path));
            string kept = File.ReadAllText(aside);
            Assert.Contains("corrupt", kept);
            for (int i = 5; i < 10; i++) Assert.Contains($"marker-{i}-end", kept);

            Assert.NotNull(alert);
            Assert.Contains("moved, not deleted", alert);
            Assert.Contains(aside, alert);
            Assert.Contains("damaged record after seq 3", alert);

            // And the chain carries on from there.
            reopened.Emit(new BruceEvent { Level = "WARN", Category = "detection", Message = "after-recovery" });
            Assert.Equal(5, File.ReadAllLines(path).Length);
        }
        finally { RemoveAudit(path); }
    }

    [Fact]
    public void A_half_written_last_record_is_still_dropped_quietly_as_a_crash_leaves_it()
    {
        string path = NewAuditPath();
        try
        {
            WriteAudit(path, 3);
            File.AppendAllText(path, "{\"Seq\":3,\"TimeUtc\":\"2026-01-0");   // power lost mid-write
            string? alert = null;

            var reopened = new AuditLogSink(path, m => alert = m);

            Assert.Null(alert);
            Assert.Empty(Aside(path));
            Assert.Equal(3, File.ReadAllLines(path).Length);
            reopened.Emit(new BruceEvent { Level = "WARN", Category = "detection", Message = "next" });
            Assert.True(AuditLogSink.Verify(path, out var error), error);
        }
        finally { RemoveAudit(path); }
    }

    [Fact]
    public void An_audit_log_that_is_not_a_chain_at_all_is_set_aside_not_truncated_to_nothing()
    {
        string path = NewAuditPath();
        try
        {
            var junk = new byte[2048];
            new Random(7).NextBytes(junk);
            File.WriteAllBytes(path, junk);
            string? alert = null;

            _ = new AuditLogSink(path, m => alert = m);

            var aside = Assert.Single(Aside(path));
            Assert.Equal(junk.Length, new FileInfo(aside).Length);
            Assert.NotNull(alert);
            Assert.Contains("moved, not deleted", alert);
        }
        finally { RemoveAudit(path); }
    }
}
