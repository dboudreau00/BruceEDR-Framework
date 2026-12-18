using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// U21: <c>incidents.jsonl</c> and <c>audit.log</c> grew without limit in the install folder. They roll over at
/// <c>telemetry.maxFileMegabytes</c> into numbered files (<c>incidents.1.jsonl</c>, <c>audit.1.log</c>; older ones move up, the one past
/// <c>telemetry.keepFiles</c> goes), on the writer's thread and without losing a line, and the audit chain carries on into the new file.
/// The limits here are bytes, so a test rolls a file over in a few events. Temp folders only.
/// </summary>
public sealed class LogRotationTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-rotation-" + Guid.NewGuid().ToString("N"));

    public LogRotationTests() => Directory.CreateDirectory(_dir);

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private string P(string name) => Path.Combine(_dir, name);

    private static BruceEvent Event(int i) => new() { Level = "INFO", Category = "system", Message = $"event {i:D5} " + new string('x', 200) };

    /// <summary>Every line of the log and its rolled-over files, oldest first.</summary>
    private static List<string> AllLines(string path)
    {
        var files = LogRotation.RolledFiles(path, out _).Reverse().ToList();
        if (File.Exists(path)) files.Add(path);
        return files.SelectMany(File.ReadAllLines).Where(l => l.Length > 0).ToList();
    }

    // ------------------------------------------------------------------ the incident log

    [Fact]
    public void The_incident_log_rolls_over_into_numbered_files_and_no_line_is_lost_or_split()
    {
        string path = P("incidents.jsonl");
        var sink = new JsonlSink(path, new LogRotation(2048, LogRotation.MaxKeep));
        for (int i = 0; i < 120; i++) sink.Emit(Event(i));

        Assert.True(File.Exists(P("incidents.1.jsonl")));
        Assert.True(File.Exists(P("incidents.2.jsonl")));
        var lines = AllLines(path);
        Assert.Equal(120, lines.Count);
        for (int i = 0; i < lines.Count; i++)
            Assert.Equal($"event {i:D5} " + new string('x', 200), JsonSerializer.Deserialize<BruceEvent>(lines[i])!.Message);
        foreach (var file in LogRotation.RolledFiles(path, out _).Append(path))
            Assert.True(new FileInfo(file).Length <= 2048, $"{file} is {new FileInfo(file).Length} bytes");
        Assert.Null(sink.RotationProblem);
    }

    [Fact]
    public void Only_keepFiles_rolled_over_files_stay_and_they_are_the_newest()
    {
        string path = P("incidents.jsonl");
        var sink = new JsonlSink(path, new LogRotation(2048, 2));
        for (int i = 0; i < 120; i++) sink.Emit(Event(i));

        Assert.True(File.Exists(P("incidents.1.jsonl")));
        Assert.True(File.Exists(P("incidents.2.jsonl")));
        Assert.False(File.Exists(P("incidents.3.jsonl")));
        // What is kept is the end of the stream, in order, ending with the last event.
        var lines = AllLines(path).Select(l => JsonSerializer.Deserialize<BruceEvent>(l)!.Message[..11]).ToList();
        Assert.Equal("event 00119", lines[^1]);
        int first = int.Parse(lines[0][6..]);
        Assert.Equal(Enumerable.Range(first, 120 - first).Select(i => $"event {i:D5}"), lines);
    }

    [Fact]
    public void Rolling_over_is_off_at_0_and_is_what_the_config_asks_for_otherwise()
    {
        Assert.False(LogRotation.From(new TelemetryConfig { MaxFileMegabytes = 0 }).Enabled);
        var defaults = LogRotation.From(new TelemetryConfig());
        Assert.Equal(64L * 1024 * 1024, defaults.MaxBytes);
        Assert.Equal(5, defaults.Keep);

        string path = P("incidents.jsonl");
        var sink = new JsonlSink(path, LogRotation.From(new TelemetryConfig { MaxFileMegabytes = 0 }));
        for (int i = 0; i < 50; i++) sink.Emit(Event(i));
        Assert.Empty(LogRotation.RolledFiles(path, out _));
        Assert.Equal(50, File.ReadAllLines(path).Length);
    }

    [Fact]
    public void A_torn_last_line_stays_in_the_old_file_and_the_new_one_starts_clean()
    {
        string path = P("incidents.jsonl");
        File.WriteAllText(path, "{\"Level\":\"INFO\",\"Message\":\"whole\"}" + Environment.NewLine + "{\"Level\":\"WA");
        var sink = new JsonlSink(path, new LogRotation(64, 3));
        sink.Emit(Event(1));

        Assert.EndsWith("{\"Level\":\"WA", File.ReadAllText(P("incidents.1.jsonl")));
        string fresh = File.ReadAllText(path);
        Assert.StartsWith("{", fresh);
        Assert.Contains("event 00001", fresh);
    }

    [Fact]
    public void Numbered_names_keep_the_extension_last()
    {
        Assert.Equal(Path.Combine("C:\\x", "incidents.1.jsonl"), LogRotation.Numbered(Path.Combine("C:\\x", "incidents.jsonl"), 1));
        Assert.Equal(Path.Combine("C:\\x", "audit.12.log"), LogRotation.Numbered(Path.Combine("C:\\x", "audit.log"), 12));
        Assert.Equal(Path.Combine("C:\\x", "events.3"), LogRotation.Numbered(Path.Combine("C:\\x", "events"), 3));
    }

    [Fact]
    public void A_roll_over_another_program_blocks_writes_on_and_is_tried_again_a_minute_later()
    {
        string path = P("incidents.jsonl");
        File.WriteAllText(P("incidents.1.jsonl"), "older" + Environment.NewLine);
        File.WriteAllText(path, new string('a', 100) + Environment.NewLine);
        long now = 0;
        var roller = new LogRoller(new LogRotation(64, 3), () => now);

        // A reader that does not let the file be renamed (no FileShare.Delete), such as a script following it.
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            Assert.False(roller.RollIfDue(path, LogRoller.LengthOf(path), 10));
            Assert.NotNull(roller.Problem);
            // What it had moved is put back: the numbers have no hole and the older file is where it was.
            Assert.Equal("older" + Environment.NewLine, File.ReadAllText(P("incidents.1.jsonl")));
            Assert.False(File.Exists(P("incidents.2.jsonl")));
        }

        now = 30_000;
        Assert.False(roller.RollIfDue(path, LogRoller.LengthOf(path), 10));   // not tried again within the minute
        Assert.True(File.Exists(path));
        now = 61_000;
        Assert.True(roller.RollIfDue(path, LogRoller.LengthOf(path), 10));
        Assert.Null(roller.Problem);
        Assert.Equal("older" + Environment.NewLine, File.ReadAllText(P("incidents.2.jsonl")));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void A_line_kept_from_being_rolled_over_is_still_written()
    {
        string path = P("incidents.jsonl");
        var sink = new JsonlSink(path, new LogRotation(64, 3));
        sink.Emit(Event(0));
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            sink.Emit(Event(1));
            Assert.NotNull(sink.RotationProblem);
        }
        Assert.Equal(2, File.ReadAllLines(path).Length);
        Assert.Equal(0, sink.Health.Failures);
    }

    [Fact]
    public void The_formatted_incident_log_rolls_over_too()
    {
        string path = P("incidents.jsonl");
        var sink = new FormattingSink(path, EventFormatters.Resolve("ecs"), new LogRotation(2048, 3));
        for (int i = 0; i < 40; i++) sink.Emit(Event(i));
        Assert.True(File.Exists(P("incidents.1.jsonl")));
        Assert.Contains("event 00039", File.ReadAllText(path));
    }

    // ------------------------------------------------------------------ the audit log

    private static void Fill(AuditLogSink sink, int count, int from = 0)
    {
        for (int i = from; i < from + count; i++) sink.Emit(Event(i));
    }

    private static JsonElement FirstRecord(string file)
        => JsonDocument.Parse(File.ReadLines(file).First(l => l.Length > 0)).RootElement;

    private static JsonElement LastRecord(string file)
        => JsonDocument.Parse(File.ReadLines(file).Last(l => l.Length > 0)).RootElement;

    [Fact]
    public void The_audit_chain_carries_on_into_each_rolled_over_file_and_verifies_as_one()
    {
        string path = P("audit.log");
        var sink = new AuditLogSink(path, null, new LogRotation(4096, LogRotation.MaxKeep));
        Fill(sink, 80);
        sink.Dispose();

        var rolled = LogRotation.RolledFiles(path, out var missing);
        Assert.Null(missing);
        Assert.True(rolled.Count >= 2, "the chain should have rolled over more than once");
        Assert.True(AuditLogSink.Verify(path, out var error), error);

        // The new file opens with the record that carries the chain on, linked to the last record of the file before it.
        var opening = FirstRecord(path);
        Assert.Equal(AuditLogSink.ContinuedTrigger, opening.GetProperty("Event").GetProperty("Trigger").GetString());
        var before = LastRecord(rolled[0]);
        Assert.Equal(before.GetProperty("Hash").GetString(), opening.GetProperty("PrevHash").GetString());
        Assert.Equal(before.GetProperty("Seq").GetInt64() + 1, opening.GetProperty("Seq").GetInt64());

        // Every event is in the chain once (80 events plus one opening record per rolled-over file).
        var all = AllLines(path).Select(l => JsonDocument.Parse(l).RootElement).ToList();
        Assert.Equal(80, all.Count(r => r.GetProperty("Event").GetProperty("Trigger").GetString() != AuditLogSink.ContinuedTrigger));
        Assert.Equal(Enumerable.Range(0, all.Count).Select(i => (long)i), all.Select(r => r.GetProperty("Seq").GetInt64()));
    }

    [Fact]
    public void Only_the_oldest_file_kept_may_start_part_way_through_the_chain()
    {
        string path = P("audit.log");
        var sink = new AuditLogSink(path, null, new LogRotation(4096, 2));
        Fill(sink, 80);
        sink.Dispose();

        Assert.False(File.Exists(P("audit.3.log")));
        Assert.Equal(AuditLogSink.ContinuedTrigger, FirstRecord(P("audit.2.log")).GetProperty("Event").GetProperty("Trigger").GetString());
        Assert.True(AuditLogSink.Verify(path, out var error), error);
    }

    [Fact]
    public void An_edited_record_in_a_rolled_over_file_is_tampering()
    {
        string path = P("audit.log");
        var sink = new AuditLogSink(path, null, new LogRotation(4096, LogRotation.MaxKeep));
        Fill(sink, 60);
        sink.Dispose();

        string older = P("audit.2.log");
        var lines = File.ReadAllLines(older);
        lines[1] = lines[1].Replace("event 0", "event 9");
        File.WriteAllLines(older, lines);

        Assert.False(AuditLogSink.Verify(path, out var error));
        Assert.Contains("tampered", error);
    }

    [Fact]
    public void A_rolled_over_file_that_was_deleted_is_a_hole_in_the_chain()
    {
        string path = P("audit.log");
        var sink = new AuditLogSink(path, null, new LogRotation(4096, LogRotation.MaxKeep));
        Fill(sink, 60);
        sink.Dispose();
        Assert.True(File.Exists(P("audit.2.log")));

        File.Delete(P("audit.1.log"));
        Assert.False(AuditLogSink.Verify(path, out var error));
        Assert.Contains("audit.1.log is missing", error);

        // With every rolled-over file gone, the file left still says it carries the chain on from one before it.
        for (int n = 1; n <= LogRotation.MaxKeep; n++) File.Delete(LogRotation.Numbered(path, n));
        Assert.False(AuditLogSink.Verify(path, out error));
        Assert.Contains("audit.1.log", error);
    }

    [Fact]
    public void A_file_that_does_not_open_with_the_carrying_record_is_refused()
    {
        string path = P("audit.log");
        var sink = new AuditLogSink(path, null, new LogRotation(4096, LogRotation.MaxKeep));
        Fill(sink, 60);
        for (int i = 60; File.ReadAllLines(path).Length < 3 && i < 200; i++) sink.Emit(Event(i));
        sink.Dispose();

        // Cutting the opening record (and the head of the current file with it) away.
        File.WriteAllLines(path, File.ReadAllLines(path).Skip(2));
        Assert.False(AuditLogSink.Verify(path, out var error));
        Assert.Contains("does not open with the record that carries the chain on", error);
    }

    [Fact]
    public void A_stop_between_the_rename_and_the_next_record_carries_on_without_an_alarm()
    {
        string path = P("audit.log");
        var first = new AuditLogSink(path);
        Fill(first, 3);
        first.Dispose();
        File.Move(path, P("audit.1.log"));            // rolled over, and the engine stopped before it wrote anything more

        Assert.True(AuditLogSink.Verify(path, out var error), error);
        string? alert = null;
        var second = new AuditLogSink(path, m => alert = m, new LogRotation(4096, 3));
        Assert.Null(alert);
        Assert.Null(second.IntegrityWarning);
        Fill(second, 2, from: 3);
        second.Dispose();

        Assert.Equal(AuditLogSink.ContinuedTrigger, FirstRecord(path).GetProperty("Event").GetProperty("Trigger").GetString());
        Assert.Equal(3, FirstRecord(path).GetProperty("Seq").GetInt64());
        Assert.True(AuditLogSink.Verify(path, out error), error);
    }

    [Fact]
    public void A_current_file_emptied_after_a_roll_over_is_still_a_truncation()
    {
        string path = P("audit.log");
        var sink = new AuditLogSink(path, null, new LogRotation(4096, LogRotation.MaxKeep));
        Fill(sink, 60);
        sink.Dispose();

        File.WriteAllText(path, "");
        Assert.False(AuditLogSink.Verify(path, out var error));
        Assert.Contains("truncated", error);
        string? alert = null;
        _ = new AuditLogSink(path, m => alert = m, new LogRotation(4096, LogRotation.MaxKeep));
        Assert.Contains("SHORTER than its keyed head anchor", alert);
    }

    // ------------------------------------------------------------------ the settings and the engine

    [Fact]
    public void The_settings_default_to_64_MB_and_5_files_and_a_value_out_of_range_is_said_and_pulled_in()
    {
        var shipped = ConfigLoader.Load(TeachingFixtures.RepoFile("bruce.config.json"));
        Assert.Equal(64, shipped.Telemetry.MaxFileMegabytes);
        Assert.Equal(5, shipped.Telemetry.KeepFiles);
        Assert.Contains("\"maxFileMegabytes\": 64", File.ReadAllText(TeachingFixtures.RepoFile("bruce.config.json")));

        File.WriteAllText(P("bad.json"), """{ "telemetry": { "maxFileMegabytes": -5, "keepFiles": 0 } }""");
        var bad = ConfigLoader.Load(P("bad.json"));
        Assert.Equal(0, bad.Telemetry.MaxFileMegabytes);
        Assert.Equal(1, bad.Telemetry.KeepFiles);
        Assert.Contains(bad.Issues, i => i.Message.Contains("'telemetry.maxFileMegabytes' is -5"));
        Assert.Contains(bad.Issues, i => i.Message.Contains("'telemetry.keepFiles' is 0"));

        File.WriteAllText(P("big.json"), """{ "telemetry": { "maxFileMegabytes": 999999, "keepFiles": 1000 } }""");
        var big = ConfigLoader.Load(P("big.json"));
        Assert.Equal(4096, big.Telemetry.MaxFileMegabytes);
        Assert.Equal(LogRotation.MaxKeep, big.Telemetry.KeepFiles);
    }

    [Fact]
    public void The_engine_rolls_its_incident_and_audit_logs_over_at_the_configured_size()
    {
        string config = P("bruce.config.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = P("incidents.jsonl"), auditPath = P("audit.log"), maxFileMegabytes = 1, keepFiles = 2 }
        }));
        using (var comp = Composition.Build(config))
        {
            string big = new('y', 120 * 1024);
            for (int i = 0; i < 12; i++) comp.Log.Info($"big {i} {big}");
            Assert.StartsWith("audit chain intact", comp.VerifyAudit());
        }

        Assert.True(File.Exists(P("incidents.1.jsonl")));
        Assert.True(File.Exists(P("audit.1.log")));
        Assert.True(new FileInfo(P("incidents.jsonl")).Length <= 1024 * 1024);
        Assert.True(AuditLogSink.Verify(P("audit.log"), out var error), error);
    }

    [Fact]
    public void A_reload_names_the_rotation_settings_as_taking_effect_after_a_restart()
    {
        string source = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Hosting.cs"));
        Assert.Contains("Number(\"telemetry.maxFileMegabytes\", ot.MaxFileMegabytes, nt.MaxFileMegabytes);", source);
        Assert.Contains("Number(\"telemetry.keepFiles\", ot.KeepFiles, nt.KeepFiles);", source);
    }
}
