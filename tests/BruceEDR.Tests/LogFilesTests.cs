using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The incident log and the audit log are private to SYSTEM and Administrators, and an event that could not be written, because another
/// program held the file, is written when the file is free again.
/// </summary>
public sealed class LogFilesTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-logfiles-" + Guid.NewGuid().ToString("N"));

    public LogFilesTests()
    {
        // The rights Program Files hands down: every account may read what is created here.
        var folder = Directory.CreateDirectory(_dir);
        var rights = folder.GetAccessControl();
        rights.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        folder.SetAccessControl(rights);
    }

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    private string At(string name) => Path.Combine(_dir, name);

    private static bool UsersMayRead(string path)
        => new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().Any(r => r.IdentityReference.Equals(Users));

    private static BruceEvent Event(string message) => new() { Level = "WARN", Category = "detection", Message = message };

    private static string ReadShared(string path)
    {
        using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
        return reader.ReadToEnd();
    }

    private string Config(string format = "native")
    {
        string path = At("bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = At("incidents.jsonl"), auditPath = At("audit.log"), format },
        }));
        return path;
    }

    [Fact]
    public void Every_log_file_is_private_from_its_first_byte_and_after_a_roll_over()
    {
        var rotation = new LogRotation(2000, 3);
        using (var log = new JsonlSink(At("incidents.jsonl"), rotation))
        using (var other = new FormattingSink(At("ecs.jsonl"), EventFormatters.Resolve("ecs"), rotation))
        using (var audit = new AuditLogSink(At("audit.log"), null, rotation))
            for (int i = 0; i < 12; i++) { log.Emit(Event("event " + i)); other.Emit(Event("event " + i)); audit.Emit(Event("event " + i)); }

        foreach (string name in new[] { "incidents.jsonl", "incidents.1.jsonl", "ecs.jsonl", "ecs.1.jsonl", "audit.log", "audit.1.log", "audit.log.anchor" })
        {
            Assert.True(File.Exists(At(name)), name);
            Assert.False(UsersMayRead(At(name)), name + " can be read by every account");
        }
        Assert.True(AuditLogSink.Verify(At("audit.log"), out string error), error);
    }

    [Fact]
    public void A_start_takes_the_read_right_away_from_logs_an_earlier_version_left_behind()
    {
        foreach (string name in new[] { "incidents.jsonl", "incidents.1.jsonl", "incidents.2.jsonl" }) File.WriteAllText(At(name), "{}\n");
        Assert.True(UsersMayRead(At("incidents.jsonl")));

        using var comp = Composition.Build(Config());

        foreach (string name in new[] { "incidents.jsonl", "incidents.1.jsonl", "incidents.2.jsonl", "audit.log" })
            if (File.Exists(At(name))) Assert.False(UsersMayRead(At(name)), name);
    }

    [Theory]
    [InlineData("native")]
    [InlineData("ecs")]
    public void Events_written_while_another_program_holds_the_files_are_there_afterwards(string format)
    {
        using var comp = Composition.Build(Config(format));
        comp.Log.Info("before");
        using (new FileStream(At("incidents.jsonl"), FileMode.Open, FileAccess.Read, FileShare.Read))
        using (new FileStream(At("audit.log"), FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            comp.Log.Info("while-held-1");
            comp.Log.Info("while-held-2");
            Assert.Equal(2, comp.SinkProblems().Count(p => p.Contains("event(s) waiting")));
        }

        // No other event is needed: the log tries again by itself.
        foreach (string file in new[] { "incidents.jsonl", "audit.log" })
            Assert.True(SpinWait.SpinUntil(() => ReadShared(At(file)).Contains("while-held-2"), 30000), file);
        string text = ReadShared(At("incidents.jsonl"));
        Assert.True(text.IndexOf("while-held-1", StringComparison.Ordinal) < text.IndexOf("while-held-2", StringComparison.Ordinal));
        Assert.True(SpinWait.SpinUntil(() => comp.SinkProblems().Count == 0, 30000));
        Assert.True(AuditLogSink.Verify(At("audit.log"), out string error), error);
    }

    [Fact]
    public void Logs_held_only_during_the_start_are_opened_later_and_miss_nothing()
    {
        string config = Config();
        File.WriteAllText(At("incidents.jsonl"), "");
        File.WriteAllText(At("audit.log"), "");
        Composition comp;
        using (new FileStream(At("incidents.jsonl"), FileMode.Open, FileAccess.Read, FileShare.None))
        using (new FileStream(At("audit.log"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            comp = Composition.Build(config);
            comp.Log.Info("while-held");
            Assert.Null(comp.Audit);
            Assert.Equal(2, comp.SinkProblems().Count);
        }
        using (comp)
        {
            Assert.True(SpinWait.SpinUntil(() => comp.Audit is not null && comp.SinkProblems().Count == 0, 30000), string.Join("; ", comp.SinkProblems()));
            foreach (string file in new[] { "incidents.jsonl", "audit.log" }) Assert.Contains("while-held", ReadShared(At(file)));
            Assert.True(AuditLogSink.Verify(At("audit.log"), out string error), error);
        }
    }

    [Fact]
    public void An_audit_log_that_cannot_be_opened_is_in_the_status_and_in_the_incident_log()
    {
        File.WriteAllText(At("audit.log.key"), "not a key");

        using var comp = Composition.Build(Config());

        Assert.Null(comp.Audit);
        Assert.Contains(comp.SinkProblems(), p => p.Contains("audit.log") && p.Contains("malformed"));
        Assert.Contains("audit log unavailable", ReadShared(At("incidents.jsonl")));
        Assert.Equal("not a key", File.ReadAllText(At("audit.log.key")));
    }

    [Fact]
    public void An_audit_log_that_was_cut_short_is_a_warning_in_the_incident_log()
    {
        string config = Config();
        using (var audit = new AuditLogSink(At("audit.log")))
            for (int i = 0; i < 10; i++) audit.Emit(Event("record " + i));
        File.WriteAllLines(At("audit.log"), File.ReadAllLines(At("audit.log")).Take(4));

        using var comp = Composition.Build(config);

        string line = Assert.Single(ReadShared(At("incidents.jsonl")).Split('\n'), l => l.Contains("AUDIT WARNING"));
        Assert.Contains("6 record(s) were truncated", line);
        Assert.Contains("\"Level\":\"WARN\"", line);
    }

    [Fact]
    public async Task Checking_the_chain_does_not_keep_events_out_of_it()
    {
        using var audit = new AuditLogSink(At("audit.log"));
        for (int i = 0; i < 200; i++) audit.Emit(Event("before " + i));

        bool stop = false;
        var check = Task.Run(() => { while (!Volatile.Read(ref stop)) AuditLogSink.Verify(At("audit.log"), out _); });
        for (int i = 0; i < 200; i++) audit.Emit(Event("meanwhile " + i));
        Volatile.Write(ref stop, true);
        await check;

        Assert.Equal(0, audit.Health.Failures);
        Assert.True(AuditLogSink.Verify(At("audit.log"), out string error), error);
        Assert.Equal(400, File.ReadLines(At("audit.log")).Count());
    }

    [Fact]
    public void What_waits_is_bounded_and_the_oldest_goes_first()
    {
        using var waiting = new LogBacklog<int>(() => { });
        for (int i = 0; i < LogBacklog<int>.MaxItems + 5; i++) waiting.Add(i, 10);

        Assert.Equal(LogBacklog<int>.MaxItems, waiting.Count);
        Assert.Equal(5, waiting.Dropped);
        Assert.True(waiting.TryPeek(out int first));
        Assert.Equal(5, first);
    }
}
