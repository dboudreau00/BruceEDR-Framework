using System.Text;
using System.Text.Json;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The audit chain after a crash, in a very large file, with a lost anchor, and what its check says when it could not read the log:
/// "not intact" and "not checked" are two answers, and neither is ever "intact".
/// </summary>
public sealed class AuditChainStateTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-audit-state-" + Guid.NewGuid().ToString("N"));
    public AuditChainStateTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private string P(string name) => Path.Combine(_dir, name);
    private static BruceEvent Event(string text) => new() { Message = text };

    private string Chain(int records, string name = "audit.log")
    {
        using var sink = new AuditLogSink(P(name));
        for (int i = 0; i < records; i++) sink.Emit(Event("m" + i));
        return P(name);
    }

    private static FileStream Reader(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

    // ------------------------------------------------------------------ a half-written record

    [Fact]
    public void A_half_written_record_is_cut_off_although_a_log_shipper_has_the_file_open()
    {
        string path = Chain(5);
        File.AppendAllText(path, "{\"Seq\":5,\"TimeUtc\":\"2026-12-23T10:00:00Z\",\"Prev");

        using (Reader(path))
        using (var next = new AuditLogSink(path))
        {
            Assert.Null(next.IntegrityWarning);
            for (int i = 0; i < 3; i++) next.Emit(Event("after " + i));
        }

        Assert.True(AuditLogSink.Verify(path, out string error), error);
        Assert.Equal("", error);
        using var third = new AuditLogSink(path);
        Assert.Null(third.IntegrityWarning);
    }

    [Fact]
    public void A_half_record_that_cannot_be_cut_yet_is_never_glued_to_the_next_one_and_the_repair_is_recorded()
    {
        string path = Chain(5);
        File.AppendAllText(path, "{\"Seq\":5,\"TimeUtc\":\"2026-12-23T10:00:00Z\",\"Prev");

        // Windows lets nobody shorten a file that a program has mapped, while it can still be made longer.
        AuditLogSink next;
        using (var reader = Reader(path))
        using (System.IO.MemoryMappedFiles.MemoryMappedFile.CreateFromFile(reader, null, 0,
                   System.IO.MemoryMappedFiles.MemoryMappedFileAccess.Read, HandleInheritability.None, leaveOpen: true))
        {
            next = new AuditLogSink(path);
            next.Emit(Event("while it is mapped"));
        }
        using (next)
        {
            Assert.Contains("incomplete record", next.RecoveryNote);
            next.Emit(Event("after"));
        }
        Assert.True(AuditLogSink.Verify(path, out string error), error);
        Assert.Equal("", error);
        Assert.Equal(7, File.ReadLines(path).Count());
    }

    [Fact]
    public void A_whole_last_record_without_its_line_break_is_kept_and_closed()
    {
        string path = Chain(5);
        using (var file = new FileStream(path, FileMode.Open)) file.SetLength(file.Length - 1);   // the \r stays
        using (var next = new AuditLogSink(path))
        {
            Assert.Null(next.IntegrityWarning);
            Assert.Contains("line break", next.RecoveryNote);
            next.Emit(Event("after"));
        }
        Assert.True(AuditLogSink.Verify(path, out string error), error);
        Assert.Equal(6, File.ReadLines(path).Count());
    }

    [Theory]
    [InlineData("{\"Seq\":9,\"TimeUtc\":\"20")]          // not the record that was due
    [InlineData("{\"note\":\"mine")]
    [InlineData("half a sentence")]
    public void An_unterminated_line_that_is_not_the_record_that_was_due_is_kept_as_evidence(string tail)
    {
        string path = Chain(5);
        File.AppendAllText(path, tail);
        using var next = new AuditLogSink(path);
        Assert.Null(next.RecoveryNote);
        Assert.Contains("were moved, not deleted", next.IntegrityWarning);
        Assert.Equal(tail, File.ReadAllText(Assert.Single(Directory.GetFiles(_dir, "audit.log.corrupt-*"))));
    }

    [Fact]
    public void The_host_writes_the_repair_into_the_log_itself()
    {
        string path = Chain(2);
        File.AppendAllText(path, "{\"Seq\":2,\"Ti");
        using (Composition.Build(Config("audit.log"))) { }
        Assert.Contains("ended in an incomplete record", File.ReadAllText(path));
        Assert.True(AuditLogSink.Verify(path, out string error), error);
    }

    // ------------------------------------------------------------------ a very large log

    /// <summary>A log of more than 2 GB that is on no disk: a record, long blank lines, the next record, and half of a third.</summary>
    private sealed class HugeLog : Stream
    {
        private const int Blanks = 2200, BlankLine = 1024 * 1024;
        private readonly byte[] _blank = Encoding.ASCII.GetBytes(new string(' ', BlankLine - 1) + "\n");
        private readonly byte[][] _parts;
        private int _part, _at;

        public HugeLog(byte[] first, byte[] second, byte[] torn)
            => _parts = new[] { first }.Concat(Enumerable.Repeat(_blank, Blanks)).Append(second).Append(torn).ToArray();

        public long Whole => _parts.Take(_parts.Length - 1).Sum(p => (long)p.Length);

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_part == _parts.Length) return 0;
            int n = Math.Min(count, _parts[_part].Length - _at);
            Buffer.BlockCopy(_parts[_part], _at, buffer, offset, n);
            _at += n;
            if (_at == _parts[_part].Length) (_part, _at) = (_part + 1, 0);
            return n;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public void A_log_of_more_than_two_gigabytes_is_read_to_its_end()
    {
        string path = Chain(2);
        var lines = File.ReadAllLines(path);
        var huge = new HugeLog(Encoding.UTF8.GetBytes(lines[0] + "\r\n"), Encoding.UTF8.GetBytes(lines[1] + "\r\n"), Encoding.ASCII.GetBytes("{\"Seq\":2,\"Time"));
        long before = GC.GetAllocatedBytesForCurrentThread();

        var end = AuditLogSink.ReadChainEnd(huge, Convert.FromHexString(File.ReadAllText(path + ".key").Trim()));

        Assert.Equal(1, end.LastSeq);
        Assert.Equal(huge.Whole, end.ValidEnd);
        Assert.True(end.ValidEnd > 2L * 1024 * 1024 * 1024);
        Assert.True(end.HalfRecord);
        Assert.True(GC.GetAllocatedBytesForCurrentThread() - before < 64L * 1024 * 1024, "the log was held in memory");
    }

    private string Config(string audit, string name = "bruce.config.json")
    {
        LiveConfig.Save(P(name), JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = P("incidents.jsonl"), auditPath = P(audit) },
        }));
        return P(name);
    }

    // ------------------------------------------------------------------ which file is checked

    [Fact]
    public void After_a_new_audit_path_is_saved_the_check_still_reads_the_file_that_is_written()
    {
        using var comp = Composition.Build(Config("audit.log"));
        comp.Log.Info("one");
        Config("elsewhere.log");
        comp.ReloadConfig();
        comp.Log.Info("two");
        Assert.StartsWith("audit chain intact", comp.VerifyAudit());

        // A changed record is still found, in the file that is written.
        string text = File.ReadAllText(P("audit.log"));
        File.WriteAllText(P("audit.log"), text.Replace("\"one\"", "\"0ne\""));
        Assert.StartsWith("AUDIT LOG TAMPERED", comp.VerifyAudit());
    }

    // ------------------------------------------------------------------ intact, broken, not checked

    [Fact]
    public void A_log_that_cannot_be_read_is_not_checked_and_never_called_tampered()
    {
        using var comp = Composition.Build(Config("audit.log"));
        comp.Log.Info("one");
        var api = new Probe(comp);
        using (new FileStream(P("audit.log"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.Equal((false, "not-checked"), api.Ask());
            Assert.StartsWith("AUDIT LOG COULD NOT BE CHECKED", comp.VerifyAudit());
        }
        using (new FileStream(P("audit.log.anchor"), FileMode.Open, FileAccess.Read, FileShare.None))
            Assert.Equal((false, "not-checked"), api.Ask());
        using (new FileStream(P("audit.log.key"), FileMode.Open, FileAccess.Read, FileShare.None))
            Assert.Equal((false, "not-checked"), api.Ask());
        Assert.Equal((true, "intact"), api.Ask());

        File.WriteAllText(P("audit.log"), File.ReadAllText(P("audit.log")).Replace("\"one\"", "\"0ne\""));
        Assert.Equal((false, "broken"), api.Ask());
        File.Delete(P("audit.log"));
        Assert.Equal((false, "broken"), api.Ask());
    }

    private readonly record struct Probe(Composition Comp)
    {
        public (bool Ok, string State) Ask()
        {
            var (status, _, body) = BruceEDR.Api.ControlServer.Route("GET", "/api/v1/audit/verify", "", new ControlBackend(Comp), allowActions: false);
            Assert.Equal(200, status);
            using var json = JsonDocument.Parse(body);
            Assert.NotEqual("", json.RootElement.GetProperty("message").GetString());
            return (json.RootElement.GetProperty("ok").GetBoolean(), json.RootElement.GetProperty("state").GetString()!);
        }
    }

    [Fact]
    public async Task A_check_beside_a_busy_writer_that_rolls_the_log_over_always_finds_it_intact()
    {
        string path = P("audit.log");
        using var sink = new AuditLogSink(path, null, new LogRotation(20_000, 50));
        sink.Emit(Event("first"));
        using var done = new CancellationTokenSource();
        var writer = Task.Run(() => { for (int i = 0; i < 1500; i++) sink.Emit(Event("m" + i + new string('x', i % 300))); done.Cancel(); });
        var wrong = new List<string>();
        while (!done.IsCancellationRequested)
            if (AuditLogSink.Check(path, out string note) is var state and not AuditState.Intact) wrong.Add(state + ": " + note);
        await writer;
        Assert.Empty(wrong);
    }

    // ------------------------------------------------------------------ a lost anchor

    private readonly string _guard = @"Local\bruce-ack-" + Guid.NewGuid().ToString("N");

    private (int Exit, string Said) Ack(string config, string answer, params string[] args)
    {
        var said = new StringWriter();
        int exit = AuditAckCommandLine.Run(config, args, new StringReader(answer), said, _guard, TimeSpan.FromSeconds(60));
        return (exit, said.ToString());
    }

    [Fact]
    public void A_damaged_anchor_is_acknowledged_from_the_command_line_with_no_engine_running()
    {
        string path = Chain(5);
        string config = Config("audit.log");
        Assert.Contains("nothing to acknowledge", Ack(config, "").Said);

        File.WriteAllBytes(path + ".anchor", new byte[200]);
        using (var next = new AuditLogSink(path)) Assert.Contains("--audit-ack", next.IntegrityWarning);
        Assert.False(AuditLogSink.Verify(path, out string why));
        Assert.Contains("--audit-ack", why);

        var (declined, words) = Ack(config, "no\n");
        Assert.Equal(1, declined);
        Assert.Contains("Nothing was changed", words);
        Assert.False(AuditLogSink.Verify(path, out _));

        Assert.Equal(0, Ack(config, "yes\n").Exit);
        Assert.True(AuditLogSink.Verify(path, out string error), error);
        Assert.Contains(AuditLogSink.AcknowledgedTrigger, File.ReadAllText(path));      // the log says that it was done
        using var after = new AuditLogSink(path);
        Assert.Null(after.IntegrityWarning);
    }

    [Fact]
    public void Beside_a_running_engine_the_engine_takes_the_request()
    {
        string path = Chain(5);
        string config = Config("audit.log");
        File.Delete(path + ".anchor");
        using var guard = BruceEDR.Core.EngineGuard.TryAcquire(BruceEDR.Core.EngineHolder.Service, out _, _guard);
        Assert.NotNull(guard);
        using var running = new AuditLogSink(path);
        Assert.True(running.AnchorLocked);

        // Nobody without the audit key can ask for it.
        File.WriteAllText(AuditLogSink.RequestPath(path), "{\"Seq\":" + DateTime.UtcNow.Ticks + ",\"Hash\":\"\",\"Mac\":\"" + new string('0', 64) + "\"}");
        running.TakeAcknowledgement();
        Assert.True(running.AnchorLocked);

        Assert.Equal(0, Ack(config, "", "--yes").Exit);
        Assert.False(running.AnchorLocked);
        Assert.False(File.Exists(AuditLogSink.RequestPath(path)));
        running.Emit(Event("goes on"));
        Assert.True(AuditLogSink.Verify(path, out string error), error);
    }

    [Fact]
    public void Acknowledging_the_anchor_does_not_make_a_changed_record_look_intact()
    {
        string path = Chain(5);
        File.WriteAllText(path, File.ReadAllText(path).Replace("\"m2\"", "\"mX\""));
        File.Delete(path + ".anchor");
        var (exit, said) = Ack(Config("audit.log"), "yes\n");
        Assert.Equal(1, exit);
        Assert.Contains("NOT INTACT: tampered record at seq 2", said);
        Assert.False(AuditLogSink.Verify(path, out _));

        // With its anchor in order the command has nothing to do, and says that it repairs nothing.
        (exit, said) = Ack(Config("audit.log"), "yes\n");
        Assert.Equal(1, exit);
        Assert.Contains("does not repair", said);
    }

    [Fact]
    public void The_switch_is_a_command_of_its_own()
    {
        Assert.Equal(LaunchMode.AuditAck, LaunchModes.Resolve(new[] { "--audit-ack", "--yes" }, runningAsService: false));
        Assert.Null(LaunchModes.Problem(new[] { "--audit-ack", "--yes" }));
        Assert.NotNull(LaunchModes.Problem(new[] { "--audit-ack", "--purge" }));
    }

    // ------------------------------------------------------------------ fields that hold nothing

    [Theory]
    [InlineData("Hash")]
    [InlineData("PrevHash")]
    [InlineData("Event")]
    public void A_record_with_an_emptied_field_is_broken_and_never_stops_the_log(string field)
    {
        string path = Chain(5);
        var lines = File.ReadAllLines(path);
        string Emptied(int i)
        {
            var record = System.Text.Json.Nodes.JsonNode.Parse(lines[i])!.AsObject();
            record[field] = null;
            return record.ToJsonString();
        }

        File.WriteAllLines(path, lines.Select((l, i) => i == 2 ? Emptied(i) : l));
        Assert.Equal(AuditState.Broken, AuditLogSink.Check(path, out string note));
        Assert.NotEqual("", note);

        // In the last line, without its line break: the log opens, keeps the line as evidence, and goes on.
        File.WriteAllText(path, string.Join("\r\n", lines.Take(4).Append(Emptied(4))));
        using var next = new AuditLogSink(path);
        Assert.Contains("were moved, not deleted", next.IntegrityWarning);
        Assert.Contains("SHORTER", next.IntegrityWarning);
        next.Emit(Event("goes on"));
        Assert.Null(next.Health.Problem);
    }

    [Fact]
    public async Task A_request_the_engine_did_not_need_is_taken_away_and_not_called_an_acknowledgement()
    {
        string path = P("audit.log");
        string config = Config("audit.log");
        using var guard = BruceEDR.Core.EngineGuard.TryAcquire(BruceEDR.Core.EngineHolder.Service, out _, _guard);
        using var running = new AuditLogSink(path);
        running.Emit(Event("one"));
        File.Delete(path + ".anchor");                        // lost while the engine runs: its next event writes a new one

        var command = Task.Run(() => Ack(config, "", "--yes"));
        Assert.True(SpinWait.SpinUntil(() => File.Exists(AuditLogSink.RequestPath(path)), TimeSpan.FromSeconds(60)));
        running.Emit(Event("an ordinary event"));
        var (exit, said) = await command;

        Assert.Equal(0, exit);
        Assert.Contains("already anchored", said);
        Assert.DoesNotContain("Acknowledged:", said);
        Assert.False(File.Exists(AuditLogSink.RequestPath(path)));
        Assert.DoesNotContain(AuditLogSink.AcknowledgedTrigger, File.ReadAllText(path));
    }

    [Fact]
    public void A_request_nobody_takes_is_taken_away_again()
    {
        string path = Chain(3);
        File.Delete(path + ".anchor");
        using var guard = BruceEDR.Core.EngineGuard.TryAcquire(BruceEDR.Core.EngineHolder.Service, out _, _guard);
        var said = new StringWriter();
        Assert.Equal(1, AuditAckCommandLine.Run(Config("audit.log"), new[] { "--yes" }, TextReader.Null, said, _guard, TimeSpan.FromSeconds(1)));
        Assert.Contains("did not take the request", said.ToString());
        Assert.False(File.Exists(AuditLogSink.RequestPath(path)));
    }
}
