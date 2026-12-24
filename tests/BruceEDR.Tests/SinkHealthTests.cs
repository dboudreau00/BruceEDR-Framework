using System.Net;
using System.Text.Json;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A sink that stops delivering (a full disk, a locked file, a SIEM that refuses) must be said,
/// once per change, and be visible in the stats. No test here sends anything over the network:
/// the webhook is only given an invalid URL or asked for its policy with DNS stubbed out.
/// </summary>
public sealed class SinkHealthTests : IDisposable
{
    private sealed class SlowDestination : AsyncSinkBase
    {
        public readonly ManualResetEventSlim Entered = new();
        public readonly ManualResetEventSlim Release = new();
        public SlowDestination() : base("test destination") { }
        protected override void Send(BruceEvent e)
        {
            Entered.Set();
            Release.Wait(TimeSpan.FromSeconds(30));
        }
    }

    [Fact]
    public void Shutdown_reports_inflight_and_queued_events_without_claiming_loss()
    {
        using var sink = new SlowDestination();
        using var group = new CompositeSink(new[] { sink });
        try
        {
            group.Emit(new BruceEvent());
            Assert.True(sink.Entered.Wait(TimeSpan.FromSeconds(10)));
            group.Emit(new BruceEvent());
            sink.Drain(TimeSpan.Zero);
            Assert.Contains("2 unconfirmed", Assert.Single(group.ShutdownWarnings));
            Assert.Equal(0, sink.Errors);
        }
        finally { sink.Release.Set(); }
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-sinks-" + Guid.NewGuid().ToString("N"));
    public SinkHealthTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private sealed class CaptureSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public void Dispose() { }
    }

    [Fact]
    public void A_Failing_Event_Log_Reports_Once_When_It_Breaks_And_Once_When_It_Recovers()
    {
        string path = Path.Combine(_dir, "incidents.jsonl");
        var sink = new JsonlSink(path);
        var changes = new List<string?>();
        sink.Health.Changed = (_, error) => changes.Add(error);

        using (new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))   // another process holds it
        {
            for (int i = 0; i < 5; i++) sink.Emit(new BruceEvent { Message = "lost " + i });
            Assert.True(sink.Health.Failing);
            Assert.Equal(5, sink.Health.Failures);
            Assert.NotNull(sink.Health.Problem);
        }
        sink.Emit(new BruceEvent { Message = "kept" });

        Assert.False(sink.Health.Failing);
        Assert.Null(sink.Health.Problem);
        Assert.Equal(2, changes.Count);   // one per change of state, never one per event
        Assert.NotNull(changes[0]);
        Assert.Null(changes[1]);
    }

    [Fact]
    public void A_Sink_That_Cannot_Write_Is_An_Error_Event_And_Is_In_The_Stats()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new
            {
                jsonlPath = Path.Combine(_dir, "events-folder", "incidents.jsonl"),
                auditPath = Path.Combine(_dir, "audit.log"),
            },
        }));
        // The log must be writable at start (a path that cannot be written is refused then, see
        // StrictInputTests); the folder is removed afterwards so that every later append fails, as on a
        // disk that fills or is taken away while the agent runs.
        Directory.CreateDirectory(Path.Combine(_dir, "events-folder"));
        var capture = new CaptureSink();
        using var comp = Composition.Build(config, capture);
        Directory.Delete(Path.Combine(_dir, "events-folder"), recursive: true);
        comp.Log.Info("probe: an event the log can no longer take");

        Assert.True(SpinWait.SpinUntil(() => capture.All().Any(e =>
            e.Level == "ERROR" && e.Message.Contains("incidents.jsonl is failing")), 60_000), "the failure was never reported");
        Assert.Single(capture.All(), e => e.Level == "ERROR" && e.Message.Contains("incidents.jsonl is failing"));
        Assert.Contains(comp.SinkProblems(), p => p.Contains("incidents.jsonl"));
        Assert.Contains(comp.Host.StatsSnapshot().SinkProblems, p => p.Contains("incidents.jsonl"));
        Assert.Contains("TELEMETRY:", comp.Host.Stats());
    }

    [Fact]
    public void A_Torn_Audit_Line_Is_Cut_Away_And_Is_Not_Reported_As_Tampering()
    {
        string path = Path.Combine(_dir, "audit.log");
        var audit = new AuditLogSink(path);
        audit.Emit(new BruceEvent { Message = "one" });

        // Half a record reaches the disk and the write fails: here, garbage appended while the
        // file is held, so the next append fails too and the tail stays torn.
        File.AppendAllText(path, "{\"Seq\":1,\"TimeUtc\":\"20");
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            audit.Emit(new BruceEvent { Message = "lost" });
        Assert.True(audit.Health.Failing);

        audit.Emit(new BruceEvent { Message = "two" });

        Assert.False(audit.Health.Failing);
        Assert.True(AuditLogSink.Verify(path, out string error), error);
    }

    [Fact]
    public void An_Incomplete_Last_Audit_Line_Is_A_Write_Failure_Not_Tampering()
    {
        string path = Path.Combine(_dir, "audit.log");
        var audit = new AuditLogSink(path);
        audit.Emit(new BruceEvent { Message = "one" });
        audit.Emit(new BruceEvent { Message = "two" });
        File.AppendAllText(path, "{\"Seq\":2,\"Ti");   // the disk filled mid-write and the agent died

        Assert.True(AuditLogSink.Verify(path, out string note));
        Assert.Contains("incomplete write", note);

        // The same garbage with a record after it IS a broken chain.
        File.AppendAllText(path, Environment.NewLine + File.ReadLines(path).First() + Environment.NewLine);
        Assert.False(AuditLogSink.Verify(path, out string broken));
        Assert.Contains("unparsable record", broken);
    }

    [Fact]
    public void The_Webhook_Only_Reaches_The_Configured_Host_And_Hides_Its_Token()
    {
        var webhook = new WebhookSink("https://siem.example.test/hook?token=SECRET123", null, "application/json",
            _ => new[] { IPAddress.Parse("10.1.2.3") });
        try
        {
            Assert.DoesNotContain("SECRET123", webhook.Health.Name);
            Assert.Contains("https://siem.example.test", webhook.Health.Name);

            var policy = webhook.Policy();
            Assert.Null(policy.Refuse("POST", new Uri("https://siem.example.test/hook")));
            Assert.NotNull(policy.Refuse("POST", new Uri("https://elsewhere.example.test/hook")));
            Assert.NotNull(policy.Refuse("POST", new Uri("http://siem.example.test/hook")));   // https was configured
            // The configured host's own (internal) address is allowed; any other internal one is not.
            Assert.True(policy.IsAddressPermitted(IPAddress.Parse("10.1.2.3"), false));
            Assert.False(policy.IsAddressPermitted(IPAddress.Parse("10.9.9.9"), false));
        }
        finally { webhook.Dispose(); }
    }

    [Fact]
    public void A_Webhook_That_Cannot_Send_Says_Why()
    {
        var webhook = new WebhookSink("not a url", null, "application/json", _ => Array.Empty<IPAddress>());
        try
        {
            webhook.Emit(new BruceEvent { Message = "x" });
            Assert.True(SpinWait.SpinUntil(() => webhook.Health.Failing, 5000));
            Assert.Contains("not a valid http(s) URL", webhook.Health.LastError);
        }
        finally { webhook.Dispose(); }
    }
}
