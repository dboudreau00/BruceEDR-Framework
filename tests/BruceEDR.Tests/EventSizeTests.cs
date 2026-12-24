using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What a program does must not decide whether its verdict fits through syslog, the companions and the desktop app.</summary>
public sealed class EventSizeTests
{
    private static DetectionResult Flagged(int archives)
    {
        var results = new List<DetectionResult>();
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var at = DateTime.UtcNow;
        Signal Of(SignalKind kind) => new() { Kind = kind, Pid = 73001, ProcessName = "stealer.exe", ImagePath = @"C:\Users\u\Downloads\stealer.exe", TimestampUtc = at };
        engine.Ingest(Of(SignalKind.ProcessStart));
        for (int i = 0; i < archives; i++)
            engine.Ingest(Of(SignalKind.FileCreate) with { FilePath = $@"C:\Users\u\AppData\Local\Temp\empty-{i}.zip" });
        engine.Ingest(Of(SignalKind.DnsQuery) with { Domain = "drop.example.net" });
        engine.Ingest(Of(SignalKind.NetworkConnect) with { RemoteAddress = "203.0.113.9", RemotePort = 443 });
        return new DetectionResult { Verdict = Verdict.Quarantine, Trigger = "test", Snapshot = engine.SnapshotOne(73001)! };
    }

    [Fact]
    public void Thousands_of_archives_do_not_make_the_event_large()
    {
        var detection = Flagged(40_000);

        var e = Logger.ToEvent("QUARANTINE", detection);

        Assert.Equal(40_000, detection.Snapshot.StagedArchives.Count);   // containment still takes every one
        Assert.Equal(50, e.StagedArchives.Count);
        Assert.EndsWith("empty-39999.zip", e.StagedArchives[^1]);
        Assert.Contains("40,000 staged archives", e.Message);
        foreach (string format in new[] { "native", "ecs", "ocsf", "cef" })
            Assert.InRange(EventFormatters.Resolve(format).Format(e).Length, 1, 60_000);
    }

    [Fact]
    public void An_event_names_the_addresses_and_domains_of_the_program()
    {
        var e = Logger.ToEvent("WARN", Flagged(1));

        Assert.Equal(new[] { "203.0.113.9:443" }, e.RemoteEndpoints);
        Assert.Equal(new[] { "drop.example.net" }, e.Domains);
        Assert.Equal("", e.Message);
        Assert.Contains("drop.example.net", EventFormatters.Resolve("ecs").Format(e));
        Assert.Contains("dst=203.0.113.9", EventFormatters.Resolve("cef").Format(e));
    }
}
