using System.Diagnostics;
using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Memory;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// In monitor mode, the default, a contain verdict stops nothing. The control API listed such a process under ?contained=true with
/// Contained: true, no field said which mode the agent runs in, and the documents called the list "the processes it has contained",
/// so a dashboard counted a stealer that was still running as handled. The answer now carries the word every screen shows, and the
/// status says the mode. The host here has no monitors and its suspend is a stand-in: nothing on this PC is watched or touched.
/// </summary>
public sealed class ControlApiModeTests : IDisposable
{
    private readonly string _dir = Links.NewDir();
    private readonly List<IDisposable> _owned = new();

    public void Dispose()
    {
        foreach (var d in _owned) { try { d.Dispose(); } catch { } }
        Links.Clean(_dir);
    }

    private sealed class Quiet : IEventSink
    {
        public void Emit(BruceEvent e) { }
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private static ProfileSnapshot Snap(bool contained, bool skipped, string wouldNot = "") => new()
    {
        Pid = 100, ProcessName = "bad.exe", ImagePath = @"C:\Users\u\bad.exe", Score = 90, Trusted = false,
        Contained = contained, ContainmentSkipped = skipped, WouldNotContain = wouldNot, SuspendedByAnalyst = false, Terminated = false,
        Reasons = new[] { "[+90] reason" }, StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = DateTime.UnixEpoch, LastUpdatedUtc = DateTime.UnixEpoch, IncidentId = "BR-1",
    };

    private static JsonElement Only(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return Assert.Single(doc.RootElement.EnumerateArray()).Clone();
    }

    [Fact]
    public void A_program_that_monitor_mode_only_reported_does_not_read_as_contained()
    {
        int suspends = 0;
        var log = new Logger(new Quiet());
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70, TrustDiscount = 30 }, _ => false,
            new EngineDependencies { ResolveProcessName = null });
        var host = new BruceHost(engine, new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig())), new NullScanner(), log,
            new BruceHostOptions
            {
                StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true, RefuseContainment = _ => null,
                SuspendProcess = (_, _) => { Interlocked.Increment(ref suspends); return ActionResult.Success("a stand-in"); },
            });
        _owned.Add(host);
        host.Start();
        const int pid = 777_930;
        var t = DateTime.UtcNow;
        host.Submit(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "stealer.exe", ImagePath = @"C:\Temp\stealer.exe", TimestampUtc = t });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, ProcessName = "stealer.exe", TimestampUtc = t.AddSeconds(1),
            FilePath = @"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data" });
        host.Submit(new Signal { Kind = SignalKind.FileCreate, Pid = pid, ProcessName = "stealer.exe", TimestampUtc = t.AddSeconds(2),
            FilePath = @"C:\Users\u\AppData\Local\Temp\loot.zip" });

        IReadOnlyList<ProfileSnapshot> listed = Array.Empty<ProfileSnapshot>();
        var waited = Stopwatch.StartNew();
        while (waited.Elapsed < TimeSpan.FromSeconds(30) && !listed.Any(p => p.ContainmentSkipped))
        {
            Thread.Sleep(10);
            listed = host.ListProfiles(onlyContained: true);
        }

        var profile = Only(ControlBackend.ProfilesJson(listed, host.MonitorOnly));   // GET /api/v1/profiles?contained=true
        Assert.Equal(0, suspends);
        Assert.Equal("Would contain", profile.GetProperty("Containment").GetString());
        // A client may read these already, so they keep their names and their meaning.
        Assert.True(profile.GetProperty("Contained").GetBoolean());
        Assert.True(profile.GetProperty("ContainmentSkipped").GetBoolean());
    }

    [Theory]
    [InlineData(true, false, "", false, "Contained")]
    [InlineData(true, true, "", true, "Would contain")]
    [InlineData(true, true, "the containment guard would refuse", true, "Would not contain")]
    [InlineData(true, true, "", false, "Not contained")]
    [InlineData(false, false, "", true, "")]
    public void Every_profile_carries_the_word_the_screens_show(bool contained, bool skipped, string wouldNot, bool monitorOnly, string word)
        => Assert.Equal(word, Only(ControlBackend.ProfilesJson(new[] { Snap(contained, skipped, wouldNot) }, monitorOnly)).GetProperty("Containment").GetString());

    [Fact]
    public void Nothing_a_client_may_read_already_was_renamed_or_removed()
    {
        var snap = Snap(true, true);
        using var before = JsonDocument.Parse(JsonSerializer.Serialize(snap));
        var now = Only(ControlBackend.ProfilesJson(new[] { snap }, monitorOnly: true));
        foreach (var field in before.RootElement.EnumerateObject())
            Assert.Equal(field.Value.GetRawText(), now.GetProperty(field.Name).GetRawText());
        Assert.Equal(before.RootElement.EnumerateObject().Count() + 1, now.EnumerateObject().Count());
    }

    [Fact]
    public void The_status_says_whether_the_agent_only_reports_or_also_contains()
    {
        string config = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
        }));
        var comp = Composition.Build(config, new Quiet());
        _owned.Add(comp);
        comp.Host.Dispose();   // it was never started: a question to its detection thread is answered at once instead of after a wait
        string Mode()
        {
            using var doc = JsonDocument.Parse(new ControlBackend(comp).Status());
            return doc.RootElement.GetProperty("mode").GetString()!;
        }

        Assert.Equal("monitor", Mode());
        comp.Host.SetMonitorOnly(false);
        Assert.Equal("enforce", Mode());   // the mode in force, not the one the config had at start
    }

    [Fact]
    public void The_documents_say_what_the_list_and_the_word_mean()
    {
        string api = DocsExampleTests.Read("docs/CONTROL_API.md");
        Assert.DoesNotContain("processes it has contained", api);
        foreach (string word in new[] { "`mode`", "`Containment`", "`Contained`", "`Would contain`", "`Would not contain`", "`Not contained`", "`WouldNotContain`" })
            Assert.Contains(word, api);

        string client = DocsExampleTests.Fences("docs/INTEGRATIONS.md").Single(f => f.Lang == "powershell" && f.Text.Contains("Invoke-RestMethod", StringComparison.Ordinal)).Text;
        Assert.DoesNotContain("What has it contained", client);
        Assert.Contains("Containment", client);
        Assert.Contains("$status.mode", client);
    }
}
