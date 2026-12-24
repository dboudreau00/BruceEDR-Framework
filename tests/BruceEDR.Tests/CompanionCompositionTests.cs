using System.Text.Json;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>
/// The hub inside a real composition: the core with the hub on and no companion behaves as it did, the hub is off when the config
/// says so, and a companion on a real (randomly named) pipe reaches the core's sinks. No test opens the product's own pipe.
/// </summary>
public sealed class CompanionCompositionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-comp-" + Guid.NewGuid().ToString("N"));

    public CompanionCompositionTests() => Directory.CreateDirectory(_dir);

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private sealed class CaptureSink : IEventSink
    {
        private readonly object _gate = new();
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_gate) _events.Add(e); }
        public BruceEvent[] Snapshot() { lock (_gate) return _events.ToArray(); }
        public void Dispose() { }
    }

    private string ConfigPath => Path.Combine(_dir, "bruce.config.json");

    private Composition Build(CaptureSink sink, object? companions = null)
    {
        var config = new Dictionary<string, object?>
        {
            ["detection"] = new { enableRuleEngine = false },
            ["intel"] = new { enabled = false },
            ["response"] = new { mode = "monitor", useEncryptedVault = false, isolationAllowlist = Array.Empty<string>() },
            ["watchlist"] = new { enabled = false },
            ["telemetry"] = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") }
        };
        if (companions is not null) config["companions"] = companions;
        File.WriteAllText(ConfigPath, JsonSerializer.Serialize(config));
        return Composition.Build(ConfigPath, sink);
    }

    [Fact]
    public void A_core_with_the_hub_on_and_no_companion_opens_nothing_until_the_engine_starts_and_logs_as_before()
    {
        var sink = new CaptureSink();
        using var comp = Build(sink);

        Assert.NotNull(comp.CompanionHub);
        Assert.False(comp.CompanionHub!.Listening);                  // Build alone (a replay, a test) opens no pipe
        Assert.False(comp.CompanionHub.Status().Listening);
        comp.Log.Info("hello");
        Assert.Contains(sink.Snapshot(), e => e.Message == "hello" && e.Source is null);
        Assert.Equal(0, comp.CompanionHub.Status().RingCount);       // and keeps nothing for nobody
    }

    [Fact]
    public void Starting_the_hub_with_no_companion_changes_nothing_the_core_logs_or_decides()
    {
        var withHub = new CaptureSink();
        var without = new CaptureSink();
        string pipe = RandomPipe();

        using (var comp = Build(withHub))
        {
            Assert.True(comp.StartCompanionHub(pipe));
            Assert.True(comp.CompanionHub!.Listening);
            Assert.Empty(comp.CompanionHub.Status().Clients);
            comp.Log.Info("a");
            comp.Log.Warn("b");
        }
        using (var comp = Build(without, companions: new { hub = new { enabled = false } }))
        {
            Assert.Null(comp.CompanionHub);
            comp.Log.Info("a");
            comp.Log.Warn("b");
        }

        // The same messages in the same order, with the same levels and no source: a companion that never connects costs the core nothing.
        string Shape(CaptureSink s) => string.Join("|", s.Snapshot().Select(e => $"{e.Level}:{e.Category}:{e.Source}:{e.Message}")
            .Where(m => !m.Contains("companion hub") && !m.Contains("listening") && !m.Contains("companions.hub")));
        Assert.Equal(Shape(without), Shape(withHub));
        Assert.All(withHub.Snapshot(), e => Assert.Null(e.Source));
    }

    [Fact]
    public void The_hub_is_off_when_the_config_says_so_and_cannot_be_started()
    {
        var sink = new CaptureSink();
        using var comp = Build(sink, companions: new { hub = new { enabled = false } });

        Assert.Null(comp.CompanionHub);
        Assert.False(comp.StartCompanionHub(RandomPipe()));
    }

    [Fact]
    public void The_hub_settings_are_read_from_the_config_and_a_bad_value_is_pulled_back_with_a_message()
    {
        File.WriteAllText(ConfigPath, "{ \"companions\": { \"hub\": { \"enabled\": false }, \"eventBuffer\": 5 } }");
        var cfg = ConfigLoader.Load(ConfigPath);
        Assert.False(cfg.Companions.Hub.Enabled);
        Assert.Equal(1000, cfg.Companions.EventBuffer);
        Assert.Contains(cfg.Issues, i => i.Message.Contains("'companions.eventBuffer' is 5") && i.Message.Contains("1000 to 200000"));

        File.WriteAllText(ConfigPath, "{ \"companions\": { \"eventBuffer\": 9999999 } }");
        var big = ConfigLoader.Load(ConfigPath);
        Assert.Equal(200000, big.Companions.EventBuffer);
        Assert.True(big.Companions.Hub.Enabled);

        File.WriteAllText(ConfigPath, "{ \"companions\": null }");
        var none = ConfigLoader.Load(ConfigPath);
        Assert.True(none.Companions.Hub.Enabled);
        Assert.Equal(20000, none.Companions.EventBuffer);

        File.WriteAllText(ConfigPath, "{ \"companions\": { \"hub\": { \"enable\": true } } }");
        Assert.Contains(ConfigLoader.Load(ConfigPath).Issues, i => i.Message.Contains("companions.hub.enable"));
    }

    [Fact]
    public void The_defaults_and_the_shipped_config_agree()
    {
        var defaults = new CompanionsConfig();
        Assert.True(defaults.Hub.Enabled);
        Assert.Equal(20000, defaults.EventBuffer);

        string shipped = Path.Combine(AppContext.BaseDirectory, "bruce.config.json");
        var cfg = ConfigLoader.Load(shipped);
        Assert.True(cfg.Companions.Hub.Enabled);
        Assert.Equal(20000, cfg.Companions.EventBuffer);
        Assert.DoesNotContain(cfg.Issues, i => i.Message.Contains("companions"));
    }

    [Fact]
    public async Task A_companion_on_the_real_hub_gets_the_cores_events_and_its_own_reach_the_cores_sinks_stamped()
    {
        var sink = new CaptureSink();
        using var comp = Build(sink);
        string pipe = RandomPipe();
        Assert.True(comp.StartCompanionHub(pipe));

        var heard = new List<BruceEvent>();
        using var client = new CompanionClient(new CompanionClientOptions
        {
            Name = CompanionNames.Forwarder, Version = "3.9.0", PipeName = pipe, VerifyServer = _ => null,
            BackoffMin = TimeSpan.FromMilliseconds(50), BackoffMax = TimeSpan.FromMilliseconds(200)
        });
        client.OnEvent = (_, e) => { lock (heard) heard.Add(e); };
        client.Start();
        Assert.True(await WaitAsync(() => client.Connected && comp.CompanionHub!.Status().Clients.Any(c => c.Subscribed)));

        comp.Log.Warn("something the core noticed");
        Assert.True(await WaitAsync(() => { lock (heard) return heard.Any(e => e.Message == "something the core noticed"); }));

        client.SendEvent(new BruceEvent { Level = "ERROR", Category = "system", Message = "the SIEM refused the batch" });
        Assert.True(await WaitAsync(() => sink.Snapshot().Any(e => e.Message == "the SIEM refused the batch")));
        var logged = sink.Snapshot().First(e => e.Message == "the SIEM refused the batch");
        Assert.Equal("forwarder", logged.Source);
        Assert.Equal("ERROR", logged.Level);
        // It went through the sinks the core has, so it is in the incident log and the audit chain too.
        Assert.True(File.Exists(Path.Combine(_dir, "incidents.jsonl")));
        Assert.True(await WaitAsync(() => LiveConfig.ReadLog(Path.Combine(_dir, "incidents.jsonl")).Contains("the SIEM refused the batch")));
        Assert.True(comp.VerifyAudit().StartsWith("audit chain intact"), comp.VerifyAudit());
    }

    [Fact]
    public async Task Disposing_the_composition_closes_the_pipe_before_the_sinks_go()
    {
        var sink = new CaptureSink();
        var comp = Build(sink);
        string pipe = RandomPipe();
        Assert.True(comp.StartCompanionHub(pipe));
        using var c = await RawClient.HelloAsync(pipe, "scout");
        await c.ReadUntilAsync("welcome");

        comp.Dispose();

        Assert.False(comp.CompanionHub!.Listening);
        Assert.NotNull(await c.ReadUntilAsync("bye"));
        // The name is free again: another engine in this process (the desktop app's Stop and Start) can open it.
        using var next = Build(new CaptureSink());
        Assert.True(next.StartCompanionHub(pipe));
    }

    [Fact]
    public void A_restart_only_setting_is_named_when_a_reload_changes_it()
    {
        var sink = new CaptureSink();
        using var comp = Build(sink);
        LiveConfig.Save(ConfigPath, JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["detection"] = new { enableRuleEngine = false }, ["intel"] = new { enabled = false },
            ["response"] = new { mode = "monitor", useEncryptedVault = false },
            ["watchlist"] = new { enabled = false },
            ["telemetry"] = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
            ["companions"] = new { hub = new { enabled = false }, eventBuffer = 5000 }
        }));

        comp.ReloadConfig();

        Assert.Contains(sink.Snapshot(), e => e.Message.Contains("takes effect after restart") &&
                                              e.Message.Contains("companions.hub.enabled") && e.Message.Contains("companions.eventBuffer"));
    }
}
