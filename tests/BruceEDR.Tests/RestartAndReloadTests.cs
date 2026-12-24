using System.Text;
using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What keeps a running agent running and on the settings its file holds: the watchdog must not restart a healthy service, a save
/// must not be lost, and a reload must neither outlive the engine nor enforce by lists the same save replaced. Each was seen on a
/// live 3.11.2 or shown with its own code.
/// </summary>
public sealed class RestartAndReloadTests : IDisposable
{
    private static readonly TimeSpan Stale = TimeSpan.FromSeconds(30);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-restart-" + Guid.NewGuid().ToString("N"));

    public RestartAndReloadTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    // ---------------------------------------------------------------- the watchdog and the heartbeat

    private static byte[] Now() => Encoding.ASCII.GetBytes(DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString());

    [Fact]
    public void A_heartbeat_that_is_being_written_or_caught_half_written_is_not_a_missing_one()
    {
        string path = Path.Combine(_dir, "heartbeat");
        File.WriteAllBytes(path, Now());

        // The service holds the file open for writing: this read used to fail, and the watchdog restarted the service.
        using (new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
            Assert.True(Watchdog.HeartbeatAge(path) < Stale, "a heartbeat that is being written was not read");

        // Rewritten in place, so a read can find it empty: it is as old as that write.
        File.WriteAllText(path, "");
        Assert.True(Watchdog.HeartbeatAge(path) < Stale, "an empty heartbeat written a moment ago was not read as fresh");

        Assert.Null(Watchdog.HeartbeatAge(Path.Combine(_dir, "none")));
        File.WriteAllText(path, DateTimeOffset.UtcNow.AddMinutes(-5).ToUnixTimeSeconds().ToString());
        Assert.InRange(Watchdog.HeartbeatAge(path)!.Value.TotalSeconds, 299, 330);
    }

    [Fact]
    public void The_watchdog_and_the_service_never_lock_each_other_out_of_the_heartbeat()
    {
        string path = Path.Combine(_dir, "heartbeat");
        File.WriteAllBytes(path, Now());
        // As SafePaths.WritePrivateFile rewrites a file the service owns: in place, shared with everyone. (Called from an account
        // that is not an administrator it would delete and create the file instead.)
        void Rewrite()
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete, bufferSize: 0);
            fs.SetLength(0);
            fs.Write(Now());
        }
        int refused = 0, writes = 0;
        bool stop = false;
        var writer = new Thread(() =>
        {
            while (!Volatile.Read(ref stop))
            {
                try { Rewrite(); writes++; }
                catch (IOException) { refused++; }
            }
        });
        writer.Start();
        int restarts = 0;
        for (int i = 0; i < 1500; i++)
            if (Watchdog.Decide(Watchdog.HeartbeatAge(path), Stale, EngineHolder.Service) != Watchdog.WatchdogStep.Healthy) restarts++;
        Volatile.Write(ref stop, true);
        writer.Join();

        Assert.True(writes > 0);
        Assert.Equal(0, restarts);
        Assert.Equal(0, refused);
    }

    [Fact]
    public void A_service_that_was_only_just_started_gets_time_for_its_first_heartbeat()
    {
        // At boot the file still holds the last run's heartbeat, and the first one of this run comes when the rules are loaded.
        Assert.Equal(Watchdog.WatchdogStep.Starting, Watchdog.Decide(TimeSpan.FromHours(9), Stale, null, TimeSpan.Zero));
        Assert.Equal(Watchdog.WatchdogStep.Starting, Watchdog.Decide(null, Stale, EngineHolder.Service, TimeSpan.FromSeconds(20)));
        Assert.Equal(Watchdog.WatchdogStep.Restart, Watchdog.Decide(TimeSpan.FromHours(9), Stale, null, Stale));
        Assert.Equal(Watchdog.WatchdogStep.Restart, Watchdog.Decide(null, Stale, EngineHolder.Service, TimeSpan.FromMinutes(2)));
        Assert.Equal(Watchdog.WatchdogStep.Healthy, Watchdog.Decide(TimeSpan.FromSeconds(4), Stale, EngineHolder.Service, TimeSpan.Zero));
        Assert.Equal(Watchdog.WatchdogStep.StandDown, Watchdog.Decide(null, Stale, EngineHolder.DesktopApp, TimeSpan.Zero));
    }

    // ---------------------------------------------------------------- a save

    [Theory]
    [InlineData(200)]
    [InlineData(420)]
    public void The_second_of_two_quick_saves_is_the_one_in_force(int gapMs)
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, "{\"detection\":{\"warnThreshold\":50}}");
        int seen = 0;
        using var watcher = ConfigLoader.Watch(path, c => Volatile.Write(ref seen, c.Detection.WarnThreshold));
        Assert.NotNull(watcher);

        LiveConfig.Save(path, "{\"detection\":{\"warnThreshold\":41}}");
        Thread.Sleep(gapMs);
        LiveConfig.Save(path, "{\"detection\":{\"warnThreshold\":42}}");

        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref seen) == 42, 10_000), $"the threshold in force is {seen}, the file says 42");
    }

    // ---------------------------------------------------------------- a reload

    private sealed class HookSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public Action<BruceEvent>? OnEvent;
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); OnEvent?.Invoke(e); }
        public bool Any(string message) { lock (_events) return _events.Any(e => e.Message.StartsWith(message, StringComparison.Ordinal)); }
        public void Dispose() { }
    }

    private BruceConfig Config(string mode, bool allowEntry)
    {
        object[] entries = allowEntry ? new object[] { new { match = "path", value = @"C:\Program Files\Backup\backup.exe", action = "allow" } } : Array.Empty<object>();
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode, useEncryptedVault = false },
            watchlist = new { enabled = true, entries },
            telemetry = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
        }));
        Assert.True(ConfigLoader.TryLoad(path, out var config));
        return config;
    }

    [Fact]
    public void Enforce_mode_starts_only_when_the_lists_of_the_same_save_are_in_force()
    {
        Config("monitor", allowEntry: false);
        var sink = new HookSink();
        using var comp = Composition.Build(Path.Combine(_dir, "bruce.config.json"), sink);
        Assert.True(comp.Host.MonitorOnly);
        int allowedAtTheSwitch = -1;
        sink.OnEvent = e => { if (e.Message.StartsWith("response mode: ENFORCE", StringComparison.Ordinal)) allowedAtTheSwitch = comp.Watchlist.Count; };

        comp.ApplyIfTrusted(Config("enforce", allowEntry: true));

        Assert.False(comp.Host.MonitorOnly);
        Assert.Equal(1, allowedAtTheSwitch);   // it used to be 0: enforcing, and the program this save allows not allowed yet
    }

    [Fact]
    public void Monitor_mode_is_back_before_anything_else_of_the_save_is_loaded()
    {
        Config("enforce", allowEntry: false);
        var sink = new HookSink();
        using var comp = Composition.Build(Path.Combine(_dir, "bruce.config.json"), sink);
        Assert.False(comp.Host.MonitorOnly);
        int entriesAtTheSwitch = -1;
        sink.OnEvent = e => { if (e.Message.StartsWith("response mode: monitor", StringComparison.Ordinal)) entriesAtTheSwitch = comp.Watchlist.Count; };

        comp.ApplyIfTrusted(Config("monitor", allowEntry: true));

        Assert.True(comp.Host.MonitorOnly);
        Assert.Equal(0, entriesAtTheSwitch);
        Assert.Equal(1, comp.Watchlist.Count);
    }

    [Fact]
    public void A_reload_that_arrives_after_the_stop_changes_nothing()
    {
        Config("monitor", allowEntry: false);
        var sink = new HookSink();
        var comp = Composition.Build(Path.Combine(_dir, "bruce.config.json"), sink);
        comp.Dispose();

        comp.ApplyIfTrusted(Config("enforce", allowEntry: true));

        Assert.True(comp.Host.MonitorOnly);
        Assert.False(sink.Any("response mode: ENFORCE"));
        Assert.False(sink.Any("config reloaded"));
    }

    // ---------------------------------------------------------------- rules

    [Fact]
    public void A_slow_signature_check_does_not_use_up_the_time_of_the_rules_after_it()
    {
        static DetectionRule Rule(string id, params RuleCondition[] all) => new()
        {
            Id = id, Title = id, Score = 10, Severity = "low", Kinds = new[] { "ProcessStart" }, Detection = new[] { new RuleClause { All = all } }
        };
        var engine = new RuleEngine(new RuleSet(new[]
        {
            Rule("asks-for-the-signature", new RuleCondition { Field = "signedProgram", Op = MatchOp.Equals, Value = "true" }),
            Rule("comes-after-it", new RuleCondition { Field = "processName", Op = MatchOp.Equals, Value = "big.exe" })
        }, Array.Empty<RuleValidationError>()));

        var hits = engine.Evaluate(new Signal { Kind = SignalKind.ProcessStart, Pid = 5000, ProcessName = "big.exe" },
            new RuleContext { ProcessName = "big.exe", SignedProgramLookup = () => { Thread.Sleep(RuleEngine.EvaluationBudget + TimeSpan.FromMilliseconds(100)); return false; } });

        Assert.Equal("comes-after-it", Assert.Single(hits).Rule.Id);
        Assert.Equal(0, engine.BudgetExhaustedCount);
    }

    [Fact]
    public void A_Sigma_file_whose_anchor_names_itself_does_not_end_the_agent()
    {
        // GHSA-r5w3-c3gf-w53h: YamlDotNet before 18.1.2 ran out of stack on this, which no catch can stop. The agent reads the Sigma
        // folder at every start, so one such file kept it down. A regression ends this test run instead of failing one test.
        var result = SigmaLoader.Parse("? &a [*a]\n: x\n", "self.yml");
        Assert.Equal(0, result.LoadedCount);
    }
}
