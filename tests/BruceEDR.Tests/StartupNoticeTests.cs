using System.Text.Json;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;
using static BruceEDR.Tests.CompanionTestKit;

namespace BruceEDR.Tests;

/// <summary>
/// U14: what a default start and a routine config save write to the incident log. Every line a new user cannot act on used to
/// come at every start (the revocation advice, two companion hub lines with no companion installed, the bridge notice) and about
/// eight lines came with each Allow. Real compositions over temp files; no test opens the product's own pipe or reads its status files.
/// </summary>
public sealed class StartupNoticeTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-notice-" + Guid.NewGuid().ToString("N"));

    public StartupNoticeTests() => Directory.CreateDirectory(_dir);

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch { } }

    private sealed class Capture : IEventSink
    {
        private readonly object _gate = new();
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_gate) _events.Add(e); }
        public List<BruceEvent> All() { lock (_gate) return _events.ToList(); }
        public void Dispose() { }
    }

    private string Write(string name, object config)
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, JsonSerializer.Serialize(config));
        return path;
    }

    private object Small(bool checkRevocation = false) => new Dictionary<string, object?>
    {
        ["detection"] = new { enableRuleEngine = false },
        ["allowlist"] = new { checkRevocation },
        ["intel"] = new { enabled = false },
        ["response"] = new { mode = "monitor", useEncryptedVault = false },
        ["watchlist"] = new { enabled = false },
        ["telemetry"] = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") }
    };

    // ------------------------------------------------------------------ the revocation advice

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_start_gives_no_revocation_advice_whatever_the_setting(bool checkRevocation)
    {
        var sink = new Capture();
        using var comp = Composition.Build(Write("bruce.config.json", Small(checkRevocation)), sink);

        // It is a choice to make once, so --doctor says it (DoctorTests), not every start.
        Assert.DoesNotContain(sink.All(), e => e.Message.Contains("checkRevocation", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ the companion hub

    [Fact]
    public void A_run_that_no_companion_connects_to_writes_no_hub_line_at_its_start_or_its_stop()
    {
        var sink = new Capture();
        var comp = Composition.Build(Write("bruce.config.json", Small()), sink);
        try
        {
            Assert.True(comp.StartCompanionHub(RandomPipe()));
            Assert.True(comp.CompanionHub!.Listening);
            comp.Log.Info("some work");
        }
        finally { comp.Dispose(); }

        Assert.Contains(sink.All(), e => e.Message == "some work");
        Assert.DoesNotContain(sink.All(), e => e.Message.Contains("companion hub", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_run_is_numbered_once_when_the_first_companion_connects_and_the_stop_line_follows()
    {
        var sink = new Capture();
        var comp = Composition.Build(Write("bruce.config.json", Small()), sink);
        try
        {
            string pipe = RandomPipe();
            Assert.True(comp.StartCompanionHub(pipe));
            Assert.DoesNotContain(sink.All(), e => e.Message.Contains("companion hub", StringComparison.Ordinal));
            Assert.False(comp.CompanionHub!.AnyConnected);

            using var bridge = await RawClient.HelloAsync(pipe, CompanionNames.AvBridge);
            Assert.NotNull(await bridge.ReadUntilAsync(CompanionMessageTypes.Welcome));
            using var forwarder = await RawClient.HelloAsync(pipe, CompanionNames.Forwarder);
            Assert.NotNull(await forwarder.ReadUntilAsync(CompanionMessageTypes.Welcome));
            Assert.True(comp.CompanionHub.AnyConnected);

            var all = sink.All();
            var numbering = Assert.Single(all, e => e.Message.StartsWith("companion hub: the events of this run are numbered from ", StringComparison.Ordinal));
            int at = all.IndexOf(numbering);
            int connected = all.FindIndex(e => e.Message.StartsWith("companion hub: companion 'avbridge'", StringComparison.Ordinal) && e.Message.Contains("connected"));
            Assert.True(connected > at, "the numbering line comes before the first companion's connected line");

            // The number it gives is the first event of the run: a companion that asks for everything after it gets that event first.
            long first = long.Parse(System.Text.RegularExpressions.Regex.Match(numbering.Message, @"numbered from (\d+)\.").Groups[1].Value);
            using var late = await RawClient.HelloAsync(pipe, CompanionNames.Scout);
            Assert.NotNull(await late.ReadUntilAsync(CompanionMessageTypes.Welcome));
            await late.SendAsync(new SubscribeMessage { SinceSeq = first - 1 });
            var firstEvent = await late.ReadUntilAsync(CompanionMessageTypes.Event);
            Assert.Equal(first, firstEvent!.Value.GetProperty("seq").GetInt64());
        }
        finally { comp.Dispose(); }

        Assert.Single(sink.All(), e => e.Message.StartsWith("companion hub: the events of this run are numbered from ", StringComparison.Ordinal));
        Assert.Single(sink.All(), e => e.Message.StartsWith("companion hub stopped after event number ", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ the antivirus bridge notice

    private static IntegrationsConfig BridgeWanted()
    {
        var i = new IntegrationsConfig();
        i.DefenderEvents.Enabled = true;
        i.Scan.SecondOpinion = SecondOpinionModes.OnVerdict;
        return i;
    }

    private static CompanionStatusReading Reading(CompanionFreshness f, string? problem = null)
        => f is CompanionFreshness.Fresh or CompanionFreshness.Stale
            ? new(f, new CompanionStatus { Name = CompanionNames.AvBridge, Version = "3.11.0", State = CompanionStates.Running, WrittenUtc = DateTime.UtcNow }, null)
            : new(f, null, problem);

    [Fact]
    public void The_bridge_notice_is_one_line_that_says_what_to_do_for_the_state_the_bridge_is_in()
    {
        var i = BridgeWanted();
        Assert.NotEmpty(AvBridgeNotice.Wanted(i));

        Assert.Null(AvBridgeNotice.Message(i, Reading(CompanionFreshness.Fresh)));            // running: nothing to say
        Assert.Null(AvBridgeNotice.Message(new IntegrationsConfig { DefenderEvents = { Enabled = false }, Scan = { SecondOpinion = SecondOpinionModes.Off } },
            Reading(CompanionFreshness.Missing)));                                             // nothing asks for it

        string missing = AvBridgeNotice.Message(i, Reading(CompanionFreshness.Missing))!;
        Assert.Contains("is not installed", missing);
        Assert.Contains("Apps, BruceEDR, Modify", missing);
        Assert.DoesNotContain("sc start", missing);

        string stopped = AvBridgeNotice.Message(i, Reading(CompanionFreshness.Stale))!;
        Assert.Contains("installed and not running", stopped);
        Assert.Contains("sc start BruceEDRAvBridge", stopped);
        Assert.DoesNotContain("Modify", stopped);

        string unknown = AvBridgeNotice.Message(i, Reading(CompanionFreshness.Damaged, "the status file is not valid"))!;
        Assert.Contains("the status file is not valid", unknown);
        Assert.Contains("BruceEDR.AvBridge.exe --doctor", unknown);

        foreach (var line in new[] { missing, stopped, unknown })
        {
            Assert.DoesNotContain('\n', line);
            Assert.DoesNotContain('\u2014', line);
            Assert.DoesNotContain('\u2013', line);
        }
    }

    [Fact]
    public void A_bridge_that_is_not_installed_is_said_at_once_and_a_running_one_never()
    {
        var lines = new List<string>();
        using (AvBridgeNotice.Start(BridgeWanted, lines.Add, () => Reading(CompanionFreshness.Missing), TimeSpan.FromMilliseconds(10)))
            Assert.Contains("is not installed", Assert.Single(lines));

        lines.Clear();
        using (AvBridgeNotice.Start(BridgeWanted, lines.Add, () => Reading(CompanionFreshness.Fresh), TimeSpan.FromMilliseconds(10)))
            Thread.Sleep(200);
        Assert.Empty(lines);
    }

    [Fact]
    public void An_installed_bridge_that_is_not_running_yet_gets_time_to_start_first()
    {
        // At boot the bridge's service starts with a delay, after the core's: its status file still says it is stopped.
        var lines = new List<string>();
        int reads = 0;
        // Stopped when the engine starts, running by the time the grace is over.
        CompanionStatusReading Booting() => Interlocked.Increment(ref reads) == 1 ? Reading(CompanionFreshness.Stale) : Reading(CompanionFreshness.Fresh);
        var started = AvBridgeNotice.Start(BridgeWanted, m => { lock (lines) lines.Add(m); }, Booting, TimeSpan.FromMilliseconds(100));
        Assert.NotNull(started);
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref reads) >= 2, 5000), "the bridge was not looked at again");
        lock (lines) Assert.Empty(lines);                      // nothing at start, and nothing once it runs
        started!.Dispose();

        using (AvBridgeNotice.Start(BridgeWanted, m => { lock (lines) lines.Add(m); }, () => Reading(CompanionFreshness.Stale), TimeSpan.FromMilliseconds(100)))
        {
            Assert.True(SpinWait.SpinUntil(() => { lock (lines) return lines.Count > 0; }, 3000));
            lock (lines) Assert.Contains("sc start BruceEDRAvBridge", Assert.Single(lines));
        }
    }

    [Fact]
    public void A_stopped_engine_says_nothing_later()
    {
        var lines = new List<string>();
        var later = AvBridgeNotice.Start(BridgeWanted, m => { lock (lines) lines.Add(m); }, () => Reading(CompanionFreshness.Stale), TimeSpan.FromSeconds(1));
        later!.Dispose();                                      // the composition is disposed before the grace time ends
        Thread.Sleep(1500);
        lock (lines) Assert.Empty(lines);
    }

    [Fact]
    public void The_composition_hands_the_notice_its_live_config_and_stops_it_when_it_is_disposed()
    {
        string bridge = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Hosting.AvBridge.cs"));
        Assert.Contains("AvBridgeNotice.Start(() => Config.Integrations, Log.Info)", bridge);
        string hosting = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Hosting.cs"));
        Assert.Contains("comp.LogAvBridgeNotice();", hosting);
        Assert.Contains("_avBridgeNotice?.Dispose()", hosting);
    }

    // ------------------------------------------------------------------ Start refused for a folder users can change (U22)

    [Fact]
    public void A_copy_in_a_folder_users_can_change_is_told_first_to_copy_the_folder_to_Program_Files_or_use_the_MSI()
    {
        // A zip unpacked in Downloads: the folder, not the file, is what a standard user can change.
        string folder = @"C:\Users\someone\Downloads\BruceEDR-v3.11.0-win-x64";
        string config = folder + @"\bruce.config.json";
        string problem = $"config '{config}' is not admin-only: {folder} can be changed by BUILTIN\\Users";

        string message = Composition.ConfigTrustRefusal(config, problem);
        Assert.StartsWith("BruceEDR did not start: " + problem, message);
        int copy = message.IndexOf(@"Copy the whole BruceEDR folder to C:\Program Files\BruceEDR", StringComparison.Ordinal);
        int icacls = message.IndexOf("icacls", StringComparison.Ordinal);
        Assert.True(copy > 0 && icacls > copy, message);                      // the doctor's way first, the icacls detail after it
        Assert.Contains("MSI", message);
        Assert.DoesNotContain("--config", message);                           // the app has no way to take it
        Assert.DoesNotContain('\u2014', message);

        string linked = Composition.ConfigTrustRefusal(config, $"config '{config}' is reached through a link ({folder})");
        Assert.Contains("Copy the whole BruceEDR folder", linked);
    }

    [Fact]
    public void A_config_file_whose_own_permissions_are_loose_is_given_the_icacls_line()
    {
        string config = @"C:\Program Files\BruceEDR\bruce.config.json";
        string message = Composition.ConfigTrustRefusal(config, $"config '{config}' is not admin-only: {config} can be changed by BUILTIN\\Users");
        Assert.Contains($"icacls \"{config}\" /inheritance:r", message);
        Assert.DoesNotContain("Copy the whole", message);
        Assert.DoesNotContain("--config", message);
    }

    // ------------------------------------------------------------------ a config reload

    private object Shipped(object[] watch, string format = "native", int warn = 50) => new Dictionary<string, object?>
    {
        // The rule packs, the indicator feeds and the watchlist all on, as the shipped config has them. Sigma rules are off here:
        // the repo's files are writable by this account, which is a refusal (a warning) by design.
        ["detection"] = new { enableRuleEngine = true, rulesPath = TeachingFixtures.RepoFile("rules", "detection"), sigmaRulesPath = "", warnThreshold = warn },
        ["intel"] = new { enabled = true, feedPath = TeachingFixtures.RepoFile("intel", "feeds") },
        ["response"] = new { mode = "monitor", useEncryptedVault = false },
        ["watchlist"] = new { enabled = true, entries = watch },
        ["telemetry"] = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log"), format }
    };

    private static readonly object[] NoEntries = Array.Empty<object>();
    private static readonly object[] OneEntry = { new { match = "name", value = "zz-not-a-real-program.exe", action = "score", score = 10, note = "test" } };

    private (Composition Comp, Capture Sink) Running(object config)
    {
        var sink = new Capture();
        return (Composition.Build(Write("bruce.config.json", config), sink), sink);
    }

    private static List<BruceEvent> Reload(Composition comp, Capture sink, string nextPath)
    {
        int before = sink.All().Count;
        comp.ApplyIfTrusted(ConfigLoader.Load(nextPath));
        return sink.All().Skip(before).ToList();
    }

    [Fact]
    public void Allowing_a_program_reloads_the_config_with_one_line_that_says_what_changed()
    {
        var (comp, sink) = Running(Shipped(NoEntries));
        using (comp)
        {
            var lines = Reload(comp, sink, Write("next.json", Shipped(OneEntry)));

            var line = Assert.Single(lines);
            Assert.Equal("INFO", line.Level);
            Assert.Equal("config reloaded: watchlist.entries changed; watchlist: 1 entry armed", line.Message);
            Assert.Equal(1, comp.Watchlist.Count);
        }
    }

    [Fact]
    public void A_reload_that_changes_nothing_says_so_in_one_line_and_does_not_hand_the_engine_its_thresholds_again()
    {
        var (comp, sink) = Running(Shipped(OneEntry));
        using (comp)
        {
            int posts = comp.DetectionPosturePosts;
            var line = Assert.Single(Reload(comp, sink, Write("same.json", Shipped(OneEntry))));
            Assert.Equal("config reloaded: no setting changed", line.Message);
            Assert.Equal(posts, comp.DetectionPosturePosts);

            // A threshold that changes is handed over (the host says "config applied" when it takes it).
            Assert.Single(Reload(comp, sink, Write("warn.json", Shipped(OneEntry, warn: 55))));
            Assert.Equal(posts + 1, comp.DetectionPosturePosts);
        }
    }

    [Fact]
    public void A_restart_only_change_is_named_in_the_same_line_and_warnings_still_come_out_on_their_own()
    {
        var (comp, sink) = Running(Shipped(NoEntries));
        using (comp)
        {
            var line = Assert.Single(Reload(comp, sink, Write("format.json", Shipped(NoEntries, format: "ecs"))));
            Assert.StartsWith("config reloaded: telemetry.format changed", line.Message);
            Assert.Contains("takes effect after restart: telemetry.format", line.Message);

            // A rule pack folder that is gone is a protection the operator thinks they have: its warning is not folded away.
            var broken = (Dictionary<string, object?>)Shipped(NoEntries);
            broken["detection"] = new { enableRuleEngine = true, rulesPath = Path.Combine(_dir, "no-such-folder"), sigmaRulesPath = "" };
            var lines = Reload(comp, sink, Write("broken.json", broken));
            Assert.Contains(lines, e => e.Level == "WARN" && e.Message.Contains("no-such-folder"));
            Assert.Single(lines, e => e.Level == "INFO");
            Assert.Contains("detection rules: 0 loaded", lines.Single(e => e.Level == "INFO").Message);
        }
    }

    [Fact]
    public void The_summary_names_settings_and_never_their_values()
    {
        var a = new BruceConfig();
        var b = new BruceConfig();
        a.ClampAndValidate();
        b.ClampAndValidate();
        Assert.Empty(ConfigReloadSummary.Changed(a, b));

        b.Telemetry.Webhook.Url = "https://siem.example/secret-token-in-a-path";
        b.Detection.WarnThreshold = 60;
        b.Response.Mode = ResponseModes.Enforce;
        var changed = ConfigReloadSummary.Changed(a, b);
        Assert.Equal(new[] { "detection.warnThreshold", "telemetry.webhook", "response.mode" }, changed);
        // A computed property (response.isEnforcing) is not a setting.
        Assert.DoesNotContain(changed, n => n.Contains("isEnforcing", StringComparison.OrdinalIgnoreCase));
    }
}
