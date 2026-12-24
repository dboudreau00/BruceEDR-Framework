using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>A rule pack, a list, a playbook or a config that another program holds open is not one that is invalid. Temp files only.</summary>
[Collection("held files")]
public sealed class HeldFilesTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-held-" + Guid.NewGuid().ToString("N"));

    public HeldFilesTests()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "rules"));
        Directory.CreateDirectory(Path.Combine(_dir, "lists"));
        File.WriteAllText(At("rules", "a.json"), Rule("held-test-a"));
        File.WriteAllText(At("rules", "b.json"), Rule("held-test-b"));
        Composition.HeldRetry = TimeSpan.FromMilliseconds(100);
    }

    public void Dispose()
    {
        Composition.HeldRetry = TimeSpan.FromSeconds(10);
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private string At(params string[] parts) => Path.Combine(parts.Prepend(_dir).ToArray());

    private static string Rule(string id) => "{\"rules\":[{\"id\":\"" + id + "\",\"title\":\"t\",\"severity\":\"high\",\"score\":40,\"kinds\":[\"ProcessStart\"]," +
        "\"detection\":[{\"all\":[{\"field\":\"processName\",\"op\":\"in\",\"values\":[\"held-test.exe\"]}]}]}]}";

    private static FileStream Hold(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.None);

    private string Config(bool rulesOn = true, string playbook = "")
    {
        string path = At("bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = rulesOn, rulesPath = At("rules"), sigmaRulesPath = "" },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false, playbookPath = playbook },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = At("incidents.jsonl"), auditPath = At("audit.log") },
        }));
        return path;
    }

    private static string[] Ids(Composition comp) => comp.Rules.Rules.Select(r => r.Id).Order().ToArray();
    private static readonly string[] Both = { "held-test-a", "held-test-b" };
    private static bool Until(Func<bool> done) => SpinWait.SpinUntil(done, 60000);

    [Fact]
    public void A_reload_while_a_pack_is_held_keeps_the_running_rules_and_reads_it_later()
    {
        string config = Config();
        using var comp = Composition.Build(config);
        Assert.Equal(Both, Ids(comp));

        File.WriteAllText(At("rules", "a.json"), Rule("held-test-a2"));
        using (Hold(At("rules", "b.json")))
        {
            comp.ReloadConfig();
            Assert.Equal(Both, Ids(comp));
            Assert.Contains(comp.Host.CoverageGaps, g => g.Contains("a rule pack could not be read") && g.Contains("b.json"));
        }

        Assert.True(Until(() => comp.Host.CoverageGaps.Count == 0));
        Assert.Equal(new[] { "held-test-a2", "held-test-b" }, Ids(comp));
    }

    [Fact]
    public void A_pack_held_at_the_start_is_said_and_loaded_once_it_is_free()
    {
        string config = Config();
        Composition comp;
        using (Hold(At("rules", "b.json")))
        {
            comp = Composition.Build(config);
            Assert.Equal(new[] { "held-test-a" }, Ids(comp));
            Assert.Contains("another program holds", LiveConfig.ReadLog(At("incidents.jsonl")));
        }
        using (comp) Assert.True(Until(() => Ids(comp).SequenceEqual(Both) && comp.Host.CoverageGaps.Count == 0));
    }

    [Fact]
    public void Turning_the_rules_off_works_while_a_pack_is_held_and_a_pack_that_is_not_valid_is_still_refused()
    {
        using var comp = Composition.Build(Config());
        using (Hold(At("rules", "b.json")))
        {
            Config(rulesOn: false);
            comp.ReloadConfig();
            Assert.Empty(comp.Rules.Rules);
        }
        File.WriteAllText(At("rules", "b.json"), "{ not json");
        Config(rulesOn: true);
        comp.ReloadConfig();
        Assert.Equal(new[] { "held-test-a" }, Ids(comp));
        Assert.Empty(comp.Host.CoverageGaps);
    }

    [Fact]
    public void A_held_playbook_only_logs_and_never_becomes_the_built_in_one()
    {
        string file = At("playbook.json");
        File.WriteAllText(file, "{\"rules\":[{\"name\":\"mine\",\"minScore\":10,\"actions\":[\"Log\",\"CollectTriage\"]}]}");
        var held = new HeldFiles(TimeSpan.Zero);
        using (Hold(file))
        {
            var instead = Composition.LoadPlaybook(new ResponseConfig { PlaybookPath = file }, new Core.Logger(), null, held);
            Assert.Equal(new[] { PlaybookAction.Log }, instead.Rules.SelectMany(r => r.Actions).Distinct());
        }
        Assert.Equal(new[] { file }, held.Held);
        Assert.Equal("mine", Composition.LoadPlaybook(new ResponseConfig { PlaybookPath = file }, new Core.Logger()).Rules[0].Name);
    }

    [Fact]
    public void The_safe_and_vendor_lists_say_which_file_was_held_and_wait_for_one_that_is_let_go()
    {
        string safe = At("lists", "windows.json"), vendors = At("lists", "security-vendors.json");
        File.WriteAllText(safe, "{\"processes\":[{\"image\":\"C:\\\\Windows\\\\System32\\\\held-test.exe\",\"why\":\"test\"}]}");
        var notes = new List<string>();
        var held = new HeldFiles(TimeSpan.Zero);
        using (Hold(safe)) Assert.Equal(0, SafeProcesses.Load(At("lists"), _ => null, notes.Add, held).Count);
        Assert.Equal(new[] { safe }, held.Held);

        File.WriteAllText(vendors, "{\"vendors\":[]}");
        held = new HeldFiles(TimeSpan.Zero);
        using (Hold(vendors)) SecurityVendors.Load(vendors, _ => null, notes.Add, held);
        Assert.Equal(new[] { vendors }, held.Held);

        var letGo = Hold(safe);
        using var soon = new Timer(_ => letGo.Dispose(), null, 300, Timeout.Infinite);
        held = new HeldFiles(TimeSpan.FromMinutes(1));
        Assert.Equal(1, SafeProcesses.Load(At("lists"), _ => null, notes.Add, held).Count);
        Assert.Empty(held.Held);
    }

    [Fact]
    public void A_config_held_for_a_moment_does_not_stop_a_start()
    {
        string config = Config();
        var letGo = Hold(config);
        using var soon = new Timer(_ => letGo.Dispose(), null, 300, Timeout.Infinite);
        Assert.True(ConfigLoader.Load(config, patience: TimeSpan.FromMinutes(1)).Detection.EnableRuleEngine);
    }
}
