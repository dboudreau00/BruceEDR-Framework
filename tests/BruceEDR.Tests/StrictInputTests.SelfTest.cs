using System.IO.Compression;
using System.Text;
using BruceEDR.Activity;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The self-test and the safe-process lists it checks.</summary>
public sealed partial class StrictInputTests
{
    // ================================================================ F-10, F-11: the self-test and the safe-process lists

    private static string ShippedDirectory(string relative)
        => SelfTest.Resolve(null, relative) ?? throw new DirectoryNotFoundException(relative + " was not found beside the tests or above them");

    private (int Exit, string Output) RunSelfTest(string? config = null, string? scenarios = null, string? safe = null, string? rules = null, bool allowEmpty = false)
    {
        var w = new StringWriter();
        int rc = SelfTest.Run(rules ?? ShippedDirectory("rules/detection"), scenarios ?? ShippedDirectory("Replay/scenarios"), w,
            allowEmpty: allowEmpty, configPath: config ?? ShippedConfigPath(), safeProcessesPath: safe ?? ShippedDirectory("safe-processes"));
        return (rc, w.ToString());
    }

    [Fact]
    public void The_self_test_passes_on_everything_that_ships_and_checks_the_config_and_the_safe_process_lists_too()
    {
        var (rc, output) = RunSelfTest();

        Assert.Equal(0, rc);
        Assert.Contains("[1] configuration", output);
        Assert.Contains("[3] safe-process lists", output);
        Assert.Contains("self-test PASSED", output);
    }

    [Fact]
    public void A_scenario_folder_holding_only_garbage_fails_the_self_test_instead_of_passing_with_no_signals()
    {
        string scenarios = TempDir();
        File.WriteAllText(Path.Combine(scenarios, "a.jsonl"), "!!!\n{{\n[1]\n");

        var (rc, output) = RunSelfTest(scenarios: scenarios);

        Assert.NotEqual(0, rc);
        Assert.Contains("fed no signal", output);
        Assert.Contains("line 1", output);   // the parser's own reason is printed
    }

    [Fact]
    public void A_scenario_that_drops_some_lines_fails_even_when_the_rest_meets_its_expectations()
    {
        string scenarios = TempDir();
        string shipped = Directory.GetFiles(ShippedDirectory("Replay/scenarios"), "*.jsonl").First(f => Path.GetFileName(f).Contains("benign"));
        File.Copy(shipped, Path.Combine(scenarios, "benign.jsonl"));
        File.AppendAllText(Path.Combine(scenarios, "benign.jsonl"), "this line is not json\n");

        var (rc, output) = RunSelfTest(scenarios: scenarios);

        Assert.NotEqual(0, rc);
        Assert.Contains("warning:", output);
    }

    [Fact]
    public void A_config_with_a_mistyped_setting_fails_the_self_test_and_names_it()
    {
        string config = WriteConfig("{\"detection\":{\"warnThreshhold\":5},\"response\":{\"mode\":\"enforse\"}}");

        var (rc, output) = RunSelfTest(config: config);

        Assert.NotEqual(0, rc);
        Assert.Contains("warning: unknown setting 'detection.warnThreshhold'", output);
        Assert.Contains("error: 'response.mode' is 'enforse'", output);
    }

    [Fact]
    public void A_config_that_cannot_be_parsed_or_is_not_there_fails_the_self_test_with_the_reason()
    {
        var (rcBroken, broken) = RunSelfTest(config: WriteConfig("{ \"detection\": "));
        var (rcMissing, missing) = RunSelfTest(config: Path.Combine(TempDir(), "nope.json"));

        Assert.NotEqual(0, rcBroken);
        Assert.Contains("could not be parsed", broken);
        Assert.NotEqual(0, rcMissing);
        Assert.Contains("not found", missing);
    }

    [Fact]
    public void A_broken_safe_process_list_fails_the_self_test_and_an_empty_folder_does_too()
    {
        string broken = TempDir();
        File.WriteAllText(Path.Combine(broken, "windows.json"), "{ nope");
        string empty = TempDir();

        var (rcBroken, outBroken) = RunSelfTest(safe: broken);
        var (rcEmpty, outEmpty) = RunSelfTest(safe: empty);

        Assert.NotEqual(0, rcBroken);
        Assert.Contains("windows.json not loaded: not valid JSON", outBroken);
        Assert.NotEqual(0, rcEmpty);
        Assert.Contains("no exemptions", outEmpty);
    }

    // ================================================================ F-11: the safe-process lists at start-up

    [Theory]
    [InlineData("enforce", "enforce mode is on")]
    [InlineData("monitor", "if enforce mode is turned on")]
    public void A_safe_process_list_that_did_not_load_is_a_warning_that_says_what_enforce_mode_will_do(string mode, string consequence)
    {
        // A folder a standard user owns is refused by the same rule a corrupt file is: either way the list is not loaded.
        string dir = TempDir();
        File.WriteAllText(Path.Combine(dir, "windows.json"), "{\"processes\":[{\"image\":\"C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe\"}]}");
        var sink = new FeedSink();

        var safe = Composition.LoadSafeProcesses(new ResponseConfig { SafeProcessesPath = dir, Mode = mode }, new Logger(sink));

        Assert.Equal(0, safe.Count);
        var events = sink.Snapshot();
        Assert.Contains(events, e => e.Level == "WARN" && e.Message.Contains("windows.json not loaded"));
        var summary = Assert.Single(events, e => e.Level == "WARN" && e.Message.Contains("only 0 program(s) are exempt"));
        Assert.Contains(consequence, summary.Message);
        Assert.Contains("restart the agent", summary.Message);
    }

    [Fact]
    public void A_safe_process_folder_that_is_not_there_is_a_warning_but_a_blank_path_stays_the_documented_off_switch()
    {
        var sink = new FeedSink();
        var log = new Logger(sink);

        var missing = Composition.LoadSafeProcesses(new ResponseConfig { SafeProcessesPath = Path.Combine(TempDir(), "gone"), Mode = "enforce" }, log);
        int afterMissing = sink.Snapshot().Length;
        var blank = Composition.LoadSafeProcesses(new ResponseConfig { SafeProcessesPath = "", Mode = "enforce" }, log);

        Assert.Equal(0, missing.Count);
        Assert.Contains(sink.Snapshot(), e => e.Level == "WARN" && e.Message.Contains("not found"));
        Assert.Contains(sink.Snapshot(), e => e.Level == "WARN" && e.Message.Contains("no program is exempt from containment"));
        Assert.Equal(0, blank.Count);
        Assert.Equal(afterMissing, sink.Snapshot().Length);   // said nothing at all
    }
}
