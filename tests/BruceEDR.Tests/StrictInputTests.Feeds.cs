using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Response;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The playbook and the indicator feeds an operator writes by hand.</summary>
public sealed partial class StrictInputTests
{
    // ================================================================ playbook

    [Fact]
    public void A_playbook_rule_with_a_mistyped_actions_key_is_skipped_and_the_mistake_is_named()
    {
        var pb = Playbook.FromJson("{\"rules\":[{\"name\":\"r\",\"minScore\":50,\"action\":[\"Log\"]}]}", out var errors);

        Assert.Contains(errors, e => e.Contains("'r'") && e.Contains("unknown field 'action'") && e.Contains("did you mean 'actions'?"));
        Assert.Contains(errors, e => e.Contains("'r'") && e.Contains("no actions") && e.Contains("rule skipped"));
        Assert.DoesNotContain(pb.Rules, r => r.Name == "r");
    }

    [Fact]
    public void A_playbook_rule_that_only_stops_the_rules_after_it_is_still_a_rule()
    {
        var pb = Playbook.FromJson("{\"rules\":[{\"name\":\"leave-backup-alone\",\"processNameGlobs\":[\"backup*\"],\"stop\":true}]}", out var errors);

        Assert.Empty(errors);
        Assert.Contains(pb.Rules, r => r.Name == "leave-backup-alone" && r.Actions.Length == 0 && r.Stop);
    }

    [Fact]
    public void The_playbook_that_ships_as_the_default_loads_without_a_message()
    {
        Playbook.FromJson(File.ReadAllText(ShippedPlaybookFile()), out var errors);

        Assert.Empty(errors);
    }

    private static string ShippedPlaybookFile()
    {
        // The default playbook is built in; round trip what it describes so the stricter rules are checked against it too.
        string path = Path.Combine(Path.GetTempPath(), "bruce-playbook-" + Guid.NewGuid().ToString("N") + ".json");
        var rules = Playbook.Default().Rules.Select(r => new Dictionary<string, object?>
        {
            ["name"] = r.Name,
            ["minScore"] = r.MinScore,
            ["requiredTechniques"] = r.RequiredTechniques,
            ["processNameGlobs"] = r.ProcessNameGlobs,
            ["requireUntrusted"] = r.RequireUntrusted,
            ["actions"] = r.Actions.Select(a => a.ToString()).ToArray(),
            ["stop"] = r.Stop,
        }).ToArray();
        File.WriteAllText(path, System.Text.Json.JsonSerializer.Serialize(new { rules }));
        return path;
    }

    [Fact]
    public void A_playbook_file_that_is_not_json_is_a_warning_naming_the_fallback_not_an_info_line()
    {
        string dir = TempDir();
        string file = Path.Combine(dir, "playbook.json");
        File.WriteAllText(file, "{ nope");
        var sink = new FeedSink();

        var pb = Composition.LoadPlaybook(new ResponseConfig { PlaybookPath = file }, new Logger(sink));

        Assert.NotEmpty(pb.Rules);   // the built-in default, which is the most aggressive playbook there is
        Assert.Contains(sink.Snapshot(), e => e.Level == "WARN" && e.Message.Contains("not valid JSON") && e.Message.Contains("built-in default playbook"));
    }

    [Fact]
    public void A_playbook_path_that_does_not_exist_is_a_warning()
    {
        var sink = new FeedSink();

        Composition.LoadPlaybook(new ResponseConfig { PlaybookPath = Path.Combine(TempDir(), "gone.json") }, new Logger(sink));

        Assert.Contains(sink.Snapshot(), e => e.Level == "WARN" && e.Message.Contains("not found") && e.Message.Contains("default playbook"));
    }

    // ================================================================ indicator feeds

    [Fact]
    public void A_feed_in_the_wrong_format_logs_a_few_lines_and_counts_the_rest()
    {
        string dir = TempDir();
        File.WriteAllText(Path.Combine(dir, "feed.csv"), "indicator,type\n" + string.Join("\n", Enumerable.Range(0, 5000).Select(i => $"evil{i}.example,domain")));
        var sink = new FeedSink();

        var feed = Composition.LoadIntel(new IntelConfig { FeedPath = dir }, new Logger(sink));

        Assert.Equal(0, feed.Count);
        var events = sink.Snapshot();
        Assert.True(events.Count(e => e.Message.StartsWith("intel: feed.csv:")) <= 23, "a line per bad indicator reached the sinks");
        Assert.Contains(events, e => e.Message.Contains("feed.csv: 4981 more unrecognised line(s)"));
        Assert.Contains(events, e => e.Message.Contains("a .csv feed is read as one indicator per line"));
    }

    [Fact]
    public void A_feed_file_lists_its_first_twenty_bad_lines_and_counts_the_rest_whoever_is_listening()
    {
        string dir = TempDir();
        File.WriteAllText(Path.Combine(dir, "noisy.txt"), string.Join("\n", Enumerable.Range(0, 5000).Select(i => "not an indicator " + i)));
        var warnings = new List<string>();

        BruceEDR.Intel.IocFeed.LoadDirectory(dir, warnings.Add);

        Assert.Equal(IocFeedWarningsPerFile + 1, warnings.Count);
        Assert.EndsWith("4980 more unrecognised line(s) in this file were not listed", warnings[^1]);
    }

    private const int IocFeedWarningsPerFile = 20;

    [Fact]
    public void A_csv_feed_is_told_it_is_read_as_one_indicator_per_line()
    {
        string dir = TempDir();
        File.WriteAllText(Path.Combine(dir, "feed.csv"), "indicator,type\n1.2.3.4,ip\nevil.example.com,domain\n");
        var warnings = new List<string>();

        var feed = BruceEDR.Intel.IocFeed.LoadDirectory(dir, warnings.Add);

        Assert.Equal(0, feed.Count);
        Assert.Contains(warnings, w => w.Contains(".csv") && w.Contains("one indicator per line"));
    }

    [Fact]
    public void A_feed_with_a_few_bad_lines_still_says_each_one()
    {
        string dir = TempDir();
        File.WriteAllText(Path.Combine(dir, "mine.txt"), "evil.example\nnot an indicator\n203.0.113.9\n");
        var sink = new FeedSink();

        var feed = Composition.LoadIntel(new IntelConfig { FeedPath = dir }, new Logger(sink));

        Assert.Equal(2, feed.Count);
        Assert.Contains(sink.Snapshot(), e => e.Message.Contains("mine.txt:2: unrecognised indicator"));
        Assert.DoesNotContain(sink.Snapshot(), e => e.Message.Contains("more problem(s)"));
    }
}
