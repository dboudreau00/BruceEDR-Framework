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

    [Fact]
    public void A_playbook_a_standard_user_can_change_is_refused_with_a_warning_and_the_default_is_used()
    {
        string file = Path.Combine(TempDir(), "playbook.json");
        File.WriteAllText(file, "{\"rules\":[{\"name\":\"mine-only\",\"minScore\":50,\"actions\":[\"Log\"]}]}");
        var sink = new FeedSink();

        var pb = Composition.LoadPlaybook(new ResponseConfig { PlaybookPath = file }, new Logger(sink), f => f == file ? "Users can write it" : null);

        Assert.DoesNotContain(pb.Rules, r => r.Name == "mine-only");
        Assert.NotEmpty(pb.Rules);
        Assert.Contains(sink.Snapshot(), e => e.Level == "WARN" && e.Message.Contains("refused") && e.Message.Contains("Users can write it") && e.Message.Contains("default playbook"));
    }

    [Fact]
    public void A_playbook_only_administrators_can_change_is_loaded_and_a_check_that_throws_is_a_refusal()
    {
        string file = Path.Combine(TempDir(), "playbook.json");
        File.WriteAllText(file, "{\"rules\":[{\"name\":\"mine-only\",\"minScore\":50,\"actions\":[\"Log\"]}]}");

        var ok = Composition.LoadPlaybook(new ResponseConfig { PlaybookPath = file }, new Logger(new FeedSink()), _ => null);
        Assert.Contains(ok.Rules, r => r.Name == "mine-only");

        var sink = new FeedSink();
        var refused = Composition.LoadPlaybook(new ResponseConfig { PlaybookPath = file }, new Logger(sink), _ => throw new IOException("no"));
        Assert.DoesNotContain(refused.Rules, r => r.Name == "mine-only");
        Assert.Contains(sink.Snapshot(), e => e.Level == "WARN" && e.Message.Contains("permissions could not be read"));
    }

    // ================================================================ indicator feeds

    [Fact]
    public void An_indicator_feed_with_a_file_a_standard_user_can_change_is_refused_whole_including_a_file_in_a_subfolder()
    {
        string dir = TempDir();
        string sub = Path.Combine(dir, "grouped");
        Directory.CreateDirectory(sub);
        File.WriteAllText(Path.Combine(dir, "good.txt"), "evil.example\n");
        string bad = Path.Combine(sub, "bad.ioc");
        File.WriteAllText(bad, "203.0.113.9\n");
        File.WriteAllText(Path.Combine(sub, "notes.md"), "not read as a feed, so not asked about");
        var asked = new List<string>();
        var sink = new FeedSink();

        var feed = Composition.LoadIntel(new IntelConfig { FeedPath = dir }, new Logger(sink), f => { asked.Add(f); return f == bad ? "Users can write it" : null; });

        Assert.Equal(0, feed.Count);                                                 // the whole feed, not just the one file
        Assert.Contains(bad, asked);                                                 // the recursive file IocFeed reads is the one asked about
        Assert.DoesNotContain(asked, f => f.EndsWith("notes.md"));                   // a file IocFeed does not read is not asked about
        Assert.Contains(sink.Snapshot(), e => e.Level == "WARN" && e.Message.Contains("refused") && e.Message.Contains("Users can write it"));
    }

    [Fact]
    public void An_indicator_feed_only_administrators_can_change_is_loaded_and_a_folder_a_standard_user_can_change_is_refused()
    {
        string dir = TempDir();
        File.WriteAllText(Path.Combine(dir, "good.txt"), "evil.example\n203.0.113.9\n");

        Assert.Equal(2, Composition.LoadIntel(new IntelConfig { FeedPath = dir }, new Logger(new FeedSink()), _ => null).Count);

        var sink = new FeedSink();
        var feed = Composition.LoadIntel(new IntelConfig { FeedPath = dir }, new Logger(sink), p => p == dir ? "Users can write it" : null);
        Assert.Equal(0, feed.Count);
        Assert.Contains(sink.Snapshot(), e => e.Level == "WARN" && e.Message.Contains("refused") && e.Message.Contains("Users can write it"));
    }

    [Fact]
    public void The_shipped_indicator_folder_under_the_install_directory_is_loaded_without_asking_who_can_write_it()
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "intel-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "shipped.txt"), "evil.example\n");
            var asked = new List<string>();

            var feed = Composition.LoadIntel(new IntelConfig { FeedPath = dir }, new Logger(new FeedSink()), p => { asked.Add(p); return "Users can write it"; });

            Assert.Equal(1, feed.Count);
            Assert.Empty(asked);
        }
        finally { Directory.Delete(dir, true); }
    }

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
