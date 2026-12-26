using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The rule validator refuses a rule that would fire on everything, or that holds a number or a switch it cannot read,
/// and says which file, which rule and why. A rule nobody can read is not guessed at: it is dropped, and counted.
/// </summary>
[Collection("Rule timeout measurements")]
public sealed class StrictRuleInputTests : IDisposable
{
    private readonly List<string> _tempDirs = new();

    public void Dispose()
    {
        foreach (var d in _tempDirs) { try { Directory.Delete(d, recursive: true); } catch { } }
    }

    private string TempDir()
    {
        string d = Path.Combine(Path.GetTempPath(), "bruce-rules-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        _tempDirs.Add(d);
        return d;
    }

    private sealed class RecordingSink : IEventSink
    {
        public readonly List<BruceEvent> Events = new();
        public void Emit(BruceEvent e) { lock (Events) Events.Add(e); }
        public void Dispose() { }
    }

    private static string Rule(string id, string detection, string extra = "")
        => "{\"id\":\"" + id + "\",\"title\":\"t\",\"severity\":\"high\"" + extra +
           ",\"falsePositives\":[\"a\"],\"detection\":" + detection + "}";

    private static string Condition(string field, string op, string valueJson)
        => "{\"field\":\"" + field + "\",\"op\":\"" + op + "\"" + (valueJson.Length == 0 ? "" : ",\"value\":" + valueJson) + "}";

    private static string All(params string[] conditions) => "{\"all\":[" + string.Join(",", conditions) + "]}";

    private static RuleSet Parse(string rule) => RuleEngine.ParseJson(rule, "probe.json");

    // ================================================================ a rule that matches everything

    [Theory]
    [InlineData(".*")]
    [InlineData("|")]
    [InlineData("^")]
    [InlineData("(?:)")]
    [InlineData("a*")]
    [InlineData("(?i)")]
    public void A_regex_that_matches_any_text_is_rejected_and_says_why(string pattern)
    {
        var set = Parse(Rule("X-1", All(Condition("commandLine", "regex", JsonSerializer.Serialize(pattern))), ",\"score\":100"));

        Assert.Empty(set.Rules);
        var error = Assert.Single(set.BlockingErrors);
        Assert.Equal("X-1", error.RuleId);
        Assert.Contains("matches any text", error.Message);
        Assert.Contains("probe.json", error.Message);
        Assert.Equal(1, set.RejectedRules);
    }

    [Theory]
    [InlineData("^$")]                       // only an empty field
    [InlineData("(?i)powershell.*-enc")]
    [InlineData("\\\\appdata\\\\")]
    [InlineData("^(a|b)c")]
    public void A_regex_that_finds_something_in_particular_still_loads(string pattern)
    {
        var set = Parse(Rule("X-2", All(Condition("commandLine", "regex", JsonSerializer.Serialize(pattern))), ",\"score\":10"));

        Assert.Single(set.Rules);
        Assert.Empty(set.BlockingErrors);
        Assert.Equal(0, set.RejectedRules);
    }

    [Theory]
    [InlineData("notEquals", "\"\"")]
    [InlineData("notEquals", "")]            // the value key is missing
    [InlineData("equals", "")]
    public void An_equals_or_notEquals_with_no_value_is_rejected(string op, string valueJson)
    {
        var set = Parse(Rule("X-3", All(Condition("processName", op, valueJson)), ",\"score\":50"));

        Assert.Empty(set.Rules);
        Assert.Contains(set.BlockingErrors, e => e.RuleId == "X-3" && e.Message.Contains("with no value"));
    }

    [Fact]
    public void A_mistyped_value_key_is_named_so_the_empty_value_has_a_cause()
    {
        var set = Parse(Rule("X-4",
            "{\"all\":[{\"field\":\"processName\",\"op\":\"notEquals\",\"vlaue\":\"evil.exe\"}]}", ",\"score\":50"));

        Assert.Empty(set.Rules);
        Assert.Contains(set.Errors, e => e.Message.Contains("unknown field 'vlaue'") && e.Message.Contains("did you mean 'value'?"));
        Assert.Contains(set.BlockingErrors, e => e.Message.Contains("notequals with no value"));
    }

    [Fact]
    public void A_clause_of_only_negative_conditions_is_noted_but_still_loads()
    {
        var set = Parse(Rule("X-5", All(Condition("processName", "notEquals", "\"zzz\"")), ",\"score\":5"));

        Assert.Single(set.Rules);
        var note = Assert.Single(set.Errors);
        Assert.False(note.IsBlocking);
        Assert.Contains("only negative conditions", note.Message);
    }

    // ================================================================ numbers and switches that cannot be read

    [Theory]
    [InlineData("\"score\":\"abc\"")]
    [InlineData("\"score\":1e2")]
    [InlineData("\"score\":50.5")]
    [InlineData("\"score\":99999999999")]
    [InlineData("\"score\":null")]
    [InlineData("\"score\":true")]
    [InlineData("\"score\":[]")]
    public void A_score_that_is_not_a_whole_number_rejects_the_rule_instead_of_loading_it_at_zero(string scoreJson)
    {
        var set = Parse(Rule("X-6", All(Condition("processName", "equals", "\"a.exe\"")), "," + scoreJson));

        Assert.Empty(set.Rules);
        var error = Assert.Single(set.BlockingErrors);
        Assert.Equal("X-6", error.RuleId);
        Assert.Contains("'score' must be a whole number from -100 to 100", error.Message);
        Assert.Contains("probe.json", error.Message);
        Assert.Equal(1, set.RejectedRules);
    }

    [Theory]
    [InlineData("\"score\":\"50\"", 50)]      // a number written as text still reads, as before
    [InlineData("\"score\":-100", -100)]
    [InlineData("\"score\":100", 100)]
    public void A_whole_number_score_still_reads(string scoreJson, int expected)
    {
        var set = Parse(Rule("X-7", All(Condition("processName", "equals", "\"a.exe\"")), "," + scoreJson));

        Assert.Equal(expected, Assert.Single(set.Rules).Score);
    }

    [Theory]
    [InlineData("\"no\"")]
    [InlineData("\"off\"")]
    [InlineData("\"0\"")]
    [InlineData("null")]
    [InlineData("1.5")]
    [InlineData("[]")]
    public void An_enabled_switch_that_is_not_true_or_false_rejects_the_rule_instead_of_leaving_it_on(string enabledJson)
    {
        var set = Parse(Rule("X-8", All(Condition("processName", "equals", "\"a.exe\"")), ",\"score\":5,\"enabled\":" + enabledJson));

        Assert.Empty(set.Rules);
        Assert.Contains(set.BlockingErrors, e => e.RuleId == "X-8" && e.Message.Contains("'enabled' must be true or false"));
    }

    [Theory]
    [InlineData("true", true)]
    [InlineData("false", false)]
    [InlineData("\"false\"", false)]
    [InlineData("0", false)]
    [InlineData("1", true)]
    public void An_enabled_switch_that_reads_still_reads(string enabledJson, bool expected)
    {
        var set = Parse(Rule("X-9", All(Condition("processName", "equals", "\"a.exe\"")), ",\"score\":5,\"enabled\":" + enabledJson));

        Assert.Equal(expected, Assert.Single(set.Rules).Enabled);
    }

    [Fact]
    public void A_case_sensitive_switch_that_cannot_be_read_rejects_the_rule()
    {
        var set = Parse(Rule("X-10",
            "{\"all\":[{\"field\":\"processName\",\"op\":\"equals\",\"value\":\"a.exe\",\"caseSensitive\":\"yes\"}]}", ",\"score\":5"));

        Assert.Empty(set.Rules);
        Assert.Contains(set.BlockingErrors, e => e.Message.Contains("'caseSensitive' must be true or false"));
    }

    [Fact]
    public void An_unknown_rule_or_condition_field_is_noted_with_the_nearest_name_and_the_rule_still_loads()
    {
        var set = Parse(Rule("X-11",
            "{\"all\":[{\"field\":\"processName\",\"op\":\"equals\",\"value\":\"a.exe\",\"caseSensitve\":true}]}", ",\"score\":5,\"scoree\":99"));

        Assert.Single(set.Rules);
        Assert.Contains(set.Errors, e => !e.IsBlocking && e.Message.Contains("'scoree'") && e.Message.Contains("did you mean 'score'?"));
        Assert.Contains(set.Errors, e => !e.IsBlocking && e.Message.Contains("'caseSensitve'") && e.Message.Contains("did you mean 'caseSensitive'?"));
        Assert.Equal(0, set.RejectedRules);
    }

    [Fact]
    public void Every_shipped_pack_loads_with_no_rejection_and_no_note_from_the_new_checks()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? rules = null;
        for (int i = 0; i < 12 && dir is not null; i++, dir = dir.Parent)
        {
            string probe = Path.Combine(dir.FullName, "rules", "detection");
            if (Directory.Exists(probe) && File.Exists(Path.Combine(dir.FullName, "BruceEDR.sln"))) { rules = probe; break; }
        }
        Assert.NotNull(rules);

        var set = RuleEngine.LoadDirectory(rules!);

        Assert.Empty(set.BlockingErrors);
        Assert.Equal(0, set.RejectedRules);
        Assert.DoesNotContain(set.Errors, e => e.Message.Contains("unknown field") || e.Message.Contains("only negative conditions"));
        Assert.NotEmpty(set.Rules);
    }

    // ================================================================ a pattern that never finishes

    [Fact]
    public void A_catastrophic_pattern_is_cut_off_in_a_few_dozen_milliseconds_not_a_quarter_of_a_second()
    {
        var set = Parse(Rule("X-12", All(Condition("commandLine", "regex", JsonSerializer.Serialize("^(a+)+$"))), ",\"score\":5"));
        var engine = new RuleEngine(set);
        var benign = new Signal { Kind = SignalKind.ProcessStart, Pid = 999_999_001, ProcessName = "x.exe", CommandLine = "benign" };
        var hostile = new Signal { Kind = SignalKind.ProcessStart, Pid = 999_999_001, ProcessName = "x.exe", CommandLine = new string('a', 40) + "!" };
        engine.Evaluate(benign, RuleContext.Empty);   // warm the code paths so the clock below measures the match alone

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var matches = engine.Evaluate(hostile, RuleContext.Empty);
        clock.Stop();

        Assert.Empty(matches);   // a timeout means "no match", never a throw
        Assert.True(clock.ElapsedMilliseconds < 120, $"one evaluation took {clock.ElapsedMilliseconds} ms");
        Assert.True(RuleEngine.RegexBudget <= TimeSpan.FromMilliseconds(50));
    }

    [Fact]
    public void A_rule_whose_pattern_runs_out_of_time_is_counted_and_named_once_per_episode()
    {
        const string Slow = "^(a+)+$";
        RuleSet set = RuleEngine.ParseJson("{\"rules\":[" +
            Rule("X-20", All(Condition("commandLine", "regex", JsonSerializer.Serialize(Slow))), ",\"score\":5") + "," +
            Rule("X-21", All(Condition("commandLine", "regex", JsonSerializer.Serialize("^(b|bb)+$|" + Slow))), ",\"score\":5") + "," +
            Rule("X-22", All(Condition("commandLine", "contains", "\"aaa\"")), ",\"score\":5") + "]}", "probe.json");
        var now = new DateTime(2026, 12, 1, 9, 0, 0, DateTimeKind.Utc);
        var said = new List<string>();
        var engine = new RuleEngine(set) { BudgetExhaustedAlert = said.Add, UtcNow = () => now };
        var hostile = new Signal { Kind = SignalKind.ProcessStart, Pid = 999_999_002, ProcessName = "x.exe", CommandLine = new string('a', 40) + "!" };

        for (int i = 0; i < 5; i++)
            Assert.Equal("X-22", Assert.Single(engine.Evaluate(hostile, RuleContext.Empty)).Rule.Id);

        string first = Assert.Single(said);   // five signals, two slow rules, one line
        Assert.Contains("'X-20'", first);
        Assert.Contains(Slow, first);
        Assert.Contains("commandLine", first);
        Assert.Equal(10, engine.PatternTimeoutCount);
        Assert.Equal(new[] { ("X-20", 5L), ("X-21", 5L) }, engine.SlowRules().OrderBy(r => r.RuleId));

        now = now.AddMinutes(2);              // the other rule gets its line once a minute has passed, the first stays quiet
        engine.Evaluate(hostile, RuleContext.Empty);
        engine.Evaluate(hostile, RuleContext.Empty);
        Assert.Equal(2, said.Count);
        Assert.Contains("'X-21'", said[1]);

        for (int i = 0; i < 6; i++) { now = now.AddMinutes(5); engine.Evaluate(hostile, RuleContext.Empty); }
        Assert.Equal(2, said.Count);          // half an hour of the same episode

        now = now.AddMinutes(11);             // it had stopped, and starts again
        engine.Evaluate(hostile, RuleContext.Empty);
        Assert.Equal(3, said.Count);
        Assert.Equal(0, engine.BudgetExhaustedCount);
    }

    [Theory]
    [InlineData("imagePath", "startsWith", @"""%win%\\system32\\""", true)]
    [InlineData("imagePath", "contains", @"""%WIN%""", true)]
    [InlineData("imagePath", "regex", @"""^%win%\\\\system32""", false)]
    [InlineData("imagePath", "contains", @"""%windir%""", false)]
    public void The_windows_folder_token_is_noted_where_it_is_plain_text(string field, string op, string value, bool noted)
    {
        var set = Parse(Rule("X-40", All(Condition(field, op, value))));
        Assert.Single(set.Rules);
        Assert.Empty(set.BlockingErrors);
        var notes = set.Errors.Where(e => e.Message.Contains("%win%")).ToArray();
        Assert.Equal(noted ? 1 : 0, notes.Length);
        if (noted) Assert.Equal("X-40", notes[0].RuleId);
    }

    [Fact]
    public void The_windows_folder_token_in_a_list_is_noted_too()
    {
        var condition = new RuleCondition { Field = "imagePath", Op = MatchOp.In, Values = new[] { "a", @"%win%\explorer.exe" } };
        var rule = new DetectionRule { Id = "X-41", Title = "t", Score = 5, Detection = new[] { new RuleClause { All = new[] { condition } } } };
        Assert.Contains(RuleEngine.Validate(rule), e => !e.IsBlocking && e.Message.Contains("%win%") && e.Message.Contains("with in"));
    }

    // ================================================================ something missing, or written twice

    [Fact]
    public void A_rule_without_a_score_still_loads_and_a_note_names_it()
    {
        var set = Parse(Rule("X-30", All(Condition("commandLine", "contains", "\"mimi\""))));

        Assert.Equal(0, Assert.Single(set.Rules).Score);
        Assert.Empty(set.BlockingErrors);
        var note = Assert.Single(set.Errors, e => e.Message.Contains("no 'score'"));
        Assert.Equal("X-30", note.RuleId);
        Assert.Contains("0 points", note.Message);

        Assert.DoesNotContain(Parse(Rule("X-31", All(Condition("commandLine", "contains", "\"mimi\"")), ",\"score\":0")).Errors,
                              e => e.Message.Contains("'score'"));   // 0 on purpose is said by writing it
    }

    [Theory]
    [InlineData("{\"all\":[A],\"none\":[B],\"none\":[C]}", "none")]
    [InlineData("{\"all\":[A],\"none\":[B],\"None\":[C]}", "None")]
    [InlineData("{\"all\":[A],\"all\":[B]}", "all")]
    [InlineData("{\"all\":[A]},\"detection\":{\"all\":[B]}", "detection")]
    public void A_list_of_conditions_written_twice_rejects_the_rule_instead_of_losing_the_first(string detection, string named)
    {
        string shape = detection.Replace("A]", Condition("commandLine", "contains", "\"mimi\"") + "]")
                                .Replace("B]", Condition("user", "equals", "\"backup\"") + "]")
                                .Replace("C]", Condition("user", "equals", "\"admin\"") + "]");
        var set = Parse(Rule("X-32", shape, ",\"score\":50"));

        Assert.Empty(set.Rules);
        var error = Assert.Single(set.BlockingErrors);
        Assert.Equal("X-32", error.RuleId);
        Assert.Contains($"'{named}' twice", error.Message);
        Assert.Equal(1, set.RejectedRules);
    }

    [Fact]
    public void Any_other_field_written_twice_is_noted_and_the_rule_still_loads()
    {
        var set = Parse(Rule("X-33", All(Condition("commandLine", "contains", "\"mimi\"")), ",\"score\":10,\"score\":40"));

        Assert.Equal(40, Assert.Single(set.Rules).Score);
        Assert.Empty(set.BlockingErrors);
        Assert.Contains(set.Errors, e => e.RuleId == "X-33" && e.Message.Contains("'score' twice"));
    }

    [Fact]
    public void A_second_list_of_rules_in_one_file_is_reported()
    {
        string One(string id) => "[" + Rule(id, All(Condition("commandLine", "contains", "\"mimi\"")), ",\"score\":5") + "]";
        var set = RuleEngine.ParseJson("{\"rules\":" + One("X-34") + ",\"rules\":" + One("X-35") + "}", "probe.json");

        Assert.Single(set.Rules);
        Assert.Contains(set.BlockingErrors, e => e.Message.Contains("probe.json") && e.Message.Contains("'rules' twice"));
        Assert.Equal(1, set.RejectedRules);
    }

    // ================================================================ where a rejection shows up

    private string Pack(string name, params string[] rules)
    {
        string dir = TempDir();
        File.WriteAllText(Path.Combine(dir, name), "{\"rules\":[" + string.Join(",", rules) + "]}");
        return dir;
    }

    [Fact]
    public void A_rejected_rule_is_a_warning_in_the_event_feed_naming_its_file_its_id_and_the_reason()
    {
        string good = Rule("OK-1", All(Condition("processName", "equals", "\"a.exe\"")), ",\"score\":5");
        string bad = Rule("BAD-1", All(Condition("processName", "equals", "\"a.exe\"")), ",\"score\":\"abc\"");
        string dir = Pack("10-mine.json", good, bad);
        var sink = new RecordingSink();

        var set = Composition.LoadRules(new DetectionConfig { RulesPath = dir }, new Logger(sink));

        Assert.Single(set.Rules);
        Assert.Equal(1, set.RejectedRules);
        var warn = Assert.Single(sink.Events, e => e.Level == "WARN" && e.Message.Contains("BAD-1"));
        Assert.Contains("10-mine.json", warn.Message);
        Assert.Contains("'score' must be a whole number", warn.Message);
        Assert.DoesNotContain(sink.Events, e => e.Message.Contains("OK-1"));
        Assert.Equal("1 loaded, 1 rejected and not running", Composition.DescribeRules(set));
    }

    [Fact]
    public void A_pack_that_is_not_json_is_a_warning_and_counts_as_one_rejection()
    {
        string dir = TempDir();
        File.WriteAllText(Path.Combine(dir, "00.json"), "{ nope");
        var sink = new RecordingSink();

        var set = Composition.LoadRules(new DetectionConfig { RulesPath = dir }, new Logger(sink));

        Assert.Empty(set.Rules);
        Assert.Equal(1, set.RejectedRules);
        Assert.Contains(sink.Events, e => e.Level == "WARN" && e.Message.Contains("00.json"));
    }

    [Fact]
    public void A_missing_rules_folder_is_a_warning_that_only_builtin_detections_are_running()
    {
        var sink = new RecordingSink();
        string missing = Path.Combine(TempDir(), "gone");

        var set = Composition.LoadRules(new DetectionConfig { RulesPath = missing }, new Logger(sink));

        Assert.Empty(set.Rules);
        Assert.Contains(sink.Events, e => e.Level == "WARN" && e.Message.Contains("not found"));
        Assert.Contains(sink.Events, e => e.Level == "WARN" && e.Message.Contains("builtin detections only"));
    }

    [Fact]
    public void A_duplicate_id_across_packs_is_counted_as_a_rejection_with_both_files_named()
    {
        string dir = TempDir();
        string rule = Rule("DUP-1", All(Condition("processName", "equals", "\"a.exe\"")), ",\"score\":5");
        File.WriteAllText(Path.Combine(dir, "00-a.json"), "{\"rules\":[" + rule + "]}");
        File.WriteAllText(Path.Combine(dir, "10-b.json"), "{\"rules\":[" + rule + "]}");

        var set = RuleEngine.LoadDirectory(dir);

        Assert.Single(set.Rules);
        Assert.Equal(1, set.RejectedRules);
        Assert.Contains(set.BlockingErrors, e => e.Message.Contains("00-a.json") && e.Message.Contains("10-b.json"));
    }
}

// This suite includes a wall-clock assertion with a 120 ms budget. Keep the budget intact
// and isolate it from unrelated CPU-heavy replays and map stress tests.
[CollectionDefinition("Rule timeout measurements", DisableParallelization = true)]
public sealed class RuleTimeoutMeasurements { }
