using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Small helpers: a Sigma rule around a detection block, and whether the translated rule fires on a signal.</summary>
internal static class SigmaText
{
    public static string Rule(string category, string detection, string level = "high", string head = "", string id = "test-rule")
    {
        string det = string.Join("\n", detection.Replace("\r\n", "\n").TrimEnd('\n').Split('\n').Select(l => "  " + l));
        return $"title: Test rule\nid: {id}\n{head}level: {level}\nlogsource:\n  category: {category}\n  product: windows\n" +
               $"detection:\n{det}\nfalsepositives:\n  - a test\n";
    }

    public static SigmaOutcome One(string yaml)
    {
        var result = SigmaLoader.Parse(yaml, "test.yml");
        Assert.Empty(result.Unreadable);
        return Assert.Single(result.Outcomes);
    }

    public static DetectionRule Loaded(string yaml)
    {
        var o = One(yaml);
        Assert.True(o.Loaded, "left out: " + o.Reason);
        return o.Rule!;
    }

    public static string LeftOut(string yaml)
    {
        var o = One(yaml);
        Assert.False(o.Loaded, "the rule loaded, but should have been left out");
        return o.Reason!;
    }

    public static bool Fires(DetectionRule rule, Signal s, RuleContext? ctx = null)
        => new RuleEngine(RuleSet.Of(rule)).Evaluate(s, ctx ?? RuleContext.Empty).Count > 0;

    public static Signal Start(string image, string commandLine = "", string? name = null, string? detail = null) => new()
    {
        Kind = SignalKind.ProcessStart,
        Pid = 4242,
        ParentPid = 4000,
        ProcessName = name ?? Path.GetFileName(image),
        ImagePath = image,
        CommandLine = commandLine,
        Detail = detail
    };
}

/// <summary>
/// Sigma to BruceEDR rule translation: every modifier and condition form that translates, the field table of each log
/// source, the level and tag mapping, and every reason a rule is left out. Each "fires" check runs the translated rule
/// through the real <see cref="RuleEngine"/>.
/// </summary>
public class SigmaTranslationTests
{
    private static string Proc(string detection, string level = "high") => SigmaText.Rule("process_creation", detection, level);
    private static Signal Cmd(string commandLine) => SigmaText.Start(@"C:\Windows\System32\cmd.exe", commandLine);

    // ------------------------------------------------------------------ values and modifiers

    [Fact]
    public void A_plain_value_is_a_whole_field_match_without_regard_to_case()
    {
        var rule = SigmaText.Loaded(Proc("sel:\n  CommandLine: 'whoami /all'\ncondition: sel"));
        Assert.True(SigmaText.Fires(rule, Cmd("WHOAMI /ALL")));
        Assert.False(SigmaText.Fires(rule, Cmd("whoami /all /fo csv")));
        Assert.False(SigmaText.Fires(rule, Cmd("cmd /c whoami /all")));
        var c = Assert.Single(rule.Detection[0].All);
        Assert.Equal(MatchOp.Equals, c.Op);
        Assert.False(c.CaseSensitive);
    }

    [Theory]
    [InlineData("contains", "x -enc y", true)]
    [InlineData("contains", "-ENC", true)]
    [InlineData("contains", "-en", false)]
    [InlineData("startswith", "-enc tail", true)]
    [InlineData("startswith", "head -enc", false)]
    [InlineData("endswith", "head -enc", true)]
    [InlineData("endswith", "-enc tail", false)]
    public void Contains_startswith_and_endswith_place_the_value_where_Sigma_says(string modifier, string commandLine, bool fires)
    {
        var rule = SigmaText.Loaded(Proc($"sel:\n  CommandLine|{modifier}: '-enc'\ncondition: sel"));
        Assert.Equal(fires, SigmaText.Fires(rule, Cmd(commandLine)));
        Assert.Equal(modifier switch { "contains" => MatchOp.Contains, "startswith" => MatchOp.StartsWith, _ => MatchOp.EndsWith },
            rule.Detection[0].All[0].Op);
    }

    [Theory]
    [InlineData(@"C:\Users\amy\AppData\Local\Temp\x.exe", true)]
    [InlineData(@"c:\users\BOB\appdata\roaming\deep\er\y.EXE", true)]
    [InlineData(@"C:\Users\amy\Documents\x.exe", false)]
    [InlineData(@"C:\Users\amy\AppData\x.dll", false)]
    public void Wildcards_inside_a_value_become_an_anchored_pattern(string image, bool fires)
    {
        // A backslash before a star escapes it, so a wildcard after a path separator is written \\* (Sigma's own rule).
        var rule = SigmaText.Loaded(Proc("sel:\n  Image: 'C:\\Users\\\\*\\AppData\\\\*.exe'\ncondition: sel"));
        Assert.Equal(fires, SigmaText.Fires(rule, SigmaText.Start(image)));
        Assert.Equal(MatchOp.Regex, rule.Detection[0].All[0].Op);
    }

    [Fact]
    public void A_question_mark_is_exactly_one_character()
    {
        var rule = SigmaText.Loaded(Proc("sel:\n  CommandLine: 'net? user'\ncondition: sel"));
        Assert.True(SigmaText.Fires(rule, Cmd("net1 user")));
        Assert.False(SigmaText.Fires(rule, Cmd("net user")));
        Assert.False(SigmaText.Fires(rule, Cmd("net12 user")));
    }

    [Fact]
    public void A_backslash_escapes_only_a_wildcard_or_another_backslash()
    {
        // \* is a star, \\ is one backslash, and a backslash before anything else is itself.
        var star = SigmaText.Loaded(Proc("sel:\n  CommandLine: 'echo \\*'\ncondition: sel"));
        Assert.True(SigmaText.Fires(star, Cmd("echo *")));
        Assert.False(SigmaText.Fires(star, Cmd("echo anything")));

        var doubled = SigmaText.Loaded(Proc("sel:\n  CommandLine: 'a\\\\b'\ncondition: sel"));
        Assert.True(SigmaText.Fires(doubled, Cmd(@"a\b")));
        Assert.False(SigmaText.Fires(doubled, Cmd(@"a\\b")));

        var single = SigmaText.Loaded(Proc("sel:\n  CommandLine|contains: '\\Temp\\'\ncondition: sel"));
        Assert.True(SigmaText.Fires(single, Cmd(@"run C:\Temp\x")));
        Assert.Equal(@"\Temp\", single.Detection[0].All[0].Value);
    }

    [Fact]
    public void A_list_of_values_is_any_one_of_them_and_all_makes_it_every_one()
    {
        var any = SigmaText.Loaded(Proc("sel:\n  CommandLine|contains:\n    - ' -nop '\n    - ' -w hidden '\ncondition: sel"));
        Assert.True(SigmaText.Fires(any, Cmd("powershell -nop -c x")));
        Assert.True(SigmaText.Fires(any, Cmd("powershell -w hidden -c x")));
        Assert.False(SigmaText.Fires(any, Cmd("powershell -c x")));
        Assert.Single(any.Detection);   // one condition, not one clause per value

        var all = SigmaText.Loaded(Proc("sel:\n  CommandLine|contains|all:\n    - ' -nop '\n    - ' -w hidden '\ncondition: sel"));
        Assert.True(SigmaText.Fires(all, Cmd("powershell -nop -w hidden -c x")));
        Assert.False(SigmaText.Fires(all, Cmd("powershell -nop -c x")));
        Assert.Equal(2, all.Detection[0].All.Count);
    }

    [Fact]
    public void A_list_of_exact_values_becomes_one_set()
    {
        var rule = SigmaText.Loaded(Proc("sel:\n  CommandLine:\n    - 'whoami'\n    - 'hostname'\ncondition: sel"));
        var c = Assert.Single(rule.Detection[0].All);
        Assert.Equal(MatchOp.In, c.Op);
        Assert.True(SigmaText.Fires(rule, Cmd("HOSTNAME")));
        Assert.False(SigmaText.Fires(rule, Cmd("hostname -f")));
    }

    [Fact]
    public void Re_is_a_case_sensitive_search_unless_i_says_otherwise()
    {
        var cased = SigmaText.Loaded(Proc("sel:\n  CommandLine|re: '-[Ee]nc [A-Za-z0-9+/=]{8,}'\ncondition: sel"));
        Assert.True(SigmaText.Fires(cased, Cmd("powershell -enc SQBFAFgA")));
        Assert.False(SigmaText.Fires(cased, Cmd("powershell -ENC SQBFAFgA")));
        Assert.True(cased.Detection[0].All[0].CaseSensitive);

        var insensitive = SigmaText.Loaded(Proc("sel:\n  CommandLine|re|i: 'invoke-expression'\ncondition: sel"));
        Assert.True(SigmaText.Fires(insensitive, Cmd("Invoke-Expression $x")));
    }

    [Fact]
    public void Re_m_and_s_set_the_multiline_and_dotall_flags()
    {
        var m = SigmaText.Loaded(Proc("sel:\n  CommandLine|re|m: '^second$'\ncondition: sel"));
        Assert.True(SigmaText.Fires(m, Cmd("first\nsecond\nthird")));
        var plain = SigmaText.Loaded(Proc("sel:\n  CommandLine|re: '^second$'\ncondition: sel"));
        Assert.False(SigmaText.Fires(plain, Cmd("first\nsecond\nthird")));

        var s = SigmaText.Loaded(Proc("sel:\n  CommandLine|re|s: 'a.b'\ncondition: sel"));
        Assert.True(SigmaText.Fires(s, Cmd("a\nb")));
        Assert.False(SigmaText.Fires(plain, Cmd("a\nb")));
    }

    [Fact]
    public void Cidr_matches_an_address_range_in_IPv4_and_IPv6()
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("network_connection",
            "sel:\n  DestinationIp|cidr:\n    - '10.0.0.0/8'\n    - 'fd00::/8'\ncondition: sel"));
        Signal Net(string ip) => new() { Kind = SignalKind.NetworkConnect, Pid = 1, RemoteAddress = ip, RemotePort = 443 };
        Assert.True(SigmaText.Fires(rule, Net("10.1.2.3")));
        Assert.True(SigmaText.Fires(rule, Net("fd12::1")));
        Assert.False(SigmaText.Fires(rule, Net("11.0.0.1")));
        Assert.Equal(MatchOp.CidrIn, rule.Detection[0].All[0].Op);
    }

    [Theory]
    [InlineData("tool.exe -s", true)]
    [InlineData("tool.exe /s", true)]
    [InlineData("tool.exe \u2013s", true)]
    [InlineData("tool.exe \u2014s", true)]
    [InlineData("tool.exe \u2015s", true)]
    [InlineData("tool.exe +s", false)]
    public void Windash_lets_a_switch_start_with_any_dash_or_a_slash(string commandLine, bool fires)
    {
        var rule = SigmaText.Loaded(Proc("sel:\n  CommandLine|windash|contains: ' -s'\ncondition: sel"));
        Assert.Equal(fires, SigmaText.Fires(rule, Cmd(commandLine)));
    }

    [Fact]
    public void Windash_leaves_a_dash_inside_a_word_alone()
    {
        // pySigma varies a '-' or '/' only where a word starts after it: the dash in "clear-log" stays a dash.
        var rule = SigmaText.Loaded(Proc("sel:\n  CommandLine|windash|contains: ' clear-log'\ncondition: sel"));
        Assert.True(SigmaText.Fires(rule, Cmd("wevtutil clear-log x")));
        Assert.False(SigmaText.Fires(rule, Cmd("wevtutil clear/log x")));
    }

    [Fact]
    public void Windash_with_more_than_three_switches_in_one_value_is_left_out()
    {
        string reason = SigmaText.LeftOut(Proc("sel:\n  CommandLine|windash|contains: ' -a -b -c -d'\ncondition: sel"));
        Assert.Contains("at most 3", reason);
    }

    [Fact]
    public void Exists_and_null_test_whether_the_field_has_any_text()
    {
        var has = SigmaText.Loaded(Proc("sel:\n  CommandLine|exists: true\ncondition: sel"));
        Assert.True(SigmaText.Fires(has, Cmd("x")));
        Assert.False(SigmaText.Fires(has, Cmd("")));

        var missing = SigmaText.Loaded(Proc("sel:\n  CommandLine: null\ncondition: sel"));
        Assert.True(SigmaText.Fires(missing, Cmd("")));
        Assert.False(SigmaText.Fires(missing, Cmd("x")));

        var notMissing = SigmaText.Loaded(Proc("sel:\n  CommandLine|contains: 'x'\nfilter:\n  CommandLine|exists: false\ncondition: sel and not filter"));
        Assert.Equal(MatchOp.Exists, notMissing.Detection[0].All[^1].Op);
    }

    [Fact]
    public void Cased_makes_the_match_case_sensitive()
    {
        var rule = SigmaText.Loaded(Proc("sel:\n  CommandLine|cased|contains: 'SQBFAFgA'\ncondition: sel"));
        Assert.True(SigmaText.Fires(rule, Cmd("-enc SQBFAFgA")));
        Assert.False(SigmaText.Fires(rule, Cmd("-enc sqbfafga")));
    }

    [Theory]
    [InlineData("base64offset", "base64 alignments")]
    [InlineData("base64", "base64 form")]
    [InlineData("utf16le", "UTF-16")]
    [InlineData("wide", "UTF-16")]
    [InlineData("gt", "compares numbers")]
    [InlineData("expand", "placeholders")]
    [InlineData("fieldref", "two fields")]
    [InlineData("neq", "not translated")]
    [InlineData("nosuchthing", "not a Sigma modifier")]
    public void A_modifier_that_does_not_map_exactly_leaves_the_rule_out(string modifier, string why)
    {
        string reason = SigmaText.LeftOut(Proc($"sel:\n  CommandLine|{modifier}: 'x'\ncondition: sel"));
        Assert.Contains($"'{modifier}'", reason);
        Assert.Contains(why, reason);
    }

    [Theory]
    [InlineData("CommandLine|contains|startswith: 'x'", "combines")]
    [InlineData("CommandLine|re|contains: 'x'", "combines 're'")]
    [InlineData("CommandLine|i: 'x'", "without 're'")]
    [InlineData("CommandLine|contains|contains: 'x'", "twice")]
    [InlineData("CommandLine|exists|cased: true", "combines 'exists'")]
    [InlineData("CommandLine|exists: maybe", "true or false")]
    [InlineData("CommandLine|contains: '*'", "matches any text")]
    [InlineData("CommandLine:\n    - null\n    - 'x'", "null in a list")]
    [InlineData("CommandLine: []", "empty list")]
    public void A_modifier_combination_Sigma_does_not_define_is_left_out(string item, string why)
        => Assert.Contains(why, SigmaText.LeftOut(Proc($"sel:\n  {item}\ncondition: sel")));

    // ------------------------------------------------------------------ conditions

    private static DetectionRule Three(string condition) => SigmaText.Loaded(Proc(
        "a:\n  CommandLine|contains: 'aaa'\nb:\n  CommandLine|contains: 'bbb'\nc:\n  CommandLine|contains: 'ccc'\n" +
        "condition: " + condition));

    [Theory]
    [InlineData("a and b", "aaa bbb", true)]
    [InlineData("a and b", "aaa", false)]
    [InlineData("a or b", "bbb", true)]
    [InlineData("a or b", "ccc", false)]
    [InlineData("a and not b", "aaa", true)]
    [InlineData("a and not b", "aaa bbb", false)]
    [InlineData("a and (b or c)", "aaa ccc", true)]
    [InlineData("a and (b or c)", "bbb ccc", false)]
    [InlineData("a or b and c", "aaa", true)]          // and binds tighter than or
    [InlineData("a or b and c", "bbb", false)]
    [InlineData("not a and b", "bbb", true)]           // not binds tighter than and
    [InlineData("not (a and b)", "aaa", true)]
    [InlineData("not (a and b)", "aaa bbb", false)]
    [InlineData("not not a", "aaa", true)]
    public void And_or_not_and_parentheses_mean_what_Sigma_says(string condition, string commandLine, bool fires)
        => Assert.Equal(fires, SigmaText.Fires(Three(condition), Cmd(commandLine)));

    [Fact]
    public void One_of_and_all_of_a_pattern_take_the_matching_search_identifiers()
    {
        var rule = SigmaText.Loaded(Proc(
            "selection_a:\n  CommandLine|contains: 'aaa'\nselection_b:\n  CommandLine|contains: 'bbb'\nfilter_x:\n  CommandLine|contains: 'xxx'\n" +
            "condition: 1 of selection_* and not 1 of filter*"));
        Assert.True(SigmaText.Fires(rule, Cmd("bbb")));
        Assert.False(SigmaText.Fires(rule, Cmd("bbb xxx")));

        var all = SigmaText.Loaded(Proc(
            "selection_a:\n  CommandLine|contains: 'aaa'\nselection_b:\n  CommandLine|contains: 'bbb'\ncondition: all of selection_*"));
        Assert.True(SigmaText.Fires(all, Cmd("aaa bbb")));
        Assert.False(SigmaText.Fires(all, Cmd("aaa")));
    }

    [Fact]
    public void Them_means_every_search_identifier_not_starting_with_an_underscore()
    {
        const string body = "a:\n  CommandLine|contains: 'aaa'\nb:\n  CommandLine|contains: 'bbb'\n_helper:\n  CommandLine|contains: 'zzz'\n";
        var one = SigmaText.Loaded(Proc(body + "condition: 1 of them"));
        Assert.True(SigmaText.Fires(one, Cmd("aaa")));
        Assert.False(SigmaText.Fires(one, Cmd("zzz")));

        var all = SigmaText.Loaded(Proc(body + "condition: all of them"));
        Assert.True(SigmaText.Fires(all, Cmd("aaa bbb")));   // _helper is not part of "them"
        Assert.False(SigmaText.Fires(all, Cmd("aaa")));
    }

    [Fact]
    public void A_list_of_maps_is_any_one_of_them_and_a_list_of_conditions_is_any_one_of_them()
    {
        var maps = SigmaText.Loaded(Proc("sel:\n  - CommandLine|contains: 'aaa'\n  - CommandLine|contains: 'bbb'\ncondition: sel"));
        Assert.True(SigmaText.Fires(maps, Cmd("bbb")));
        Assert.False(SigmaText.Fires(maps, Cmd("ccc")));

        var conditions = SigmaText.Loaded(Proc("a:\n  CommandLine|contains: 'aaa'\nb:\n  CommandLine|contains: 'bbb'\ncondition:\n  - a\n  - b"));
        Assert.True(SigmaText.Fires(conditions, Cmd("bbb")));
    }

    [Fact]
    public void Fields_in_one_map_must_all_match()
    {
        var rule = SigmaText.Loaded(Proc("sel:\n  Image|endswith: '\\powershell.exe'\n  CommandLine|contains: ' -enc '\ncondition: sel"));
        Assert.True(SigmaText.Fires(rule, SigmaText.Start(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell -enc x")));
        Assert.False(SigmaText.Fires(rule, Cmd("cmd -enc x")));
    }

    [Fact]
    public void A_condition_that_only_says_what_is_not_there_fires_on_every_other_signal_of_its_kind()
    {
        var rule = SigmaText.Loaded(Proc("filter:\n  CommandLine|contains: 'safe'\ncondition: not filter"));
        Assert.True(SigmaText.Fires(rule, Cmd("anything")));
        Assert.False(SigmaText.Fires(rule, Cmd("safe")));
        Assert.False(SigmaText.Fires(rule, new Signal { Kind = SignalKind.DnsQuery, Pid = 1, Domain = "x.example" }));
    }

    [Fact]
    public void A_not_over_several_fields_becomes_several_clauses_and_too_many_is_left_out()
    {
        var two = SigmaText.Loaded(Proc(
            "sel:\n  CommandLine|contains: 'run'\nfilter:\n  Image|endswith: '\\a.exe'\n  CommandLine|contains: 'ok'\ncondition: sel and not filter"));
        Assert.Equal(2, two.Detection.Count);
        Assert.True(SigmaText.Fires(two, SigmaText.Start(@"C:\a.exe", "run")));
        Assert.False(SigmaText.Fires(two, SigmaText.Start(@"C:\a.exe", "run ok")));
        Assert.True(SigmaText.Fires(two, SigmaText.Start(@"C:\b.exe", "run ok")));

        // Nine two-field filters: 2^9 = 512 clauses, past the limit.
        var body = new System.Text.StringBuilder("sel:\n  CommandLine|contains: 'run'\n");
        for (int i = 0; i < 9; i++) body.Append($"filter_{i}:\n  Image|endswith: '\\f{i}.exe'\n  CommandLine|contains: 'ok{i}'\n");
        body.Append("condition: sel and not 1 of filter_*");
        Assert.Contains("more than 256 alternatives", SigmaText.LeftOut(Proc(body.ToString())));
    }

    [Theory]
    [InlineData("sel | count() by Image > 5", "aggregates")]
    [InlineData("sel near other", "near")]
    [InlineData("2 of sel*", "only '1 of' and 'all of'")]
    [InlineData("sel and missing", "does not define")]
    [InlineData("1 of nomatch_*", "matches no search identifier")]
    [InlineData("sel*", "needs '1 of' or 'all of'")]
    [InlineData("(sel", "never closed")]
    [InlineData("sel)", "where it should end")]
    [InlineData("sel and", "ends where it expects")]
    public void A_condition_that_does_not_translate_leaves_the_rule_out(string condition, string why)
        => Assert.Contains(why, SigmaText.LeftOut(Proc("sel:\n  CommandLine|contains: 'x'\ncondition: " + condition)));

    [Fact]
    public void A_condition_that_nests_too_deep_is_left_out_instead_of_overflowing_the_stack()
    {
        const string sel = "sel:\n  CommandLine|contains: 'x'\ncondition: ";
        Assert.Contains("deeper than 64", SigmaText.LeftOut(Proc(sel + new string('(', 2000) + "sel" + new string(')', 2000))));
        Assert.Contains("deeper than 64", SigmaText.LeftOut(Proc(sel + string.Concat(Enumerable.Repeat("not ", 60_000)) + "sel")));
        Assert.True(SigmaText.Fires(SigmaText.Loaded(Proc(sel + new string('(', 10) + "not not sel" + new string(')', 10))), Cmd("x")));
        // Beside each other is not inside each other: a long flat condition still loads.
        Assert.True(SigmaText.Fires(SigmaText.Loaded(Proc(sel + string.Join(" or ", Enumerable.Repeat("(not not sel)", 100)))), Cmd("x")));
    }

    [Fact]
    public void A_filter_on_the_folder_or_the_user_stays_silent_when_the_signal_does_not_carry_it()
    {
        var folder = SigmaText.Loaded(Proc("sel:\n  Image|endswith: '\\schtasks.exe'\nfilter:\n  Image|startswith: 'C:\\Windows\\System32\\'\ncondition: sel and not filter"));
        Assert.False(SigmaText.Fires(folder, SigmaText.Start("schtasks.exe")));
        Assert.False(SigmaText.Fires(folder, SigmaText.Start(@"C:\Windows\System32\schtasks.exe")));
        Assert.True(SigmaText.Fires(folder, SigmaText.Start(@"C:\Users\a\AppData\Local\Temp\schtasks.exe")));
        Assert.True(SigmaText.Fires(folder, SigmaText.Start(@"\\srv\share\schtasks.exe")));

        var user = SigmaText.Loaded(Proc("sel:\n  CommandLine|contains: 'x'\nfilter:\n  User|contains: 'AUTHORI'\ncondition: sel and not filter"));
        Assert.False(SigmaText.Fires(user, Cmd("x")));
        Assert.False(SigmaText.Fires(user, Cmd("x") with { User = @"NT AUTHORITY\SYSTEM" }));
        Assert.True(SigmaText.Fires(user, Cmd("x") with { User = @"CORP\amy" }));
    }

    [Theory]
    [InlineData("contains: '\\CurrentControlSet\\Services\\'", @"HKLM\SYSTEM\ControlSet001\Services\Upd", "ImagePath", true)]
    [InlineData("startswith: 'HKLM\\System\\CurrentControlSet\\Control\\Lsa'", @"HKLM\SYSTEM\ControlSet002\Control\Lsa", "RunAsPPL", true)]
    [InlineData("endswith: '\\command\\(Default)'", @"HKU\S-1-5-21-1-2-3-1001\Software\Classes\ms-settings\shell\open\command", null, true)]
    [InlineData("contains: '\\CurrentControlSet\\'", @"HKLM\SYSTEM\ControlSet001x\Services\Upd", "ImagePath", false)]
    [InlineData("endswith: '\\(Default)'", @"HKLM\SOFTWARE\X", "Named", false)]
    public void A_registry_rule_written_for_Sysmon_matches_the_key_as_the_live_monitor_names_it(string test, string key, string? value, bool fires)
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("registry_set", $"sel:\n  TargetObject|{test}\ncondition: sel"));
        var live = new Signal { Kind = SignalKind.RegistryWrite, Pid = 7, RegistryKey = value is null ? key : key + "\\" + value, RegistryValue = value, Detail = "set-value" };
        Assert.Equal(fires, SigmaText.Fires(rule, live));
    }

    // ------------------------------------------------------------------ fields per log source

    [Theory]
    [InlineData("process_creation", SignalKind.ProcessStart)]
    [InlineData("file_event", SignalKind.FileCreate)]
    [InlineData("file_delete", SignalKind.FileDelete)]
    [InlineData("network_connection", SignalKind.NetworkConnect)]
    [InlineData("dns_query", SignalKind.DnsQuery)]
    [InlineData("image_load", SignalKind.ImageLoad)]
    [InlineData("process_access", SignalKind.ProcessAccess)]
    [InlineData("registry_event", SignalKind.RegistryWrite)]
    [InlineData("registry_set", SignalKind.RegistryWrite)]
    [InlineData("registry_add", SignalKind.RegistryWrite)]
    [InlineData("registry_delete", SignalKind.RegistryWrite)]
    public void Each_log_source_becomes_one_signal_kind(string category, SignalKind kind)
    {
        string field = category == "process_access" ? "SourceImage" : "Image";
        var rule = SigmaText.Loaded(SigmaText.Rule(category, $"sel:\n  {field}|endswith: '\\x.exe'\ncondition: sel"));
        Assert.Equal(new[] { kind.ToString() }, rule.Kinds);
    }

    [Fact]
    public void Process_creation_maps_image_command_line_parent_and_user()
    {
        var rule = SigmaText.Loaded(Proc(
            "sel:\n  Image: 'C:\\Windows\\System32\\cmd.exe'\n  CommandLine|contains: 'x'\n  ParentImage|endswith: '\\winword.exe'\n  User: 'CORP\\amy'\ncondition: sel"));
        var fields = rule.Detection[0].All.Select(c => c.Field).ToArray();
        Assert.Equal(new[] { "imagePath", "commandLine", "parentName", "user" }, fields);
        var s = SigmaText.Start(@"C:\Windows\System32\cmd.exe", "x") with { User = @"corp\AMY" };
        Assert.True(SigmaText.Fires(rule, s, new RuleContext { ParentName = "WINWORD.EXE" }));
        Assert.False(SigmaText.Fires(rule, s, new RuleContext { ParentName = "explorer.exe" }));
    }

    [Fact]
    public void An_image_that_only_names_the_file_matches_the_process_name_so_it_fires_when_only_the_name_is_known()
    {
        // The kernel's process-start event names only the file; "ends with \cmd.exe" is the same test as "is named cmd.exe".
        var rule = SigmaText.Loaded(Proc("sel:\n  Image|endswith: '\\cmd.exe'\ncondition: sel"));
        var c = Assert.Single(rule.Detection[0].All);
        Assert.Equal(("processName", MatchOp.Equals, "cmd.exe"), (c.Field, c.Op, c.Value));
        Assert.True(SigmaText.Fires(rule, SigmaText.Start("cmd.exe")));
        Assert.True(SigmaText.Fires(rule, SigmaText.Start(@"C:\Windows\System32\CMD.EXE")));
        Assert.False(SigmaText.Fires(rule, SigmaText.Start(@"C:\Windows\System32\notcmd.exe")));

        var suffix = SigmaText.Loaded(Proc("sel:\n  Image|endswith: 'md.exe'\ncondition: sel"));
        Assert.Equal(("processName", MatchOp.EndsWith), (suffix.Detection[0].All[0].Field, suffix.Detection[0].All[0].Op));
        Assert.True(SigmaText.Fires(suffix, SigmaText.Start(@"C:\x\cmd.exe")));

        var path = SigmaText.Loaded(Proc("sel:\n  Image|endswith: '\\System32\\cmd.exe'\ncondition: sel"));
        Assert.Equal("imagePath", path.Detection[0].All[0].Field);

        var mixed = SigmaText.Loaded(Proc("sel:\n  Image|endswith:\n    - '\\cmd.exe'\n    - '\\System32\\pwsh.exe'\ncondition: sel"));
        Assert.True(SigmaText.Fires(mixed, SigmaText.Start("cmd.exe")));
        Assert.True(SigmaText.Fires(mixed, SigmaText.Start(@"C:\Windows\System32\pwsh.exe")));
        Assert.False(SigmaText.Fires(mixed, SigmaText.Start(@"C:\Tools\pwsh.exe")));
    }

    [Fact]
    public void For_other_kinds_image_is_the_process_that_acted_read_from_its_profile()
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("file_event", "sel:\n  Image|endswith: '\\powershell.exe'\n  TargetFilename|endswith: '.ps1'\ncondition: sel"));
        var write = new Signal { Kind = SignalKind.FileCreate, Pid = 7, FilePath = @"C:\Users\a\x.ps1", Detail = "create" };
        Assert.True(SigmaText.Fires(rule, write, new RuleContext { ProcessName = "powershell.exe" }));
        Assert.False(SigmaText.Fires(rule, write, new RuleContext { ProcessName = "notepad.exe" }));
    }

    [Theory]
    [InlineData("ParentImage|contains: '\\AppData\\'")]
    [InlineData("ParentImage: 'C:\\Windows\\explorer.exe'")]
    [InlineData("ParentImage|re: 'explorer'")]
    public void A_parent_path_that_is_more_than_a_file_name_is_left_out(string item)
        => Assert.Contains("parent", SigmaText.LeftOut(Proc($"sel:\n  {item}\ncondition: sel")));

    [Fact]
    public void File_event_matches_a_creation_and_never_a_plain_open()
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("file_event", "sel:\n  TargetFilename|endswith: '.lnk'\ncondition: sel"));
        Signal F(string? detail) => new() { Kind = SignalKind.FileCreate, Pid = 3, FilePath = @"C:\x\a.lnk", Detail = detail };
        Assert.True(SigmaText.Fires(rule, F("create")));
        Assert.True(SigmaText.Fires(rule, F(null)));
        Assert.False(SigmaText.Fires(rule, F("open")));
        Assert.False(SigmaText.Fires(rule, F("dir")));
    }

    [Fact]
    public void Process_creation_never_matches_the_list_of_processes_already_running()
    {
        var rule = SigmaText.Loaded(Proc("sel:\n  Image|endswith: '\\cmd.exe'\ncondition: sel"));
        Assert.False(SigmaText.Fires(rule, SigmaText.Start("cmd.exe", detail: ProcessRundown.Detail)));
    }

    [Fact]
    public void File_delete_matches_the_deleted_file()
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("file_delete", "sel:\n  TargetFilename|startswith: 'C:\\Windows\\Prefetch\\'\ncondition: sel"));
        Assert.True(SigmaText.Fires(rule, new Signal { Kind = SignalKind.FileDelete, Pid = 3, FilePath = @"C:\Windows\Prefetch\X.pf", Detail = "delete" }));
        Assert.Equal("filePath", rule.Detection[0].All[0].Field);
    }

    [Fact]
    public void Network_connection_maps_the_address_and_port_and_initiated_true_always_holds()
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("network_connection",
            "sel:\n  DestinationIp|startswith: '203.0.113.'\n  DestinationPort: 4444\n  Initiated: 'true'\ncondition: sel"));
        Assert.Equal(new[] { "remoteAddress", "remotePort" }, rule.Detection[0].All.Select(c => c.Field));
        Assert.True(SigmaText.Fires(rule, new Signal { Kind = SignalKind.NetworkConnect, Pid = 1, RemoteAddress = "203.0.113.7", RemotePort = 4444 }));
        Assert.False(SigmaText.Fires(rule, new Signal { Kind = SignalKind.NetworkConnect, Pid = 1, RemoteAddress = "203.0.113.7", RemotePort = 443 }));

        Assert.Contains("never be true", SigmaText.LeftOut(SigmaText.Rule("network_connection",
            "sel:\n  DestinationPort: 4444\n  Initiated: 'false'\ncondition: sel")));
    }

    [Fact]
    public void Dns_query_maps_the_name()
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("dns_query", "sel:\n  QueryName|endswith: '.onion'\ncondition: sel"));
        Assert.True(SigmaText.Fires(rule, new Signal { Kind = SignalKind.DnsQuery, Pid = 1, Domain = "abc.onion" }));
        Assert.Equal("domain", rule.Detection[0].All[0].Field);
    }

    [Fact]
    public void Image_load_maps_the_loaded_image_and_the_loading_process()
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("image_load",
            "sel:\n  ImageLoaded|endswith: '\\dbghelp.dll'\n  Image|endswith: '\\rundll32.exe'\ncondition: sel"));
        var load = new Signal { Kind = SignalKind.ImageLoad, Pid = 1, FilePath = @"C:\Windows\System32\dbghelp.dll" };
        Assert.True(SigmaText.Fires(rule, load, new RuleContext { ProcessName = "rundll32.exe" }));
        Assert.False(SigmaText.Fires(rule, load, new RuleContext { ProcessName = "svchost.exe" }));
    }

    [Fact]
    public void Process_access_maps_an_exact_access_mask_and_the_source_image()
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("process_access",
            "sel:\n  SourceImage|endswith: '\\evil.exe'\n  GrantedAccess:\n    - '0x1010'\n    - 0x1fffff\ncondition: sel"));
        Signal A(uint mask) => new() { Kind = SignalKind.ProcessAccess, Pid = 1, TargetPid = 600, DesiredAccess = mask };
        var ctx = new RuleContext { ProcessName = "evil.exe" };
        Assert.True(SigmaText.Fires(rule, A(0x1010), ctx));
        Assert.True(SigmaText.Fires(rule, A(0x1FFFFF), ctx));
        Assert.False(SigmaText.Fires(rule, A(0x1410), ctx));   // contains the bits of 0x1010, but is not 0x1010

        Assert.Contains("exact access masks", SigmaText.LeftOut(SigmaText.Rule("process_access", "sel:\n  GrantedAccess|endswith: '10'\ncondition: sel")));
        Assert.Contains("target's process id", SigmaText.LeftOut(SigmaText.Rule("process_access", "sel:\n  TargetImage|endswith: '\\lsass.exe'\ncondition: sel")));
    }

    [Theory]
    [InlineData("registry_event", "set-value", true)]
    [InlineData("registry_event", "delete-key", true)]
    [InlineData("registry_set", "set-value", true)]
    [InlineData("registry_set", "create-key", false)]
    [InlineData("registry_add", "create-key", true)]
    [InlineData("registry_add", "set-value", false)]
    [InlineData("registry_delete", "delete-value", true)]
    [InlineData("registry_delete", "delete-key", true)]
    [InlineData("registry_delete", "set-value", false)]
    public void Registry_categories_are_the_operation_the_registry_monitor_reports(string category, string detail, bool fires)
    {
        var rule = SigmaText.Loaded(SigmaText.Rule(category, "sel:\n  TargetObject|contains: '\\CurrentVersion\\Run\\'\ncondition: sel"));
        var s = new Signal { Kind = SignalKind.RegistryWrite, Pid = 1, RegistryKey = @"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Updater", Detail = detail };
        Assert.Equal(fires, SigmaText.Fires(rule, s));
    }

    [Fact]
    public void Registry_event_type_maps_to_the_operation_the_monitor_and_the_replay_report()
    {
        var rule = SigmaText.Loaded(SigmaText.Rule("registry_event", "sel:\n  TargetObject|contains: '\\Run\\'\n  EventType:\n    - SetValue\n    - DeleteValue\ncondition: sel"));
        var c = rule.Detection[0].All[1];
        Assert.Equal(("detail", MatchOp.In), (c.Field, c.Op));
        Assert.Equal(new[] { "set-value", "delete-value" }, c.Values);
        var rename = SigmaText.Loaded(SigmaText.Rule("registry_event", "sel:\n  EventType: RenameKey\ncondition: sel"));
        Assert.Equal("rename-key", rename.Detection[0].All[0].Value);
        Assert.Contains("operations BruceEDR sees", SigmaText.LeftOut(SigmaText.Rule("registry_event", "sel:\n  EventType: Frobnicate\ncondition: sel")));
        Assert.Contains("data written", SigmaText.LeftOut(SigmaText.Rule("registry_set", "sel:\n  Details|contains: 'powershell'\ncondition: sel")));
    }

    [Theory]
    [InlineData("process_creation", "OriginalFileName: 'cmd.exe'", "version resource")]
    [InlineData("process_creation", "Hashes|contains: 'SHA256='", "hashes")]
    [InlineData("process_creation", "ParentCommandLine|contains: 'x'", "parent")]
    [InlineData("process_creation", "IntegrityLevel: High", "integrity level")]
    [InlineData("network_connection", "DestinationHostname|endswith: '.ru'", "host name")]
    [InlineData("dns_query", "QueryResults|contains: '1.2.3.4'", "answer")]
    [InlineData("image_load", "Signed: 'false'", "signature")]
    [InlineData("process_creation", "Fancy: 'x'", "no field for it in process_creation")]
    [InlineData("process_creation", "TargetFilename: 'x'", "no field for it in process_creation")]
    public void A_field_BruceEDR_has_nothing_to_compare_with_leaves_the_rule_out(string category, string item, string why)
    {
        string reason = SigmaText.LeftOut(SigmaText.Rule(category, $"sel:\n  {item}\ncondition: sel"));
        Assert.Contains(why, reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_untranslatable_field_in_a_filter_leaves_the_whole_rule_out_rather_than_firing_more_widely()
    {
        // Dropping the filter would make the rule fire on what the filter excludes; dropping the branch, on less.
        Assert.Contains("OriginalFileName", SigmaText.LeftOut(Proc(
            "sel:\n  Image|endswith: '\\rundll32.exe'\nfilter:\n  OriginalFileName: 'x.dll'\ncondition: sel and not filter")));
        Assert.Contains("OriginalFileName", SigmaText.LeftOut(Proc(
            "sel_img:\n  - Image|endswith: '\\rundll32.exe'\n  - OriginalFileName: 'RUNDLL32.EXE'\ncondition: sel_img")));
    }

    [Fact]
    public void A_search_identifier_the_condition_does_not_use_does_not_matter()
    {
        var rule = SigmaText.Loaded(Proc("sel:\n  CommandLine|contains: 'x'\nunused:\n  OriginalFileName: 'y'\ncondition: sel"));
        Assert.Single(rule.Detection);
    }

    // ------------------------------------------------------------------ level, tags, metadata

    [Theory]
    [InlineData("informational", 5)]
    [InlineData("low", 15)]
    [InlineData("medium", 30)]
    [InlineData("high", 45)]
    [InlineData("critical", 60)]
    public void The_level_sets_the_severity_and_the_score(string level, int score)
    {
        var rule = SigmaText.Loaded(Proc("sel:\n  CommandLine: 'x'\ncondition: sel", level));
        Assert.Equal(level, rule.Severity);
        Assert.Equal(score, rule.Score);
        Assert.Equal(score, SigmaLevels.ScoreFor(level));
        Assert.True(score < 70, "one Sigma rule alone must stay below the default contain line");
    }

    [Fact]
    public void A_missing_or_unknown_level_leaves_the_rule_out()
    {
        Assert.Contains("is not a Sigma level", SigmaText.LeftOut(Proc("sel:\n  CommandLine: 'x'\ncondition: sel", "severe")));
        string noLevel = SigmaText.Rule("process_creation", "sel:\n  CommandLine: 'x'\ncondition: sel").Replace("level: high\n", "");
        Assert.Contains("no level", SigmaText.LeftOut(noLevel));
    }

    [Fact]
    public void Attack_technique_tags_become_techniques_and_the_rest_are_kept_for_the_explainer()
    {
        string head = "status: test\ndescription: Why it matters\nauthor: A. Author\nreferences:\n  - https://example.org/a\n" +
                      "tags:\n  - attack.execution\n  - attack.t1059.001\n  - attack.T1027\n  - cve.2021-44228\n";
        var outcome = SigmaText.One(SigmaText.Rule("process_creation", "sel:\n  CommandLine: 'x'\ncondition: sel", head: head, id: "0f4bd7c2-1b5e-4e44-8c43-3d6b1d1b2f00"));
        var rule = outcome.Rule!;
        Assert.Equal(new[] { "T1059.001", "T1027" }, rule.Techniques);
        Assert.Equal("sigma-0f4bd7c2-1b5e-4e44-8c43-3d6b1d1b2f00", rule.Id);
        Assert.Equal("0f4bd7c2-1b5e-4e44-8c43-3d6b1d1b2f00", outcome.SigmaId);
        Assert.Equal("Test rule", rule.Title);
        Assert.Equal("Why it matters", rule.Description);
        Assert.Equal("A. Author", rule.Author);
        Assert.Equal(new[] { "https://example.org/a" }, rule.References);
        Assert.Equal(new[] { "a test" }, rule.FalsePositives);
        Assert.True(rule.OncePerProcess);

        var explained = new ReasonExplainer(RuleSet.Of(rule)).Explain(rule.Id, 45, "x", rule.Techniques);
        Assert.Equal("Why it matters", explained.Description);
        Assert.Equal("Test rule", explained.Title);
    }

    [Fact]
    public void A_rule_with_no_id_is_named_after_its_file()
    {
        string yaml = SigmaText.Rule("process_creation", "sel:\n  CommandLine: 'x'\ncondition: sel").Replace("id: test-rule\n", "");
        var o = Assert.Single(SigmaLoader.Parse(yaml, "my rule.yml").Outcomes);
        Assert.Equal("sigma-my-rule", o.Rule!.Id);
    }

    // ------------------------------------------------------------------ whole rules left out

    [Theory]
    [InlineData("correlation:\n  type: event_count\n", "correlation rule")]
    [InlineData("action: global\n", "rule collection")]
    [InlineData("status: deprecated\n", "deprecated")]
    [InlineData("status: unsupported\n", "unsupported")]
    public void A_rule_kind_BruceEDR_cannot_run_is_left_out(string head, string why)
        => Assert.Contains(why, SigmaText.LeftOut(SigmaText.Rule("process_creation", "sel:\n  CommandLine: 'x'\ncondition: sel", head: head)));

    [Fact]
    public void A_timeframe_is_left_out()
        => Assert.Contains("timeframe", SigmaText.LeftOut(Proc("sel:\n  CommandLine: 'x'\ntimeframe: 5m\ncondition: sel")));

    [Theory]
    [InlineData("sel:\n  - 'mimikatz'\n  - 'sekurlsa'\ncondition: sel", "keywords")]
    [InlineData("sel: 'mimikatz'\ncondition: sel", "keyword")]
    [InlineData("sel:\n  '|contains': 'mimikatz'\ncondition: sel", "keywords")]
    [InlineData("sel:\n  - CommandLine: 'x'\n  - 'mimikatz'\ncondition: sel", "mixes")]
    [InlineData("sel:\n  CommandLine: 'x'", "no condition")]
    public void Keyword_searches_and_broken_detections_are_left_out(string detection, string why)
        => Assert.Contains(why, SigmaText.LeftOut(Proc(detection)));

    [Theory]
    [InlineData("  category: process_creation\n  product: linux\n", "product 'linux'")]
    [InlineData("  category: process_creation\n", "no product")]
    [InlineData("  product: windows\n  service: security\n", "'security' service")]
    [InlineData("  category: ps_script\n  product: windows\n", "no signal for the logsource category 'ps_script'")]
    [InlineData("  category: pipe_created\n  product: windows\n", "no signal for the logsource category 'pipe_created'")]
    public void A_log_source_BruceEDR_has_no_signal_for_is_left_out(string logsource, string why)
    {
        string yaml = $"title: T\nid: t\nlevel: low\nlogsource:\n{logsource}detection:\n  sel:\n    CommandLine: 'x'\n  condition: sel\n";
        Assert.Contains(why, SigmaText.LeftOut(yaml));
    }

    [Fact]
    public void A_document_without_a_title_or_that_is_not_a_mapping_is_left_out()
    {
        string noTitle = SigmaText.Rule("process_creation", "sel:\n  CommandLine: 'x'\ncondition: sel").Replace("title: Test rule\n", "");
        Assert.Contains("no title", SigmaText.LeftOut(noTitle));
        Assert.Contains("not a Sigma rule", SigmaText.LeftOut("- just\n- a list\n"));
    }

    [Fact]
    public void A_translated_rule_that_fails_the_engines_own_checks_is_left_out()
    {
        // ".*" matches every command line: the rule engine refuses such a pattern, so the Sigma rule is left out with that reason.
        Assert.Contains("fails BruceEDR's rule checks", SigmaText.LeftOut(Proc("sel:\n  CommandLine|re: '.*'\ncondition: sel")));
        Assert.Contains("fails BruceEDR's rule checks", SigmaText.LeftOut(Proc("sel:\n  CommandLine|re: '([a-'\ncondition: sel")));
    }

    [Fact]
    public void Every_rule_left_out_has_a_reason_and_every_rule_loaded_has_none()
    {
        string yaml = Proc("sel:\n  CommandLine: 'x'\ncondition: sel") + "---\n" + Proc("sel:\n  CommandLine|base64: 'x'\ncondition: sel").Replace("test-rule", "other");
        var result = SigmaLoader.Parse(yaml, "two.yml");
        Assert.Equal(2, result.Outcomes.Count);
        Assert.Null(result.Outcomes[0].Reason);
        Assert.False(string.IsNullOrWhiteSpace(result.Outcomes[1].Reason));
        Assert.Equal(1, result.Outcomes[1].Document);
        Assert.Equal("1 loaded, 1 left out", result.Describe());
    }
}
