using System.Text.Json;
using BruceEDR.Configuration;
using BruceEDR.Scout;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Validation of the <c>scout</c> section: every error and warning, and that validation never drops a rule.</summary>
public class ScoutConfigTests
{
    internal static ScoutStepConfig Step(string id, string action, int after = 0) => new() { Id = id, Action = action, AfterSeconds = after };

    internal static ScoutRuleConfig Rule(string id, string[] names, params ScoutStepConfig[] steps)
        => new() { Id = id, Mode = ScoutModes.DryRun, Names = names, Steps = steps };

    internal static ScoutConfig Config(params ScoutRuleConfig[] rules) => new() { Mode = ScoutModes.DryRun, Rules = rules };

    private static IReadOnlyList<ScoutIssue> V(ScoutConfig c, ScoutValidationContext? ctx = null) => ScoutValidation.Validate(c, ctx);

    private static void HasError(IReadOnlyList<ScoutIssue> issues, string contains, string? rule = null)
        => Assert.Contains(issues, i => i.Severity == ScoutIssueSeverity.Error && i.Message.Contains(contains, StringComparison.OrdinalIgnoreCase)
                                        && (rule is null || i.RuleId == rule));

    private static void HasWarning(IReadOnlyList<ScoutIssue> issues, string contains)
        => Assert.Contains(issues, i => i.Severity == ScoutIssueSeverity.Warning && i.Message.Contains(contains, StringComparison.OrdinalIgnoreCase));

    [Fact]
    public void A_clean_rule_has_no_issue()
    {
        var c = Config(Rule("r1", new[] { "mimikatz.exe" }, Step("s1", "Notify"), Step("s2", "Suspend"), Step("s3", "Kill")));
        Assert.Empty(V(c));
    }

    [Theory]
    [InlineData("C:\\tools\\mimikatz.exe")]
    [InlineData("mimi*.exe")]
    [InlineData("mimikatz.exe.")]
    [InlineData("mimikatz.exe ")]
    [InlineData("a|b.exe")]
    [InlineData("")]
    public void A_name_that_is_not_a_bare_file_name_is_an_error(string name)
    {
        var issues = V(Config(Rule("r1", new[] { name }, Step("s1", "Log"))));
        Assert.Contains(issues, i => i.Severity == ScoutIssueSeverity.Error && i.Field == "names" && i.RuleId == "r1");
    }

    [Fact]
    public void Ids_actions_and_counts_are_checked()
    {
        HasError(V(Config(Rule("", new[] { "a.exe" }, Step("s1", "Log")))), "has no id");
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, Step("s1", "Log")), Rule("R1", new[] { "b.exe" }, Step("s1", "Log")))), "used by another rule");
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, Step("s1", "Log"), Step("S1", "Log")))), "used by another step");
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, Step("", "Log")))), "has no id");
        HasError(V(Config(Rule("r1", Array.Empty<string>(), Step("s1", "Log")))), "watches no names");
        HasError(V(Config(Rule("r1", Enumerable.Range(0, 201).Select(i => $"n{i}.exe").ToArray(), Step("s1", "Log")))), "at most 200");
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, Enumerable.Range(0, 21).Select(i => Step("s" + i, "Log")).ToArray()))), "at most 20");
        HasError(V(Config(Enumerable.Range(0, 101).Select(i => Rule("r" + i, new[] { "a.exe" }, Step("s1", "Log"))).ToArray())), "at most 100");
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, Step("s1", "Kil")))), "did you mean 'Kill'");
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, Step("s1", "Log", 3601)))), "afterSeconds");
        var msg = Step("s1", "MessageUser"); msg.Message = new string('x', 501);
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, msg))), "at most 500");
        var mode = Rule("r1", new[] { "a.exe" }, Step("s1", "Log")); mode.Mode = "armd";
        HasError(V(Config(mode)), "did you mean 'armed'");
        var sessions = Step("s1", "LockSession"); sessions.Sessions = "everyone";
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, sessions))), "sessions");
        var dump = Step("s1", "MemoryDump"); dump.MaxMegabytes = 4096;
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, dump))), "maxMegabytes");
    }

    [Fact]
    public void Global_settings_are_checked_and_pulled_into_range()
    {
        var c = new ScoutConfig { Mode = "arm", CooldownSeconds = -1, MaxHostActionRunsPerHour = 50 };
        var issues = V(c);
        HasError(issues, "'scout.mode' is 'arm'");
        HasError(issues, "scout.cooldownSeconds");
        HasError(issues, "scout.maxHostActionRunsPerHour");

        var cfg = new BruceConfig { Scout = c };
        var found = new List<ConfigIssue>();
        cfg.ClampAndValidate(found);
        Assert.Equal(ScoutModes.Off, cfg.Scout.Mode);
        Assert.Equal(0, cfg.Scout.CooldownSeconds);
        Assert.Equal(20, cfg.Scout.MaxHostActionRunsPerHour);
        Assert.Contains(found, i => i.IsError && i.Message.Contains("scout.mode"));
    }

    [Fact]
    public void A_protected_or_own_name_may_only_alert()
    {
        HasError(V(Config(Rule("r1", new[] { "lsass.exe" }, Step("s1", "Kill")))), "protected Windows name");
        HasError(V(Config(Rule("r1", new[] { "BruceEDR.exe" }, Step("s1", "Suspend")))), "protected Windows name");
        Assert.DoesNotContain(V(Config(Rule("r1", new[] { "lsass.exe" }, Step("s1", "Notify"), Step("s2", "MessageUser")))),
            i => i.Severity == ScoutIssueSeverity.Error);
    }

    [Fact]
    public void BlockImage_is_refused_for_the_tools_windows_needs()
    {
        var c = Config(Rule("r1", new[] { "cmd.exe" }, Step("s1", "BlockImage")));
        c.AllowHostActions = true;
        HasError(V(c), "BlockImage would stop every start of cmd.exe");
    }

    [Theory]
    [InlineData("", "needs 'command'")]
    [InlineData("collect.vbs", "not a .exe")]
    [InlineData("sub\\collect.ps1", "neither a bare file name")]
    [InlineData("\\\\server\\share\\collect.ps1", "network or device path")]
    [InlineData("\\\\?\\C:\\collect.ps1", "network or device path")]
    [InlineData("C:\\tools\\collect.ps1:hidden.ps1", "alternate data stream")]
    [InlineData("C:\\tools\\..\\collect.ps1", "'..' parts")]
    public void RunCommand_shapes_are_refused(string command, string expected)
    {
        var s = Step("s1", "RunCommand"); s.Command = command;
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, s))), expected);
    }

    [Fact]
    public void RunCommand_arguments_are_checked()
    {
        var s = Step("s1", "RunCommand"); s.Command = "collect.cmd"; s.Arguments = new[] { "ok", "a&b" };
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, s))), "cmd.exe would read as a command");
        s.Arguments = Enumerable.Repeat("x", 33).ToArray();
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, s))), "at most 32");
        s.Arguments = new[] { new string('x', 1025) };
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, s))), "at most 1024");
        s.Arguments = new[] { "a\nb" };
        HasError(V(Config(Rule("r1", new[] { "a.exe" }, s))), "control character");
        // A PowerShell script's arguments are passed as argv, not re-parsed by cmd.exe.
        var ps = Step("s1", "RunCommand"); ps.Command = "collect.ps1"; ps.Arguments = new[] { "a&b" };
        Assert.DoesNotContain(V(Config(Rule("r1", new[] { "a.exe" }, ps))), i => i.Severity == ScoutIssueSeverity.Error);
    }

    [Fact]
    public void Warnings_name_what_will_be_skipped_or_fail()
    {
        var run = Step("s9", "RunCommand", 10); run.Command = "collect.ps1";
        var c = Config(Rule("r1", new[] { "a.exe" }, Step("s1", "IsolateHost"), run));
        var issues = V(c, new ScoutValidationContext { IsolationAllowlistEmpty = true, CommandFileProblem = _ => "the file does not exist" });
        HasWarning(issues, "'scout.allowHostActions' is false, so it will be skipped");
        HasWarning(issues, "'scout.allowCustomCommands' is false");
        HasWarning(issues, "isolationAllowlist' is empty");
        HasWarning(issues, "the file does not exist");
        Assert.DoesNotContain(issues, i => i.Severity == ScoutIssueSeverity.Error);

        c.AllowCustomCommands = true;
        Assert.Contains(V(c), i => i.Severity == ScoutIssueSeverity.Warning && i.Message == ScoutWarnings.CustomCommands);
    }

    [Fact]
    public void Arguments_on_the_wrong_action_are_warned()
    {
        var s = Step("s1", "Kill"); s.Adapters = new[] { "Ethernet0" }; s.Command = "x.ps1"; s.IncludeConnected = true;
        var issues = V(Config(Rule("r1", new[] { "a.exe" }, s)));
        HasWarning(issues, "'adapters' is ignored by Kill");
        HasWarning(issues, "'command' is ignored by Kill");
        HasWarning(issues, "'includeConnected' is ignored by Kill");
    }

    [Fact]
    public void Order_checks_follow_execution_order()
    {
        var issues = V(Config(Rule("r1", new[] { "a.exe" },
            Step("s1", "Kill", 0), Step("s2", "CollectTriage", 1), Step("s3", "MemoryDump", 2), Step("s4", "QuarantineImage", 3))));
        HasWarning(issues, "CollectTriage comes after Kill");
        HasWarning(issues, "MemoryDump comes after Kill");
        Assert.DoesNotContain(issues, i => i.Message.Contains("QuarantineImage has no Kill"));

        // The list order is not the run order: the Kill at T+5 runs after the QuarantineImage at T+0.
        issues = V(Config(Rule("r1", new[] { "a.exe" }, Step("s1", "Kill", 5), Step("s2", "QuarantineImage", 0))));
        HasWarning(issues, "QuarantineImage has no Kill before it");

        var c = Config(Rule("r1", new[] { "a.exe" }, Step("s1", "PowerOff"), Step("s2", "Log", 1)));
        HasWarning(V(c), "comes after PowerOff");
        var logoff = Config(Rule("r1", new[] { "a.exe" }, Step("s1", "LogOffUser"), Step("s2", "Log", 1)));
        HasWarning(V(logoff, new ScoutValidationContext { EngineInDesktopApp = true }), "after LogOffUser");
        Assert.DoesNotContain(V(logoff), i => i.Message.Contains("after LogOffUser"));
        HasWarning(V(Config(Rule("r1", new[] { "a.exe" }, Step("s1", "FlushDns"), Step("s2", "CollectTriage", 1)))), "resolver cache");
        HasWarning(V(Config(Rule("r1", new[] { "a.exe" }, Step("s1", "MemoryDump")))), "put a Suspend before MemoryDump");
    }

    [Fact]
    public void Execution_order_is_offset_then_position()
    {
        var steps = new[] { Step("a", "Log", 5), Step("b", "Log", 0), Step("c", "Log", 5), Step("d", "Log", 0) };
        Assert.Equal(new[] { "b", "d", "a", "c" }, ScoutValidation.ExecutionOrder(steps).Select(s => s.Id));
    }

    [Fact]
    public void A_mistyped_key_inside_a_step_is_named()
    {
        string json = """{ "scout": { "rules": [ { "id": "r1", "names": ["a.exe"], "steps": [ { "id": "s1", "actoin": "Log" } ] } ] } }""";
        string path = Path.Combine(Path.GetTempPath(), "bruce-scout-key-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, json);
            var cfg = ConfigLoader.Load(path);
            Assert.Contains(cfg.Issues, i => i.Message.Contains("actoin"));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void A_null_scout_section_and_null_lists_get_defaults_with_a_warning()
    {
        var cfg = JsonSerializer.Deserialize<BruceConfig>("""{ "scout": null }""", new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        var issues = new List<ConfigIssue>();
        cfg.ClampAndValidate(issues);
        Assert.NotNull(cfg.Scout);
        Assert.Equal(ScoutModes.Off, cfg.Scout.Mode);
        Assert.Contains(issues, i => i.Message.Contains("'scout' is null"));

        var nulls = new BruceConfig { Scout = new ScoutConfig { Rules = new ScoutRuleConfig[] { null!, new() { Id = "r1", Names = null!, Steps = null! } } } };
        issues.Clear();
        nulls.ClampAndValidate(issues);
        Assert.Single(nulls.Scout.Rules);
        Assert.Empty(nulls.Scout.Rules[0].Names);
        Assert.Empty(nulls.Scout.Rules[0].Steps);
        Assert.Contains(issues, i => i.Message.Contains("is null; it was skipped"));
        Assert.Contains(issues, i => i.Message.Contains("'names' is null"));
    }

    [Fact]
    public void Validation_never_drops_or_rewrites_an_invalid_rule()
    {
        string dir = Links.NewDir();
        try
        {
            string path = Path.Combine(dir, "bruce.config.json");
            var cfg = new BruceConfig
            {
                Scout = Config(Rule("bad", new[] { "C:\\x\\a.exe" }, Step("s1", "Kil")), Rule("good", new[] { "b.exe" }, Step("s1", "Log")))
            };
            cfg.Scout.Rules[0].Mode = "armd";
            ConfigLoader.Save(cfg, path);
            var loaded = ConfigLoader.Load(path);
            Assert.Equal(2, loaded.Scout.Rules.Length);
            Assert.Equal("armd", loaded.Scout.Rules[0].Mode);
            Assert.Equal("Kil", loaded.Scout.Rules[0].Steps[0].Action);
            ConfigLoader.Save(loaded, path);
            Assert.Equal(2, ConfigLoader.Load(path).Scout.Rules.Length);
            Assert.Contains("bad", ScoutValidation.InvalidRuleIds(ScoutValidation.Validate(loaded.Scout)));
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void A_hot_reload_with_a_scout_error_is_refused()
    {
        string dir = Links.NewDir();
        try
        {
            string path = Path.Combine(dir, "bruce.config.json");
            ConfigLoader.Save(new BruceConfig { Scout = Config(Rule("r1", new[] { "a.exe" }, Step("s1", "Kil"))) }, path);
            var lines = new List<string>();
            Assert.False(ConfigLoader.TryLoad(path, out _, lines.Add));
            Assert.Contains(lines, l => l.Contains("reload refused"));
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void The_custom_commands_warning_is_a_config_warning_at_load_and_reload()
    {
        string dir = Links.NewDir();
        try
        {
            string path = Path.Combine(dir, "bruce.config.json");
            ConfigLoader.Save(new BruceConfig { Scout = new ScoutConfig { AllowCustomCommands = true } }, path);
            var cfg = ConfigLoader.Load(path);
            Assert.Contains(cfg.Issues, i => !i.IsError && i.Message == ScoutWarnings.CustomCommands);
            Assert.True(ConfigLoader.TryLoad(path, out var reloaded));
            Assert.Contains(reloaded.Issues, i => !i.IsError && i.Message == ScoutWarnings.CustomCommands);
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void The_shipped_config_has_scout_off_and_loads_clean()
    {
        string shipped = Path.Combine(TeachingFixtures.RepoRoot(), "bruce.config.json");
        var cfg = ConfigLoader.Load(shipped);
        Assert.Equal(ScoutModes.Off, cfg.Scout.Mode);
        Assert.False(cfg.Scout.AllowHostActions);
        Assert.False(cfg.Scout.AllowCustomCommands);
        Assert.DoesNotContain(cfg.Issues, i => i.Message.Contains("scout", StringComparison.OrdinalIgnoreCase));
    }
}
