using BruceEDR.Api;
using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Scout;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The Scout commands, the self-test, the starter rules and what the control API may ask.</summary>
public class ScoutHostingTests
{
    [Theory]
    [InlineData("--scout-set-password", LaunchMode.ScoutSetPassword)]
    [InlineData("--scout-unlock", LaunchMode.ScoutUnlock)]
    [InlineData("--scout-ack-commands", LaunchMode.ScoutAckCommands)]
    [InlineData("--scout-ack-poweroff", LaunchMode.ScoutAckPowerOff)]
    public void The_scout_commands_are_accepted(string option, LaunchMode mode)
    {
        Assert.Null(LaunchModes.Problem(new[] { option }));
        Assert.Equal(mode, LaunchModes.Resolve(new[] { option }, runningAsService: false));
        Assert.Null(LaunchModes.Problem(new[] { option, "--config", "x.json" }));
    }

    [Theory]
    [InlineData("--scout-test", LaunchMode.ScoutTest)]
    [InlineData("--scout-rearm", LaunchMode.ScoutRearm)]
    public void The_scout_commands_with_a_value_need_one_and_run_alone(string option, LaunchMode mode)
    {
        Assert.Equal(mode, LaunchModes.Resolve(new[] { option, "mimikatz.exe" }, runningAsService: false));
        Assert.Contains("needs a value", LaunchModes.Problem(new[] { option }));
        Assert.Contains("needs a value", LaunchModes.Problem(new[] { option, "--install" }));
        Assert.Contains("cannot be used together", LaunchModes.Problem(new[] { option, "x", "--install" }));
        Assert.Contains("cannot be used together", LaunchModes.Problem(new[] { "--scout-unlock", option, "x" }));
        Assert.Equal("mimikatz.exe", LaunchModes.Value(new[] { option, "mimikatz.exe" }, option));
    }

    [Fact]
    public void Two_scout_commands_together_are_refused()
        => Assert.Contains("cannot be used together", LaunchModes.Problem(new[] { "--scout-unlock", "--scout-set-password" }));

    [Fact]
    public void Help_lists_every_scout_command()
    {
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        foreach (var o in new[] { "--scout-test <rule-id|name>", "--scout-set-password", "--scout-unlock", "--scout-ack-commands", "--scout-ack-poweroff", "--scout-rearm <rule-id>" })
            Assert.Contains(o, program);
    }

    private static string Config(ScoutConfig scout)
    {
        string dir = Links.NewDir();
        string path = Path.Combine(dir, "bruce.config.json");
        ConfigLoader.Save(new BruceConfig { Scout = scout }, path);
        return path;
    }

    [Fact]
    public void Scout_test_matches_a_rule_id_or_a_name_and_executes_nothing()
    {
        var rule = new ScoutRuleConfig
        {
            Id = "dumpers", Mode = ScoutModes.Armed, Names = new[] { "mimikatz.exe" },
            Steps = new[] { new ScoutStepConfig { Id = "s1", Action = "Suspend" }, new ScoutStepConfig { Id = "s2", Action = "Kill", AfterSeconds = 5 } }
        };
        string path = Config(new ScoutConfig { Mode = ScoutModes.DryRun, Rules = new[] { rule } });
        try
        {
            var byId = new StringWriter();
            Assert.Equal(0, ScoutCommandLine.Test(path, "dumpers", byId));
            Assert.Contains("nothing below is executed", byId.ToString());
            Assert.Contains("T+   5 s", byId.ToString());
            var byName = new StringWriter();
            Assert.Equal(0, ScoutCommandLine.Test(path, "MIMIKATZ.EXE", byName));
            Assert.Contains("Rule 'dumpers'", byName.ToString());
            Assert.Equal(2, ScoutCommandLine.Test(path, "notepad.exe", new StringWriter()));
        }
        finally { Links.Clean(Path.GetDirectoryName(path)!); }
    }

    [Theory]
    [InlineData(ScoutModes.Off, "tripwire-test.exe", "Would not run at all: Scout is off", "")]
    [InlineData(ScoutModes.DryRun, "tripwire-test.exe", "", "WouldRun: dry run: nothing is done. freeze the matched process")]
    [InlineData(ScoutModes.Armed, "tripwire-test.exe", "", "WouldRun: would run for real: freeze the matched process")]
    [InlineData(ScoutModes.Armed, "BruceEDR.exe", "Would not run at all: the rule has an error and does not load", "")]
    public void Scout_test_says_the_same_thing_in_its_heading_and_in_every_step_line(string mode, string name, string heading, string firstStep)
    {
        // The 3.9.2 lab test: a rule that does not load said "Would not run at all" and then listed its steps as "would run for real".
        var rule = new ScoutRuleConfig
        {
            Id = "test-rule", Mode = ScoutModes.Armed, Names = new[] { name },
            Steps = new[] { new ScoutStepConfig { Id = "s1", Action = "Suspend" }, new ScoutStepConfig { Id = "s2", Action = "Kill", AfterSeconds = 6 } }
        };
        string path = Config(new ScoutConfig { Mode = mode, Rules = new[] { rule } });
        try
        {
            var o = new StringWriter();
            Assert.Equal(0, ScoutCommandLine.Test(path, "test-rule", o));
            string text = o.ToString();
            var stepLines = text.Split('\n').Where(l => l.Contains("(earliest)")).ToArray();
            Assert.Equal(2, stepLines.Length);
            if (heading.Length > 0)
            {
                Assert.Contains(heading, text);
                Assert.All(stepLines, l => Assert.DoesNotContain("would run", l, StringComparison.OrdinalIgnoreCase));
                Assert.All(stepLines, l => Assert.DoesNotContain("WouldRun", l));
                Assert.All(stepLines, l => Assert.Contains("Skipped: not run, because the rule does not run at all; this step is to ", l));
                Assert.Contains("this step is to end the matched process and its children", stepLines[1]);
            }
            else
            {
                Assert.DoesNotContain("Would not run at all", text);
                Assert.Contains(firstStep, stepLines[0]);
                Assert.All(stepLines, l => Assert.Equal(mode == ScoutModes.Armed, l.Contains("for real")));
            }
        }
        finally { Links.Clean(Path.GetDirectoryName(path)!); }
    }

    [Fact]
    public void The_shipped_starter_rules_are_dry_runs_with_notes_and_pass_the_self_test()
    {
        string file = TeachingFixtures.RepoFile("scout", "starter-rules.json");
        var rules = ScoutEngine.LoadStarterRules(file, out var problem);
        Assert.Null(problem);
        Assert.NotEmpty(rules);
        Assert.All(rules, r =>
        {
            Assert.Equal(ScoutModes.DryRun, r.Mode);
            Assert.False(string.IsNullOrWhiteSpace(r.Note));
            Assert.DoesNotContain(r.Steps, s => s.Action is "RunCommand" or "PowerOff");
            Assert.All(r.Names, n => Assert.Null(ScoutValidation.NameProblem(n)));
        });
        // Dual-use administration tools never ship as tripwires.
        foreach (var dual in new[] { "procdump.exe", "procdump64.exe", "psexec.exe", "sharphound.exe", "powershell.exe", "rundll32.exe" })
            Assert.DoesNotContain(rules.SelectMany(r => r.Names), n => string.Equals(n, dual, StringComparison.OrdinalIgnoreCase));

        var w = new StringWriter();
        Assert.Equal(0, SelfTest.CheckScout(null, file, w, allowEmpty: false));
        Assert.Contains("all dry runs", w.ToString());
    }

    [Fact]
    public void The_self_test_fails_on_an_armed_starter_rule_and_on_a_rule_that_cannot_load()
    {
        string dir = Links.NewDir();
        try
        {
            string starter = Path.Combine(dir, "starter-rules.json");
            File.WriteAllText(starter, """{ "rules": [ { "id": "x", "note": "n", "mode": "armed", "names": ["a.exe"], "steps": [ { "id": "s1", "action": "PowerOff" } ] } ] }""");
            var w = new StringWriter();
            Assert.True(SelfTest.CheckScout(null, starter, w, false) >= 2);
            Assert.Contains("ships as a dry run", w.ToString());
            Assert.Contains("RunCommand or PowerOff", w.ToString());

            string config = Config(new ScoutConfig
            {
                AllowCustomCommands = true,
                Rules = new[] { new ScoutRuleConfig { Id = "bad", Names = new[] { "a.exe" }, Steps = new[] { new ScoutStepConfig { Id = "s1", Action = "Kil" } } } }
            });
            var v = new StringWriter();
            Assert.Equal(1, SelfTest.CheckScout(config, TeachingFixtures.RepoFile("scout", "starter-rules.json"), v, false));
            Assert.Contains("Scout rule 'bad' cannot load", v.ToString());
            Assert.Contains(ScoutWarnings.CustomCommands, v.ToString());
            Links.Clean(Path.GetDirectoryName(config)!);
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void The_build_copies_the_starter_rules_beside_the_agent()
        => Assert.True(File.Exists(Path.Combine(AppContext.BaseDirectory, "scout", "starter-rules.json")) ||
                       File.ReadAllText(TeachingFixtures.RepoFile("BruceEDR.csproj")).Contains(@"scout\starter-rules.json"));

    [Fact]
    public void The_control_api_reads_scout_and_dry_runs_it_but_can_never_arm_acknowledge_or_unlock()
    {
        var members = typeof(IControlBackend).GetMethods().Select(m => m.Name).ToArray();
        Assert.Contains("ScoutTest", members);
        Assert.DoesNotContain(members, m => m.Contains("Unlock", StringComparison.OrdinalIgnoreCase) ||
                                            m.Contains("Acknowledge", StringComparison.OrdinalIgnoreCase) ||
                                            m.Contains("Arm", StringComparison.OrdinalIgnoreCase) ||
                                            m.Contains("Password", StringComparison.OrdinalIgnoreCase));
        var backend = new ApiControlFakeBackend();
        foreach (var route in new[] { "scout/unlock", "scout/arm", "scout/ack", "scout/password", "scout/rearm" })
        {
            Assert.Equal(404, ControlServer.Route("POST", "/api/v1/" + route, null, backend, allowActions: true).status);
            Assert.Equal(404, ControlServer.Route("GET", "/api/v1/" + route, null, backend, allowActions: true).status);
        }
        Assert.Equal(405, ControlServer.Route("POST", "/api/v1/scout/test", "name=a.exe", backend, true).status);
        Assert.Equal(400, ControlServer.Route("GET", "/api/v1/scout/test", null, backend, true).status);
        Assert.Equal(200, ControlServer.Route("GET", "/api/v1/scout/test", "name=a.exe", backend, true).status);
        var backendSource = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "ControlBackend.cs"));
        Assert.DoesNotContain(".Unlock(", backendSource);
        foreach (var call in new[] { ".AcknowledgeCustomCommands(", ".AcknowledgePowerOff(", ".RearmPowerOff(", ".SetUnlockPassword(" })
            Assert.DoesNotContain(call, backendSource);
    }

    [Fact]
    public void The_scout_examples_in_the_docs_load_through_the_real_loader_without_an_error()
    {
        var fences = DocsExampleTests.Fences("docs/SCOUT.md").Where(f => f.Lang == "json").ToList();
        var config = fences.Single(f => f.Text.TrimStart().StartsWith("\"scout\"", StringComparison.Ordinal));
        string dir = Links.NewDir();
        try
        {
            string path = Path.Combine(dir, "bruce.config.json");
            File.WriteAllText(path, "{" + config.Text + "}");
            var cfg = ConfigLoader.Load(path);
            Assert.DoesNotContain(cfg.Issues, i => i.IsError);
            Assert.Equal(2, cfg.Scout.Rules.Length);
            Assert.All(cfg.Scout.Rules, r => Assert.Equal(ScoutModes.DryRun, r.Mode));
            Assert.Equal(new[] { "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11" },
                ScoutValidation.ExecutionOrder(cfg.Scout.Rules[0].Steps).Select(s => s.Id));

            var command = fences.Single(f => f.Text.Contains("\"RunCommand\""));
            var step = System.Text.Json.JsonSerializer.Deserialize<ScoutStepConfig>(command.Text,
                new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
            var withCommand = new ScoutConfig
            {
                AllowHostActions = true, AllowCustomCommands = true,
                Rules = new[] { new ScoutRuleConfig { Id = "r", Names = new[] { "a.exe" }, Steps = new[] { step } } }
            };
            Assert.DoesNotContain(ScoutValidation.Validate(withCommand), i => i.Severity == ScoutIssueSeverity.Error);
            Assert.Contains(ScoutWarnings.CustomCommands, DocsExampleTests.Read("docs/SCOUT.md"));
            Assert.Contains(ScoutWarnings.UnlockIsNotABoundary, DocsExampleTests.Read("docs/SCOUT.md"));
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void A_composition_exposes_scout_and_its_status()
    {
        string path = Config(new ScoutConfig { Mode = ScoutModes.Off });
        try
        {
            using var comp = Composition.Build(path);
            Assert.NotNull(comp.Scout);
            var stats = comp.Host.StatsSnapshot();
            Assert.NotNull(stats.Scout);
            Assert.Equal(ScoutModes.Off, stats.Scout!.Mode);
            Assert.StartsWith("SCOUT:", ScoutText.Headline(stats.Scout));
        }
        finally { Links.Clean(Path.GetDirectoryName(path)!); }
    }
}
