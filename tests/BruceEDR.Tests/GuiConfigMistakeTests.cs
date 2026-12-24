using System.Text.RegularExpressions;
using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The loader replaces a value it cannot use. An editor that wrote the whole file back put that replacement into it: response.mode
/// "enforse" became "monitor", and the running engine, which had refused the file and stayed in enforce, then took it.
/// </summary>
public sealed class GuiConfigMistakeTests : IDisposable
{
    private const string Agent = @"C:\Program Files\Vendor\Agent\agent.exe";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-mistake-" + Guid.NewGuid().ToString("N"));
    private readonly string _config;

    public GuiConfigMistakeTests()
    {
        Directory.CreateDirectory(_dir);
        _config = Path.Combine(_dir, "bruce.config.json");
    }

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    /// <summary>Saves a config in enforce mode, then changes its text; returns the text as it now stands.</summary>
    private string Mistype(string right, string wrong, Action<BruceConfig>? with = null)
    {
        var cfg = new BruceConfig();
        cfg.Response.Mode = ResponseModes.Enforce;
        with?.Invoke(cfg);
        ConfigLoader.Save(cfg, _config);
        string text = File.ReadAllText(_config);
        Assert.Contains(right, text);
        text = text.Replace(right, wrong);
        File.WriteAllText(_config, text);
        return text;
    }

    private static bool AdminOnly(string p) => new GuiAllowTests.FakeFacts().AdminOnly(p);
    private static readonly DetectionExceptionConfig Exception = new() { Rule = "builtin-run-key", Path = Agent };

    [Theory]
    [InlineData("\"enforce\"", "\"enforse\"", "'response.mode' is 'enforse'")]
    [InlineData("\"Mode\": \"enforce\"", "\"Mdoe\": \"enforce\"", "unknown setting")]
    public void Allow_and_an_exception_leave_a_mistyped_setting_as_it_was_typed_and_name_it(string right, string wrong, string named)
    {
        string before = Mistype(right, wrong);

        var allowed = ProgramAllow.Write(_config, "agent.exe",
            ProgramAllow.Plan(Agent, "agent.exe", new GuiAllowTests.FakeFacts(), new DateTime(2026, 12, 24)));
        Assert.False(allowed.Ok);
        Assert.Null(allowed.Added);
        Assert.StartsWith("Not allowed: ", allowed.Message);
        Assert.Contains(named, allowed.Message);
        Assert.Equal(before, File.ReadAllText(_config));

        var added = ExceptionFile.Add(_config, Exception, AdminOnly, "agent.exe");
        Assert.False(added.Ok);
        Assert.Contains(named, added.Message);
        Assert.Equal(before, File.ReadAllText(_config));
    }

    [Fact]
    public void Removing_an_exception_is_refused_too_and_the_page_says_why()
    {
        string before = Mistype("\"enforce\"", "\"enforse\"", c => c.Detection.Exceptions = new[] { Exception });
        var list = new ExceptionList(_config, AdminOnly);
        list.Reload();
        list.Remove(Assert.Single(list.Rows));
        Assert.StartsWith("Not removed: ", list.Message);
        Assert.Contains("'enforse'", list.Message);
        Assert.Equal(before, File.ReadAllText(_config));
        Assert.Single(list.Rows);
    }

    [Fact]
    public void A_file_without_a_mistake_and_a_missing_one_are_edited_as_before()
    {
        Assert.True(ExceptionFile.Add(_config, Exception, AdminOnly, "agent.exe").Ok);
        Assert.True(ExceptionFile.Remove(_config, Exception));
        Assert.True(ConfigLoader.TryLoad(_config, out _));
    }

    [Fact]
    public void A_mistake_in_a_Scout_rule_is_kept_as_typed_so_only_the_other_pages_wait_for_it()
    {
        Mistype("\"Shout\"", "\"Shuot\"", c => c.Scout.Rules = new[]
        {
            new ScoutRuleConfig { Id = "r1", Names = new[] { "mimikatz.exe" }, Steps = new[] { new ScoutStepConfig { Id = "s1", Action = "Shout" } } },
        });
        string why = Assert.Throws<InvalidOperationException>(() => ConfigLoader.LoadToEdit(_config)).Message;
        Assert.Contains("a mistake in a Scout rule", why);
        Assert.Contains("this change would not take effect", why);
        Assert.DoesNotContain("write over", why);                                      // the rule would be kept as typed
        var allow = ProgramAllow.Write(_config, "agent.exe",
            ProgramAllow.Plan(Agent, "agent.exe", new GuiAllowTests.FakeFacts(), new DateTime(2026, 12, 24)));
        Assert.False(allow.Ok);                                                        // a running engine would refuse the file
        Assert.Contains("a mistake in a Scout rule", allow.Message);
        var forScout = ConfigLoader.LoadToEdit(_config, BruceConfig.ScoutRulesSetting);
        Assert.Equal("Shuot", forScout.Scout.Rules[0].Steps[0].Action);

        Mistype("\"enforce\"", "\"enforse\"");
        Assert.Throws<InvalidOperationException>(() => ConfigLoader.LoadToEdit(_config, BruceConfig.ScoutRulesSetting));
        Mistype("\"udp\"", "\"tsl\"");
        Assert.Throws<InvalidOperationException>(() => ConfigLoader.LoadToEdit(_config, BruceConfig.ScoutRulesSetting));
    }

    [Theory]
    [InlineData("note")]
    [InlineData("todo")]
    [InlineData("date")]
    [InlineData("name")]
    [InlineData("_note")]
    [InlineData("_mode")]
    [InlineData("$mode")]
    [InlineData("//mode")]
    public void A_private_note_in_the_file_blocks_no_save(string name)
    {
        Mistype("\"Mode\": \"enforce\"", "\"Mode\": \"enforce\", \"" + name + "\": \"ask Kim\"");
        Assert.Contains(ConfigLoader.Load(_config).Issues, i => i.Message.Contains(name));      // still said when the file is read
        Assert.Equal(ResponseModes.Enforce, ConfigLoader.LoadToEdit(_config).Response.Mode);
    }

    [Theory]
    [InlineData("mdoe")]
    [InlineData("mod")]
    [InlineData("modes")]
    [InlineData("quarantineVualtPth")]
    public void A_slip_in_a_settings_name_still_refuses_the_save(string name)
    {
        Mistype("\"Mode\": \"enforce\"", "\"" + name + "\": \"enforce\"");
        Assert.Contains(name, Assert.Throws<InvalidOperationException>(() => ConfigLoader.LoadToEdit(_config)).Message);
    }

    [Fact]
    public void Set_up_works_with_a_mistake_in_a_Scout_rule_and_keeps_the_rule()
    {
        Mistype("\"Shout\"", "\"Shuot\"", c => c.Scout.Rules = new[]
        {
            new ScoutRuleConfig { Id = "r1", Names = new[] { "mimikatz.exe" }, Steps = new[] { new ScoutStepConfig { Id = "s1", Action = "Shout" } } },
        });
        SetupReset.Run(_config, clearTrustMarks: false);
        var after = ConfigLoader.Load(_config);
        Assert.Equal(ResponseModes.Monitor, after.Response.Mode);
        Assert.Equal("Shuot", after.Scout.Rules[0].Steps[0].Action);
        Assert.Contains("ConfigLoader.LoadToEdit(_configPath, BruceConfig.ScoutRulesSetting)",
            File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "SetupViewModel.cs")));
    }

    [Fact]
    public void Set_up_again_replaces_what_it_says_it_replaces_and_refuses_any_other_mistake()
    {
        Mistype("\"enforce\"", "\"enforse\"");
        SetupReset.Run(_config, clearTrustMarks: false);
        Assert.Equal(ResponseModes.Monitor, ConfigLoader.Load(_config).Response.Mode);

        string before = Mistype("\"udp\"", "\"tsl\"");
        int files = Directory.GetFiles(_dir).Length;
        Assert.Contains("'tsl'", Assert.Throws<InvalidOperationException>(() => SetupReset.Run(_config, clearTrustMarks: false)).Message);
        Assert.Equal(before, File.ReadAllText(_config));
        Assert.Equal(files, Directory.GetFiles(_dir).Length);       // and no backup of nothing
    }

    [Theory]
    [InlineData(true, false, false, true, true)]        // read "enforse" as monitor; the file is corrected to enforce
    [InlineData(true, false, false, false, true)]
    [InlineData(false, false, false, true, true)]       // turned on in the file since
    [InlineData(false, false, true, true, false)]       // switched off here, on purpose
    [InlineData(false, true, false, true, false)]
    [InlineData(false, false, false, false, false)]
    public void Settings_never_writes_a_mode_it_only_read_before_the_file_changed(bool mistake, bool shown, bool read, bool inFile, bool refused)
        => Assert.Equal(refused, SetupChoices.Stale(mistake, shown, read, inFile) is not null);

    [Fact]
    public void Every_editor_in_the_app_that_saves_the_config_checks_it_for_mistakes_first()
    {
        var writers = Directory.GetFiles(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !Regex.IsMatch(f, @"[\\/](obj|bin)[\\/]")).Select(f => (Name: Path.GetFileName(f), Text: File.ReadAllText(f)))
            .Where(f => f.Text.Contains("ConfigLoader.Save(")).ToArray();
        Assert.True(writers.Length >= 7);
        Assert.All(writers, w => Assert.True(
            Regex.Matches(w.Text, @"ConfigLoader\.Save\(").Count
            == Regex.Matches(w.Text, @"ConfigLoader\.LoadToEdit\(|EditProblem\(onDisk").Count, w.Name));

        // The two editors that need the window: set-up writes only what was chosen there, Settings asks whether what it shows still holds.
        Assert.Contains("if (Enforce != _loadedEnforce) onDisk.Response.Mode", writers.Single(w => w.Name == "SetupViewModel.cs").Text);
        Assert.Contains("SetupChoices.Stale(_readWithMistake, Enforce, _loadedEnforce, onDisk.Response.IsEnforcing)",
            writers.Single(w => w.Name == "SettingsViewModel.cs").Text);
    }
}
