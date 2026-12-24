using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What the app says after Allow or "Stop one rule" has to be what the engine will do. Fake file facts, a config in a
/// temporary folder.</summary>
public sealed class GuiExceptionTruthTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-truth-" + Guid.NewGuid().ToString("N"));
    private readonly string _config;
    private static readonly DateTime Today = new(2026, 12, 18, 10, 0, 0);

    private const string AdminTool = @"C:\Program Files\Vendor\Agent\agent.exe";
    private const string UserTool = @"C:\Users\alex\Downloads\tool.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Script = @"C:\Users\alex\AppData\Local\Vendor\update.ps1";

    public GuiExceptionTruthTests()
    {
        Directory.CreateDirectory(_dir);
        _config = Path.Combine(_dir, "bruce.config.json");
        ConfigLoader.Save(new BruceConfig(), _config);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private sealed class LargeFile : IProgramFacts
    {
        public bool Exists(string path) => true;
        public bool AdminOnly(string path) => false;
        public (bool Signed, string Publisher) Signature(string path) => (false, "");
        public string Sha256(string path) => GuiAllowTests.FakeFacts.DefaultHash;
        public bool TooLargeToHash(string path) => true;
    }

    private RuleExceptionEditor Editor(ExceptionTarget target, string select = "", Func<string, bool>? keeps = null)
        => new(target, _config, new GuiAllowTests.FakeFacts(), Today, select, keeps ?? (static _ => false));

    private static ExceptionTarget Shell(string commandLine, int score, params (string, int, string)[] reasons) => new()
    {
        ProcessName = "powershell.exe", ImagePath = Ps, CommandLine = commandLine, Score = score, WarnAt = 50, Reasons = reasons,
    };

    [Fact]
    public void A_rule_a_signature_does_not_excuse_keeps_the_row_on_the_list()
    {
        // Counted 105, 30 off for the signature: 75. Without the Run value the engine still decides on the 55 it may not excuse.
        var target = Shell("powershell -f " + Script, 75, ("download-run", 55, "Download and run"), ("builtin-run-key", 50, "Run value"),
                           ("", -30, "Signed by a trusted publisher"));
        var editor = Editor(target, "builtin-run-key", id => id == "download-run");
        Assert.Equal(55, editor.RemainingScore);
        Assert.Contains("stays on the list", editor.Outcome);
    }

    [Fact]
    public void A_rule_already_taken_back_is_not_offered_again()
    {
        var editor = Editor(Shell("powershell", 70, ("a-rule", 40, "A"), ("b-rule", 70, "B"), ("a-rule", -40, "Taken back")));
        Assert.Equal("b-rule", Assert.Single(editor.Rules).RuleId);
    }

    [Fact]
    public void The_script_suggested_from_a_redacted_log_line_is_the_part_the_real_line_has()
    {
        string part = RuleExceptionEditor.ScriptPart(@"powershell -File C:\Users\<user>\AppData\Local\Vendor\update.ps1");
        Assert.Equal(@"\AppData\Local\Vendor\update.ps1", part);
        Assert.Contains(part, "powershell -File " + Script, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_wildcard_or_a_redaction_mark_is_refused_as_a_command_line_part()
    {
        var editor = Editor(Shell("powershell -File " + Script, 60, ("a-rule", 60, "A")));
        editor.CommandLinePart = @"AppData\*.ps1";
        Assert.False(editor.CanSave);
        Assert.Contains("not wildcards", editor.Problem);
        editor.CommandLinePart = @"C:\Users\<user>\AppData";
        Assert.False(editor.CanSave);
        Assert.Contains("<user> stands for", editor.Problem);
    }

    [Fact]
    public void An_exception_that_does_not_fit_this_process_does_not_take_its_row_off()
    {
        var editor = Editor(Shell("powershell -File " + Script, 60, ("a-rule", 60, "A")));
        editor.CommandLinePart = "another-script.ps1";
        Assert.True(editor.Save());
        Assert.True(editor.RemainingScore >= 50);
        Assert.Contains("does not match", editor.SavedMessage);
    }

    [Theory]
    [InlineData("path", AdminTool)]
    [InlineData("name", "agent.exe")]
    public void Allow_comes_before_an_older_rule_for_the_same_program(string match, string value)
    {
        var config = ConfigLoader.Load(_config);
        config.Watchlist.Entries = new[] { new WatchlistEntryConfig { Match = match, Value = value, Action = "quarantine", Enabled = true } };
        ConfigLoader.Save(config, _config);

        var (ok, message, _, _) = ProgramAllow.Write(_config, "agent.exe",
            ProgramAllow.Plan(AdminTool, "agent.exe", new GuiAllowTests.FakeFacts(), Today));

        Assert.True(ok);
        Assert.Contains("older quarantine entry", message);
        var saved = ConfigLoader.Load(_config).Watchlist.Entries;
        Assert.Equal(WatchAction.Allow, Watchlist.Compile(saved).Match("agent.exe", AdminTool, "", null)!.Action);
    }

    [Fact]
    public void An_entry_the_setup_page_marks_trusted_comes_before_the_older_rules()
    {
        var older = new WatchlistEntryConfig { Match = "name", Value = "agent.exe", Action = "quarantine", Enabled = true };
        var entry = new BaselineEntry { ProcessName = "agent.exe", ImagePath = AdminTool, DisplayName = "agent.exe", AdminOnly = true };
        var merged = BaselineScanner.MergeWatchlistEntries(new[] { older }, new[] { (entry, BaselineTrustChoice.Trusted) });
        Assert.Equal(WatchAction.Allow, Watchlist.Compile(merged).Match("agent.exe", AdminTool, "", null)!.Action);
        Assert.Equal(2, merged.Length);
    }

    [Fact]
    public void A_file_too_large_to_hash_is_neither_allowed_nor_excepted_by_hash()
    {
        var plan = ProgramAllow.Plan(UserTool, "tool.exe", new LargeFile(), Today);
        Assert.Null(plan.Entry);
        Assert.Contains("over 64 MB", plan.Refusal);

        var editor = new RuleExceptionEditor(new ExceptionTarget
        {
            ProcessName = "tool.exe", ImagePath = UserTool, Score = 60, WarnAt = 50, Reasons = new[] { ("a-rule", 60, "A") },
        }, _config, new LargeFile(), Today);
        Assert.False(editor.CanSave);
        Assert.Contains("over 64 MB", editor.Problem);

        string big = Path.Combine(_dir, "big.exe");
        using (var file = File.Create(big)) file.SetLength(DetectionExceptionList.MaxHashedBytes + 1);
        Assert.True(DiskProgramFacts.Instance.TooLargeToHash(big));
        var entry = new BaselineEntry { ProcessName = "big.exe", ImagePath = big, DisplayName = "big.exe" };
        Assert.Null(BaselineScanner.BuildWatchlistEntry(entry, BaselineTrustChoice.Trusted));
    }

    [Fact]
    public void A_version_numbered_folder_is_said_to_need_allowing_again_after_an_update()
    {
        const string discord = @"C:\Users\alex\AppData\Local\Discord\app-1.0.9271\Discord.exe";
        var facts = new GuiAllowTests.FakeFacts();
        facts.Publishers[discord] = "Discord Inc.";
        var plan = ProgramAllow.Plan(discord, "Discord.exe", facts, Today);
        Assert.Contains("needs allowing again after an update", plan.How);
        Assert.DoesNotContain("stay allowed", plan.How);
        Assert.False(ProgramAllow.HasVersionFolder(AdminTool));
    }
}
