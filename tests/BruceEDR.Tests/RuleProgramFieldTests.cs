using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The rule fields that say what kind of program a process runs, judged from its image (signature and location), never
/// from its name alone: <c>browser</c>, <c>signedProgram</c> and <c>installedProgram</c>. None of them is ever true for
/// a shell, script engine, interpreter or proxy program (Security/ProgramHosts), which is signed and sits in System32 but
/// runs whatever it is handed. Pids and paths are invented; nothing on this PC is opened.
/// </summary>
public sealed class RuleProgramFieldTests
{
    private const string ChromePf = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
    private const string ChromeUser = @"C:\Users\alex\AppData\Local\Google\Chrome\Application\chrome.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Tool = @"C:\Program Files\Vendor\tool.exe";
    private const string UserTool = @"C:\Users\alex\AppData\Local\Vendor\tool.exe";

    private static DetectionRule Rule(string field) => new()
    {
        Id = "t-" + field, Title = "test", Score = 10, Kinds = new[] { "DnsQuery" }, FalsePositives = new[] { "test" },
        Detection = new[]
        {
            new RuleClause
            {
                All = new[]
                {
                    new RuleCondition { Field = "domain", Op = MatchOp.Equals, Value = "x.example" },
                    new RuleCondition { Field = field, Op = MatchOp.Equals, Value = "true" },
                }
            }
        }
    };

    /// <summary>Whether <paramref name="field"/> is "true" for a process with this name, image and standing.</summary>
    private static bool FieldIsTrue(string field, string name, string image, ImageStanding standing)
    {
        var clock = new ManualClock(new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc));
        var engine = new DetectionEngine(new EngineOptions(), _ => false, new EngineDependencies
        {
            Clock = clock,
            Tree = new ProcessTree(clock),
            Rules = new RuleEngine(RuleSet.Of(Rule(field))),
            ResolveProcessName = null,
            Standing = (pid, known) => pid == 1000 ? standing : ImageStanding.Unknown,
        });
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 1000, ParentPid = 900, ProcessName = name, ImagePath = image, TimestampUtc = clock.UtcNow });
        engine.Ingest(new Signal { Kind = SignalKind.DnsQuery, Pid = 1000, Domain = "x.example", TimestampUtc = clock.UtcNow });
        return engine.SnapshotOne(1000)!.Score == 10;
    }

    [Theory]
    [InlineData("browser")]
    [InlineData("signedProgram")]
    [InlineData("installedProgram")]
    public void The_fields_are_known_to_validation_and_false_outside_the_engine(string field)
    {
        Assert.DoesNotContain(RuleEngine.Validate(Rule(field)), e => e.IsBlocking);
        Assert.True(RuleFields.TryResolve(field, out var f));
        var none = RuleFields.Resolve(f, new Signal { Kind = SignalKind.DnsQuery, Pid = 1 }, RuleContext.Empty);
        Assert.Equal("false", none.FirstNonEmpty());
    }

    [Fact]
    public void A_browser_is_a_known_browser_installed_or_signed_by_its_own_vendor()
    {
        Assert.True(FieldIsTrue("browser", "chrome.exe", ChromePf, SignedAdmin("Google LLC", ChromePf)));
        Assert.True(FieldIsTrue("browser", "chrome.exe", ChromeUser, SignedUser("Google LLC", ChromeUser)));
        // A per-user copy someone else signed, or nobody, is a program named chrome.exe.
        Assert.False(FieldIsTrue("browser", "chrome.exe", ChromeUser, SignedUser("Someone Else Ltd", ChromeUser)));
        Assert.False(FieldIsTrue("browser", "chrome.exe", ChromeUser, Unsigned(false, ChromeUser)));
        // A signed, installed program that is not a browser.
        Assert.False(FieldIsTrue("browser", "tool.exe", Tool, SignedAdmin("Vendor Inc", Tool)));
    }

    [Fact]
    public void A_signed_program_has_a_valid_signature_and_is_not_a_host()
    {
        Assert.True(FieldIsTrue("signedProgram", "tool.exe", UserTool, SignedUser("Vendor Inc", UserTool)));
        Assert.True(FieldIsTrue("signedProgram", "tool.exe", Tool, SignedAdmin("Vendor Inc", Tool)));
        Assert.False(FieldIsTrue("signedProgram", "tool.exe", UserTool, Unsigned(false, UserTool)));
        Assert.False(FieldIsTrue("signedProgram", "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps)));
    }

    [Fact]
    public void An_installed_program_is_signed_where_only_administrators_write_and_is_not_a_host()
    {
        Assert.True(FieldIsTrue("installedProgram", "tool.exe", Tool, SignedAdmin("Vendor Inc", Tool)));
        Assert.False(FieldIsTrue("installedProgram", "tool.exe", UserTool, SignedUser("Vendor Inc", UserTool)));
        Assert.False(FieldIsTrue("installedProgram", "tool.exe", Tool, Unsigned(true, Tool)));
        Assert.False(FieldIsTrue("installedProgram", "powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps)));
    }

    [Fact]
    public void The_rule_pack_readme_documents_every_field()
    {
        string readme = File.ReadAllText(TeachingFixtures.RepoFile("rules", "detection", "README.md"));
        foreach (var name in RuleFields.KnownNames)
            Assert.Contains("`" + name + "`", readme);
    }

    [Fact]
    public void The_rule_pack_readme_names_every_signal_kind_and_says_which_field_a_live_agent_does_not_fill()
    {
        string[] lines = File.ReadAllLines(TeachingFixtures.RepoFile("rules", "detection", "README.md"));
        string kinds = lines.Single(l => l.StartsWith("| `kind` |", StringComparison.Ordinal));
        foreach (string kind in Enum.GetNames<SignalKind>())
            Assert.Contains("`" + kind + "`", kinds);
        Assert.Contains("only in a replay", lines.Single(l => l.StartsWith("| `user` |", StringComparison.Ordinal)));
    }

    [Fact]
    public void The_rule_pack_readme_gives_the_warn_and_contain_scores_of_a_new_install()
    {
        using var config = System.Text.Json.JsonDocument.Parse(File.ReadAllText(TeachingFixtures.RepoFile("bruce.config.json")),
            new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip, AllowTrailingCommas = true });
        var detection = config.RootElement.GetProperty("detection");
        string readme = System.Text.RegularExpressions.Regex.Replace(File.ReadAllText(TeachingFixtures.RepoFile("rules", "detection", "README.md")), @"\s+", " ");
        Assert.Contains($"warns at {detection.GetProperty("warnThreshold").GetInt32()} and contains at {detection.GetProperty("quarantineThreshold").GetInt32()}", readme);
    }
}
