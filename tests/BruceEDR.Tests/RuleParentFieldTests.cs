using System.Text.RegularExpressions;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The rule fields that say what the program that started the one a rule matched is (#117): <c>parentPath</c>, <c>parentSigned</c>
/// and <c>parentInstalled</c>. A rule used to see its parent by name only, so a narrow exception (this parent, in this folder,
/// signed) could not be written. Like <c>signedProgram</c> and <c>installedProgram</c> they are judged from the parent's image,
/// never from its name, and never true for a shell, script engine, interpreter or proxy program. A fact that cannot be told (no
/// parent was seen, it has exited, its pid now holds another process) is empty or false, so an exception written on one never
/// covers it. Pids and paths are invented; nothing on this PC is opened.
/// </summary>
public sealed class RuleParentFieldTests
{
    private const string Agent = @"C:\Program Files\Contoso\Agent\agent.exe";
    private const string UserAgent = @"C:\Users\alex\AppData\Local\Contoso\agent.exe";
    private const string Ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Systeminfo = @"C:\Windows\System32\systeminfo.exe";
    private const int ParentPid = 900;
    private const int ChildPid = 1000;

    private static readonly DateTime T0 = new(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);

    /// <summary>The shape a process start arrives in: a replay carries the full path, a live kernel event names only the file.</summary>
    public enum Shape { Replay, Live }

    public static IEnumerable<object[]> Shapes() { yield return new object[] { Shape.Replay }; yield return new object[] { Shape.Live }; }

    private static DetectionRule Rule(string field, MatchOp op, string? value = null) => new()
    {
        Id = "t-" + field, Title = "test", Score = 10, Kinds = new[] { "DnsQuery" }, FalsePositives = new[] { "test" },
        Detection = new[]
        {
            new RuleClause
            {
                All = new[]
                {
                    new RuleCondition { Field = "domain", Op = MatchOp.Equals, Value = "x.example" },
                    new RuleCondition { Field = field, Op = op, Value = value ?? "" },
                }
            }
        }
    };

    /// <summary>What the parent is, how its start reached the engine, and what happened to it before the child's event.</summary>
    private sealed record Parent(string Name, string Image, ImageStanding Standing, Shape Shape, bool Exits = false);

    private static (DetectionEngine Engine, ManualClock Clock) Build(RuleSet rules, Parent? parent, ImageStanding child)
    {
        var clock = new ManualClock(T0);
        var engine = new DetectionEngine(new EngineOptions(), _ => false, new EngineDependencies
        {
            Clock = clock,
            Tree = new ProcessTree(clock),
            Rules = new RuleEngine(rules),
            ResolveProcessName = null,
            // As the live lookup answers: by pid for a process that is running, and for one that has exited (pid 0) by the path its own events gave.
            Standing = (pid, known) => pid switch
            {
                ParentPid when parent is not null => parent.Standing,
                ChildPid => child,
                0 => parent is not null && string.Equals(known, parent.Image, StringComparison.OrdinalIgnoreCase) ? parent.Standing : ImageStanding.Unknown,
                _ => ImageStanding.Unknown,
            },
        });
        if (parent is not null)
        {
            engine.Ingest(new Signal
            {
                Kind = SignalKind.ProcessStart, Pid = ParentPid, ParentPid = 4, ProcessName = parent.Name, TimestampUtc = clock.UtcNow,
                ImagePath = parent.Shape == Shape.Replay ? parent.Image : parent.Name,
            });
            clock.Set(T0.AddSeconds(1));
        }
        return (engine, clock);
    }

    /// <summary>Whether the rule scored the child when it queried a name, the parent having started first and then perhaps exited.</summary>
    private static bool Fires(DetectionRule rule, Parent? parent, ImageStanding? child = null)
    {
        var (engine, clock) = Build(RuleSet.Of(rule), parent, child ?? SignedAdmin("Microsoft Windows", Systeminfo));
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = ChildPid, ParentPid = ParentPid, ProcessName = "systeminfo.exe", ImagePath = Systeminfo, TimestampUtc = clock.UtcNow });
        clock.Set(clock.UtcNow.AddSeconds(1));
        if (parent is { Exits: true })
        {
            engine.Ingest(new Signal { Kind = SignalKind.ProcessStop, Pid = ParentPid, ProcessName = parent.Name, TimestampUtc = clock.UtcNow });
            clock.Set(clock.UtcNow.AddSeconds(1));
        }
        engine.Ingest(new Signal { Kind = SignalKind.DnsQuery, Pid = ChildPid, Domain = "x.example", TimestampUtc = clock.UtcNow });
        return engine.SnapshotOne(ChildPid)!.Score == 10;
    }

    private static Parent Signed(Shape shape, bool exits = false) => new("agent.exe", Agent, SignedAdmin("Contoso Ltd", Agent), shape, exits);

    // ===================================================================== known to validation, empty outside the engine

    [Theory]
    [InlineData("parentPath", "")]
    [InlineData("parentSigned", "false")]
    [InlineData("parentInstalled", "false")]
    public void The_fields_are_known_to_validation_and_empty_or_false_outside_the_engine(string field, string expected)
    {
        Assert.DoesNotContain(RuleEngine.Validate(Rule(field, MatchOp.Equals, "x")), e => e.IsBlocking);
        Assert.True(RuleFields.TryResolve(field, out var f));
        var none = RuleFields.Resolve(f, new Signal { Kind = SignalKind.DnsQuery, Pid = 1 }, RuleContext.Empty);
        Assert.Equal(expected, none.FirstNonEmpty() ?? "");
        Assert.True(RuleFields.TryResolve(field.ToUpperInvariant(), out _));      // field names are not case sensitive
    }

    // ===================================================================== parentPath

    [Theory]
    [MemberData(nameof(Shapes))]
    public void The_parent_path_is_the_full_path_of_the_program_that_started_it(Shape shape)
    {
        var parent = Signed(shape);
        Assert.True(Fires(Rule("parentPath", MatchOp.Equals, Agent), parent));
        Assert.True(Fires(Rule("parentPath", MatchOp.StartsWith, @"C:\Program Files\Contoso\"), parent));
        Assert.False(Fires(Rule("parentPath", MatchOp.Equals, UserAgent), parent));
        Assert.False(Fires(Rule("parentPath", MatchOp.Equals, "agent.exe"), parent));    // the file name is parentName, not this
        Assert.True(Fires(Rule("parentPath", MatchOp.Exists), parent));
    }

    [Fact]
    public void A_live_start_names_only_the_file_and_the_path_is_read_from_the_parent_when_a_rule_asks()
    {
        var parent = Signed(Shape.Live);
        Assert.True(Fires(Rule("parentPath", MatchOp.Equals, Agent), parent));
        Assert.True(Fires(Rule("parentName", MatchOp.Equals, "agent.exe"), parent));   // as before: the name the tree has
    }

    [Theory]
    [MemberData(nameof(Shapes))]
    public void An_unknown_parent_has_no_path_so_an_exception_that_names_one_never_covers_it(Shape shape)
    {
        Assert.False(Fires(Rule("parentPath", MatchOp.Exists), null));
        Assert.False(Fires(Rule("parentPath", MatchOp.Equals, Agent), null));
        Assert.True(Fires(Rule("parentPath", MatchOp.NotEquals, Agent), null));        // a rule that excludes the approved path still sees this one
        Assert.True(Fires(Rule("parentPath", MatchOp.NotEquals, Agent), new Parent("agent.exe", UserAgent, SignedUser("Contoso Ltd", UserAgent), shape)));
    }

    [Fact]
    public void A_parent_that_has_exited_has_no_path_in_a_live_run_because_nothing_can_be_asked_of_it()
    {
        var gone = Signed(Shape.Live, exits: true);
        Assert.False(Fires(Rule("parentPath", MatchOp.Exists), gone));
        Assert.True(Fires(Rule("parentPath", MatchOp.NotEquals, Agent), gone));

        // A replay carries the full path in the process start, so the tree still has it once the parent is gone.
        Assert.True(Fires(Rule("parentPath", MatchOp.Equals, Agent), Signed(Shape.Replay, exits: true)));
    }

    // ===================================================================== parentSigned

    [Theory]
    [MemberData(nameof(Shapes))]
    public void A_parent_is_signed_when_a_valid_signature_covers_its_file_and_it_is_not_a_host(Shape shape)
    {
        var rule = Rule("parentSigned", MatchOp.Equals, "true");
        Assert.True(Fires(rule, Signed(shape)));
        Assert.True(Fires(rule, new Parent("agent.exe", UserAgent, SignedUser("Contoso Ltd", UserAgent), shape)));     // any folder
        Assert.False(Fires(rule, new Parent("agent.exe", Agent, Unsigned(true, Agent), shape)));                       // an unsigned file at the approved path
        Assert.False(Fires(rule, new Parent("powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), shape)));      // signed, and a host
        Assert.False(Fires(rule, null));                                                                                // never seen
    }

    [Fact]
    public void The_signature_read_is_the_parents_and_not_the_childs()
    {
        var rule = Rule("parentSigned", MatchOp.Equals, "true");
        Assert.True(Fires(rule, Signed(Shape.Live), child: Unsigned(false, Systeminfo)));
        Assert.False(Fires(rule, new Parent("agent.exe", Agent, Unsigned(true, Agent), Shape.Live), child: SignedAdmin("Microsoft Windows", Systeminfo)));
    }

    [Theory]
    [MemberData(nameof(Shapes))]
    public void A_parent_that_has_exited_is_not_signed_or_installed_whatever_the_file_at_its_path_says_now(Shape shape)
    {
        // The signature of the file at a path is the file's, not the process's: a parent that has gone cannot be asked, and a path
        // that was a signed agent a minute ago says nothing about what is there now. Fail closed, as for a parent nobody saw.
        Assert.False(Fires(Rule("parentSigned", MatchOp.Equals, "true"), Signed(shape, exits: true)));
        Assert.False(Fires(Rule("parentInstalled", MatchOp.Equals, "true"), Signed(shape, exits: true)));
        Assert.True(Fires(Rule("parentSigned", MatchOp.Equals, "true"), Signed(shape)));       // the same parent, still running
    }

    // ===================================================================== parentInstalled

    [Theory]
    [MemberData(nameof(Shapes))]
    public void A_parent_is_installed_when_signed_where_only_administrators_write_and_not_a_host(Shape shape)
    {
        var rule = Rule("parentInstalled", MatchOp.Equals, "true");
        Assert.True(Fires(rule, Signed(shape)));
        Assert.False(Fires(rule, new Parent("agent.exe", UserAgent, SignedUser("Contoso Ltd", UserAgent), shape)));    // a folder users can write
        Assert.False(Fires(rule, new Parent("agent.exe", Agent, Unsigned(true, Agent), shape)));
        Assert.False(Fires(rule, new Parent("powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), shape)));
        Assert.False(Fires(rule, null));
        Assert.False(Fires(rule, Signed(Shape.Live, exits: true)));
    }

    // ===================================================================== the narrow exception the issue asks for

    private static string ExampleRuleJson()
    {
        string readme = File.ReadAllText(TeachingFixtures.RepoFile("rules", "detection", "README.md")).Replace("\r\n", "\n");
        int heading = readme.IndexOf("### A narrow exception on the parent", StringComparison.Ordinal);
        Assert.True(heading >= 0, "the README has no section on a narrow exception on the parent");
        var block = Regex.Match(readme[heading..], "```json\\n(?<json>.*?)\\n```", RegexOptions.Singleline);
        Assert.True(block.Success, "the section has no JSON example");
        return block.Groups["json"].Value;
    }

    private static bool ExampleFires(Parent? parent)
    {
        var set = RuleEngine.ParseJson(ExampleRuleJson(), "README.md");
        Assert.DoesNotContain(set.Errors, e => e.IsBlocking);
        var rule = Assert.Single(set.Rules);
        var (engine, clock) = Build(set, parent, SignedAdmin("Microsoft Windows", Systeminfo));
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = ChildPid, ParentPid = ParentPid, ProcessName = "systeminfo.exe", ImagePath = Systeminfo, TimestampUtc = clock.UtcNow });
        return engine.SnapshotOne(ChildPid)!.ReasonLog.Any(r => r.RuleId == rule.Id && r.Points > 0);
    }

    [Theory]
    [MemberData(nameof(Shapes))]
    public void The_readme_example_is_quiet_only_for_this_parent_at_this_path_with_its_signature_intact(Shape shape)
    {
        Assert.False(ExampleFires(Signed(shape)));                                                                       // the approved agent
        Assert.True(ExampleFires(new Parent("agent.exe", UserAgent, SignedUser("Contoso Ltd", UserAgent), shape)));      // a signed copy in another folder
        Assert.True(ExampleFires(new Parent("agent.exe", Agent, Unsigned(true, Agent), shape)));                         // an unsigned file at the approved path
        Assert.True(ExampleFires(new Parent("powershell.exe", Ps, SignedAdmin("Microsoft Windows", Ps), shape)));        // any other program
        Assert.True(ExampleFires(null));                                                                                  // a parent nobody saw
    }
}
