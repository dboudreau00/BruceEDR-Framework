using BruceEDR.Core;
using BruceEDR.Response;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A playbook rule does what its file says, or it is skipped with a message. A limit that was read as "no limit" turned a narrow rule into
/// one that suspended and ended every program with a contain verdict, or, with <c>stop</c>, into one that let every program go.
/// </summary>
public sealed class PlaybookAsWrittenTests
{
    private static ProfileSnapshot Snap(string name, int score, bool trusted = false, params string[] techniques) => new()
    {
        Pid = 1, ProcessName = name, ImagePath = "", Score = score, Trusted = trusted, Contained = true, SuspendedByAnalyst = false, Terminated = false,
        Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(), FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow,
        Techniques = techniques
    };

    [Fact]
    public void Field_names_in_another_case_are_read_not_ignored()
    {
        var pb = Playbook.FromJson("""
            { "Rules": [ { "Name": "dumpers only", "MinScore": 90, "RequiredTechniques": ["T1003"], "ProcessNameGlobs": ["dump*"],
                           "RequireUntrusted": true, "Actions": ["Suspend", "Kill"], "Stop": true } ] }
            """, out var errors);

        Assert.Empty(errors);
        var rule = Assert.Single(pb.Rules);
        Assert.Equal("dumpers only", rule.Name);
        Assert.Equal(90, rule.MinScore);
        Assert.Equal(new[] { "T1003" }, rule.RequiredTechniques);
        Assert.Equal(new[] { "dump*" }, rule.ProcessNameGlobs);
        Assert.True(rule.RequireUntrusted);
        Assert.True(rule.Stop);
        Assert.Empty(pb.Decide(Snap("teams.exe", 72, trusted: true, "T1071")).Actions);
        Assert.Equal(new[] { PlaybookAction.Suspend, PlaybookAction.Kill }, pb.Decide(Snap("dumper.exe", 95, false, "T1003.001")).Actions);
    }

    [Theory]
    // A list written as one string, or as anything else that is not a list.
    [InlineData("""[{"name":"r","processNameGlobs":"backup-agent.exe","stop":true}]""", "'processNameGlobs' must be an array")]
    [InlineData("""[{"name":"r","requiredTechniques":"T1003","actions":["Kill"]}]""", "'requiredTechniques' must be an array")]
    [InlineData("""[{"name":"r","requiredTechniques":null,"actions":["Kill"]}]""", "'requiredTechniques' must be an array")]
    // A list with nothing usable in it.
    [InlineData("""[{"name":"r","processNameGlobs":[""," "],"stop":true}]""", "'processNameGlobs' has no usable entry")]
    [InlineData("""[{"name":"r","requiredTechniques":[""],"actions":["Kill"]}]""", "'requiredTechniques' has no usable entry")]
    // Every technique must hold, so leaving out one that cannot be read would widen the rule.
    [InlineData("""[{"name":"r","requiredTechniques":["T1003",1555],"actions":["Kill"]}]""", "'requiredTechniques' entries must be strings")]
    // The same field twice: which one was meant is a guess.
    [InlineData("""[{"name":"r","minScore":90,"MinScore":10,"actions":["Kill"]}]""", "'MinScore' is given twice")]
    public void A_limit_that_cannot_be_read_skips_the_rule_instead_of_matching_everything(string json, string expected)
    {
        var pb = Playbook.FromJson(json, out var errors);

        Assert.Empty(pb.Rules);
        Assert.Contains(errors, e => e.Contains(expected) && e.Contains("rule skipped"));
    }

    [Fact]
    public void The_rules_after_a_skipped_one_still_contain()
    {
        // The first rule matched every program and stopped the rest, so enforce mode contained nothing at all.
        var pb = Playbook.FromJson("""
            [ { "name": "known-good-backup", "processNameGlobs": "backup-agent.exe", "stop": true },
              { "name": "contain", "minScore": 70, "actions": ["Suspend"] } ]
            """, out _);

        Assert.Equal(new[] { PlaybookAction.Suspend }, pb.Decide(Snap("stealer.exe", 95)).Actions);
    }

    [Fact]
    public void A_limit_left_empty_on_purpose_is_still_no_limit()
    {
        var pb = Playbook.FromJson("""[{"name":"r","minScore":70,"requiredTechniques":[],"processNameGlobs":[],"actions":["Suspend"]}]""", out var errors);

        Assert.Empty(errors);
        Assert.Equal(new[] { PlaybookAction.Suspend }, pb.Decide(Snap("anything.exe", 70)).Actions);
    }

    [Theory]
    [InlineData(60, 65, true)]     // a contain score of 60 used to log a verdict at 65 and freeze nothing
    [InlineData(60, 59, false)]
    [InlineData(70, 65, false)]
    [InlineData(80, 75, true)]     // the built-in rules start at 70 whatever is set above it: the engine gives no verdict there
    public void The_built_in_rules_freeze_from_the_configured_contain_score_on(int containAt, int score, bool freezes)
    {
        Assert.Equal(freezes, Playbook.Default().At(containAt).Decide(Snap("stealer.exe", score)).Actions.Contains(PlaybookAction.Suspend));
        Assert.Equal(freezes, Playbook.Default().At(containAt).Decide(Snap("powershell.exe", score, true, "T1555")).Actions.Contains(PlaybookAction.Suspend));
    }

    [Fact]
    public void A_playbook_from_a_file_keeps_the_scores_it_was_written_with()
    {
        var pb = Playbook.FromJson("""[{"name":"r","minScore":85,"actions":["Suspend"]}]""", out _);
        Assert.Equal(85, Assert.Single(pb.At(60).Rules).MinScore);
    }

    [Theory]
    [InlineData("Suspend, Kill")]             // read as the numbers 1 and 4 together: IsolateHost
    [InlineData("Suspend, FirewallBlock")]    // 1 and 2: QuarantineFiles, and nothing was suspended
    [InlineData("Log,Suspend")]
    public void Two_actions_in_one_string_are_refused_not_turned_into_a_third(string written)
    {
        var pb = Playbook.FromJson($$"""[{"name":"r","minScore":70,"actions":["{{written}}"]}]""", out var errors);

        Assert.Empty(pb.Rules);
        Assert.Contains(errors, e => e.Contains($"unknown action '{written}'") && e.Contains("rule skipped"));
    }
}
