using System.Text.RegularExpressions;
using BruceEDR.Education;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Education incidents 15, 16 and 17 (the advanced ones from the content-b unit): each loads through the catalog with no
/// problems, raises the verdicts it claims through the real engine and the shipped rule packs, is earned in full by the
/// model answer, and is not earned by the obvious answer, which the incident says is wrong and why. In the replay-alone
/// collection because <c>rule:</c> expectations need the regex budget a busy parallel run cannot promise.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class EducationContentBTests
{
    /// <summary>What each incident claims, written here a second time so a change to the scenario that breaks the claim fails.</summary>
    private sealed record Claim(
        int Number, string File, string Title, string Technique,
        int FirstAlertPid, string FirstAlertVerdict, int[] ContainPids, int[] BenignPids,
        ContainmentAction FirstAccepted, int? FirstAcceptedPid,
        ContainmentAction WrongAction, int? WrongPid);

    private static readonly Claim[] Claims =
    {
        new(15, "15-uac-bypass-service-install.jsonl", "A UAC bypass, then a service that runs as SYSTEM", "T1548.002",
            FirstAlertPid: 15220, FirstAlertVerdict: "Warn", ContainPids: new[] { 15310 }, BenignPids: new[] { 15060, 15100, 15210, 15300, 15320, 15400 },
            ContainmentAction.RemovePersistence, 15310,
            // The process that carries the contain verdict: it has finished, and the service it made is not its child.
            ContainmentAction.KillProcess, 15310),
        new(16, "16-injection-trusted-program.jsonl", "Code injected into a trusted program", "T1055",
            FirstAlertPid: 16210, FirstAlertVerdict: "Quarantine", ContainPids: new[] { 16210, 16150 }, BenignPids: new[] { 16100 },
            ContainmentAction.IsolateHost, null,
            // The process the first alert names: PowerShell, long gone, while the code runs inside the sync program.
            ContainmentAction.KillProcess, 16210),
        new(17, "17-trusted-updater-second-stage.jsonl", "A trusted updater drops a second stage", "T1195.002",
            FirstAlertPid: 17330, FirstAlertVerdict: "Warn", ContainPids: new[] { 17330 }, BenignPids: new[] { 17050, 17210 },
            ContainmentAction.KillProcess, 17330,
            // The signed updater: it has already exited, and its next run fetches the same package.
            ContainmentAction.KillProcess, 17210),
    };

    public static IEnumerable<object[]> Numbers() => Claims.Select(c => new object[] { c.Number });

    private static Claim ClaimOf(int number) => Claims.Single(c => c.Number == number);

    private static string Dir() => TeachingFixtures.RepoFile("Replay", "scenarios", "education");

    private static ExerciseIncident Load(Claim c)
    {
        var incident = ExerciseCatalog.Load(Path.Combine(Dir(), c.File), out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        Assert.NotNull(incident);
        return incident!;
    }

    private static ExerciseReport Play(ExerciseIncident incident, ScriptedLearner? learner)
    {
        var s = new ExerciseSession(new[] { incident }, TeachingFixtures.ShippedRules(), "one", fullSet: false);
        ExercisePlayer.RunToEnd(s, learner);
        return ExerciseReportBuilder.Build(s, new DateOnly(2026, 12, 17), "3.10.0");
    }

    private static ScriptedLearner Script(int number, params ScriptedAction[] actions)
        => new(new[] { new ScriptedAction { Incident = number, Kind = LearnerActionKind.Acknowledge, AfterAlert = TimeSpan.FromSeconds(20) } }.Concat(actions));

    [Theory]
    [MemberData(nameof(Numbers))]
    public void The_incident_loads_with_no_problems_as_an_advanced_attack_with_a_wrong_obvious_answer(int number)
    {
        var c = ClaimOf(number);
        var i = Load(c);

        Assert.Equal(number, i.Number);
        Assert.Equal(c.Title, i.Info.Title);
        Assert.Equal(Difficulty.Advanced, i.Info.Difficulty);
        Assert.False(i.Info.FalsePositive);
        Assert.Contains(c.Technique, i.Info.Techniques);
        Assert.Equal($"edu-{number:00}", i.Id[..6]);

        // The model answer is the first accepted one, and the obvious answer is not accepted at all.
        Assert.Equal(c.FirstAccepted, i.Info.Accept[0].Action);
        Assert.Equal(c.FirstAcceptedPid, i.Info.Accept[0].Pid);
        Assert.DoesNotContain(i.Info.Accept, a => a.Action == c.WrongAction && (a.Pid is null || a.Pid == c.WrongPid));

        // The incident says, in the best answer, why the obvious one fails.
        Assert.Contains("obvious", i.Info.BestContainment, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("fail", i.Info.BestContainment, StringComparison.OrdinalIgnoreCase);

        // Everything accepted that names a process is a process the engine raised a verdict on, so the learner can find it.
        var flagged = TeachingFixtures.Replay(i.Scenario, TeachingFixtures.ShippedRules()).Verdicts.Select(v => v.Snapshot.Pid).ToHashSet();
        foreach (var a in i.Info.Accept.Where(a => a.Pid is not null))
            Assert.Contains(a.Pid!.Value, flagged);
        Assert.All(i.Info.Story, b => Assert.Contains(i.Scenario.Events, e => e.At == b.At));
    }

    [Theory]
    [MemberData(nameof(Numbers))]
    public void The_engine_raises_the_first_alert_and_the_contain_verdicts_the_incident_claims_and_never_contains_a_benign_process(int number)
    {
        var c = ClaimOf(number);
        var i = Load(c);
        var verdicts = TeachingFixtures.Replay(i.Scenario, TeachingFixtures.ShippedRules()).Verdicts;

        Assert.NotEmpty(verdicts);
        Assert.Equal(c.FirstAlertPid, verdicts[0].Snapshot.Pid);
        Assert.Equal(c.FirstAlertVerdict, verdicts[0].Verdict.ToString());
        foreach (int pid in c.ContainPids)
            Assert.Contains(verdicts, v => v.Snapshot.Pid == pid && v.Verdict.ToString() == "Quarantine");
        foreach (int pid in c.BenignPids)
            Assert.DoesNotContain(verdicts, v => v.Snapshot.Pid == pid);
    }

    [Theory]
    [MemberData(nameof(Numbers))]
    public void The_incident_passes_its_own_expectations_with_the_shipped_rules(int number)
    {
        var c = ClaimOf(number);
        var i = Load(c);
        // The replay-alone collection gives the rule: expectations the regex budget they need.
        var result = TeachingFixtures.Replay(i.Scenario, TeachingFixtures.ShippedRules());
        Assert.NotEmpty(result.Verdicts);
        Assert.All(i.Scenario.Expect, e => Assert.True(Expectation.IsWellFormed(e, out var err), $"{e}: {err}"));
        Assert.Contains(i.Scenario.Expect, e => e.StartsWith("quarantine:", StringComparison.Ordinal));
        Assert.Contains(i.Scenario.Expect, e => e.StartsWith("rule:", StringComparison.Ordinal) && !e.StartsWith("rule:builtin-", StringComparison.Ordinal) && e.Contains(":pid=", StringComparison.Ordinal));
        foreach (int pid in c.BenignPids)
            Assert.Contains($"no-quarantine:pid={pid}", i.Scenario.Expect);
    }

    [Theory]
    [MemberData(nameof(Numbers))]
    public void The_model_answer_earns_the_full_grade(int number)
    {
        var i = Load(ClaimOf(number));
        var r = Play(i, ScriptedLearner.ModelAnswer(new[] { i }));

        var report = Assert.Single(r.Incidents);
        Assert.Equal(IncidentOutcome.Contained, report.Outcome);
        Assert.True(report.RtoMet);
        Assert.Equal(0, r.Metrics.WrongContainments);
        Assert.Equal(1, r.Metrics.AttacksContained);
        Assert.Equal(100, r.Grade.Percent);
        Assert.Equal("A", r.Grade.Letter);
    }

    [Theory]
    [MemberData(nameof(Numbers))]
    public void The_obvious_answer_does_not_stop_the_attack_and_does_not_earn_the_grade(int number)
    {
        var c = ClaimOf(number);
        var i = Load(c);
        var wrong = Script(number,
            new ScriptedAction { Incident = number, Kind = LearnerActionKind.Contain, Containment = c.WrongAction, Pid = c.WrongPid, AfterAlert = TimeSpan.FromSeconds(30) });
        var r = Play(i, wrong);

        var report = Assert.Single(r.Incidents);
        Assert.Equal(IncidentOutcome.NotContained, report.Outcome);
        Assert.Equal(1, r.Metrics.WrongContainments);
        Assert.Equal(0, r.Metrics.AttacksContained);
        Assert.True(r.Grade.Percent < 90, $"the obvious answer earned {r.Grade.Percent}%");
        // Nothing was prevented: the attack went on to its last step.
        Assert.DoesNotContain(report.Walkthrough, w => w.Prevented);
        Assert.Null(report.ContainedAt);
    }

    [Fact]
    public void An_obvious_answer_that_is_wrong_first_costs_half_the_right_containment_points_even_when_the_right_one_follows()
    {
        // Incident 16: kill the process the first alert names, then, after the sync program starts beaconing, the right one.
        var c = ClaimOf(16);
        var i = Load(c);
        var learner = Script(16,
            new ScriptedAction { Incident = 16, Kind = LearnerActionKind.Contain, Containment = c.WrongAction, Pid = c.WrongPid, AfterAlert = TimeSpan.FromSeconds(30) },
            new ScriptedAction { Incident = 16, Kind = LearnerActionKind.Contain, Containment = ContainmentAction.KillProcess, Pid = 16150, AfterAlert = TimeSpan.FromSeconds(60) },
            new ScriptedAction { Incident = 16, Kind = LearnerActionKind.Recover, AfterAlert = TimeSpan.FromSeconds(70) });
        var r = Play(i, learner);

        var report = Assert.Single(r.Incidents);
        Assert.Equal(IncidentOutcome.ContainedAfterWrongAction, report.Outcome);
        Assert.Equal(ContainmentAction.KillProcess, report.ContainedWith);
        Assert.Equal(16150, report.ContainedPid);
        Assert.True(r.Grade.Percent < 100);
        Assert.True(r.Grade.Percent >= 80, $"a right answer after a wrong one earned {r.Grade.Percent}%");
    }

    [Fact]
    public void Trusting_the_signed_updater_and_closing_incident_17_as_a_false_positive_is_a_miss()
    {
        var i = Load(ClaimOf(17));
        var learner = Script(17,
            new ScriptedAction { Incident = 17, Kind = LearnerActionKind.MarkFalsePositive, AfterAlert = TimeSpan.FromSeconds(40) });
        var r = Play(i, learner);

        var report = Assert.Single(r.Incidents);
        Assert.Equal(IncidentOutcome.DismissedRealAttack, report.Outcome);
        Assert.Equal(1, r.Metrics.Misses);
        Assert.Equal(0, r.Metrics.AttacksContained);
        Assert.True(r.Grade.Percent < 60, $"dismissing the attack earned {r.Grade.Percent}%");
    }

    [Fact]
    public void Disabling_the_account_does_not_contain_incident_15_because_the_service_does_not_run_as_the_user()
    {
        var i = Load(ClaimOf(15));
        Assert.DoesNotContain(i.Info.Accept, a => a.Action == ContainmentAction.DisableAccount);
        var learner = Script(15,
            new ScriptedAction { Incident = 15, Kind = LearnerActionKind.Contain, Containment = ContainmentAction.DisableAccount, AfterAlert = TimeSpan.FromSeconds(30) });
        var r = Play(i, learner);
        Assert.Equal(IncidentOutcome.NotContained, Assert.Single(r.Incidents).Outcome);
        Assert.Contains("account", i.Info.BestContainment, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [MemberData(nameof(Numbers))]
    public void The_report_names_the_incident_its_technique_and_the_reason_the_obvious_answer_fails(int number)
    {
        var c = ClaimOf(number);
        var i = Load(c);
        string md = ExerciseReportMarkdown.Render(Play(i, ScriptedLearner.ModelAnswer(new[] { i })));

        Assert.Contains(c.Title, md);
        Assert.Contains(c.Technique, md);
        Assert.Contains(i.Info.BestContainment, md);
        Assert.Contains("advanced", md);
    }

    [Fact]
    public void The_uac_bypass_rule_is_a_pack_rule_that_fires_on_both_halves_and_leaves_the_windows_programs_own_children_alone()
    {
        var rules = TeachingFixtures.ShippedRules();
        var rule = Assert.Single(rules.Rules, r => r.Id == "uac-bypass-auto-elevate-hijack");
        Assert.Contains("T1548.002", rule.Techniques);
        Assert.InRange(rule.Score, 40, 69);   // a warning alone: it takes a second observation to contain
        Assert.True(rule.OncePerProcess);
        Assert.False(string.IsNullOrWhiteSpace(rule.Description));
        Assert.NotEmpty(rule.FalsePositives);

        // The hijack written by a registry editor, then the program the Windows program starts: both are reported.
        var scenario = Scenario(
            Start(1, 0, "explorer.exe", @"C:\Windows\explorer.exe", "explorer.exe"),
            Start(2, 1, "reg.exe", @"C:\Windows\System32\reg.exe", @"reg.exe add HKCU\Software\Classes\ms-settings\Shell\Open\command /ve /d C:\Users\u\a.exe /f"),
            Start(3, 1, "fodhelper.exe", @"C:\Windows\System32\fodhelper.exe", "fodhelper.exe"),
            Start(4, 3, "cmd.exe", @"C:\Windows\System32\cmd.exe", "cmd.exe"),
            // What Event Viewer and Settings really start, and a copy of one of them in a folder a user can write.
            Start(5, 1, "eventvwr.exe", @"C:\Windows\System32\eventvwr.exe", "eventvwr.exe"),
            Start(6, 5, "mmc.exe", @"C:\Windows\System32\mmc.exe", "mmc.exe eventvwr.msc"),
            Start(7, 5, "mmc.exe", @"C:\Users\u\AppData\Local\Temp\mmc.exe", "mmc.exe"));
        var scores = TeachingFixtures.Replay(scenario, rules).Engine.AllScores();
        Assert.True(scores[2] >= rule.Score, "the command that writes the key is reported");
        Assert.True(scores[4] >= rule.Score, "an unexpected child of fodhelper.exe is reported");
        Assert.Equal(0, scores[6]);   // Windows' own child, by full path
        Assert.True(scores[7] >= rule.Score, "a copy of mmc.exe in a user folder is still reported");
        Assert.Equal(0, scores[3]);   // the Windows program itself says nothing
    }

    [Fact]
    public void The_new_incidents_name_only_invented_things_and_documentation_addresses_and_have_no_dashes()
    {
        var docNets = new[] { "192.0.2.", "198.51.100.", "203.0.113." };
        foreach (var c in Claims)
        {
            string path = Path.Combine(Dir(), c.File);
            string text = File.ReadAllText(path);
            Assert.DoesNotContain('\u2014', text);
            Assert.DoesNotContain('\u2013', text);
            Assert.DoesNotContain("EICAR", text, StringComparison.OrdinalIgnoreCase);
            foreach (var sig in TraceFormat.Load(path).Events.Select(e => e.Signal))
            {
                if (sig.RemoteAddress is { } ip) Assert.Contains(docNets, n => ip.StartsWith(n, StringComparison.Ordinal));
                if (sig.Domain is { } d) Assert.Matches(@"(^|\.)example\.(org|net|com)$", d);
            }
            foreach (Match m in Regex.Matches(text, @"https?://([^/\s""']+)"))
                Assert.True(docNets.Any(n => m.Groups[1].Value.StartsWith(n, StringComparison.Ordinal)) || Regex.IsMatch(m.Groups[1].Value, @"(^|\.)example\.(org|net|com)$"), m.Value);
        }
    }

    // ---------------------------------------------------------------- a tiny scenario for the rule test

    private static string Start(int pid, int parent, string name, string image, string commandLine)
        => System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["at"] = pid * 1000, ["kind"] = "ProcessStart", ["pid"] = pid, ["parentPid"] = parent,
            ["processName"] = name, ["imagePath"] = image, ["commandLine"] = commandLine, ["user"] = "LAB\\u"
        });

    private static TraceScenario Scenario(params string[] events)
        => TraceFormat.Parse(events, "uac-rule-test", out _);
}
