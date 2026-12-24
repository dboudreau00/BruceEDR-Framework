using BruceEDR.Core;
using BruceEDR.Education;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The exercise clock, the learner's actions, the metrics and the grade, on two small hand-built incidents scored by the
/// engine's built-in checks only (no rule packs, so no regex budget can make them flaky). Every time is exact.
/// </summary>
public class EducationExerciseTests
{
    // Attack: the attack starts at 10 s (pid 300 starts); 15 s it opens LSASS (+60, WARN); 20 s it writes a Run key
    // (+40, QUARANTINE); 60 s it renames a document (the damage); 70 s it exits.
    internal static readonly string[] AttackLines =
    {
        """{"meta":{"name":"t-attack","start":"2026-01-01T00:00:00Z","expect":["quarantine:pid=300"]}}""",
        """{"#":"exercise","exercise":{"order":1,"title":"Test attack","difficulty":"beginner","techniques":["T1003.001"],"attackStartMs":10000,"falsePositive":false,"summary":"s","notice":["n"],"containment":{"accept":[{"action":"KillProcess","pid":300},{"action":"IsolateHost"}],"best":"b","soc":"soc"},"recovery":{"rtoMinutes":30,"restoreMinutes":10,"restoreAfterDamageMinutes":120,"rtoReason":"r","rpoMinutes":60,"backupAgeMinutes":600,"damageAtMs":60000,"rpoReason":"p"},"exposureAtMs":null,"story":[{"at":10000,"text":"The test program starts."},{"at":60000,"text":"It renames a document."}]}}""",
        """{"at":0,"kind":"ProcessStart","pid":100,"processName":"explorer.exe","imagePath":"C:\\Windows\\explorer.exe","commandLine":"explorer.exe"}""",
        """{"at":0,"kind":"ProcessStart","pid":400,"processName":"lsass.exe","imagePath":"C:\\Windows\\System32\\lsass.exe","commandLine":"lsass.exe"}""",
        """{"at":10000,"kind":"ProcessStart","pid":300,"parentPid":100,"processName":"tool.exe","imagePath":"C:\\Users\\Public\\tool.exe","commandLine":"tool.exe"}""",
        """{"at":15000,"kind":"ProcessAccess","pid":300,"processName":"tool.exe","targetPid":400,"desiredAccess":"0x1410","detail":"lsass.exe"}""",
        """{"at":20000,"kind":"RegistryWrite","pid":300,"processName":"tool.exe","registryKey":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","registryValue":"Tool"}""",
        """{"at":60000,"kind":"FileRename","pid":300,"processName":"tool.exe","filePath":"C:\\Users\\u\\Documents\\a.docx","detail":"C:\\Users\\u\\Documents\\a.docx.locked"}""",
        """{"at":70000,"kind":"ProcessStop","pid":300,"processName":"tool.exe"}""",
    };

    // False-positive control: 0 s a shell, 5 s an ordinary program. Nothing scores.
    internal static readonly string[] BenignLines =
    {
        """{"meta":{"name":"t-benign","start":"2026-01-02T00:00:00Z","expect":["no-quarantine:pid=600"]}}""",
        """{"#":"exercise","exercise":{"order":2,"title":"Test benign","difficulty":"beginner","techniques":["T1105"],"attackStartMs":5000,"falsePositive":true,"summary":"s","notice":["n"],"containment":{"accept":[],"best":"b","soc":"soc"},"recovery":{"rtoMinutes":0,"restoreMinutes":0,"rtoReason":"r","rpoMinutes":0,"backupAgeMinutes":0,"damageAtMs":null,"rpoReason":"p"},"exposureAtMs":null,"story":[{"at":5000,"text":"An ordinary program starts."}]}}""",
        """{"at":0,"kind":"ProcessStart","pid":500,"processName":"explorer.exe","imagePath":"C:\\Windows\\explorer.exe","commandLine":"explorer.exe"}""",
        """{"at":5000,"kind":"ProcessStart","pid":600,"parentPid":500,"processName":"notepad.exe","imagePath":"C:\\Windows\\System32\\notepad.exe","commandLine":"notepad.exe"}""",
    };

    internal static IReadOnlyList<ExerciseIncident> Incidents()
    {
        var a = ExerciseCatalog.Parse(AttackLines, "t-attack.jsonl", out var pa);
        var b = ExerciseCatalog.Parse(BenignLines, "t-benign.jsonl", out var pb);
        Assert.Empty(pa);
        Assert.Empty(pb);
        return new[] { a!, b! };
    }

    // Incident 1 runs 0..70 s, incident 2 starts after a 30 s gap at 100 s and ends at 105 s; the exercise ends at 705 s.
    private static ExerciseSession NewSession() => new(Incidents(), rules: null, "test set", fullSet: true);

    private static TimeSpan S(double seconds) => TimeSpan.FromSeconds(seconds);

    private static ExerciseReport Report(ExerciseSession s) => ExerciseReportBuilder.Build(s, new DateOnly(2026, 12, 13), "9.9.9");

    [Fact]
    public void The_schedule_puts_incidents_one_after_another_with_the_gap_and_a_response_window_at_the_end()
    {
        var s = NewSession();
        var p = s.Progress();
        Assert.Equal(S(0), p[0].StartsAt);
        Assert.Equal(S(10), p[0].AttackStartsAt);
        Assert.Equal(S(70), p[0].EndsAt);
        Assert.Equal(S(100), p[1].StartsAt);
        Assert.Equal(S(105), s.ScheduledEnd - TimeSpan.FromMinutes(10));
        Assert.All(p, x => Assert.Equal(IncidentStatus.Scheduled, x.Status));
    }

    [Fact]
    public void A_prompt_right_response_measures_exactly_and_earns_full_marks()
    {
        var s = NewSession();
        s.Start();
        s.AdvanceTo(S(25));
        Assert.True(s.Acknowledge(1).Ok);
        s.AdvanceTo(S(40));
        Assert.True(s.Contain(1, ContainmentAction.KillProcess, 300).Ok);
        s.AdvanceTo(S(50));
        Assert.True(s.Recover(1).Ok);
        s.AdvanceTo(S(110));
        Assert.True(s.MarkFalsePositive(2).Ok);

        // Every incident is closed and every step played: the exercise ends at once.
        Assert.Equal(ExerciseState.Finished, s.State);
        Assert.Equal(S(110), s.Elapsed);

        var r = Report(s);
        var i = r.Incidents[0];
        Assert.Equal(IncidentOutcome.Contained, i.Outcome);
        Assert.Equal(S(15), i.FirstAlertAt);
        Assert.Equal("Warn", i.FirstAlert!.Verdict);
        Assert.Equal(300, i.FirstAlert.Pid);
        Assert.Equal(S(5), i.TimeToDetect);
        Assert.Equal(S(10), i.TimeToAcknowledge);
        Assert.Equal(S(25), i.TimeToContain);
        Assert.Equal(S(30), i.DwellTime);
        Assert.False(i.DwellOpenEnded);
        Assert.Equal(S(50) + TimeSpan.FromMinutes(10), i.RecoveredAt);
        Assert.Equal(S(40) + TimeSpan.FromMinutes(10), i.TimeToRecover);
        Assert.True(i.RtoMet);
        Assert.False(i.DamageDone);
        Assert.Equal(TimeSpan.Zero, i.DataLossWindow);
        Assert.True(i.RpoMet);

        // The rename and the exit never happened: the right containment came first.
        Assert.Equal(2, i.Walkthrough.Count(w => w.Prevented));
        Assert.Contains(s.Lines, l => l.Kind == StreamLineKind.Prevented && l.Event.Contains("2 later attack step(s)"));

        Assert.Equal(IncidentOutcome.FalsePositiveHandled, r.Incidents[1].Outcome);
        Assert.Equal(S(5), r.Metrics.Mttd);
        Assert.Equal(S(25), r.Metrics.Mttr);
        Assert.Equal(1, r.Metrics.RtoMet);
        Assert.Equal(1, r.Metrics.RpoTotal);

        Assert.Equal(100, r.Grade.Percent);
        Assert.Equal("A", r.Grade.Letter);
        Assert.Equal(100.0, r.Grade.Points);
        Assert.Equal(100, r.Grade.MaxPoints);
    }

    [Fact]
    public void An_attack_never_contained_is_a_miss_with_open_dwell_and_both_objectives_missed_and_a_contained_false_positive_scores_nothing()
    {
        var s = NewSession();
        s.Start();
        s.AdvanceTo(S(110));
        Assert.True(s.Contain(2, ContainmentAction.KillProcess, 600).Ok);
        s.AdvanceTo(TimeSpan.FromHours(5));                 // past the end: it stops at the scheduled end
        Assert.Equal(ExerciseState.Finished, s.State);
        Assert.Equal(S(705), s.Elapsed);

        var r = Report(s);
        var i = r.Incidents[0];
        Assert.Equal(IncidentOutcome.Missed, i.Outcome);
        Assert.Null(i.TimeToAcknowledge);
        Assert.Null(i.TimeToContain);
        Assert.Equal(S(695), i.DwellTime);
        Assert.True(i.DwellOpenEnded);
        Assert.Null(i.TimeToRecover);
        Assert.False(i.RtoMet);
        Assert.True(i.DamageDone);
        Assert.Equal(TimeSpan.FromMinutes(600) + S(60), i.DataLossWindow);
        Assert.False(i.RpoMet);

        Assert.Equal(IncidentOutcome.FalsePositiveContained, r.Incidents[1].Outcome);
        Assert.Equal(1, r.Metrics.Misses);
        Assert.Equal(1, r.Metrics.FalsePositivesContained);
        Assert.Equal(0, r.Metrics.RtoMet);
        Assert.Equal(0, r.Metrics.RpoMet);

        Assert.All(r.Grade.Parts, p => Assert.Equal(0.0, p.Points));
        Assert.Equal(0, r.Grade.Percent);
        Assert.Equal("F", r.Grade.Letter);
    }

    [Fact]
    public void Containing_before_the_attack_has_begun_is_refused_and_recorded()
    {
        var s = NewSession();
        s.Start();
        s.AdvanceTo(S(5));   // the first attack step of the test attack is at 10 s
        var early = s.Contain(1, ContainmentAction.IsolateHost);
        Assert.False(early.Ok);
        Assert.Contains("Nothing to contain has happened", early.Message);
        Assert.False(s.Recover(1).Ok);
        s.AdvanceTo(S(10));
        Assert.True(s.Contain(1, ContainmentAction.IsolateHost).Ok);
    }

    [Fact]
    public void A_time_longer_than_a_day_shows_all_its_hours()
    {
        Assert.Equal("+30:00:05.5", ExerciseStreamFormat.Clock(TimeSpan.FromHours(30) + TimeSpan.FromSeconds(5.5)));
        Assert.Equal("+00:01:05.0", ExerciseStreamFormat.Clock(S(65)));
    }

    [Fact]
    public void A_wrong_containment_first_then_a_late_right_one_misses_rto_and_rpo_and_is_graded_by_the_rubric()
    {
        var s = NewSession();
        s.Start();
        s.AdvanceTo(S(30));
        var wrong = s.Contain(1, ContainmentAction.KillProcess, 200);
        Assert.True(wrong.Ok);
        Assert.Contains("goes on", wrong.Message);
        s.AdvanceTo(S(65));
        Assert.True(s.Contain(1, ContainmentAction.IsolateHost).Ok);
        s.AdvanceTo(S(66));
        Assert.True(s.Recover(1).Ok);
        s.Finish();
        Assert.Equal(S(105), s.Elapsed);

        var r = Report(s);
        var i = r.Incidents[0];
        Assert.Equal(IncidentOutcome.ContainedAfterWrongAction, i.Outcome);
        Assert.Equal(S(15), i.TimeToAcknowledge);           // the wrong containment at 30 s was the first action
        Assert.Equal(S(50), i.TimeToContain);
        Assert.True(i.DamageDone);
        Assert.Equal(S(56) + TimeSpan.FromMinutes(120), i.TimeToRecover);
        Assert.False(i.RtoMet);
        Assert.False(i.RpoMet);
        Assert.Equal(IncidentOutcome.FalsePositiveIgnored, r.Incidents[1].Outcome);
        Assert.Equal(1, r.Metrics.WrongContainments);

        double Part(string id) => r.Grade.Parts.Single(p => p.Id == id).Points;
        Assert.Equal(15.0, Part("acknowledge"));
        Assert.Equal(20.0, Part("contain-speed"));
        Assert.Equal(10.0, Part("contain-right"));
        Assert.Equal(0.0, Part("rto"));
        Assert.Equal(0.0, Part("rpo"));
        Assert.Equal(7.5, Part("false-positives"));
        Assert.Equal(10.0, Part("misses"));
        Assert.Equal(62.5, r.Grade.Points);
        Assert.Equal(63, r.Grade.Percent);
        Assert.Equal("D", r.Grade.Letter);
    }

    [Fact]
    public void Dismissing_a_real_attack_as_a_false_positive_is_a_miss()
    {
        var s = NewSession();
        s.Start();
        s.AdvanceTo(S(16));
        Assert.True(s.MarkFalsePositive(1).Ok);
        s.Finish();
        var r = Report(s);
        Assert.Equal(IncidentOutcome.DismissedRealAttack, r.Incidents[0].Outcome);
        Assert.Equal(1, r.Metrics.Misses);
        Assert.Equal(0.0, r.Grade.Parts.Single(p => p.Id == "misses").Points);
    }

    [Fact]
    public void Actions_that_make_no_sense_are_refused_with_a_reason_and_recorded()
    {
        var s = NewSession();
        Assert.False(s.Acknowledge(1).Ok);                       // not started
        s.Start();
        Assert.Contains("has not started", s.Acknowledge(2).Message);
        Assert.Contains("no incident 7", s.Acknowledge(7).Message);
        s.AdvanceTo(S(16));
        Assert.Contains("Contain it first", s.Recover(1).Message);
        Assert.Contains("needs the pid", s.Contain(1, ContainmentAction.KillProcess).Message);
        Assert.True(s.Contain(1, ContainmentAction.IsolateHost).Ok);
        Assert.Contains("already contained", s.Contain(1, ContainmentAction.IsolateHost).Message);
        Assert.Contains("cannot also be a false positive", s.MarkFalsePositive(1).Message);
        s.Finish();
        Assert.Contains("over", s.Acknowledge(1).Message);

        var refused = s.Progress(1).Actions.Where(a => !a.Accepted).ToList();
        Assert.Equal(4, refused.Count);
        Assert.Contains(s.Lines, l => l.Kind == StreamLineKind.Learner && l.Event.Contains("refused"));
    }

    [Fact]
    public void The_clock_never_runs_backwards_and_events_follow_the_stream_in_order()
    {
        var s = NewSession();
        var seen = new List<ExerciseStreamLine>();
        s.LineAdded += (_, l) => seen.Add(l);
        s.Start();
        s.AdvanceTo(S(50));
        s.AdvanceTo(S(20));
        Assert.Equal(S(50), s.Elapsed);
        Assert.Throws<ArgumentOutOfRangeException>(() => s.Advance(S(-1)));
        s.Finish();
        Assert.Equal(s.Lines, seen);
        Assert.True(seen.Zip(seen.Skip(1)).All(p => p.First.At <= p.Second.At));
    }

    [Fact]
    public void The_stream_line_shows_time_incident_process_event_rules_score_and_verdict()
    {
        var s = NewSession();
        s.Start();
        s.AdvanceTo(S(20));
        var lines = s.Lines.Select(l => l.Text).ToList();
        Assert.Equal("+00:00:00.0       exercise starts: test set, 2 incident(s); it ends at +00:11:45.0 or as soon as every incident is closed", lines[0]);
        Assert.Contains("+00:00:15.0  #01  tool.exe[300]  ProcessAccess  opened pid 400 (lsass.exe) with access 0x1410  | rules: builtin-lsass-access +60  | score +60 = 60  | WARN", lines);
        Assert.Contains(lines, l => l.StartsWith("+00:00:20.0  #01  tool.exe[300]  RegistryWrite", StringComparison.Ordinal) && l.EndsWith("| score +40 = 100  | QUARANTINE", StringComparison.Ordinal));
        var alert = s.Lines.Single(l => l.Verdict == "WARN");
        Assert.Equal(1, alert.Incident);
        Assert.Equal("tool.exe", alert.Process);
        Assert.Equal(new[] { "builtin-lsass-access +60" }, alert.Rules);
        Assert.Equal(60, alert.ScoreDelta);
    }

    [Fact]
    public async Task A_player_on_an_injected_clock_gives_the_same_report_as_an_instant_run()
    {
        var script = """
            {"actions":[
              {"incident":1,"do":"ack","afterAlert":10},
              {"incident":1,"do":"contain","action":"killprocess","pid":300,"afterAlert":25},
              {"incident":1,"do":"recover","at":50},
              {"incident":2,"do":"fp","afterStart":5}
            ]}
            """;
        var instant = NewSession();
        ExercisePlayer.RunToEnd(instant, ScriptedLearner.Parse(script));

        var clock = new ManualClock();
        var played = NewSession();
        var player = new ExercisePlayer(played, clock, (t, _) => { clock.Advance(t); return Task.CompletedTask; }, speed: 7,
            learner: ScriptedLearner.Parse(script)) { Tick = TimeSpan.FromMilliseconds(333) };
        await player.RunAsync();

        Assert.Equal(ExerciseState.Finished, played.State);
        Assert.Equal(S(110), played.Elapsed);
        Assert.Equal(ExerciseReportMarkdown.Render(Report(instant)), ExerciseReportMarkdown.Render(Report(played)));
        Assert.Equal(instant.Lines.Select(l => l.Text), played.Lines.Select(l => l.Text));
    }

    [Fact]
    public async Task A_PC_that_slept_in_an_exercise_carries_on_where_it_was()
    {
        var clock = new ManualClock();
        var s = NewSession();
        int ticks = 0;
        using var cts = new CancellationTokenSource();
        var player = new ExercisePlayer(s, clock, (t, _) =>
        {
            clock.Advance(++ticks == 2 ? TimeSpan.FromHours(1) : t);
            if (ticks == 5) { cts.Cancel(); cts.Token.ThrowIfCancellationRequested(); }
            return Task.CompletedTask;
        }, speed: 1);
        await player.RunAsync(cts.Token);

        Assert.Equal(ExerciseState.Running, s.State);
        Assert.True(s.Elapsed < TimeSpan.FromSeconds(5), $"the clock reached {s.Elapsed}");
    }

    [Fact]
    public async Task A_paused_player_holds_the_clock_and_the_speed_is_clamped()
    {
        var clock = new ManualClock();
        var s = NewSession();
        int ticks = 0;
        TimeSpan frozen = TimeSpan.MinValue;
        ExercisePlayer? player = null;
        player = new ExercisePlayer(s, clock, (t, _) =>
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            if (++ticks == 5) player!.Paused = true;
            if (ticks == 19) frozen = s.Elapsed;
            if (ticks == 20) s.Finish();
            return Task.CompletedTask;
        }, speed: 2);
        await player.RunAsync();
        Assert.Equal(S(8), frozen);                         // four real seconds at 2x, then nothing while paused
        Assert.Equal(S(105), s.Elapsed);                    // Finish plays the attacks to their end

        player.Speed = 1000;
        Assert.Equal(ExercisePlayer.MaxSpeed, player.Speed);
        player.Speed = 0;
        Assert.Equal(1, player.Speed);
    }

    [Theory]
    [InlineData("""{"actions":[{"incident":1,"do":"dance","at":1}]}""")]
    [InlineData("""{"actions":[{"incident":1,"do":"contain","action":"Nuke","at":1}]}""")]
    [InlineData("""{"actions":[{"incident":1,"do":"ack"}]}""")]
    [InlineData("""{"actions":[{"incident":1,"do":"ack","at":1,"afterAlert":2}]}""")]
    [InlineData("""{"actions":[{"incident":0,"do":"ack","at":1}]}""")]
    [InlineData("""{"steps":[]}""")]
    [InlineData("""{"actions":[{"incident":"1","do":"ack","at":1}]}""")]
    [InlineData("""{"actions":[{"incident":1,"do":"contain","action":"KillProcess","pid":"200","at":1}]}""")]
    public void A_learner_script_with_a_mistake_is_refused_not_half_played(string json)
        => Assert.ThrowsAny<FormatException>(() => ScriptedLearner.Parse(json));

    [Fact]
    public void The_rubric_is_published_as_data_adds_up_to_100_and_its_bands_cover_every_percentage()
    {
        Assert.Equal(100, GradeRubric.Parts.Sum(p => p.Points));
        Assert.Equal(GradeRubric.Parts.Count, GradeRubric.Parts.Select(p => p.Id).Distinct().Count());
        Assert.All(GradeRubric.Parts, p => Assert.False(string.IsNullOrWhiteSpace(p.HowScored)));
        for (int pct = 0; pct <= 100; pct++) Assert.NotNull(GradeRubric.BandFor(pct));
        Assert.Equal("A", GradeRubric.BandFor(90).Letter);
        Assert.Equal("B", GradeRubric.BandFor(89).Letter);
        Assert.Equal("F", GradeRubric.BandFor(59).Letter);
        Assert.Equal(1.0, GradeRubric.ForTime(TimeSpan.FromMinutes(2), GradeRubric.AcknowledgeBands));
        Assert.Equal(0.75, GradeRubric.ForTime(TimeSpan.FromMinutes(2) + TimeSpan.FromTicks(1), GradeRubric.AcknowledgeBands));
        Assert.Equal(0.25, GradeRubric.ForTime(TimeSpan.FromHours(3), GradeRubric.ContainBands));
        Assert.Equal(0.0, GradeRubric.ForTime(null, GradeRubric.ContainBands));
    }

    [Fact]
    public void A_single_incident_without_a_false_positive_control_is_graded_on_the_parts_that_apply()
    {
        var s = new ExerciseSession(new[] { Incidents()[0] }, null, "test set", fullSet: false);
        s.Start();
        s.AdvanceTo(S(25));
        s.Contain(1, ContainmentAction.KillProcess, 300);
        s.Recover(1);
        Assert.Equal(ExerciseState.Finished, s.State);
        var g = Report(s).Grade;
        Assert.False(g.Parts.Single(p => p.Id == "false-positives").Applicable);
        Assert.Equal(85, g.MaxPoints);
        Assert.Equal(100, g.Percent);
    }

    [Fact]
    public void The_report_says_what_the_numbers_are_and_renders_the_same_every_time()
    {
        var s = NewSession();
        ExercisePlayer.RunToEnd(s, ScriptedLearner.ModelAnswer(s.Incidents));
        var r = Report(s);
        string md = ExerciseReportMarkdown.Render(r);
        Assert.Equal(md, ExerciseReportMarkdown.Render(Report(s)));
        Assert.Contains("simulated measurements from a lab replay", md);
        Assert.Contains("## Grade", md);
        Assert.Contains("| Mean time to detect (MTTD) | 5.0 s |", md);
        Assert.Contains("### 1. Test attack", md);
        Assert.Contains("**Attack starts.** The test program starts.", md);
        Assert.Contains("(did not happen: contained first)", md);
        Assert.Contains("What a security team would have done: soc", md);
        foreach (var e in r.Explanations) Assert.Contains(e.Name, md);
        Assert.DoesNotContain('\u2014', md);
        Assert.DoesNotContain('\u2013', md);
    }

    [Fact]
    public void A_broken_exercise_record_is_refused_with_every_problem_named()
    {
        var lines = AttackLines.Select(l => l
            .Replace("\"order\":1", "\"order\":0")
            .Replace("\"pid\":300}", "\"pid\":999}")
            .Replace("\"at\":60000,\"text\"", "\"at\":61000,\"text\"")
            .Replace("\"difficulty\":\"beginner\"", "\"difficulty\":\"expert\",\"colour\":\"red\"")).ToArray();
        var incident = ExerciseCatalog.Parse(lines, "x.jsonl", out var problems);
        Assert.Null(incident);
        Assert.Contains(problems, p => p.Contains("order must be a number from 1 to 99"));
        Assert.Contains(problems, p => p.Contains("pid 999 is not in the trace"));
        Assert.Contains(problems, p => p.Contains("story at 61000 matches no step"));
        Assert.Contains(problems, p => p.Contains("difficulty must be"));
        Assert.Contains(problems, p => p.Contains("colour is not a field"));

        Assert.Null(ExerciseCatalog.Parse(AttackLines.Where(l => !l.Contains("\"exercise\"")).ToArray(), "y.jsonl", out var none));
        Assert.Contains(none, p => p.Contains("not an exercise"));
    }

}
