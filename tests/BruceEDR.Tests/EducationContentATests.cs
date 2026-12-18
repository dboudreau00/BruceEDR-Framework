using System.Net;
using System.Text.RegularExpressions;
using BruceEDR.Core;
using BruceEDR.Education;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Education incidents 11 to 14 (two beginner, two intermediate). Each is loaded the way the exercise loads it, replayed through the
/// real engine with the shipped rule packs, and played by a model-answer learner and by a learner who makes the obvious mistake. In
/// the replay-alone collection because <c>rule:</c> expectations need the regex budget a busy parallel run cannot promise. Files are
/// read one by one, so these tests do not depend on how many incidents the folder holds.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class EducationContentATests
{
    private static string Dir() => TeachingFixtures.RepoFile("Replay", "scenarios", "education");

    private static ExerciseIncident Incident(int number)
    {
        string file = Directory.GetFiles(Dir(), number.ToString("00") + "-*.jsonl").Single();
        var i = ExerciseCatalog.Load(file, out var problems);
        Assert.True(problems.Count == 0, string.Join("\n", problems));
        Assert.NotNull(i);
        return i!;
    }

    private static ExerciseReport Play(ExerciseIncident i, ScriptedLearner? learner)
    {
        var s = new ExerciseSession(new[] { i }, TeachingFixtures.ShippedRules(), "one", fullSet: false);
        ExercisePlayer.RunToEnd(s, learner);
        return ExerciseReportBuilder.Build(s, new DateOnly(2026, 12, 17), "3.10.0");
    }

    private static IReadOnlyList<(int Pid, Verdict Verdict)> Verdicts(ExerciseIncident i)
        => TeachingFixtures.Replay(i.Scenario, TeachingFixtures.ShippedRules()).Verdicts.Select(v => (v.Snapshot.Pid, v.Verdict)).ToList();

    public static IEnumerable<object[]> Planned() => new[]
    {
        new object[] { 11, Difficulty.Beginner, false },
        new object[] { 12, Difficulty.Beginner, true },
        new object[] { 13, Difficulty.Intermediate, false },
        new object[] { 14, Difficulty.Intermediate, false },
    };

    [Theory]
    [MemberData(nameof(Planned))]
    public void Each_incident_loads_with_its_number_difficulty_and_kind(int number, Difficulty difficulty, bool falsePositive)
    {
        var i = Incident(number);
        Assert.Equal(number, i.Number);
        Assert.Equal(difficulty, i.Info.Difficulty);
        Assert.Equal(falsePositive, i.Info.FalsePositive);
        Assert.StartsWith("edu-" + number.ToString("00") + "-", i.Id);
        Assert.All(i.Scenario.Expect, e => Assert.True(Expectation.IsWellFormed(e, out var err), $"{i.Id}: {e}: {err}"));
        Assert.InRange(i.Info.Notice.Count, 3, 5);
        Assert.All(i.Info.Story, b => Assert.Contains(i.Scenario.Events, e => e.At == b.At));
        if (difficulty == Difficulty.Beginner) Assert.InRange(i.Scenario.Events.Count, 10, 25);
    }

    [Fact]
    public void The_summary_and_the_things_to_notice_never_hand_out_the_verdict()
    {
        foreach (int n in new[] { 11, 12, 13, 14 })
        {
            var i = Incident(n);
            string text = (i.Info.Summary + " " + string.Join(" ", i.Info.Notice)).ToLowerInvariant();
            foreach (string spoiler in new[] { "this is an attack", "this is benign", "this is malicious", "is a false positive", "is not an attack" })
                Assert.DoesNotContain(spoiler, text);
        }
    }

    // ------------------------------------------------------------------ verdicts through the real engine

    [Fact]
    public void Incident_11_warns_on_the_loader_then_contains_the_loader_and_the_installer_and_leaves_the_browser_and_Explorer_alone()
    {
        var v = Verdicts(Incident(11));
        Assert.Equal((11330, Verdict.Warn), v[0]);                       // rundll32 run by ordinal from AppData: the first alert
        Assert.Contains((11330, Verdict.Quarantine), v);                 // and it calls out on port 4443
        Assert.Contains((11210, Verdict.Quarantine), v);                 // the installer: Run value plus Startup shortcut
        Assert.DoesNotContain(v, x => x.Pid is 11100 or 11150 && x.Verdict >= Verdict.Warn);
    }

    [Fact]
    public void Incident_12_warns_and_never_reaches_the_contain_verdict_on_any_process()
    {
        var i = Incident(12);
        var run = TeachingFixtures.Replay(i.Scenario, TeachingFixtures.ShippedRules());
        Assert.Contains(run.Verdicts, v => v.Snapshot.Pid == 12210 && v.Verdict == Verdict.Warn);
        Assert.DoesNotContain(run.Verdicts, v => v.Verdict == Verdict.Quarantine);
        Assert.All(run.Engine.AllScores(), kv => Assert.True(kv.Value < 70, $"pid {kv.Key} scored {kv.Value}"));
        Assert.Empty(i.Info.Accept);
        // Both processes are asserted never to reach the contain verdict, so a later rule change cannot quietly turn the control into an attack.
        foreach (int pid in i.Scenario.Events.Select(e => e.Signal.Pid).Distinct())
            Assert.Contains($"no-quarantine:pid={pid}", i.Scenario.Expect);
    }

    [Fact]
    public void Incident_12_teaches_the_lineage_and_a_narrow_exception_and_not_what_incident_5_teaches()
    {
        var i = Incident(12);
        var five = Incident(5);
        Assert.NotEqual(five.Info.Summary, i.Info.Summary);
        string best = i.Info.BestContainment;
        Assert.Contains("this account", best);
        Assert.Contains("script path", best);
        Assert.Contains("Do not except powershell.exe", best);
        // The lineage (a service as parent) is in the parent record, so the learner can find it.
        var start = i.Scenario.Events.Single(e => e.Signal.Pid == 12210 && e.Signal.Kind == SignalKind.ProcessStart).Signal;
        Assert.Equal(12100, start.ParentPid);
        Assert.Contains("-s Schedule", i.Scenario.Events.Single(e => e.Signal.Pid == 12100).Signal.CommandLine);
        Assert.Equal(@"LAB\svc-inventory", start.User);
    }

    [Fact]
    public void Incident_13_contains_the_setup_script_at_once_and_the_started_by_WMI_PowerShell_later()
    {
        var v = Verdicts(Incident(13));
        Assert.Equal((13210, Verdict.Quarantine), v[0]);                 // the subscription itself
        Assert.Contains((13510, Verdict.Quarantine), v);                 // the second stage run by WmiPrvSE after the next start
        Assert.DoesNotContain(v, x => x.Pid is 13040 or 13100 or 13150 or 13500 && x.Verdict >= Verdict.Warn);
    }

    [Fact]
    public void Incident_13_uses_none_of_the_usual_autostarts()
    {
        var i = Incident(13);
        Assert.DoesNotContain(i.Scenario.Events, e => e.Signal.Kind == SignalKind.RegistryWrite);
        Assert.DoesNotContain(i.Scenario.Events, e => e.Signal.Kind == SignalKind.FileCreate && (e.Signal.FilePath ?? "").Contains("Startup", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(i.Scenario.Events, e => e.Signal.ProcessName is "schtasks.exe" or "sc.exe");
    }

    [Fact]
    public void Incident_14_warns_on_the_library_beside_the_signed_program_then_contains_it_once_it_persists()
    {
        var v = Verdicts(Incident(14));
        Assert.Equal((14210, Verdict.Warn), v[0]);
        Assert.Contains((14210, Verdict.Quarantine), v);
        Assert.DoesNotContain(v, x => x.Pid is 14100 or 14320 && x.Verdict >= Verdict.Warn);
    }

    // ------------------------------------------------------------------ the learner

    [Theory]
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    public void The_model_answer_earns_the_full_grade(int number)
    {
        var i = Incident(number);
        var r = Play(i, ScriptedLearner.ModelAnswer(new[] { i }));
        var report = r.Incidents.Single();
        Assert.Equal(100, r.Grade.Percent);
        Assert.Equal("A", r.Grade.Letter);
        if (i.Info.FalsePositive)
        {
            Assert.Equal(IncidentOutcome.FalsePositiveHandled, report.Outcome);
            Assert.Equal(1, r.Metrics.FalsePositivesHandled);
        }
        else
        {
            Assert.Equal(IncidentOutcome.Contained, report.Outcome);
            Assert.Equal(1, r.Metrics.AttacksContained);
            Assert.Equal(0, r.Metrics.Misses);
            Assert.Equal(true, report.RtoMet);
        }
    }

    [Fact]
    public void Killing_the_browser_in_incident_11_is_wrong_and_the_attack_goes_on()
    {
        var i = Incident(11);
        var r = Play(i, new ScriptedLearner(new[]
        {
            new ScriptedAction { Incident = 11, Kind = LearnerActionKind.Contain, Containment = ContainmentAction.KillProcess, Pid = 11150, AfterAlert = TimeSpan.FromSeconds(10) },
        }));
        Assert.Equal(IncidentOutcome.NotContained, r.Incidents.Single().Outcome);
        Assert.True(r.Grade.Percent < 100);
        Assert.Equal(1, r.Metrics.WrongContainments);
    }

    [Fact]
    public void Containing_the_scheduled_job_in_incident_12_is_a_false_positive_contained_and_loses_marks()
    {
        var i = Incident(12);
        var r = Play(i, new ScriptedLearner(new[]
        {
            new ScriptedAction { Incident = 12, Kind = LearnerActionKind.Contain, Containment = ContainmentAction.KillProcess, Pid = 12210, AfterAlert = TimeSpan.FromSeconds(10) },
        }));
        Assert.Equal(IncidentOutcome.FalsePositiveContained, r.Incidents.Single().Outcome);
        Assert.Equal(1, r.Metrics.FalsePositivesContained);
        Assert.True(r.Grade.Percent < 100);
    }

    [Fact]
    public void Killing_the_PowerShell_that_raised_the_alert_in_incident_13_is_wrong_and_WMI_starts_the_next_one()
    {
        var i = Incident(13);
        var r = Play(i, new ScriptedLearner(new[]
        {
            new ScriptedAction { Incident = 13, Kind = LearnerActionKind.Contain, Containment = ContainmentAction.KillProcess, Pid = 13210, AfterAlert = TimeSpan.FromSeconds(10) },
        }));
        var report = r.Incidents.Single();
        Assert.Equal(IncidentOutcome.NotContained, report.Outcome);
        Assert.True(r.Grade.Percent < 100);
        // Nothing was prevented: the second PowerShell, started by WmiPrvSE after the next start, ran.
        Assert.DoesNotContain(report.Walkthrough, w => w.Pid == 13510 && w.Prevented);
        Assert.Contains(report.Walkthrough, w => w.Pid == 13510 && !w.Prevented);
    }

    [Fact]
    public void Removing_the_persistence_in_incident_13_prevents_the_second_stage()
    {
        var i = Incident(13);
        var r = Play(i, ScriptedLearner.ModelAnswer(new[] { i }));
        var report = r.Incidents.Single();
        Assert.Equal(ContainmentAction.RemovePersistence, report.ContainedWith);
        Assert.Contains(report.Walkthrough, w => w.Pid == 13510 && w.Prevented);
    }

    [Fact]
    public void Trusting_the_signature_in_incident_14_dismisses_a_real_attack()
    {
        var i = Incident(14);
        var r = Play(i, new ScriptedLearner(new[]
        {
            new ScriptedAction { Incident = 14, Kind = LearnerActionKind.MarkFalsePositive, AfterAlert = TimeSpan.FromSeconds(5) },
        }));
        Assert.Equal(IncidentOutcome.DismissedRealAttack, r.Incidents.Single().Outcome);
        Assert.True(r.Grade.Percent < 100);
    }

    [Theory]
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    public void The_report_names_the_incident_and_its_techniques(int number)
    {
        var i = Incident(number);
        string md = ExerciseReportMarkdown.Render(Play(i, ScriptedLearner.ModelAnswer(new[] { i })));
        Assert.Contains(i.Info.Title, md);
        Assert.Contains(i.Info.Techniques[0], md);
        Assert.DoesNotContain('\u2014', md);
        Assert.DoesNotContain('\u2013', md);
    }

    // ------------------------------------------------------------------ the files

    [Fact]
    public void The_four_incidents_replay_as_PASS_in_the_self_test_with_no_warning()
    {
        string tmp = Path.Combine(Path.GetTempPath(), "bruce-content-a-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmp);
        try
        {
            foreach (int n in new[] { 11, 12, 13, 14 })
            {
                string f = Directory.GetFiles(Dir(), n.ToString("00") + "-*.jsonl").Single();
                File.Copy(f, Path.Combine(tmp, Path.GetFileName(f)));
            }
            var w = new StringWriter();
            int exit = SelfTest.Run(TeachingFixtures.RepoFile("rules", "detection"), tmp, w, allowEmpty: true);
            string output = w.ToString();
            Assert.True(exit == 0, output);
            Assert.Equal(4, Regex.Matches(output, @"\.jsonl\s+PASS").Count);
            Assert.DoesNotContain("warning:", output);
        }
        finally { Directory.Delete(tmp, true); }
    }

    [Fact]
    public void The_four_incidents_use_only_documentation_addresses_example_names_and_no_dashes_or_real_paths()
    {
        var docNets = new[] { "192.0.2.", "198.51.100.", "203.0.113." };
        foreach (int n in new[] { 11, 12, 13, 14 })
        {
            string f = Directory.GetFiles(Dir(), n.ToString("00") + "-*.jsonl").Single();
            string text = File.ReadAllText(f);
            Assert.DoesNotContain('\u2014', text);
            Assert.DoesNotContain('\u2013', text);
            Assert.DoesNotContain("EICAR", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("vmwar", text, StringComparison.OrdinalIgnoreCase);
            foreach (var sig in TraceFormat.Load(f).Events.Select(e => e.Signal))
            {
                if (sig.RemoteAddress is { } ip)
                    Assert.True(IPAddress.TryParse(ip, out _) && docNets.Any(d => ip.StartsWith(d, StringComparison.Ordinal)), $"{Path.GetFileName(f)}: {ip}");
                if (sig.Domain is { } d)
                    Assert.Matches(@"(^|\.)example\.(org|net|com)$", d);
            }
            foreach (Match m in Regex.Matches(text, @"https?://([^/\s""']+)"))
                Assert.True(docNets.Any(d => m.Groups[1].Value.StartsWith(d, StringComparison.Ordinal)) ||
                            Regex.IsMatch(m.Groups[1].Value, @"(^|\.)example\.(org|net|com)$"), $"{Path.GetFileName(f)}: {m.Groups[1].Value}");
        }
    }

    // ------------------------------------------------------------------ the one rule added for incident 14

    private static TeachingFixtures.Replayed Probe(params string[] signals)
    {
        var lines = new List<string> { """{"meta":{"name":"side-load-probe","start":"2026-01-01T00:00:00Z","expect":[]}}""" };
        lines.AddRange(signals);
        var scenario = TraceFormat.Parse(lines, "side-load-probe", out var warnings);
        Assert.Empty(warnings);
        return TeachingFixtures.Replay(scenario, TeachingFixtures.ShippedRules());
    }

    private static bool Fired(TeachingFixtures.Replayed run, int pid)
        => run.Engine.SnapshotOne(pid)?.ReasonLog.Any(r => r.RuleId == "system-dll-loaded-from-user-writable-folder") == true;

    [Fact]
    public void The_side_loading_rule_fires_on_a_Windows_library_name_in_a_user_writable_folder_whatever_its_case()
    {
        var run = Probe(
            """{"at":0,"kind":"ProcessStart","pid":10,"parentPid":1,"processName":"viewer.exe","imagePath":"C:\\Users\\student\\AppData\\Roaming\\Tool\\viewer.exe","commandLine":"viewer.exe"}""",
            """{"at":100,"kind":"ImageLoad","pid":10,"processName":"viewer.exe","filePath":"C:\\Users\\student\\AppData\\Roaming\\Tool\\winhttp.dll"}""",
            """{"at":200,"kind":"ProcessStart","pid":11,"parentPid":1,"processName":"other.exe","imagePath":"C:\\Users\\Public\\other.exe","commandLine":"other.exe"}""",
            """{"at":300,"kind":"ImageLoad","pid":11,"processName":"other.exe","filePath":"C:\\Users\\Public\\Pack\\VERSION.DLL"}""");
        Assert.True(Fired(run, 10));
        Assert.True(Fired(run, 11));
        Assert.Equal(40, run.Engine.AllScores()[10]);
        Assert.DoesNotContain(run.Verdicts, v => v.Verdict == Verdict.Quarantine);   // it warns; it never contains on its own
    }

    [Fact]
    public void The_side_loading_rule_ignores_the_real_library_a_vendor_folder_and_names_programs_ship_themselves()
    {
        var run = Probe(
            """{"at":0,"kind":"ProcessStart","pid":20,"parentPid":1,"processName":"app.exe","imagePath":"C:\\Program Files\\Vendor\\app.exe","commandLine":"app.exe"}""",
            """{"at":100,"kind":"ImageLoad","pid":20,"processName":"app.exe","filePath":"C:\\Windows\\System32\\version.dll"}""",
            """{"at":200,"kind":"ImageLoad","pid":20,"processName":"app.exe","filePath":"C:\\Windows\\WinSxS\\amd64_microsoft-windows-winhttp_31bf3856ad364e35_10.0.22621.1_none_00\\winhttp.dll"}""",
            """{"at":300,"kind":"ImageLoad","pid":20,"processName":"app.exe","filePath":"C:\\Program Files\\Vendor\\version.dll"}""",
            """{"at":400,"kind":"ImageLoad","pid":20,"processName":"app.exe","filePath":"C:\\Users\\student\\AppData\\Local\\Programs\\Tool\\libcurl.dll"}""",
            """{"at":500,"kind":"ImageLoad","pid":20,"processName":"app.exe","filePath":"C:\\Users\\student\\AppData\\Local\\Programs\\Tool\\dbghelp.dll"}""");
        Assert.False(Fired(run, 20));
        Assert.Equal(0, run.Engine.AllScores()[20]);
    }
}
