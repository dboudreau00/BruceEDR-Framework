using System.Xml.Linq;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// #107: the set-up page's "Replay selected scenario" replayed through this PC's own scores (a new install is warn 50 and contain 80), but
/// the shipped scenarios are tuned to the lessons' 40 and 70, the scores <c>--selftest</c>, the Detection lab and the Exercises page use.
/// Scenarios 03, 05 and 08 ended without a warning and 07 without a containment. A shipped scenario is now replayed at the lesson scores,
/// a recording the user brings at this PC's, and the replay banner says which. These tests go through the call the set-up page makes
/// (<c>ReplaySession.Start(configPath, scenarioPath, sink)</c>) on a manual clock, with a config file the way a new install writes it.
/// </summary>
public sealed class ReplayScoringTests : IDisposable
{
    private readonly List<ReplaySession> _sessions = new();
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "replay-scoring-" + Guid.NewGuid().ToString("N"));

    public ReplayScoringTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var s in _sessions) { try { s.Dispose(); } catch { /* a test session */ } }
        try { Directory.Delete(_dir, recursive: true); } catch { /* a temp folder */ }
    }

    private sealed class RecordingSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public void Dispose() { }
        public List<BruceEvent> Snapshot() { lock (_events) return _events.ToList(); }
    }

    private static string Shipped(params string[] parts)
        => Path.Combine(new[] { AppContext.BaseDirectory, "Replay", "scenarios" }.Concat(parts).ToArray());

    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    /// <summary>This PC's config as a new install has it: the neutral profile, warn 50, contain 80, a trusted-signer discount of 30.</summary>
    private string NewInstallConfig()
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, "{ \"detection\": { \"profile\": \"neutral\", \"warnThreshold\": 50, \"quarantineThreshold\": 80, \"trustDiscount\": 30 } }");
        return path;
    }

    private ReplaySession Play(string scenarioPath, RecordingSink sink)
    {
        var clock = new ManualClock(DateTime.UtcNow);
        var session = ReplaySession.Start(NewInstallConfig(), scenarioPath, sink, clock, (gap, _) => { clock.Advance(gap); return Task.CompletedTask; });
        _sessions.Add(session);
        Assert.True(session.Completion.Wait(TimeSpan.FromSeconds(30)), "playback did not finish");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (session.Host.StatsSnapshot().SignalsProcessed < session.Total && sw.ElapsedMilliseconds < 10_000) Thread.Sleep(10);
        Assert.True(session.Host.StatsSnapshot().SignalsProcessed >= session.Total, "the host did not process every replayed signal");
        Assert.True(session.Host.TryListProfiles(false, out _), "the engine did not answer");   // everything queued before it is done
        return session;
    }

    /// <summary>The verdict expectations of the scenario's own <c>expect</c> list (warn, quarantine, no-quarantine) that the replay did not meet.</summary>
    private static List<string> UnmetVerdicts(TraceScenario scenario, RecordingSink sink)
    {
        var verdicts = sink.Snapshot()
            .Where(e => e.Category == "detection" && e.Level is "WARN" or "QUARANTINE")
            .Select(e => new ReplayVerdict
            {
                Pid = e.Pid, Verdict = e.Level == "QUARANTINE" ? "Quarantine" : "Warn", Score = e.Score, Trigger = e.Trigger, Techniques = e.Techniques,
            }).ToList();
        var scores = new Dictionary<int, int>();
        var unmet = new List<string>();
        foreach (var x in scenario.Expect.Where(x => x.StartsWith("warn:", StringComparison.OrdinalIgnoreCase)
                                                  || x.StartsWith("quarantine:", StringComparison.OrdinalIgnoreCase)
                                                  || x.StartsWith("no-quarantine:", StringComparison.OrdinalIgnoreCase)))
            if (Expectation.Check(x, verdicts, scores, null) is { } why) unmet.Add(x + " -- " + why);
        return unmet;
    }

    public static IEnumerable<object[]> TheFour => new[]
    {
        new object[] { "03-lolbin-proxy-execution.jsonl" },     // reached 40: no warning
        new object[] { "05-developer-build-noise.jsonl" },      // reached 45: no warning
        new object[] { "07-lsass-credential-dump.jsonl" },      // reached 70: a warning, and no containment
        new object[] { "08-lateral-movement-remote-service.jsonl" },   // reached 45: no warning
    };

    // ------------------------------------------------------------------ the set-up page's replay of a shipped scenario

    [Theory]
    [MemberData(nameof(TheFour))]
    public void A_Shipped_Scenario_Ends_At_The_Verdicts_Its_Lesson_Teaches_On_The_Set_Up_Replay_Path(string file)
    {
        var sink = new RecordingSink();
        var session = Play(Shipped("education", file), sink);

        Assert.True(session.Scoring.Lesson);
        Assert.Equal((40, 70), (session.Scoring.Warn, session.Scoring.Contain));
        Assert.Equal((50, 80), (session.Scoring.PcWarn, session.Scoring.PcContain));                  // this PC's own scores are kept for the banner
        Assert.Equal((40, 70), (session.Config.Detection.WarnThreshold, session.Config.Detection.QuarantineThreshold));   // what the Dashboard reads
        var unmet = UnmetVerdicts(session.Scenario, sink);
        Assert.True(unmet.Count == 0, "the lesson's verdicts were not reached:\n  " + string.Join("\n  ", unmet));
    }

    [Theory]
    [MemberData(nameof(TheFour))]
    public void The_Same_Scenario_Brought_By_The_User_Is_Judged_By_This_PCs_Scores_And_Misses_What_The_Lesson_Teaches(string file)
    {
        // The same file outside the app's own scenario folder is a recording the user loaded: this PC's 50 and 80 apply, and these four
        // ended below the lesson's verdict there (the #107 report).
        string copy = Path.Combine(_dir, file);
        File.Copy(Shipped("education", file), copy);
        var sink = new RecordingSink();
        var session = Play(copy, sink);

        Assert.False(session.Scoring.Lesson);
        Assert.Equal((50, 80), (session.Scoring.Warn, session.Scoring.Contain));
        Assert.Equal((50, 80), (session.Config.Detection.WarnThreshold, session.Config.Detection.QuarantineThreshold));
        Assert.NotEmpty(UnmetVerdicts(session.Scenario, sink));
    }

    [Fact]
    public void The_Built_In_Scenarios_Are_Replayed_At_The_Lesson_Scores_Too()
    {
        foreach (var name in new[] { "infostealer-chain", "rat-beacon", "melted-dropper", "benign-developer-day" })
        {
            var session = Play(Shipped(name + ".jsonl"), new RecordingSink());
            Assert.True(session.Scoring.Lesson, name);
            Assert.Equal((40, 70), (session.Config.Detection.WarnThreshold, session.Config.Detection.QuarantineThreshold));
        }
    }

    // ------------------------------------------------------------------ which scenarios are shipped

    [Fact]
    public void The_Lesson_Scores_Are_The_Ones_The_Self_Test_And_The_Lessons_Use()
    {
        Assert.Equal((40, 70), (ReplayScoring.LessonWarn, ReplayScoring.LessonContain));
        foreach (var file in new[] { new[] { "Education", "IncidentEngine.cs" }, new[] { "Hosting", "SelfTest.cs" } })
        {
            string source = File.ReadAllText(TeachingFixtures.RepoFile(file));
            Assert.Contains("WarnThreshold = 40,", source);
            Assert.Contains("QuarantineThreshold = 70,", source);
        }
    }

    [Fact]
    public void Only_A_Scenario_File_In_The_Apps_Own_Folder_Is_A_Lesson_Scenario()
    {
        string shipped = Path.Combine(_dir, "app", "Replay", "scenarios");
        Directory.CreateDirectory(Path.Combine(shipped, "education"));
        Directory.CreateDirectory(Path.Combine(shipped, "education", "deeper"));
        Directory.CreateDirectory(Path.Combine(shipped, "challenges"));
        Directory.CreateDirectory(Path.Combine(_dir, "elsewhere"));
        string scenario = File.ReadAllText(Shipped("rat-beacon.jsonl"));
        string Put(string relative, string text = "")
        {
            string path = Path.Combine(_dir, relative);
            File.WriteAllText(path, text.Length > 0 ? text : scenario);
            return path;
        }

        // The four scenarios and the education incidents the set-up page lists (ReplayLoader.FindShipped), and a scenario a learner adds there
        // (docs/FIRST_RULE.md, step 7): --selftest replays every scenario file at 40 and 70, so the app does too.
        Assert.True(ReplayScoring.IsLessonScenario(Put(@"app\Replay\scenarios\a.jsonl"), shipped));
        Assert.True(ReplayScoring.IsLessonScenario(Put(@"app\Replay\scenarios\education\01-x.jsonl"), shipped));
        // The path is compared as Windows compares it, with its dots resolved and its case ignored.
        Assert.True(ReplayScoring.IsLessonScenario(Path.Combine(shipped, "education", "..", "A.JSONL"), shipped));

        // Not listed by the set-up page, or not a BruceEDR scenario: this PC's scores.
        Assert.False(ReplayScoring.IsLessonScenario(Put(@"app\Replay\scenarios\education\deeper\y.jsonl"), shipped));
        Assert.False(ReplayScoring.IsLessonScenario(Put(@"app\Replay\scenarios\challenges\rc-01.jsonl"), shipped));
        Assert.False(ReplayScoring.IsLessonScenario(Put(@"elsewhere\a.jsonl"), shipped));
        Assert.False(ReplayScoring.IsLessonScenario(Put(@"elsewhere\scenarios.jsonl"), shipped));
        foreach (var recording in new[] { "sysmon.xml", "capture.evtx", "export.json", "export.zip" })
            Assert.False(ReplayScoring.IsLessonScenario(Put(@"app\Replay\scenarios\" + recording, "<Events/>"), shipped), recording + " is a Windows event recording");
        // Unknown means this PC's: a missing file, an empty path, a missing folder.
        Assert.False(ReplayScoring.IsLessonScenario(Path.Combine(shipped, "missing.jsonl"), shipped));
        Assert.False(ReplayScoring.IsLessonScenario("", shipped));
        Assert.False(ReplayScoring.IsLessonScenario(Put(@"app\Replay\scenarios\a.jsonl"), Path.Combine(_dir, "no such folder")));
    }

    [Fact]
    public void A_Loaded_Config_Is_Never_Written_Back_And_This_PCs_Scores_Stay_In_The_Record()
    {
        var cfg = new BruceConfig();
        cfg.Detection.WarnThreshold = 55;
        cfg.Detection.QuarantineThreshold = 85;
        var scoring = ReplayScoring.ForScenario(cfg, Shipped("education", "03-lolbin-proxy-execution.jsonl"));
        Assert.Equal(new ReplayScoring(true, 40, 70, 55, 85), scoring);
        Assert.Equal((55, 85), (cfg.Detection.WarnThreshold, cfg.Detection.QuarantineThreshold));   // judging does not touch the config it read
        scoring.ApplyTo(cfg);
        Assert.Equal((40, 70), (cfg.Detection.WarnThreshold, cfg.Detection.QuarantineThreshold));

        var own = ReplayScoring.ForScenario(cfg, Path.Combine(_dir, "mine.jsonl"));
        Assert.Equal(new ReplayScoring(false, 40, 70, 40, 70), own);
    }

    // ------------------------------------------------------------------ what the banner says

    [Fact]
    public void The_Replay_Banner_Says_Whose_Scores_Judge_The_Replay_In_Plain_Words()
    {
        string lesson = ReplayScoringWords.Sentence(new ReplayScoring(true, 40, 70, 50, 80));
        Assert.Contains("lessons", lesson);
        Assert.Contains("warns at 40", lesson);
        Assert.Contains("contains at 70", lesson);
        Assert.Contains("warn 50, contain 80", lesson);                        // this PC's own scores, for when it monitors

        string same = ReplayScoringWords.Sentence(new ReplayScoring(true, 40, 70, 40, 70));
        Assert.Contains("also this PC's", same);
        Assert.DoesNotContain("warn 40, contain 70", same);                      // no need to say it twice

        string pc = ReplayScoringWords.Sentence(new ReplayScoring(false, 50, 80, 50, 80));
        Assert.Contains("this PC's settings", pc);
        Assert.Contains("warns at 50", pc);
        Assert.Contains("contains at 80", pc);
        Assert.Contains("lessons use 40 and 70", pc);                           // and what that changes

        string pcSame = ReplayScoringWords.Sentence(new ReplayScoring(false, 40, 70, 40, 70));
        Assert.Contains("the same scores the lessons use", pcSame);

        foreach (var text in new[] { lesson, same, pc, pcSame, ReplayScoringWords.SetupNote })
        {
            Assert.DoesNotContain("\u2014", text);                                // no em dash, no en dash
            Assert.DoesNotContain("\u2013", text);
            Assert.InRange(text.Length, 40, 260);
        }
        Assert.StartsWith("Scenario files (.jsonl) are scored as the lessons score them", ReplayScoringWords.SetupNote);
        Assert.Contains("40", ReplayScoringWords.SetupNote);
        Assert.Contains("70", ReplayScoringWords.SetupNote);
        Assert.Contains("this PC's settings", ReplayScoringWords.SetupNote);
    }

    [Fact]
    public void The_First_Rule_Guide_Says_Which_Scores_The_Set_Up_Replay_And_Live_Monitoring_Use()
    {
        // docs/FIRST_RULE.md step 7 had the learner check the saved warn score for a replay, which a scenario file no longer depends on.
        string guide = System.Text.RegularExpressions.Regex.Replace(File.ReadAllText(TeachingFixtures.RepoFile("docs", "FIRST_RULE.md")), @"\s+", " ");
        int step = guide.IndexOf("## 7. See it in the app", StringComparison.Ordinal);
        int next = guide.IndexOf("## 8.", step, StringComparison.Ordinal);
        string seven = guide[step..next];
        Assert.Contains($"replays your scenario at a warn score of {ReplayScoring.LessonWarn} and a contain score of {ReplayScoring.LessonContain}, whatever your configuration says", seven);
        Assert.Contains("**Start monitoring** is different: it uses this PC's own scores", seven);
        Assert.Contains("`detection.warnThreshold` and `detection.quarantineThreshold`", seven);
        Assert.Contains("a new install warns at 50 and contains at 80", seven);
        Assert.Contains("is replayed at this PC's scores too", seven);
        Assert.DoesNotContain("check that the warn score saved in your configuration", seven);
        // What it says about a new install is what the shipped config has.
        string shipped = File.ReadAllText(TeachingFixtures.RepoFile("bruce.config.json"));
        Assert.Contains("\"warnThreshold\": 50", shipped);
        Assert.Contains("\"quarantineThreshold\": 80", shipped);
    }

    [Fact]
    public void The_Window_Shows_The_Sentence_In_The_Replay_Banner_And_Under_The_Set_Up_List_And_Wraps_It()
    {
        string vm = Gui("ViewModels", "MainViewModel.cs");
        Assert.Contains("ReplayScoringText = ReplayScoringWords.Sentence(session.Scoring);", vm);
        Assert.Contains("public string ReplayScoringText", vm);
        Assert.Contains("public bool HasReplayScoring => _replayScoringText.Length > 0;", vm);
        // The replay is started through the call that decides the scores, with nothing the window could forget to pass.
        Assert.Contains("ReplaySession.Start(_configPath, pick.Path, sink)", vm);

        // The sentence is its own line of the banner: it wraps whole, and the description keeps its one trimmed line.
        string dash = Gui("Views", "DashboardView.xaml");
        int banner = dash.IndexOf("<!-- Replay banner:", StringComparison.Ordinal);
        string bar = dash[banner..dash.IndexOf("<!-- Stat cards:", banner, StringComparison.Ordinal)];
        int at = bar.IndexOf("<TextBlock Text=\"{Binding ReplayScoringText, Mode=OneWay}\"", StringComparison.Ordinal);
        Assert.True(at > 0);
        string line = bar[at..bar.IndexOf("/>", at, StringComparison.Ordinal)];
        Assert.Contains("TextWrapping=\"Wrap\"", line);
        Assert.DoesNotContain("TextTrimming", line);
        Assert.Contains("Visibility=\"{Binding HasReplayScoring, Converter={StaticResource BoolToVis}}\"", line);

        // The set-up page says it where the scenario is chosen.
        string setup = Gui("Views", "SetupView.xaml");
        int list = setup.IndexOf("Header=\"Replay a recorded attack\"", StringComparison.Ordinal);
        Assert.Contains("Text=\"{Binding Setup.ReplayScoringNote}\"", setup[list..(list + 1500)]);
        Assert.Contains("public string ReplayScoringNote => ReplayScoringWords.SetupNote;", Gui("ViewModels", "SetupViewModel.cs"));
    }
}
