using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Hosting;
using BruceEDR.Replay;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Lab page (gui/.../ViewModels/Learn/LabViewModel.cs and LabRun.cs), run without WPF against a fake source: a file is read,
/// a rule set chosen with its Sigma report, the replay run through the real engine, the results laid out (which rule fired on
/// which process, which steps scored, what was missed), and the run exported as a scenario whose rule: expectations hold when
/// it is replayed again. The Sigma rule used is the shipped example, whose conditions are plain string matches.
/// </summary>
public sealed class GuiLabTests
{
    private static readonly DateTime Start = new(2026, 5, 1, 9, 0, 0, DateTimeKind.Utc);

    private static SigmaLoadResult ShippedSigma(bool withLeftOut = false)
    {
        var one = SigmaLoader.Parse(File.ReadAllText(TeachingFixtures.RepoFile("rules", "sigma", "bruce-example-event-log-cleared.yml")), "bruce-example-event-log-cleared.yml");
        if (!withLeftOut) return one;
        var keyword = SigmaLoader.Parse("""
            title: A keyword search
            id: 0b0c0d0e-1111-2222-3333-444455556666
            logsource:
              category: process_creation
              product: windows
            detection:
              keywords:
                - 'mimikatz'
              condition: keywords
            level: high
            """, "keyword.yml");
        return one with { Outcomes = one.Outcomes.Concat(keyword.Outcomes).ToList() };
    }

    private static string SigmaId() => ShippedSigma().Rules.Single().Id;

    private static TraceStep At(double seconds, Signal s) => new(TimeSpan.FromSeconds(seconds), s with { TimestampUtc = Start.AddSeconds(seconds) });

    /// <summary>A notepad that writes a note, then an event log cleared with wevtutil: what the Sigma example is for.</summary>
    private static TraceScenario Clearing(params string[] expect) => new()
    {
        Name = "log-cleared",
        Description = "Someone clears the Security log.",
        StartUtc = Start,
        Expect = expect,
        Events = new[]
        {
            At(0, new Signal { Kind = SignalKind.ProcessStart, Pid = 777, ParentPid = 600, ProcessName = "notepad.exe", ImagePath = @"C:\Windows\System32\notepad.exe", CommandLine = "notepad.exe" }),
            At(2, new Signal { Kind = SignalKind.FileCreate, Pid = 777, ProcessName = "notepad.exe", FilePath = @"C:\Users\lab\Documents\notes.txt" }),
            At(5, new Signal { Kind = SignalKind.ProcessStart, Pid = 4242, ParentPid = 600, ProcessName = "wevtutil.exe", ImagePath = @"C:\Windows\System32\wevtutil.exe", CommandLine = "wevtutil.exe cl Security" }),
            At(10, new Signal { Kind = SignalKind.ProcessStop, Pid = 4242, ProcessName = "wevtutil.exe" }),
        },
    };

    [Fact]
    public async Task A_pid_given_to_two_programs_keeps_both_apart()
    {
        // The quiet first holder of pid 4242, then wevtutil under the same pid an hour later.
        var two = Clearing() with
        {
            Events = new[]
            {
                At(0, new Signal { Kind = SignalKind.ProcessStart, Pid = 4242, ParentPid = 600, ProcessName = "quiet-tool.exe", ImagePath = @"C:\Tools\quiet-tool.exe", CommandLine = "quiet-tool.exe" }),
                At(1, new Signal { Kind = SignalKind.ProcessStop, Pid = 4242, ProcessName = "quiet-tool.exe" }),
            }.Concat(Clearing().Events.Skip(2).Select(e => At(3600 + e.At.TotalSeconds, e.Signal))).ToArray(),
        };
        var rules = SigmaLoader.Merge(RuleSet.Empty, ShippedSigma());

        var view = LabResultView.Build(await LabRun.PlayAsync(two, rules, null, null, null, CancellationToken.None), null);

        Assert.NotEmpty(view.Verdicts);
        Assert.All(view.Verdicts, v => Assert.Contains("wevtutil.exe", v.Process));
        Assert.Contains(view.Quiet, line => line.StartsWith("quiet-tool.exe[4242]", StringComparison.Ordinal));
    }

    private sealed class FakeLab : ILabSource
    {
        public ReplayFile File { get; set; } = new(Clearing(), Array.Empty<string>(), new[] { "4 Windows event(s) read, 4 signal(s) to replay, 0 skipped" });
        public LabRuleSources Rules { get; set; } = new()
        {
            Packs = RuleSet.Empty, PacksFolder = @"C:\BruceEDR\rules\detection",
            Sigma = ShippedSigma(withLeftOut: true), SigmaFolder = @"C:\BruceEDR\rules\sigma",
        };
        public string? SigmaAskedFor { get; private set; }
        public string? WrittenTo { get; private set; }
        public IReadOnlyList<string>? Written { get; private set; }
        public string? WriteProblem { get; set; }

        public ReplayFile Load(string path) => path == "broken.evtx" ? throw new InvalidDataException("the file is not an event log") : File;
        public LabRuleSources LoadRules(string? sigmaFolder)
        {
            SigmaAskedFor = sigmaFolder;
            return sigmaFolder is null ? Rules : Rules with { SigmaFolder = sigmaFolder, SigmaFromChosenFolder = true };
        }
        public string? WriteScenario(string path, IReadOnlyList<string> lines) { WrittenTo = path; Written = lines; return WriteProblem; }
    }

    private static async Task<(LabViewModel Vm, FakeLab Source)> Loaded(FakeLab? source = null)
    {
        source ??= new FakeLab();
        var vm = new LabViewModel(source);
        await vm.EnsureRulesAsync();
        await vm.LoadFileAsync(@"C:\lab\cleared.evtx");
        return (vm, source);
    }

    // -------------------------------------------------------------- the file and the rules

    [Fact]
    public async Task A_file_is_read_with_its_notes_and_a_broken_one_says_why_and_replaces_nothing()
    {
        var (vm, _) = await Loaded();
        Assert.True(vm.HasFile);
        Assert.Equal("cleared.evtx", vm.FileName);
        Assert.Contains("4 signals to replay", vm.FileLine);
        Assert.Contains("It states no expectations yet.", vm.FileLine);
        Assert.Equal("4 Windows event(s) read, 4 signal(s) to replay, 0 skipped", Assert.Single(vm.FileNotes));
        Assert.Equal("Someone clears the Security log.", vm.FileDescription);
        Assert.True(vm.CanRun);

        await vm.LoadFileAsync("broken.evtx");
        Assert.Equal("broken.evtx could not be read: the file is not an event log", vm.FileLine);
        Assert.Equal("threat", vm.FileLevel);
        Assert.Equal("cleared.evtx", vm.FileName);                  // the file loaded before is still the one that runs
    }

    [Fact]
    public async Task The_rule_set_shows_the_sigma_report_loaded_and_left_out_with_the_reason()
    {
        var (vm, source) = await Loaded();
        Assert.Contains("Sigma rules: 1 loaded, 1 left out because BruceEDR cannot match them exactly.", vm.SigmaLine);
        Assert.Equal(2, vm.SigmaRules.Count);
        var leftOut = vm.SigmaRules[0];                              // what was left out comes first
        Assert.False(leftOut.Loaded);
        Assert.Equal("left out", leftOut.State);
        Assert.False(string.IsNullOrWhiteSpace(leftOut.Reason));
        Assert.Equal(SigmaId(), vm.SigmaRules[1].Reason);
        Assert.Contains("the folder the config names", vm.SigmaFolderLine);
        Assert.Equal("This replay runs 0 rule pack rules and 1 Sigma rule, beside the built-in checks.", vm.RulesLine);

        vm.SelectedRuleChoice = vm.RuleChoices.Single(c => c.Value == LabRuleChoice.BuiltInOnly);
        Assert.Equal("This replay runs the built-in checks only.", vm.RulesLine);
        Assert.Null(LabViewModel.Compose(source.Rules, LabRuleChoice.BuiltInOnly));
        Assert.Single(LabViewModel.Compose(source.Rules, LabRuleChoice.SigmaOnly)!.Rules);
        Assert.Same(source.Rules.Packs, LabViewModel.Compose(source.Rules, LabRuleChoice.PacksOnly));

        // A folder picked on the page is read for this replay only, and the page says so.
        await vm.LoadRulesAsync(@"D:\sigmahq\rules\windows");
        Assert.Equal(@"D:\sigmahq\rules\windows", source.SigmaAskedFor);
        Assert.Contains("They run only in this replay", vm.SigmaFolderLine);
        Assert.True(vm.UseConfiguredSigmaCommand.CanExecute(null));
        vm.UseConfiguredSigmaCommand.Execute(null);
        for (int i = 0; i < 200 && (vm.ChosenSigmaFolder is not null || vm.IsLoadingRules); i++) await Task.Delay(25);
        Assert.Null(source.SigmaAskedFor);
        Assert.Null(vm.ChosenSigmaFolder);
    }

    [Fact]
    public async Task Refused_and_unreadable_sigma_files_are_listed_as_problems()
    {
        var source = new FakeLab();
        source.Rules = source.Rules with
        {
            Sigma = ShippedSigma() with
            {
                Untrusted = new[] { new SigmaFileProblem("mine.yml", "BUILTIN\\Users can change it") },
                Unreadable = new[] { new SigmaFileProblem("bad.yml", "it is not valid YAML") },
            }
        };
        var (vm, _) = await Loaded(source);
        Assert.Contains("1 file refused because a standard user can change them, 1 file that could not be read", vm.SigmaLine);
        Assert.Equal(new[] { "Refused, a standard user can change it: mine.yml (BUILTIN\\Users can change it)", "Could not be read: bad.yml (it is not valid YAML)" }, vm.SigmaProblems);
    }

    // -------------------------------------------------------------- the run

    [Fact]
    public async Task A_run_shows_which_rule_fired_on_which_process_the_steps_that_scored_and_what_scored_nothing()
    {
        var (vm, _) = await Loaded();
        await vm.RunAsync();

        Assert.True(vm.HasResult);
        Assert.False(vm.IsRunning);
        Assert.Equal(1, vm.Progress);
        Assert.Contains("4 signals replayed with rule packs and sigma rules", vm.RunLine);
        var fired = Assert.Single(vm.RulesFired, r => r.RuleId == SigmaId());
        Assert.Equal("Sigma rule", fired.Source);
        Assert.Equal("wevtutil.exe[4242]", fired.Process);
        Assert.Equal("+45", fired.Points);                           // Sigma level high
        Assert.Equal("+00:00:05.0", fired.FirstAt);

        var step = Assert.Single(vm.ScoredSteps, s => s.Process == "wevtutil.exe[4242]" && s.Rules.Contains(SigmaId(), StringComparison.Ordinal));
        Assert.Contains("wevtutil.exe cl Security", step.Event);
        Assert.Equal("WARN", step.Verdict);
        var verdict = Assert.Single(vm.Verdicts, v => v.Process == "wevtutil.exe[4242]");
        Assert.Equal(("Warn", "watch", "+00:00:05.0"), (verdict.Verdict, verdict.Level, verdict.Time));
        Assert.Contains("T1070.001", verdict.Techniques);

        Assert.Contains("states no expectations", vm.ExpectationsLine);
        Assert.Contains("notepad.exe[777]: 2 events, scored nothing", vm.Quiet);
        Assert.Equal("Every loaded Sigma rule fired at least once.", vm.QuietSigmaLine);
        Assert.Contains("1 warning and 0 contain verdicts", vm.ResultHeadline);
        Assert.True(vm.CanExport);

        // The same stream went to the console window's buffer.
        vm.Feed.Flush();
        Assert.Contains(vm.Feed.Lines, l => l.Process == "wevtutil.exe[4242]" && l.Rules.StartsWith(SigmaId(), StringComparison.Ordinal) && l.Verdict == "WARN");
        Assert.StartsWith("-- Lab replay of cleared.evtx", vm.Feed.Lines[0].Text);
        Assert.Equal("-- Replay finished.", vm.Feed.Lines[^1].Text);
    }

    [Fact]
    public async Task A_replay_that_ran_to_the_end_and_found_threats_is_reported_as_a_success_not_as_red()
    {
        var (vm, _) = await Loaded();
        await vm.RunAsync();

        // The run scored a warning (see the test above): findings must not turn the banner red.
        Assert.Contains("1 warning", vm.ResultHeadline);
        Assert.Equal("safe", vm.ResultLevel);
        Assert.Equal("Replay complete", vm.ResultTitle);
    }

    [Fact]
    public async Task The_files_own_expectations_are_checked_and_a_missed_one_says_why()
    {
        var source = new FakeLab();
        source.File = source.File with { Scenario = Clearing($"rule:{SigmaId()}:pid=4242", "quarantine:pid=4242") };
        var (vm, _) = await Loaded(source);
        await vm.RunAsync();

        Assert.Equal("1 of the file's 2 expectations was missed:", vm.ExpectationsLine);
        Assert.True(vm.Expectations[0].Met);
        Assert.False(vm.Expectations[1].Met);
        Assert.StartsWith("missed: no Quarantine verdict for pid 4242", vm.Expectations[1].Result);
    }

    [Fact]
    public async Task At_the_recorded_speed_the_replay_waits_on_the_injected_clock_and_stop_ends_it_without_an_export()
    {
        var clock = new ManualClock(Start);
        int waits = 0;
        var source = new FakeLab();
        var vm = new LabViewModel(source, clock: clock, delay: (t, ct) =>
        {
            waits++;
            clock.Advance(t);
            return Task.CompletedTask;
        });
        await vm.EnsureRulesAsync();
        await vm.LoadFileAsync("cleared.evtx");
        vm.SelectedPace = vm.Paces.Single(p => p.Value == 10);
        await vm.RunAsync();
        Assert.Equal(TimeSpan.FromSeconds(1), clock.UtcNow - Start);   // 10 s of recording at 10x
        Assert.True(waits >= 5, "the replay waits in short slices, so Stop is never far away");

        // Stop pressed while it waits: the run ends there and says so, and cannot be exported.
        LabViewModel? stopping = null;
        stopping = new LabViewModel(source, clock: clock, delay: (t, ct) =>
        {
            stopping!.Stop();
            return Task.FromCanceled(new CancellationToken(true));
        });
        await stopping.EnsureRulesAsync();
        await stopping.LoadFileAsync("cleared.evtx");
        stopping.SelectedPace = stopping.Paces.Single(p => p.Value == 1);
        await stopping.RunAsync();
        Assert.StartsWith("Stopped after 1 of 4 signals", stopping.RunLine);
        Assert.False(stopping.CanExport);
        Assert.Contains("the file's expectations were not checked", stopping.ExpectationsLine);
        await stopping.ExportAsync(@"C:\lab\out.jsonl");
        Assert.Null(source.WrittenTo);
    }

    [Fact]
    public async Task Stopping_a_replay_writes_one_timing_line_and_a_replay_that_finishes_writes_none()
    {
        // #98: the main app logs where the time goes when a replay ends; the Lab's Stop did not.
        var lines = new List<string>();
        var clock = new ManualClock(Start);
        LabViewModel? vm = null;
        vm = new LabViewModel(new FakeLab(), clock: clock, log: lines.Add, delay: (t, ct) =>
        {
            vm!.Stop();
            return Task.FromCanceled(new CancellationToken(true));
        });
        await vm.EnsureRulesAsync();
        await vm.LoadFileAsync("cleared.evtx");
        vm.SelectedPace = vm.Paces.Single(p => p.Value == 1);
        await vm.RunAsync();

        var line = Assert.Single(lines);
        Assert.StartsWith("lab stop timings: cleared.evtx, 1 of 4 signals replayed, replay ended ", line);
        Assert.Contains(" ms after Stop, results built ", line);
        Assert.Contains(" ms after Stop, back on screen after ", line);

        // The same page, run to its end: nothing was stopped, so nothing is logged.
        var quiet = new List<string>();
        var done = new LabViewModel(new FakeLab(), log: quiet.Add);
        await done.EnsureRulesAsync();
        await done.LoadFileAsync("cleared.evtx");
        await done.RunAsync();
        Assert.Empty(quiet);

        // A Stop pressed with no run going starts no clock that a later run could report.
        done.Stop();
        await done.RunAsync();
        Assert.Empty(quiet);
    }

    [Fact]
    public async Task A_new_file_resets_the_previous_run_and_export_drops_the_import_hint()
    {
        var (vm, source) = await Loaded();
        using var view = vm;
        await vm.RunAsync();
        Assert.NotEmpty(vm.RunLine);
        Assert.True(vm.HasFileNotes);
        var next = Clearing() with
        {
            Description = "Imported recording. It asserts nothing until expectations are added by hand (see docs/DETECTION_LAB.md)."
        };
        source.File = new ReplayFile(next, Array.Empty<string>(), Array.Empty<string>());
        await vm.LoadFileAsync("next.jsonl");
        Assert.False(vm.HasFileNotes);
        Assert.Empty(vm.RunLine);
        Assert.Equal(0, vm.Progress);
        Assert.False(vm.HasResult);
        await vm.RunAsync();
        await vm.ExportAsync("checked.jsonl");
        var parsed = TraceFormat.Parse(source.Written!, "checked", out var warnings);
        Assert.Empty(warnings);
        Assert.NotEmpty(parsed.Expect);
        Assert.Equal("Imported recording.", parsed.Description);
    }

    // -------------------------------------------------------------- export

    [Fact]
    public async Task The_export_is_a_scenario_whose_rule_expectations_hold_when_it_is_replayed_again()
    {
        var (vm, source) = await Loaded();
        await vm.RunAsync();
        await vm.ExportAsync(@"C:\lab\scenarios\log-cleared-lab.jsonl");

        Assert.Equal(@"C:\lab\scenarios\log-cleared-lab.jsonl", source.WrittenTo);
        Assert.Equal("safe", vm.ExportLevel);
        Assert.Contains("rule: expectations from this run", vm.ExportLine);
        Assert.Contains("BruceEDR.exe --selftest --verbose --scenarios \"C:\\lab\\scenarios\"", vm.ExportLine);

        var lines = source.Written!;
        Assert.Contains("Exported by the BruceEDR desktop app's Lab from cleared.evtx", lines[0]);
        Assert.Contains(lines, l => l.Contains("--selftest replays them only with the same Sigma rules", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.Contains("4 Windows event(s) read", StringComparison.Ordinal));   // the load's notes, as --convert-replay writes them

        var parsed = TraceFormat.Parse(lines, "log-cleared-lab", out var warnings);
        Assert.Empty(warnings);
        Assert.Equal("log-cleared-lab", parsed.Name);
        Assert.Equal(4, parsed.Events.Count);
        Assert.Contains($"rule:{SigmaId()}:pid=4242", parsed.Expect);

        var again = await LabRun.PlayAsync(parsed, SigmaLoader.Merge(RuleSet.Empty, ShippedSigma()), null, null, null, CancellationToken.None);
        Assert.NotEmpty(again.Expectations);
        Assert.All(again.Expectations, e => Assert.True(e.Unmet is null, e.Expectation + ": " + e.Unmet));

        // Without the Sigma rule the same scenario fails, which is the point of a regression test.
        var without = await LabRun.PlayAsync(parsed, RuleSet.Empty, null, null, null, CancellationToken.None);
        Assert.Contains(without.Expectations, e => e.Unmet is not null);
    }

    [Fact]
    public async Task Nothing_is_exported_when_no_rule_fired_when_the_name_is_not_jsonl_or_when_the_file_cannot_be_written()
    {
        var (vm, source) = await Loaded();
        vm.SelectedRuleChoice = vm.RuleChoices.Single(c => c.Value == LabRuleChoice.BuiltInOnly);
        await vm.RunAsync();
        if (!vm.RulesFired.Any())
        {
            await vm.ExportAsync(@"C:\lab\none.jsonl");
            Assert.StartsWith("Nothing was saved: no rule scored a process in this run", vm.ExportLine);
            Assert.Null(source.WrittenTo);
        }

        vm.SelectedRuleChoice = vm.RuleChoices[0];
        await vm.RunAsync();
        await vm.ExportAsync(@"C:\lab\out.txt");
        Assert.StartsWith("Nothing was saved: a scenario is a .jsonl file.", vm.ExportLine);

        source.WriteProblem = "the file already exists, so nothing was written. Pick another name, or delete that file first";
        await vm.ExportAsync(@"C:\lab\out.jsonl");
        Assert.Equal("Nothing was saved: the file already exists, so nothing was written. Pick another name, or delete that file first", vm.ExportLine);
        Assert.Equal("threat", vm.ExportLevel);
    }

    [Fact]
    public void Export_expectations_keep_the_files_own_and_add_one_rule_line_per_rule_and_process_that_scored()
    {
        var scenario = Clearing("warn:pid=4242");
        var result = new LabResult
        {
            Scenario = "x",
            Findings = new[]
            {
                new ReplayFinding(4242, "wevtutil.exe", "sigma-abc", 45, ""), new ReplayFinding(4242, "wevtutil.exe", "SIGMA-ABC", 45, ""),
                new ReplayFinding(900, "cmd.exe", "lolbin-x", 20, ""), new ReplayFinding(900, "cmd.exe", "builtin-trust-discount", -30, ""),
                new ReplayFinding(900, "cmd.exe", "", 10, ""),
            },
        };
        Assert.Equal(new[] { "warn:pid=4242", "rule:lolbin-x:pid=900", "rule:sigma-abc:pid=4242" }, LabRun.ExportExpectations(scenario, result));
    }
}

/// <summary>
/// The Lab on a shipped scenario with the shipped rule packs: it gives the self-test's answer, every expectation of the file
/// met, and its export holds too. In the replay-alone collection: rule ids need the regex budget a busy parallel run cannot promise.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class GuiLabShippedTests
{
    [Fact]
    public async Task A_shipped_scenario_meets_every_expectation_in_the_Lab_and_its_export_holds_too()
    {
        var scenario = TraceFormat.Load(TeachingFixtures.RepoFile("Replay", "scenarios", "infostealer-chain.jsonl"), out var warnings);
        Assert.Empty(warnings);
        var rules = TeachingFixtures.ShippedRules();

        var result = await LabRun.PlayAsync(scenario, rules, null, null, null, CancellationToken.None);
        Assert.Equal(scenario.Expect.Count, result.Expectations.Count);
        Assert.All(result.Expectations, e => Assert.True(e.Unmet is null, e.Expectation + ": " + e.Unmet));

        var expect = LabRun.ExportExpectations(scenario, result);
        Assert.True(expect.Count > scenario.Expect.Count);
        var again = await LabRun.PlayAsync(scenario with { Expect = expect }, rules, null, null, null, CancellationToken.None);
        Assert.All(again.Expectations, e => Assert.True(e.Unmet is null, e.Expectation + ": " + e.Unmet));
    }
}
