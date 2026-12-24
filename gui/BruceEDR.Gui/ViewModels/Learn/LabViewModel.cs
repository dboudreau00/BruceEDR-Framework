using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Input;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using BruceEDR.Hosting;
using BruceEDR.Replay;

namespace BruceEDR.Gui.ViewModels;

/// <summary>A choice in a drop-down: the words shown and the value behind them.</summary>
public sealed record LabOption<T>(string Label, T Value, string Hint = "")
{
    public override string ToString() => Label;
}

/// <summary>Which rules a Lab replay runs.</summary>
public enum LabRuleChoice { PacksAndSigma, PacksOnly, SigmaOnly, BuiltInOnly }

/// <summary>The rules the Lab can run, as the source read them. Problems are sentences; empty when there is none.</summary>
public sealed record LabRuleSources
{
    public RuleSet? Packs { get; init; }
    public string PacksFolder { get; init; } = "";
    public string PacksProblem { get; init; } = "";
    public SigmaLoadResult? Sigma { get; init; }
    public string SigmaFolder { get; init; } = "";
    /// <summary>True when the Sigma rules come from a folder picked on the page, not the one the config names.</summary>
    public bool SigmaFromChosenFolder { get; init; }
    public string SigmaProblem { get; init; } = "";
}

/// <summary>
/// Everything the Lab page needs from the machine: reading a replay file, reading the rules, writing an exported scenario.
/// The real one is Services/LabSource.cs; the tests pass a fake.
/// </summary>
public interface ILabSource
{
    /// <summary>Any replay file (<see cref="ReplayLoader.Extensions"/>). Throws when the file cannot be read.</summary>
    ReplayFile Load(string path);

    /// <summary>The rule packs and the Sigma rules: the config's Sigma folder, or <paramref name="sigmaFolder"/> when one was picked.</summary>
    LabRuleSources LoadRules(string? sigmaFolder);

    /// <summary>Writes a new scenario file. Never overwrites; returns why nothing was written, or null when it was.</summary>
    string? WriteScenario(string path, IReadOnlyList<string> lines);
}

// Each row says in words what a screen reader announces for it (the list item's automation name), never the record's type name.
public sealed record SigmaRuleRow(string File, string Title, bool Loaded, string State, string Reason)
{
    public string AutomationName => (Title.Length > 0 ? Title : File) + ", " + State + (Reason.Length > 0 ? ": " + Reason : "");
}
public sealed record LabRuleRow(string RuleId, string Source, string Process, string Times, string Points, string FirstAt)
{
    public string AutomationName => $"{RuleId}, {Source}, fired on {Process} {Times}, {Points} points, first at {FirstAt}";
}
public sealed record LabStepRow(string Time, string Process, string Event, string Rules, string Score, string Verdict)
{
    public string AutomationName => $"{Time}, {Process}: {Event}" + (Rules.Length > 0 ? $", rules {Rules}" : "") + (Score.Length > 0 ? $", score {Score}" : "") + (Verdict.Length > 0 ? $", {Verdict}" : "");
}
public sealed record LabVerdictRow(string Time, string Process, string Verdict, string Score, string Techniques, string Level)
{
    public string AutomationName => $"{Time}, {Process}: {Verdict}, score {Score}" + (Techniques.Length > 0 ? $", {Techniques}" : "");
}
public sealed record LabExpectationRow(string Expectation, bool Met, string Result);

/// <summary>
/// The Lab page: pick a recording or a scenario, pick a rule set, replay it through the real engine, see which rules
/// fired on which process, which steps scored and what was missed, and export the run as a scenario whose rule:
/// expectations make the detection a regression test. Reading files, replaying and building the results run off the UI
/// thread; the stream goes to <see cref="Feed"/> for the console window.
/// </summary>
public sealed class LabViewModel : ScoutObservable, IDisposable
{
    /// <summary>Rows each result list shows at most; the line above the list says how many there were.</summary>
    public const int MaxRows = 500;

    private readonly ILabSource _source;
    private readonly Action<Action> _post;
    private readonly IClock _clock;
    private readonly Action<string> _log;
    // Started by Stop(); read when the stopped run has been built and shown, for the one timing line (#98).
    private System.Diagnostics.Stopwatch? _stopClock;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private ReplayFile? _file;
    private LabRuleSources? _rules;
    private LabResult? _result;
    private TraceScenario? _resultScenario;
    private string _resultRules = "";
    private CancellationTokenSource? _cts;
    private int _loadingRules;

    public LabViewModel(ILabSource source, Action<Action>? post = null, IClock? clock = null, Func<TimeSpan, CancellationToken, Task>? delay = null,
                        Action<string>? log = null)
    {
        _log = log ?? (_ => { });
        _source = source;
        _post = post ?? (a => a());
        _clock = clock ?? SystemClock.Instance;
        _delay = delay ?? ((t, ct) => Task.Delay(t, ct));
        Feed = new ConsoleFeed("Detection lab");

        RuleChoices = new[]
        {
            new LabOption<LabRuleChoice>("Rule packs and Sigma rules", LabRuleChoice.PacksAndSigma, "What the agent runs: the JSON rule packs and the Sigma rules, beside the built-in checks."),
            new LabOption<LabRuleChoice>("Rule packs only", LabRuleChoice.PacksOnly, "The JSON rule packs and the built-in checks, without the Sigma rules."),
            new LabOption<LabRuleChoice>("Sigma rules only", LabRuleChoice.SigmaOnly, "The Sigma rules and the built-in checks, without the rule packs: see what your Sigma rules catch on their own."),
            new LabOption<LabRuleChoice>("Built-in checks only", LabRuleChoice.BuiltInOnly, "No rule file at all: only what the engine checks by itself."),
        };
        _selectedRuleChoice = RuleChoices[0];
        Paces = new[]
        {
            new LabOption<double>("As fast as it goes", 0),
            new LabOption<double>("At the recorded speed", 1),
            new LabOption<double>("10 times faster", 10),
            new LabOption<double>("100 times faster", 100),
        };
        _selectedPace = Paces[0];

        RunCommand = new ScoutCommand(() => _ = RunAsync(), () => CanRun);
        StopCommand = new ScoutCommand(Stop, () => IsRunning);
        ReloadRulesCommand = new ScoutCommand(() => _ = LoadRulesAsync(ChosenSigmaFolder), () => !IsLoadingRules && !IsRunning);
        UseConfiguredSigmaCommand = new ScoutCommand(() => _ = LoadRulesAsync(null), () => !IsLoadingRules && !IsRunning && ChosenSigmaFolder is not null);
    }

    /// <summary>The live stream of the replay, for the console window.</summary>
    public ConsoleFeed Feed { get; }

    public ICommand RunCommand { get; }
    public ICommand StopCommand { get; }
    public ICommand ReloadRulesCommand { get; }
    public ICommand UseConfiguredSigmaCommand { get; }

    /// <summary>The file dialog's filter: every file a replay can be loaded from.</summary>
    public static string FileFilter
    {
        get
        {
            string patterns = string.Join(";", ReplayLoader.Extensions.Select(e => "*" + e));
            return $"Recordings and scenarios ({patterns})|{patterns}|All files (*.*)|*.*";
        }
    }

    private void RaiseCommands()
    {
        foreach (var c in new[] { RunCommand, StopCommand, ReloadRulesCommand, UseConfiguredSigmaCommand }) ((ScoutCommand)c).Raise();
        OnPropertyChanged(nameof(CanRun));
        OnPropertyChanged(nameof(CanExport));
        OnPropertyChanged(nameof(CanPickFile));
    }

    // ================================================================== the file

    private bool _isLoadingFile;
    public bool IsLoadingFile { get => _isLoadingFile; private set { if (Set(ref _isLoadingFile, value)) RaiseCommands(); } }

    public bool CanPickFile => !IsLoadingFile && !IsRunning;

    private string _fileName = "";
    public string FileName { get => _fileName; private set { if (Set(ref _fileName, value)) OnPropertyChanged(nameof(HasFile)); } }
    public bool HasFileNotes => FileNotes.Count != 0;
    public bool HasFile => _file is not null;

    private string _fileLine = "Pick a recording (.evtx, a Sysmon .xml export, a Security-Datasets .json or .zip) or a BruceEDR scenario (.jsonl).";
    public string FileLine { get => _fileLine; private set => Set(ref _fileLine, value); }

    private string _fileLevel = "plain";
    public string FileLevel { get => _fileLevel; private set => Set(ref _fileLevel, value); }

    private string _fileDescription = "";
    public string FileDescription { get => _fileDescription; private set => Set(ref _fileDescription, value); }

    public ObservableCollection<string> FileNotes { get; } = new();
    public ObservableCollection<string> FileWarnings { get; } = new();

    private string _fileWarningsLine = "";
    public string FileWarningsLine { get => _fileWarningsLine; private set => Set(ref _fileWarningsLine, value); }

    /// <summary>Reads the file off the UI thread. What it holds, what was skipped and why, and any problem are shown.</summary>
    public async Task LoadFileAsync(string path)
    {
        if (IsLoadingFile || IsRunning || string.IsNullOrWhiteSpace(path)) return;
        IsLoadingFile = true;
        string name = System.IO.Path.GetFileName(path);
        FileLine = $"Reading {name}...";
        FileLevel = "plain";
        try
        {
            var loaded = await Task.Run(() => _source.Load(path));
            _file = loaded;
            FileName = name;
            OnPropertyChanged(nameof(HasFile));
            ClearResult();
            var s = loaded.Scenario;
            string what = loaded.Import is not null ? "a Windows event recording" : "a BruceEDR scenario";
            FileLine = s.Events.Count == 0
                ? $"{name} is {what}, but nothing in it became a signal BruceEDR replays. Read the notes below to see what was skipped."
                : $"{name} is {what}: {Count(s.Events.Count, "signal")} to replay over {ExerciseClock(s.Duration)} of recorded time" +
                  (s.Expect.Count > 0 ? $", and it states {Count(s.Expect.Count, "expectation")} about what should be detected." : ". It states no expectations yet.");
            FileLevel = s.Events.Count == 0 ? "threat" : loaded.Warnings.Count > 0 ? "watch" : "safe";
            FileDescription = s.Description;
            Replace(FileNotes, loaded.Notes);
            OnPropertyChanged(nameof(HasFileNotes));
            Replace(FileWarnings, loaded.Warnings.Take(MaxRows));
            FileWarningsLine = loaded.Warnings.Count == 0 ? ""
                : $"{Count(loaded.Warnings.Count, "line")} of the file could not be used as it is. Each is an event the replay leaves out" +
                  (loaded.Warnings.Count > MaxRows ? $"; the first {MaxRows} are listed." : ":");
        }
        catch (Exception ex)
        {
            FileLine = $"{name} could not be read: {ex.Message}";
            FileLevel = "threat";
        }
        finally { IsLoadingFile = false; }
    }

    // ================================================================== the rules

    public IReadOnlyList<LabOption<LabRuleChoice>> RuleChoices { get; }

    private LabOption<LabRuleChoice> _selectedRuleChoice;
    public LabOption<LabRuleChoice> SelectedRuleChoice
    {
        get => _selectedRuleChoice;
        set { if (value is not null && Set(ref _selectedRuleChoice, value)) { OnPropertyChanged(nameof(RuleChoiceHint)); UpdateRulesLine(); } }
    }

    public string RuleChoiceHint => _selectedRuleChoice.Hint;

    private bool _isLoadingRules;
    public bool IsLoadingRules { get => _isLoadingRules; private set { if (Set(ref _isLoadingRules, value)) RaiseCommands(); } }

    private string _packsLine = "Reading the rules...";
    public string PacksLine { get => _packsLine; private set => Set(ref _packsLine, value); }

    private string _sigmaLine = "";
    public string SigmaLine { get => _sigmaLine; private set => Set(ref _sigmaLine, value); }

    private string _sigmaFolderLine = "";
    public string SigmaFolderLine { get => _sigmaFolderLine; private set => Set(ref _sigmaFolderLine, value); }

    private string _rulesLine = "";
    /// <summary>What the chosen rule set adds up to, in one sentence.</summary>
    public string RulesLine { get => _rulesLine; private set => Set(ref _rulesLine, value); }

    private string? _chosenSigmaFolder;
    /// <summary>A Sigma folder picked on this page, or null for the one the config names.</summary>
    public string? ChosenSigmaFolder { get => _chosenSigmaFolder; private set { if (Set(ref _chosenSigmaFolder, value)) RaiseCommands(); } }

    /// <summary>Every Sigma rule: loaded, or left out and why.</summary>
    public ObservableCollection<SigmaRuleRow> SigmaRules { get; } = new();
    /// <summary>Files that could not be used at all: refused because a standard user can change them, or unreadable.</summary>
    public ObservableCollection<string> SigmaProblems { get; } = new();

    /// <summary>Reads the rules the first time the page is opened.</summary>
    public Task EnsureRulesAsync() => _rules is null && !IsLoadingRules ? LoadRulesAsync(ChosenSigmaFolder) : Task.CompletedTask;

    /// <summary>Reads the rule packs and the Sigma rules off the UI thread: the config's folder, or <paramref name="sigmaFolder"/>.</summary>
    public async Task LoadRulesAsync(string? sigmaFolder)
    {
        if (Interlocked.Exchange(ref _loadingRules, 1) == 1) return;
        IsLoadingRules = true;
        PacksLine = "Reading the rules...";
        try
        {
            var rules = await Task.Run(() => _source.LoadRules(sigmaFolder));
            _rules = rules;
            ChosenSigmaFolder = rules.SigmaFromChosenFolder ? rules.SigmaFolder : null;
            ApplyRules(rules);
        }
        catch (Exception ex)
        {
            PacksLine = "The rules could not be read: " + ex.Message;
        }
        finally
        {
            Interlocked.Exchange(ref _loadingRules, 0);
            IsLoadingRules = false;
        }
    }

    private void ApplyRules(LabRuleSources r)
    {
        int packs = r.Packs?.Rules.Count ?? 0;
        int refused = r.Packs?.RejectedRules ?? 0;
        PacksLine = r.PacksProblem.Length > 0 ? r.PacksProblem
            : $"{Count(packs, "rule")} in the rule packs ({r.PacksFolder})" +
              (refused > 0 ? $"; {Count(refused, "rule")} refused there and will not run." : ".");

        var s = r.Sigma;
        SigmaFolderLine = r.SigmaFolder.Length == 0 ? ""
            : r.SigmaFromChosenFolder
                ? $"Sigma rules from the folder you picked: {r.SigmaFolder}. They run only in this replay; the agent reads Sigma rules only from the folder its config names."
                : $"Sigma rules from the folder the config names: {r.SigmaFolder}.";
        if (r.SigmaProblem.Length > 0 || s is null)
        {
            SigmaLine = r.SigmaProblem.Length > 0 ? r.SigmaProblem : "No Sigma rules were read.";
            SigmaRules.Clear();
            SigmaProblems.Clear();
        }
        else
        {
            SigmaLine = s.Outcomes.Count == 0 && s.Unreadable.Count == 0 && s.Untrusted.Count == 0
                ? "The Sigma folder holds no rule (.yml or .yaml)."
                : $"Sigma rules: {s.LoadedCount} loaded, {s.LeftOutCount} left out because BruceEDR cannot match them exactly" +
                  (s.Untrusted.Count > 0 ? $", {Count(s.Untrusted.Count, "file")} refused because a standard user can change them" : "") +
                  (s.Unreadable.Count > 0 ? $", {Count(s.Unreadable.Count, "file")} that could not be read" : "") + ".";
            Replace(SigmaRules, s.Outcomes
                .OrderBy(o => o.Loaded)   // what was left out first: that is what a rule author came to read
                .ThenBy(o => o.File, StringComparer.OrdinalIgnoreCase)
                .Take(MaxRows * 4)
                .Select(o => new SigmaRuleRow(o.File, o.Title.Length > 0 ? o.Title : "(no title)", o.Loaded, o.Loaded ? "loaded" : "left out",
                    o.Loaded ? (o.Rule?.Id ?? "") : o.Reason ?? "")));
            Replace(SigmaProblems, s.Untrusted.Select(p => $"Refused, a standard user can change it: {p.File} ({p.Reason})")
                .Concat(s.Unreadable.Select(p => $"Could not be read: {p.File} ({p.Reason})")).Take(MaxRows));
        }
        UpdateRulesLine();
        RaiseCommands();
    }

    /// <summary>The rule set the chosen option runs, or null for the built-in checks alone.</summary>
    internal RuleSet? ComposeRules() => Compose(_rules, _selectedRuleChoice.Value);

    public static RuleSet? Compose(LabRuleSources? r, LabRuleChoice choice)
    {
        if (r is null) return null;
        var packs = choice is LabRuleChoice.PacksAndSigma or LabRuleChoice.PacksOnly ? r.Packs : null;
        var sigma = choice is LabRuleChoice.PacksAndSigma or LabRuleChoice.SigmaOnly ? r.Sigma : null;
        if (sigma is { LoadedCount: > 0 }) return SigmaLoader.Merge(packs ?? RuleSet.Empty, sigma);
        return packs;
    }

    private void UpdateRulesLine()
    {
        if (_rules is null) { RulesLine = ""; return; }
        var set = ComposeRules();
        int sigma = set?.Rules.Count(x => IsSigma(x.Id)) ?? 0;
        int packs = (set?.Rules.Count ?? 0) - sigma;
        RulesLine = set is null || set.Rules.Count == 0
            ? "This replay runs the built-in checks only."
            : $"This replay runs {Count(packs, "rule pack rule")} and {Count(sigma, "Sigma rule")}, beside the built-in checks.";
    }

    private static bool IsSigma(string id) => id.StartsWith("sigma-", StringComparison.OrdinalIgnoreCase);

    // ================================================================== the run

    public IReadOnlyList<LabOption<double>> Paces { get; }

    private LabOption<double> _selectedPace;
    /// <summary>How fast the replay plays: as fast as it goes, or on the recording's own clock (to watch it in the console window).</summary>
    public LabOption<double> SelectedPace { get => _selectedPace; set { if (value is not null) Set(ref _selectedPace, value); } }

    private bool _isRunning;
    public bool IsRunning { get => _isRunning; private set { if (Set(ref _isRunning, value)) RaiseCommands(); } }

    public bool CanRun => _file is { Scenario.Events.Count: > 0 } && !IsRunning && !IsLoadingFile && !IsLoadingRules && _rules is not null;

    private string _runLine = "";
    public string RunLine { get => _runLine; private set => Set(ref _runLine, value); }

    private double _progress;
    /// <summary>From 0 to 1.</summary>
    public double Progress { get => _progress; private set => Set(ref _progress, value); }

    /// <summary>Replays the file with the chosen rules off the UI thread, streaming to <see cref="Feed"/>.</summary>
    public async Task RunAsync()
    {
        if (!CanRun || _file is null) return;
        var scenario = _file.Scenario;
        var rules = ComposeRules();
        var sources = _rules;
        string ruleWords = _selectedRuleChoice.Label.ToLowerInvariant();
        double speed = _selectedPace.Value;
        int total = scenario.Events.Count;

        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        IsRunning = true;
        ClearResult();
        RunLine = $"Replaying {Count(total, "signal")}...";
        Feed.Restart($"Lab replay of {FileName} with {ruleWords}, {_selectedPace.Label.ToLowerInvariant()}.");

        var start = _clock.UtcNow;
        Func<TimeSpan, CancellationToken, Task>? pace = speed <= 0 ? null : async (at, token) =>
        {
            var due = TimeSpan.FromTicks((long)(at.Ticks / speed));
            while (true)
            {
                var wait = due - (_clock.UtcNow - start);
                if (wait <= TimeSpan.Zero) return;
                await _delay(wait > TimeSpan.FromMilliseconds(200) ? TimeSpan.FromMilliseconds(200) : wait, token).ConfigureAwait(false);
            }
        };

        try
        {
            long playedMs = 0;
            var (result, built) = await Task.Run(async () =>
            {
                var r = await LabRun.PlayAsync(scenario, rules, Feed.Post, pace,
                    n => _post(() => { Progress = total == 0 ? 1 : (double)n / total; RunLine = $"Replayed {n.ToString("N0", CultureInfo.InvariantCulture)} of {Count(total, "signal")}..."; }),
                    ct).ConfigureAwait(false);
                playedMs = _stopClock?.ElapsedMilliseconds ?? 0;
                return (r, LabResultView.Build(r, sources));
            });
            long builtMs = _stopClock?.ElapsedMilliseconds ?? 0;
            _result = result;
            _resultScenario = scenario;
            _resultRules = ruleWords;
            Apply(built);
            Progress = 1;
            RunLine = result.Stopped
                ? $"Stopped after {result.SignalsFed.ToString("N0", CultureInfo.InvariantCulture)} of {Count(total, "signal")}."
                : $"Done: {Count(result.SignalsFed, "signal")} replayed with {ruleWords}.";
            Feed.Post(ConsoleLine.Note(result.Stopped ? "Replay stopped." : "Replay finished."));
            if (result.Stopped && _stopClock is { } clock)
                _log($"lab stop timings: {FileName}, {result.SignalsFed} of {total} signals replayed, replay ended {playedMs} ms after Stop, " +
                     $"results built {builtMs} ms after Stop, back on screen after {clock.ElapsedMilliseconds} ms");
        }
        catch (Exception ex)
        {
            RunLine = "The replay stopped with an error: " + ex.Message;
        }
        finally
        {
            _stopClock = null;
            IsRunning = false;
            RaiseCommands();
        }
    }

    /// <summary>Stops the replay at the next event. What ran so far is shown; it cannot be exported.</summary>
    public void Stop()
    {
        if (_cts is null) return;
        if (IsRunning) _stopClock ??= System.Diagnostics.Stopwatch.StartNew();
        _cts.Cancel();
    }

    // ================================================================== the results

    private bool _hasResult;
    public bool HasResult { get => _hasResult; private set => Set(ref _hasResult, value); }

    private string _resultHeadline = "";
    public string ResultHeadline { get => _resultHeadline; private set => Set(ref _resultHeadline, value); }

    private string _resultLevel = "plain";
    public string ResultLevel { get => _resultLevel; private set => Set(ref _resultLevel, value); }

    private string _resultTitle = "Replay result";
    public string ResultTitle { get => _resultTitle; private set => Set(ref _resultTitle, value); }

    public ObservableCollection<LabRuleRow> RulesFired { get; } = new();
    private string _rulesFiredLine = "";
    public string RulesFiredLine { get => _rulesFiredLine; private set => Set(ref _rulesFiredLine, value); }

    public ObservableCollection<LabStepRow> ScoredSteps { get; } = new();
    private string _scoredStepsLine = "";
    public string ScoredStepsLine { get => _scoredStepsLine; private set => Set(ref _scoredStepsLine, value); }

    public ObservableCollection<LabVerdictRow> Verdicts { get; } = new();
    private string _verdictsLine = "";
    public string VerdictsLine { get => _verdictsLine; private set => Set(ref _verdictsLine, value); }

    public ObservableCollection<LabExpectationRow> Expectations { get; } = new();
    private string _expectationsLine = "";
    public string ExpectationsLine { get => _expectationsLine; private set => Set(ref _expectationsLine, value); }

    /// <summary>Processes that did something and scored nothing: where to look for what the rules missed.</summary>
    public ObservableCollection<string> Quiet { get; } = new();
    private string _quietLine = "";
    public string QuietLine { get => _quietLine; private set => Set(ref _quietLine, value); }

    /// <summary>Sigma rules in the set that never fired in this replay.</summary>
    public ObservableCollection<string> QuietSigma { get; } = new();
    private string _quietSigmaLine = "";
    public string QuietSigmaLine { get => _quietSigmaLine; private set => Set(ref _quietSigmaLine, value); }

    private void ClearResult()
    {
        _result = null;
        _resultScenario = null;
        HasResult = false;
        Progress = 0;
        RunLine = "";
        ResultHeadline = "";
        RulesFired.Clear();
        ScoredSteps.Clear();
        Verdicts.Clear();
        Expectations.Clear();
        Quiet.Clear();
        QuietSigma.Clear();
        ExportLine = "";
        RaiseCommands();
    }

    private void Apply(LabResultView v)
    {
        ResultHeadline = v.Headline;
        ResultLevel = v.Level;
        ResultTitle = v.Title;
        Replace(RulesFired, v.Rules);
        RulesFiredLine = v.RulesLine;
        Replace(ScoredSteps, v.Steps);
        ScoredStepsLine = v.StepsLine;
        Replace(Verdicts, v.Verdicts);
        VerdictsLine = v.VerdictsLine;
        Replace(Expectations, v.Expectations);
        ExpectationsLine = v.ExpectationsLine;
        Replace(Quiet, v.Quiet);
        QuietLine = v.QuietLine;
        Replace(QuietSigma, v.QuietSigma);
        QuietSigmaLine = v.QuietSigmaLine;
        HasResult = true;
        RaiseCommands();
    }

    // ================================================================== export

    public bool CanExport => _result is { Stopped: false } && !IsRunning && _file is not null;

    private string _exportLine = "";
    public string ExportLine { get => _exportLine; private set => Set(ref _exportLine, value); }

    private string _exportLevel = "plain";
    public string ExportLevel { get => _exportLevel; private set => Set(ref _exportLevel, value); }

    /// <summary>A file name for the save dialog: the recording's name as a scenario.</summary>
    public string SuggestedExportName
        => (FileName.Length > 0 ? System.IO.Path.GetFileNameWithoutExtension(FileName) : "lab-run") + "-lab.jsonl";

    /// <summary>
    /// Writes the replayed file as a <c>.jsonl</c> scenario through the same code as <c>--convert-replay</c>, with the
    /// file's own expectations and a <c>rule:&lt;id&gt;:pid=&lt;n&gt;</c> for every rule that fired, so <c>--selftest</c> fails
    /// the day one of them stops firing. Never overwrites a file.
    /// </summary>
    public async Task ExportAsync(string path)
    {
        if (_file is null || _result is null || _resultScenario is null || string.IsNullOrWhiteSpace(path)) return;
        if (_result.Stopped)
        {
            ExportLine = "Nothing was saved: the replay was stopped before the end. Run it to the end first, so the expectations describe the whole recording.";
            ExportLevel = "watch";
            return;
        }
        if (!path.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase))
        {
            ExportLine = "Nothing was saved: a scenario is a .jsonl file. Give the name the .jsonl ending.";
            ExportLevel = "watch";
            return;
        }
        var expect = LabRun.ExportExpectations(_resultScenario, _result);
        int ruleExpectations = expect.Count - _resultScenario.Expect.Count;
        if (expect.Count == 0)
        {
            ExportLine = "Nothing was saved: no rule scored a process in this run, so there is nothing to turn into a test yet. Try another rule set, or write a rule for what you expected to see.";
            ExportLevel = "watch";
            return;
        }

        string name = System.IO.Path.GetFileNameWithoutExtension(path);
        // Old imported recordings can carry the conversion hint even after reopening as JSONL.
        const string hint = "It asserts nothing until expectations are added by hand (see docs/DETECTION_LAB.md).";
        string description = _resultScenario.Description;
        if (description.EndsWith(hint, StringComparison.Ordinal))
            description = description[..^hint.Length].TrimEnd();
        var scenario = _resultScenario with
        {
            Name = name,
            Expect = expect,
            Description = description.Length > 0 ? description : $"Exported from the Lab: {FileName}, replayed with {_resultRules}."
        };
        bool sigmaFired = _result.Findings.Any(f => IsSigma(f.RuleId) && f.Points > 0);
        var header = new List<string>
        {
            $"Exported by the BruceEDR desktop app's Lab from {FileName}: each rule that scored a process in that replay is a rule: expectation below.",
            "Before you commit it: scrub user, machine and host names, internal paths and anything secret on a command line; " +
            "replace real addresses with RFC 5737 ones (see docs/DETECTION_LAB.md).",
        };
        if (sigmaFired)
            header.Add("Some expectations are Sigma rules: --selftest replays them only with the same Sigma rules (rules\\sigma, or the folder given with --sigma).");
        var lines = ReplayConvert.ScenarioLines(_file, scenario, header);

        ExportLine = "Saving...";
        ExportLevel = "plain";
        string? problem;
        try { problem = await Task.Run(() => _source.WriteScenario(path, lines)); }
        catch (Exception ex) { problem = ex.Message; }
        if (problem is not null)
        {
            ExportLine = "Nothing was saved: " + problem;
            ExportLevel = "threat";
            return;
        }
        string folder = System.IO.Path.GetDirectoryName(path) ?? "";
        string check = $"BruceEDR.exe --selftest --verbose --scenarios \"{folder}\"" +
                       (sigmaFired && _rules?.SigmaFromChosenFolder == true ? $" --sigma \"{_rules.SigmaFolder}\"" : "");
        ExportLine = $"Saved {Count(scenario.Events.Count, "signal")} with {Count(expect.Count, "expectation")} " +
                     $"({ruleExpectations} of them rule: expectations from this run) to {path}. Check it with: {check}";
        ExportLevel = "safe";
    }

    public void Dispose()
    {
        _cts?.Cancel();
        _cts?.Dispose();
    }

    // ================================================================== helpers

    internal static string Count(int n, string noun)
        => n.ToString("N0", CultureInfo.InvariantCulture) + " " + (n == 1 ? noun : noun.EndsWith('s') ? noun + "es" : noun + "s");

    internal static string ExerciseClock(TimeSpan t) => BruceEDR.Education.ExerciseStreamFormat.Duration(t);

    private static void Replace<T>(ObservableCollection<T> target, IEnumerable<T> items)
    {
        target.Clear();
        foreach (var i in items) target.Add(i);
    }
}

/// <summary>A Lab result laid out as the page shows it. Built off the UI thread from a <see cref="LabResult"/>.</summary>
public sealed record LabResultView
{
    public string Headline { get; init; } = "";
    public string Level { get; init; } = "";
    public string Title { get; init; } = "Replay result";
    public IReadOnlyList<LabRuleRow> Rules { get; init; } = Array.Empty<LabRuleRow>();
    public string RulesLine { get; init; } = "";
    public IReadOnlyList<LabStepRow> Steps { get; init; } = Array.Empty<LabStepRow>();
    public string StepsLine { get; init; } = "";
    public IReadOnlyList<LabVerdictRow> Verdicts { get; init; } = Array.Empty<LabVerdictRow>();
    public string VerdictsLine { get; init; } = "";
    public IReadOnlyList<LabExpectationRow> Expectations { get; init; } = Array.Empty<LabExpectationRow>();
    public string ExpectationsLine { get; init; } = "";
    public IReadOnlyList<string> Quiet { get; init; } = Array.Empty<string>();
    public string QuietLine { get; init; } = "";
    public IReadOnlyList<string> QuietSigma { get; init; } = Array.Empty<string>();
    public string QuietSigmaLine { get; init; } = "";

    public static LabResultView Build(LabResult r, LabRuleSources? sources)
    {
        int max = LabViewModel.MaxRows;
        var packIds = new HashSet<string>(sources?.Packs?.Rules.Select(x => x.Id) ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        var sigmaRules = sources?.Sigma?.Outcomes.Where(o => o.Rule is not null).ToList() ?? new List<SigmaOutcome>();
        string Source(string id) => id.StartsWith("sigma-", StringComparison.OrdinalIgnoreCase) ? "Sigma rule"
            : packIds.Contains(id) ? "rule pack" : "built-in check";
        string Proc(int pid, string name) => (name.Length > 0 ? name : "pid") + "[" + pid.ToString(CultureInfo.InvariantCulture) + "]";

        // Which rule fired on which process: one row per rule and process, in the order they first fired.
        var firstAt = new Dictionary<(string, int, string), TimeSpan>();
        foreach (var s in r.ScoredSteps)
            foreach (var h in s.Hits)
                firstAt.TryAdd((h.RuleId.ToLowerInvariant(), h.Pid, h.ProcessName), s.At);
        var byRule = r.Findings
            .GroupBy(f => (Id: f.RuleId.ToLowerInvariant(), f.Pid, f.ProcessName))
            .Select(g =>
            {
                var f = g.First();
                firstAt.TryGetValue(g.Key, out var at);
                return (At: at, Row: new LabRuleRow(f.RuleId.Length > 0 ? f.RuleId : "(no rule id)", Source(f.RuleId), Proc(f.Pid, f.ProcessName),
                    g.Count() == 1 ? "once" : g.Count().ToString(CultureInfo.InvariantCulture) + " times",
                    g.Sum(x => x.Points).ToString("+0;-0;0", CultureInfo.InvariantCulture), ExerciseClockOf(at)));
            })
            .OrderBy(x => x.At).ThenBy(x => x.Row.RuleId, StringComparer.OrdinalIgnoreCase)
            .Select(x => x.Row).ToList();
        int distinctRules = r.Findings.Select(f => f.RuleId.ToLowerInvariant()).Distinct().Count();
        int processesScored = r.Findings.Where(f => f.Points != 0).Select(f => (f.Pid, f.ProcessName)).Distinct().Count();

        var steps = r.ScoredSteps.Take(max).Select(s => new LabStepRow(
            ExerciseClockOf(s.At), Proc(s.Pid, s.Process), s.Event,
            string.Join(", ", s.Hits.Select(h => (h.RuleId.Length > 0 ? h.RuleId : "(no rule id)") + " " + h.Points.ToString("+0;-0;0", CultureInfo.InvariantCulture))),
            s.Delta != 0 || s.Verdict.Length > 0 ? s.Delta.ToString("+0;-0;0", CultureInfo.InvariantCulture) + " = " + s.Score.ToString(CultureInfo.InvariantCulture) : "",
            VerdictWord(s.Verdict))).ToList();

        var verdicts = r.Verdicts.Take(max).Select(v =>
        {
            // The program that held the pid when the verdict was given, not the first one that ever did.
            var at = v.AtUtc - r.StartUtc;
            string name = r.ScoredSteps.FirstOrDefault(s => s.Pid == v.Pid && s.At == at)?.Process
                          ?? r.Seen.LastOrDefault(p => p.Pid == v.Pid)?.Name ?? "";
            if (name.Length == 0) name = r.Findings.FirstOrDefault(f => f.Pid == v.Pid)?.ProcessName ?? "";
            bool contain = v.Verdict.Equals("Quarantine", StringComparison.OrdinalIgnoreCase);
            return new LabVerdictRow(ExerciseClockOf(v.AtUtc - r.StartUtc), Proc(v.Pid, name), contain ? "Contain" : "Warn", v.Score.ToString(CultureInfo.InvariantCulture),
                string.Join(", ", v.Techniques), contain ? "threat" : "watch");
        }).ToList();
        int warn = r.Verdicts.Count(v => v.Verdict.Equals("Warn", StringComparison.OrdinalIgnoreCase));
        int contain = r.Verdicts.Count(v => v.Verdict.Equals("Quarantine", StringComparison.OrdinalIgnoreCase));

        var expectations = r.Expectations.Select(e => new LabExpectationRow(e.Expectation, e.Unmet is null, e.Unmet is null ? "met" : "missed: " + e.Unmet)).ToList();
        int unmet = r.Expectations.Count(e => e.Unmet is not null);
        string expectationsLine = r.Stopped
            ? "The replay was stopped, so the file's expectations were not checked."
            : r.Expectations.Count == 0
                ? "This file states no expectations, so nothing can be called missed for sure. Export the run to turn what fired into expectations."
                : unmet == 0
                    ? $"Every one of the file's {LabViewModel.Count(r.Expectations.Count, "expectation")} was met."
                    : $"{unmet} of the file's {LabViewModel.Count(r.Expectations.Count, "expectation")} {(unmet == 1 ? "was" : "were")} missed:";

        var quietAll = r.Seen.Where(p => !p.Scored).OrderByDescending(p => p.Events).ThenBy(p => p.Pid).ToList();
        var quiet = quietAll.Take(30).Select(p => $"{Proc(p.Pid, p.Name)}: {LabViewModel.Count(p.Events, "event")}, scored nothing").ToList();
        string quietLine = quietAll.Count == 0
            ? "Every process that did something scored at least once."
            : $"{LabViewModel.Count(quietAll.Count, "process")} did something and scored nothing. If the recording holds an attack, what the rules missed is among them" +
              (quietAll.Count > 30 ? " (the 30 busiest are listed):" : ":");

        var fired = new HashSet<string>(r.Findings.Select(f => f.RuleId), StringComparer.OrdinalIgnoreCase);
        var quietSigmaAll = sigmaRules.Where(o => !fired.Contains(o.Rule!.Id)).ToList();
        var quietSigma = quietSigmaAll.Take(max).Select(o => $"{o.Rule!.Id}: {(o.Title.Length > 0 ? o.Title : o.File)}").ToList();
        string quietSigmaLine = sigmaRules.Count == 0 ? ""
            : quietSigmaAll.Count == 0 ? $"Every loaded Sigma rule fired at least once."
            : $"{LabViewModel.Count(quietSigmaAll.Count, "Sigma rule")} of {sigmaRules.Count} loaded never fired in this replay (only those in the chosen rule set could):";

        string headline = (r.Stopped
                              ? $"Stopped after {r.SignalsFed.ToString("N0", CultureInfo.InvariantCulture)} of {LabViewModel.Count(r.TotalSignals, "signal")}"
                              : $"Replayed {LabViewModel.Count(r.SignalsFed, "signal")} covering {LabViewModel.ExerciseClock(r.Covered)} of recorded time") +
                          $". {LabViewModel.Count(distinctRules, "rule")} fired, {LabViewModel.Count(processesScored, "process")} scored, " +
                          $"{LabViewModel.Count(warn, "warning")} and {LabViewModel.Count(contain, "contain verdict")}.";

        return new LabResultView
        {
            Headline = headline,
            // The banner reports how the REPLAY went, not what the rules found in it: a replay that ran to the end and
            // found threats is a success (safe). Findings are in the headline and the cards below.
            Level = r.Stopped || unmet > 0 ? "watch" : "safe",
            Title = r.Stopped ? "Replay stopped" : unmet > 0 ? "Replay complete, expectations missed" : "Replay complete",
            Rules = byRule.Take(max).ToList(),
            RulesLine = byRule.Count == 0 ? "No rule fired: nothing in this replay scored."
                : $"{LabViewModel.Count(distinctRules, "rule")} fired on {LabViewModel.Count(processesScored, "process")}" +
                  (byRule.Count > max ? $"; the first {max} of {byRule.Count} are listed." : "."),
            Steps = steps,
            StepsLine = r.ScoredSteps.Count == 0 ? "No step scored."
                : $"{LabViewModel.Count(r.ScoredSteps.Count, "step")} scored or raised a verdict" + (r.ScoredSteps.Count > max ? $"; the first {max} are listed." : "."),
            Verdicts = verdicts,
            VerdictsLine = r.Verdicts.Count == 0 ? "No verdict: no process reached the warn score (40)."
                : $"{LabViewModel.Count(warn, "warning")} (40 and up) and {LabViewModel.Count(contain, "contain verdict")} (70 and up).",
            Expectations = expectations,
            ExpectationsLine = expectationsLine,
            Quiet = quiet,
            QuietLine = quietLine,
            QuietSigma = quietSigma,
            QuietSigmaLine = quietSigmaLine,
        };
    }

    private static string ExerciseClockOf(TimeSpan t) => BruceEDR.Education.ExerciseStreamFormat.Clock(t);

    private static string VerdictWord(string v) => v.Equals("QUARANTINE", StringComparison.OrdinalIgnoreCase) ? "CONTAIN" : v;
}
