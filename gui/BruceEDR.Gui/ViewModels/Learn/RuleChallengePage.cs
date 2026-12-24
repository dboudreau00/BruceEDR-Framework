using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using System.Windows.Input;
using BruceEDR.Detection;
using BruceEDR.Education;

namespace BruceEDR.Gui.ViewModels;

/// <summary>One hint the learner asked for.</summary>
public sealed record ChallengeHintRow(int Number, string Label, string Text);

/// <summary>One part of the grade: what it checks, what it is worth, whether it passed and why, in one sentence.</summary>
public sealed record ChallengePartRow(string Key, string Name, int Points, int Earned, string ScoreText, bool Passed, string Mark, string Level, string Message);

/// <summary>One field of a replay event, named as a rule names it (imagePath, commandLine, registryKey, filePath, detail).</summary>
public sealed record ChallengeFieldRow(string Name, string Value);

/// <summary>One event of the challenge's replay: what a rule can match on.</summary>
public sealed record ChallengeEventRow(string Time, string Kind, int Pid, string Process, string Started, IReadOnlyList<ChallengeFieldRow> Fields)
{
    /// <summary>"powershell.exe, pid 4151, started by pid 4100".</summary>
    public string Who => Process + ", pid " + Pid.ToString(CultureInfo.InvariantCulture) + (Started.Length > 0 ? ", " + Started : "");
}

/// <summary>
/// One rule-writing challenge (Mastery): a plain-words brief about a replayed attack no shipped rule scores, three hints shown one
/// at a time, a box to write the rule in (or a file to load), a check that grades it in seven parts, the replay's events to read,
/// and the reference rule behind an explicit confirmation. Nothing the learner writes is run: BruceEDR reads it as data, with the
/// engine's own rule loader. Every attempt that is graded is remembered on this PC, once.
/// </summary>
public sealed class RuleChallengePageViewModel : ScoutObservable
{
    /// <summary>Events shown at most; the replays are far shorter than this.</summary>
    public const int MaxEventsShown = 400;

    private readonly LearnViewModel _owner;
    private readonly RuleChallenge _challenge;
    private CancellationTokenSource? _checkCts;

    internal RuleChallengePageViewModel(LearnViewModel owner, RuleChallenge challenge)
    {
        _owner = owner;
        _challenge = challenge;
        TechniqueNames = challenge.Techniques.Select(t =>
        {
            string name = AttackCatalog.Lookup(t).Name;
            return name.StartsWith('(') ? t : $"{t} {name}";
        }).ToList();
        Techniques = string.Join(", ", challenge.Techniques);

        RevealHintCommand = new ScoutCommand(RevealNextHint, () => CanRevealHint);
        ChooseFileCommand = new ScoutCommand(() => _ = ChooseFileAsync(), () => !_isChecking);
        InsertStarterCommand = new ScoutCommand(InsertStarter, () => CanInsertStarter);
        CheckCommand = new ScoutCommand(() => _ = CheckAsync(), () => !_isChecking);
        CancelCheckCommand = new ScoutCommand(CancelCheck, () => _isChecking);
        RevealSolutionCommand = new ScoutCommand(() => _ = RevealSolutionAsync(), () => !_solutionRevealed);
        ReadEventsCommand = new ScoutCommand(() => _ = ReadEventsAsync(), () => !_isReadingEvents);
        BackCommand = owner.BackCommand;

        _stateLine = "Not tried yet.";
        _stateLevel = "plain";
        _hintsLine = $"No hint used. There are {challenge.Hints.Count.ToString(CultureInfo.InvariantCulture)} hints, and each helps more than the last.";
        _ruleText = "";
        _fileLine = "";
        _fileLevel = "plain";
        _checkLine = "";
        _checkLevel = "plain";
        _verdict = "";
        _verdictLevel = "plain";
        _totalLine = "";
        _processesLine = "";
        _rulesLine = "";
        _nextStepLine = "";
        _saveLine = "";
        _saveLevel = "plain";
        _revealLine = "";
        _solutionRule = "";
        _solutionNote = "";
        _eventsLine = "";
        _eventsLevel = "plain";
    }

    public string Id => _challenge.Id;
    public string Title => _challenge.Title;
    /// <summary>What happened and what to catch, in plain words. Never the answer.</summary>
    public string Brief => _challenge.Brief;
    /// <summary>"T1490, T1059.001".</summary>
    public string Techniques { get; }
    /// <summary>"T1490 Inhibit System Recovery" for each technique the challenge is about.</summary>
    public IReadOnlyList<string> TechniqueNames { get; }
    /// <summary>The rules of the check, in two sentences.</summary>
    public string HowItIsChecked =>
        $"Write one rule, or a rules file, in the JSON format the guide \"Write your first rule\" teaches. At most {RuleChallengeChecker.MaxRules} rules and {RuleChallengeChecker.MaxBytes / 1024} KB. " +
        $"The pass mark is {RuleChallengeChecker.PassMark} of 100, and the attack must be caught without flagging a harmless look-alike or the benign developer day.";
    public int PassMark => RuleChallengeChecker.PassMark;

    public ICommand BackCommand { get; }

    private string _stateLine;
    /// <summary>"Not tried yet.", "Not passed yet. Best so far: 55 of 100." or "Passed. Best: 92 of 100."</summary>
    public string StateLine { get => _stateLine; private set => Set(ref _stateLine, value); }

    private string _stateLevel;
    public string StateLevel { get => _stateLevel; private set => Set(ref _stateLevel, value); }

    private bool _everPassed;
    public bool EverPassed { get => _everPassed; private set => Set(ref _everPassed, value); }

    private int _bestPercent;
    public int BestPercent { get => _bestPercent; private set => Set(ref _bestPercent, value); }

    internal void Apply(LearnSnapshot s)
    {
        var r = s.RecordOf(_challenge.Id);
        EverPassed = r?.Passed == true;
        BestPercent = r?.Percent ?? 0;
        (StateLine, StateLevel) = r is null ? ("Not tried yet.", "plain")
            : r.Passed ? ($"Passed. Best: {r.Percent.ToString(CultureInfo.InvariantCulture)} of 100.", "safe")
            : ($"Not passed yet. Best so far: {r.Percent.ToString(CultureInfo.InvariantCulture)} of 100.", "watch");
    }

    // ================================================================== hints

    /// <summary>The hints the learner asked for so far, in order. The others are not here until asked for.</summary>
    public ObservableCollection<ChallengeHintRow> Hints { get; } = new();
    public int HintCount => _challenge.Hints.Count;
    public int HintsRevealed => Hints.Count;
    public bool CanRevealHint => Hints.Count < _challenge.Hints.Count;

    private string _hintsLine;
    /// <summary>"No hint used. There are 3 hints..." or "Hints used: 1 of 3."</summary>
    public string HintsLine { get => _hintsLine; private set => Set(ref _hintsLine, value); }

    /// <summary>The button's words: "Show hint 1 of 3", then "Show hint 2 of 3"; empty when all are shown.</summary>
    public string RevealHintLabel => CanRevealHint
        ? $"Show hint {(Hints.Count + 1).ToString(CultureInfo.InvariantCulture)} of {HintCount.ToString(CultureInfo.InvariantCulture)}" : "";

    public ICommand RevealHintCommand { get; }

    private void RevealNextHint()
    {
        int next = Hints.Count + 1;
        if (RuleChallengeCatalog.Hint(_challenge, next) is not { } text) return;
        Hints.Add(new ChallengeHintRow(next, $"Hint {next.ToString(CultureInfo.InvariantCulture)}", text));
        HintsLine = $"Hints used: {Hints.Count.ToString(CultureInfo.InvariantCulture)} of {HintCount.ToString(CultureInfo.InvariantCulture)}.";
        OnPropertyChanged(nameof(HintsRevealed));
        OnPropertyChanged(nameof(CanRevealHint));
        OnPropertyChanged(nameof(RevealHintLabel));
        ((ScoutCommand)RevealHintCommand).Raise();
    }

    // ================================================================== the rule

    private string _ruleText;
    /// <summary>The rule the learner is writing. Two-way bound to the text box.</summary>
    public string RuleText
    {
        get => _ruleText;
        set
        {
            if (!Set(ref _ruleText, value ?? "")) return;
            OnPropertyChanged(nameof(RuleSizeLine));
            OnPropertyChanged(nameof(RuleTooBig));
            OnPropertyChanged(nameof(CanInsertStarter));
            ((ScoutCommand)InsertStarterCommand).Raise();
            if (HasResult) ResultIsStale = true;
        }
    }

    /// <summary>"1.2 KB of 64 KB".</summary>
    public string RuleSizeLine => $"{(Encoding.UTF8.GetByteCount(_ruleText) / 1024.0).ToString("0.0", CultureInfo.InvariantCulture)} KB of {RuleChallengeChecker.MaxBytes / 1024} KB";
    public bool RuleTooBig => Encoding.UTF8.GetByteCount(_ruleText) > RuleChallengeChecker.MaxBytes;

    private string _fileLine;
    /// <summary>What happened to the file the learner chose: loaded, or why it was refused (a network path, over 64 KB, not found).</summary>
    public string FileLine { get => _fileLine; private set => Set(ref _fileLine, value); }

    private string _fileLevel;
    public string FileLevel { get => _fileLevel; private set => Set(ref _fileLevel, value); }

    /// <summary>Opens the file picker the host wired, reads the file (a network path and a file over 64 KB are refused) and puts it in the box.</summary>
    public ICommand ChooseFileCommand { get; }

    /// <summary>Fills the empty box with a skeleton of a rule for this challenge's technique, to build from.</summary>
    public ICommand InsertStarterCommand { get; }
    public bool CanInsertStarter => _ruleText.Trim().Length == 0;

    /// <summary>The skeleton: it loads, scores nothing in the replay and says in its fields what each part is for.</summary>
    public string StarterRule => $$"""
        {
          "id": "my-rule-for-{{_challenge.Id}}",
          "title": "Say in a few words what this rule catches",
          "description": "Write for the analyst who meets this alert at 3 a.m.: what the program did, why it matters and what to check next.",
          "severity": "medium",
          "score": 40,
          "techniques": ["{{_challenge.Techniques[0]}}"],
          "kinds": ["ProcessStart"],
          "detection": [
            {
              "all": [
                { "field": "processName", "op": "in", "values": ["replace-this.exe"] },
                { "field": "commandLine", "op": "regex", "value": "(?i)replace\\s+this" }
              ]
            }
          ],
          "falsePositives": ["Say who else runs this legitimately."]
        }
        """;

    private void InsertStarter()
    {
        if (!CanInsertStarter) return;
        RuleText = StarterRule;
        (FileLine, FileLevel) = ("A skeleton was put in the box. Replace each part, then check it.", "plain");
    }

    private async Task ChooseFileAsync()
    {
        var pick = _owner.RuleFilePicker;
        if (pick is null)
        {
            (FileLine, FileLevel) = ("Choosing a file is not available here. Paste your rule into the box instead.", "watch");
            return;
        }
        string? path;
        try { path = pick(); }
        catch (Exception ex)
        {
            (FileLine, FileLevel) = ("The file could not be chosen: " + LearnViewModel.Plain(ex) + ".", "threat");
            return;
        }
        if (string.IsNullOrWhiteSpace(path)) return;   // the learner cancelled
        await LoadRuleFileAsync(path);
    }

    /// <summary>Reads a rule file off the UI thread and puts its text in the box. A refused file changes nothing and says why.</summary>
    public async Task LoadRuleFileAsync(string path)
    {
        RuleFileRead read;
        try { read = await Task.Run(() => _owner.Source.ReadRuleFile(path), _owner.Lifetime); }
        catch (OperationCanceledException) { return; }
        catch (Exception ex) { read = new RuleFileRead("", "", "The rule file could not be read: " + LearnViewModel.Plain(ex) + "."); }

        if (!read.Ok)
        {
            (FileLine, FileLevel) = (read.Problem, "threat");
            return;
        }
        RuleText = read.Text;
        (FileLine, FileLevel) = ($"Loaded {read.FileName}.", "safe");
    }

    // ================================================================== the check

    private bool _isChecking;
    public bool IsChecking { get => _isChecking; private set { if (Set(ref _isChecking, value)) RaiseCheckCommands(); } }

    private string _checkLine;
    /// <summary>What the check is doing, or why it did not run or was stopped.</summary>
    public string CheckLine { get => _checkLine; private set => Set(ref _checkLine, value); }

    private string _checkLevel;
    public string CheckLevel { get => _checkLevel; private set => Set(ref _checkLevel, value); }

    /// <summary>Grades the rule. Runs off the UI thread with a time limit.</summary>
    public ICommand CheckCommand { get; }
    /// <summary>Stops a check that is running.</summary>
    public ICommand CancelCheckCommand { get; }

    private void RaiseCheckCommands()
    {
        foreach (var c in new[] { CheckCommand, CancelCheckCommand, ChooseFileCommand }) ((ScoutCommand)c).Raise();
    }

    /// <summary>Stops a check that is running. Nothing is recorded for it.</summary>
    public void CancelCheck()
    {
        try { _checkCts?.Cancel(); }
        catch (ObjectDisposedException) { }
    }

    /// <summary>
    /// Grades the rule in the box against the challenge on a background task, shows the seven parts, and remembers the result once.
    /// A rule that is empty or over 64 KB is refused without being graded or remembered.
    /// </summary>
    public async Task CheckAsync()
    {
        if (_isChecking) return;
        string text = _ruleText;
        if (text.Trim().Length == 0)
        {
            (CheckLine, CheckLevel) = ("Write a rule in the box, or choose a rule file, then check it.", "watch");
            return;
        }
        if (RuleTooBig)
        {
            (CheckLine, CheckLevel) = ($"Your rule is {(Encoding.UTF8.GetByteCount(text) + 1023) / 1024} KB; a challenge reads at most {RuleChallengeChecker.MaxBytes / 1024} KB. A detection rule is a few lines.", "watch");
            return;
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(_owner.Lifetime);
        _checkCts = cts;
        IsChecking = true;
        (CheckLine, CheckLevel) = ("Checking your rule against the replay and the benign developer day...", "plain");
        try
        {
            ChallengeGrade grade;
            try
            {
                grade = await LearnViewModel.RunLimitedAsync(ct => _owner.Source.Check(_challenge, text, ct), _owner.CheckLimit, cts.Token);
            }
            catch (OperationCanceledException)
            {
                (CheckLine, CheckLevel) = ("The check was stopped. Nothing was recorded.", "plain");
                return;
            }
            catch (TimeoutException)
            {
                (CheckLine, CheckLevel) = ($"Checking took longer than {_owner.CheckLimit.TotalSeconds.ToString("0.##", CultureInfo.InvariantCulture)} seconds, so it was stopped and nothing was recorded. " +
                                           "A pattern with nested repeats such as (a+)+ can take very long on some text: write it with fewer repeats.", "watch");
                return;
            }
            catch (Exception ex)
            {
                (CheckLine, CheckLevel) = ("Your rule could not be checked: " + LearnViewModel.Plain(ex) + ".", "threat");
                return;
            }

            Show(grade);
            // The box takes typing while the check runs: a result for other text than what is there now is an old one.
            ResultIsStale = !string.Equals(text, _ruleText, StringComparison.Ordinal);
            (CheckLine, CheckLevel) = ("", "plain");
            (SaveLine, SaveLevel) = ("Saving your result on this PC...", "plain");

            // Remembered once per graded attempt, through the same progress file the command line writes.
            var (saved, error) = await _owner.RecordAndRefreshAsync(p => p.RecordChallenge(grade.Result));
            (SaveLine, SaveLevel) = saved
                ? ("Your result is saved on this PC.", "safe")
                : ($"Your result could not be saved: {error}", "watch");
        }
        finally
        {
            _checkCts = null;
            IsChecking = false;
        }
    }

    // ================================================================== the result

    private bool _hasResult;
    public bool HasResult { get => _hasResult; private set => Set(ref _hasResult, value); }

    private bool _resultIsStale;
    /// <summary>The rule in the box changed since the result was made: check again to grade the change.</summary>
    public bool ResultIsStale { get => _resultIsStale; private set { if (Set(ref _resultIsStale, value)) OnPropertyChanged(nameof(StaleLine)); } }
    public string StaleLine => _resultIsStale ? "You changed the rule since this result. Check again to grade the change." : "";

    private int _total;
    public int Total { get => _total; private set => Set(ref _total, value); }

    private bool _passed;
    public bool Passed { get => _passed; private set => Set(ref _passed, value); }

    private string _verdict;
    /// <summary>"Passed" or "Not yet".</summary>
    public string Verdict { get => _verdict; private set => Set(ref _verdict, value); }

    private string _verdictLevel;
    public string VerdictLevel { get => _verdictLevel; private set => Set(ref _verdictLevel, value); }

    private string _totalLine;
    /// <summary>"72 of 100. The pass mark is 70."</summary>
    public string TotalLine { get => _totalLine; private set => Set(ref _totalLine, value); }

    /// <summary>The seven parts, in order, each with its points and one sentence.</summary>
    public ObservableCollection<ChallengePartRow> Parts { get; } = new();

    /// <summary>What is wrong with the rule file, in words, each naming the rule and the field (at most ten).</summary>
    public ObservableCollection<string> Problems { get; } = new();
    public bool HasProblems => Problems.Count > 0;

    /// <summary>Advice that did not stop a rule loading (at most ten).</summary>
    public ObservableCollection<string> Notes { get; } = new();
    public bool HasNotes => Notes.Count > 0;

    private string _processesLine;
    /// <summary>"Processes: attack flagged 4151; look-alikes wrongly flagged 4101."</summary>
    public string ProcessesLine { get => _processesLine; private set => Set(ref _processesLine, value); }

    private string _rulesLine;
    /// <summary>"Rules loaded: my-rule. Rules that fired: my-rule."</summary>
    public string RulesLine { get => _rulesLine; private set => Set(ref _rulesLine, value); }

    private string _nextStepLine;
    public string NextStepLine { get => _nextStepLine; private set => Set(ref _nextStepLine, value); }

    private string _saveLine;
    /// <summary>Whether the result was remembered on this PC, and why not when it was not.</summary>
    public string SaveLine { get => _saveLine; private set => Set(ref _saveLine, value); }

    private string _saveLevel;
    public string SaveLevel { get => _saveLevel; private set => Set(ref _saveLevel, value); }

    private void Show(ChallengeGrade g)
    {
        HasResult = true;
        ResultIsStale = false;
        Total = g.Total;
        Passed = g.Passed;
        (Verdict, VerdictLevel) = g.Passed ? ("Passed", "safe") : ("Not yet", "watch");
        TotalLine = $"{g.Total.ToString(CultureInfo.InvariantCulture)} of 100. The pass mark is {g.PassMark.ToString(CultureInfo.InvariantCulture)}.";

        Parts.Clear();
        foreach (var p in g.Parts)
            Parts.Add(new ChallengePartRow(p.Key, p.Name, p.Points, p.Earned, $"{p.Earned.ToString(CultureInfo.InvariantCulture)} / {p.Points.ToString(CultureInfo.InvariantCulture)}",
                p.Passed, p.Passed ? "Passed" : "Not yet", p.Passed ? "safe" : "watch", p.Message));

        // The first problem is already the message of the failing part; the command line lists the rest.
        Problems.Clear();
        if (g.RuleProblems.Count > 1) foreach (var p in g.RuleProblems.Take(10)) Problems.Add(p);
        Notes.Clear();
        foreach (var n in g.Notes.Take(10)) Notes.Add(n);
        OnPropertyChanged(nameof(HasProblems));
        OnPropertyChanged(nameof(HasNotes));

        string Pids(IReadOnlyList<int> l) => string.Join(", ", l.Select(x => x.ToString(CultureInfo.InvariantCulture)));
        ProcessesLine = "Processes: attack " + (g.AttackPidsFlagged.Count > 0 ? "flagged " + Pids(g.AttackPidsFlagged) : "none flagged") +
                        (g.AttackPidsMissed.Count > 0 ? "; missed " + Pids(g.AttackPidsMissed) : "") +
                        (g.BenignPidsFlagged.Count > 0 ? "; look-alikes wrongly flagged " + Pids(g.BenignPidsFlagged) : "") +
                        (g.DayPidsFlagged.Count > 0 ? "; developer day wrongly flagged " + Pids(g.DayPidsFlagged) : "") + ".";
        RulesLine = "Rules loaded: " + (g.RuleIds.Count == 0 ? "none" : string.Join(", ", g.RuleIds)) +
                    (g.Hits.Count > 0 ? ". Rules that fired: " + string.Join(", ", g.Hits.Select(h => h.RuleId).Distinct()) : "") + ".";
        NextStepLine = g.Passed
            ? "Well done. You can compare your rule with the reference rule if you like."
            : "Change the rule and check again. A hint can help, and the reference rule is there when you want it.";
    }

    // ================================================================== the answer

    private bool _solutionRevealed;
    public bool SolutionRevealed { get => _solutionRevealed; private set { if (Set(ref _solutionRevealed, value)) ((ScoutCommand)RevealSolutionCommand).Raise(); } }

    private string _revealLine;
    public string RevealLine { get => _revealLine; private set => Set(ref _revealLine, value); }

    private string _solutionRule;
    /// <summary>The reference rule, indented. Empty until the learner confirmed.</summary>
    public string SolutionRule { get => _solutionRule; private set => Set(ref _solutionRule, value); }

    private string _solutionNote;
    /// <summary>Why the reference rule is specific enough, and what it still misses. Empty until the learner confirmed.</summary>
    public string SolutionNote { get => _solutionNote; private set => Set(ref _solutionNote, value); }

    /// <summary>Shows the reference rule after the learner confirms, through <see cref="LearnViewModel.Confirmer"/>.</summary>
    public ICommand RevealSolutionCommand { get; }

    public async Task RevealSolutionAsync()
    {
        if (_solutionRevealed) return;
        bool yes = await _owner.ConfirmAsync(new LearnConfirmation(
            "Show the reference rule?",
            "This shows the answer to the challenge. The hints help without giving it away, and the replay's events show everything a rule can match on. You can still check your own rule after reading it.",
            "Show the rule", "Keep trying"));
        if (!yes)
        {
            RevealLine = "The reference rule stays hidden.";
            return;
        }
        var answer = RuleChallengeChecker.Reveal(_challenge);
        SolutionRule = answer.RuleJson;
        SolutionNote = answer.Note;
        SolutionRevealed = true;
        RevealLine = "The reference rule is shown below.";
    }

    // ================================================================== the replay's events

    /// <summary>Reads the replay and lists its events: what a rule can match on. Which process is the attack is for the learner to say.</summary>
    public ICommand ReadEventsCommand { get; }

    private bool _isReadingEvents;
    public bool IsReadingEvents { get => _isReadingEvents; private set { if (Set(ref _isReadingEvents, value)) ((ScoutCommand)ReadEventsCommand).Raise(); } }

    public ObservableCollection<ChallengeEventRow> Events { get; } = new();
    public bool HasEvents => Events.Count > 0;

    private string _eventsLine;
    public string EventsLine { get => _eventsLine; private set => Set(ref _eventsLine, value); }

    private string _eventsLevel;
    public string EventsLevel { get => _eventsLevel; private set => Set(ref _eventsLevel, value); }

    public async Task ReadEventsAsync()
    {
        if (_isReadingEvents) return;
        IsReadingEvents = true;
        try
        {
            IReadOnlyList<ChallengeEvent> events;
            try { events = await Task.Run(() => _owner.Source.Events(_challenge), _owner.Lifetime); }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                Events.Clear();
                (EventsLine, EventsLevel) = ($"The replay of {Id} could not be read: {LearnViewModel.Plain(ex)}.", "threat");
                OnPropertyChanged(nameof(HasEvents));
                return;
            }

            Events.Clear();
            if (events.Count == 0)
            {
                (EventsLine, EventsLevel) = ($"The replay of {Id} could not be read. Run BruceEDR.exe --selftest to see why.", "threat");
            }
            else
            {
                foreach (var e in events.Take(MaxEventsShown)) Events.Add(Row(e));
                (EventsLine, EventsLevel) = (
                    $"The events of the replay, in time order. Every process here is a made-up one; process stops are left out. " +
                    "A rule matches one event at a time, on the fields named below. Which of these is the attack is for you to say; " +
                    "parentName and ancestry are worked out from the process starts." +
                    (events.Count > MaxEventsShown ? $" The first {MaxEventsShown.ToString(CultureInfo.InvariantCulture)} of {events.Count.ToString(CultureInfo.InvariantCulture)} are shown." : ""), "plain");
            }
            OnPropertyChanged(nameof(HasEvents));
        }
        finally
        {
            IsReadingEvents = false;
        }
    }

    private static ChallengeEventRow Row(ChallengeEvent e)
    {
        var fields = e.Kind switch
        {
            "ProcessStart" => new[] { new ChallengeFieldRow("imagePath", e.ImagePath), new ChallengeFieldRow("commandLine", e.Text) },
            "RegistryWrite" => new[] { new ChallengeFieldRow("registryKey", e.Text), new ChallengeFieldRow("registryValue", e.Value) },
            _ => new[] { new ChallengeFieldRow(e.Kind.StartsWith("File", StringComparison.Ordinal) ? "filePath" : "detail", e.Text) },
        };
        return new ChallengeEventRow(ExerciseStreamFormat.Clock(e.At), e.Kind, e.Pid, e.ProcessName,
            e.ParentPid > 0 ? $"started by pid {e.ParentPid.ToString(CultureInfo.InvariantCulture)}" : "", fields);
    }
}
