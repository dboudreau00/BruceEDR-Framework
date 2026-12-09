using System.Collections.ObjectModel;
using System.Globalization;
using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Gui.ViewModels;

/// <summary>One step of a dry run or of a past run: when it starts at the earliest, what happened or would happen, and why.</summary>
public sealed class ScoutResultRow
{
    public ScoutResultRow(ScoutStepResult r, DateTime? triggeredUtc = null)
    {
        Result = r;
        Info = ScoutActionCatalog.Get(r.Action);
        AtLabel = "T+" + ScoutTime.Format(r.AfterSeconds);
        OutcomeText = r.Outcome switch
        {
            ScoutStepOutcome.Done => "Done",
            ScoutStepOutcome.Failed => "Failed",
            ScoutStepOutcome.Skipped => "Skipped",
            ScoutStepOutcome.WouldRun => "Would run (dry run)",
            ScoutStepOutcome.Cancelled => "Cancelled",
            ScoutStepOutcome.Running => "Running",
            _ => "Waiting",
        };
        OutcomeLevel = r.Outcome switch
        {
            ScoutStepOutcome.Done => "safe",
            ScoutStepOutcome.Failed => "threat",
            ScoutStepOutcome.Skipped => "watch",
            ScoutStepOutcome.WouldRun => "info",
            _ => "plain",
        };
        if (r.StartedUtc is { } started)
        {
            StartedText = "started " + started.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
            if (triggeredUtc is { } t)
            {
                double late = (started - t).TotalSeconds - r.AfterSeconds;
                if (late >= 2) LateText = $"{ScoutTime.Format((int)Math.Round(late))} after its earliest start, because the step before it was still working";
            }
        }
        ExitCodeText = r.ExitCode is { } code ? "exit code " + code.ToString(CultureInfo.InvariantCulture) : "";
    }

    public ScoutStepResult Result { get; }
    public ScoutActionInfo Info { get; }
    public string Action => Result.Action;
    public string Glyph => Info.Glyph;
    public bool IsHostLevel => Info.IsHostLevel;
    public string AtLabel { get; }
    public string OutcomeText { get; }
    public string OutcomeLevel { get; }
    public string Message => Result.Message;
    public string StartedText { get; } = "";
    public string LateText { get; } = "";
    public string ExitCodeText { get; }
    public string Output => Result.Output;
    public bool HasOutput => Result.Output.Length > 0;
    public bool HasLate => LateText.Length > 0;
    public bool HasExit => ExitCodeText.Length > 0;
    public bool HasStarted => StartedText.Length > 0;
}

/// <summary>One trigger in the history: which rule, which process, real or dry, and every step's result.</summary>
public sealed class ScoutRunRow : ScoutObservable
{
    private bool _expanded;

    public ScoutRunRow(ScoutRun run)
    {
        Run = run;
        Steps = new ObservableCollection<ScoutResultRow>(run.Steps.Select(s => new ScoutResultRow(s, run.TriggeredUtc)));
        Header = $"{run.TriggeredUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}   {run.RuleId}   {run.ProcessName} (pid {run.Pid})";
        Tag = run.DryRun ? "DRY RUN" : "REAL";
        Detail = run.FromStartupScan ? "Found already running when Scout started or reloaded." : "";
        _expanded = false;
    }

    public ScoutRun Run { get; }
    public ObservableCollection<ScoutResultRow> Steps { get; }
    public string Header { get; }
    public string Tag { get; }
    public string Detail { get; }
    public bool HasDetail => Detail.Length > 0;
    public bool IsDryRun => Run.DryRun;
    /// <summary>Why a run that was meant to be real ran as a dry run (the hourly cap). Shown in red.</summary>
    public string Downgraded => Run.DowngradedBecause;
    public bool HasDowngrade => Run.DowngradedBecause.Length > 0;
    public bool IsExpanded { get => _expanded; set => Set(ref _expanded, value); }
}

/// <summary>One line of the add-step list: an action, what it does, and whether it can be added now.</summary>
public sealed class ScoutActionChoice
{
    public ScoutActionChoice(ScoutActionInfo info, bool enabled, string disabledReason, string account)
    {
        Info = info;
        IsEnabled = enabled;
        DisabledReason = disabledReason;
        HostBadge = info.IsRunCommand ? "RUNS AS " + account : info.IsHostLevel ? "HOST-LEVEL" : "";
    }

    public ScoutActionInfo Info { get; }
    public string Action => Info.Action;
    public string Glyph => Info.Glyph;
    public string Sentence => Info.Sentence;
    public string HostBadge { get; }
    public bool IsHostLevel => Info.IsHostLevel;
    public string Look => Info.IsRunCommand ? "danger" : Info.IsHostLevel ? "host" : "normal";
    public bool IsEnabled { get; }
    public string DisabledReason { get; }
    public bool HasDisabledReason => DisabledReason.Length > 0;
    public string AutomationName => $"Add {Action}. {Sentence}" + (IsEnabled ? "" : " Not available: " + DisabledReason);
}

/// <summary>What the arming confirmation says about one rule: its host-level steps and the processes it will act on at once.</summary>
public sealed class ScoutArmRuleInfo
{
    public ScoutArmRuleInfo(string id, string names, IReadOnlyList<string> hostSteps, ScoutRunningScan scan, string powerOffWarning = "")
    {
        Id = id;
        PowerOffWarning = powerOffWarning;
        Names = names;
        HostSteps = hostSteps;
        ScanOk = scan.Ok;
        ScanProblem = scan.Problem;
        Running = scan.Processes.Take(12).Select(p => $"pid {p.Pid}  {p.Name}").ToList();
        MoreRunning = Math.Max(0, scan.Processes.Count - 12);
        RunningCount = scan.Processes.Count;
    }

    public string Id { get; }
    public string Names { get; }
    /// <summary>Set when the rule may power the PC off for a program that is already running (decision 1a): said in red on the confirmation.</summary>
    public string PowerOffWarning { get; }
    public bool HasPowerOffWarning => PowerOffWarning.Length > 0;
    public IReadOnlyList<string> HostSteps { get; }
    public bool HasHostSteps => HostSteps.Count > 0;
    public bool ScanOk { get; }
    public string ScanProblem { get; }
    public IReadOnlyList<string> Running { get; }
    public int MoreRunning { get; }
    public int RunningCount { get; }
    public bool HasMoreRunning => MoreRunning > 0;
    public bool HasRunning => RunningCount > 0;
    public bool NothingRunning => ScanOk && RunningCount == 0;
    public bool ScanFailed => !ScanOk;
    public string MoreText => $"and {MoreRunning} more";
}

/// <summary>The confirmation that stands between "set to Armed" and the file. Nothing is written until it is confirmed.</summary>
public sealed class ScoutArmRequest
{
    public ScoutArmRequest(string title, string intro, IReadOnlyList<ScoutArmRuleInfo> rules, string globalNote, string hostNote)
    {
        Title = title;
        Intro = intro;
        Rules = rules;
        GlobalNote = globalNote;
        HostNote = hostNote;
    }

    public string Title { get; }
    /// <summary>"Arming acts on the processes listed below at once ..."</summary>
    public string Intro { get; }
    public IReadOnlyList<ScoutArmRuleInfo> Rules { get; }
    /// <summary>Whether these rules act or only log: it depends on the global mode.</summary>
    public string GlobalNote { get; }
    /// <summary>Set when host-level steps are in a rule but switched off, so they would be skipped.</summary>
    public string HostNote { get; }
    public bool HasHostNote => HostNote.Length > 0;

    /// <summary>Said unless a rule has the power-off-on-running-match switch on, which says its own words in red.</summary>
    public const string PowerOffNote = "PowerOff never runs for a program that was already running.";
}
