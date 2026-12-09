using System.Collections.ObjectModel;
using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Gui.ViewModels;

// The owner's decisions 1a and 1b (SCOUT-SPEC.md section 0): a per-rule switch that lets PowerOff run for a process that was
// already running (ScoutRuleConfig.PowerOffOnRunningMatch), an "Immediate" option on a PowerOff step (ScoutStepConfig.Immediate),
// and a boot loop breaker (ScoutRuleConfig.BootLoopLimit, ScoutLimits.BootLoopLimit) that holds PowerOff back for a rule that
// keeps powering the machine off at boot until the operator re-arms it. The rows read and write those fields directly; this file
// holds the acknowledgement modal and what the screen says about them.
//   * IScoutPowerOffGate    records the acknowledgement, lists the rules held back and re-arms one;
//   * ScoutPowerOffText     the four consequences, word for word from the decision (the second one names the limit).

/// <summary>A rule whose PowerOff Scout is holding back because it powered the machine off at the last <see cref="Boots"/> boots.</summary>
public sealed record ScoutPowerOffHold(string RuleId, int Boots);

/// <summary>
/// What the screen needs of Scout for the PowerOff override: record the acknowledgement, say which rules are held back, re-arm one.
/// A service that can do it implements this next to <see cref="IScoutService"/>.
/// </summary>
public interface IScoutPowerOffGate
{
    /// <summary>Writes the acknowledgement (who, when, the version of the text) after all four boxes were ticked in the app.</summary>
    ScoutResult AcknowledgePowerOff();

    /// <summary>The rules whose PowerOff is held back now. Empty when none is.</summary>
    IReadOnlyList<ScoutPowerOffHold> HeldBack();

    /// <summary>Lets the rule's PowerOff act again (the same as <c>--scout-rearm &lt;rule&gt;</c>).</summary>
    ScoutResult Rearm(string ruleId);
}

/// <summary>The words of the acknowledgement. They are the owner's, said the same everywhere, so no screen rewords them.</summary>
public static class ScoutPowerOffText
{
    public const int Count = 4;

    /// <summary>The four consequences. The second names how many boots in a row Scout waits before it holds PowerOff back (decision 1b).</summary>
    public static IReadOnlyList<string> Consequences(int bootLoopLimit) => new[]
    {
        "PowerOff cuts power immediately. Unsaved work in every program is lost, and with Immediate no program is told first, so open files and disks can be left inconsistent.",
        "If a watched name is running when Windows starts, this rule powers the machine off at every boot, until Scout holds it back after "
            + bootLoopLimit.ToString(System.Globalization.CultureInfo.InvariantCulture)
            + " boots in a row. To recover: start Windows in Safe Mode (the BruceEDR service does not run there) and turn the rule off, or edit bruce.config.json from another system.",
        "Anyone who can start a program can rename it to a watched name and power this machine off.",
        "On a physical machine this also needs the step's Allow on a physical machine setting. I have tested this rule as a dry run first.",
    };

    public const string BootLoopLabel = "Hold back power-off after this many boots in a row";
    public const string BootLoopSentence =
        "Scout stops running this rule's PowerOff after it powered the machine off within 10 minutes of start-up at this many boots in a row, and keeps it held back until you re-arm it.";

    /// <summary>The words of the red banner on every screen (decision 1b).</summary>
    public static string HeldBackBanner(string ruleId, int boots)
        => $"Scout held back power-off for {ruleId}: it powered this machine off at the last {boots.ToString(System.Globalization.CultureInfo.InvariantCulture)} boots. Re-arm it on the Scout tab when the cause is gone.";

    public const string RuleSwitchLabel = "Power off for a matching process that is already running";
    public const string RuleSwitchSentence =
        "Lets a PowerOff step run when a watched name is already running as the rule is armed, as Scout starts or after a reload, and lifts the 10 minute wait after start-up for this rule.";
    public const string ImmediateLabel = "Immediate";
    public const string ImmediateSentence = "Powers off at once and tells no program first, instead of the forced shutdown request.";
    public const string RuleChip = "powers off on running match";
}

/// <summary>One of the four consequences with its own tick box.</summary>
public sealed class ScoutConsequence : ScoutObservable
{
    private bool _ticked;
    internal Action? Changed;

    public ScoutConsequence(int number, string text)
    {
        Number = number;
        Text = text;
    }

    public int Number { get; }
    public string Text { get; }
    public string Label => $"Consequence {Number} of {ScoutPowerOffText.Count}";

    public bool IsTicked
    {
        get => _ticked;
        set { if (Set(ref _ticked, value)) Changed?.Invoke(); }
    }
}

/// <summary>
/// The multi-stage acknowledgement: the four consequences one at a time, each with its own tick box, then a review where the
/// confirm button stays disabled until all four are ticked. Cancelling, or closing it, leaves the switch off.
/// </summary>
public sealed class ScoutPowerOffModal : ScoutObservable
{
    private int _stage;

    public ScoutPowerOffModal(string subject, bool forImmediate, ScoutRuleRow? rule, ScoutStepRow? step, int bootLoopLimit)
    {
        Subject = subject;
        ForImmediate = forImmediate;
        Rule = rule;
        Step = step;
        BootLoopLimit = bootLoopLimit;
        Consequences = new ObservableCollection<ScoutConsequence>(
            ScoutPowerOffText.Consequences(bootLoopLimit).Select((t, i) => new ScoutConsequence(i + 1, t) { Changed = RaiseState }));
    }

    /// <summary>The limit the second consequence names, as the rule has it now.</summary>
    public int BootLoopLimit { get; }

    internal ScoutRuleRow? Rule { get; }
    internal ScoutStepRow? Step { get; }

    /// <summary>What is being turned on: "Rule 'x': power off for a matching process that is already running" or "Step s3 of rule 'x': Immediate".</summary>
    public string Subject { get; }
    public bool ForImmediate { get; }
    public string Title => "Turn on " + (ForImmediate ? "Immediate power off?" : "power off for a running match?");
    public ObservableCollection<ScoutConsequence> Consequences { get; }

    /// <summary>0 to 3 are the four consequences, 4 is the review.</summary>
    public int Stage
    {
        get => _stage;
        private set
        {
            if (!Set(ref _stage, value)) return;
            RaiseState();
        }
    }

    public int Count => Consequences.Count;
    public bool IsReview => _stage >= Count;
    public bool IsConsequenceStage => !IsReview;
    public ScoutConsequence? Current => IsReview ? null : Consequences[_stage];
    public string StageText => IsReview ? "Review" : $"{_stage + 1} of {Count}";
    public bool CanBack => _stage > 0;
    public bool CanNext => !IsReview && Consequences[_stage].IsTicked;
    public bool AllTicked => Consequences.All(c => c.IsTicked);
    public int TickedCount => Consequences.Count(c => c.IsTicked);
    public string TickedText => $"{TickedCount} of {Count} ticked";

    /// <summary>The confirm button: only on the review, and only while every box is ticked.</summary>
    public bool CanConfirm => IsReview && AllTicked;

    public bool Next()
    {
        if (!CanNext) return false;
        Stage = _stage + 1;
        return true;
    }

    public bool Back()
    {
        if (!CanBack) return false;
        Stage = _stage - 1;
        return true;
    }

    private void RaiseState()
    {
        foreach (var n in new[]
        {
            nameof(IsReview), nameof(IsConsequenceStage), nameof(Current), nameof(StageText), nameof(CanBack), nameof(CanNext),
            nameof(AllTicked), nameof(TickedCount), nameof(TickedText), nameof(CanConfirm),
        })
            OnPropertyChanged(n);
    }
}
