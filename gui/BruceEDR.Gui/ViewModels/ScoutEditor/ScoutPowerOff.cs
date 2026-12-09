using System.Collections.ObjectModel;
using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Gui.ViewModels;

// The owner's decisions 1a and 1b (SCOUT-SPEC.md section 0): a per-rule switch that lets PowerOff run for a process that was
// already running (ScoutRuleConfig.PowerOffOnRunningMatch), an "Immediate" option on a PowerOff step (ScoutStepConfig.Immediate),
// and a boot loop breaker (ScoutRuleConfig.BootLoopLimit, ScoutLimits.BootLoopLimit) that holds PowerOff back for a rule that
// keeps powering the machine off at boot until the operator re-arms it. The rows read and write those fields directly; this file
// holds the acknowledgement modal and the screen's own labels. The consequences, the held-back banner and the acknowledgement,
// re-arm and held-back state are the contract's (ScoutWarnings.PowerOffStages, ScoutWarnings.PowerOffHeldBack,
// IScoutService.AcknowledgePowerOff and RearmPowerOff, ScoutStatus.PowerOffHeldBack), so the screen cannot reword them.

/// <summary>The screen's own words around the power-off options. The consequences themselves are <see cref="ScoutWarnings.PowerOffStages"/>.</summary>
public static class ScoutPowerOffText
{
    /// <summary>How many consequences the acknowledgement has: one tick box per stage of the contract's text.</summary>
    public static int Count => ScoutWarnings.PowerOffStages.Count;

    /// <summary>The consequences, word for word from the contract; the second names the rule's boot limit (decision 1b).</summary>
    public static IReadOnlyList<string> Consequences(int bootLoopLimit)
        => Enumerable.Range(0, Count).Select(i => ScoutWarnings.PowerOffStageText(i, bootLoopLimit)).ToArray();

    public const string BootLoopLabel = "Hold back power-off after this many boots in a row";
    public const string BootLoopSentence =
        "Scout stops running this rule's PowerOff after it powered the machine off within 10 minutes of start-up at this many boots in a row, and keeps it held back until you re-arm it.";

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
