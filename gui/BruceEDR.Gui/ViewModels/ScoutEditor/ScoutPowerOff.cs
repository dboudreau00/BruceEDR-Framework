using System.Collections.ObjectModel;
using System.Reflection;
using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Gui.ViewModels;

// The owner's decisions 1a and 1b (SCOUT-SPEC.md section 0): a per-rule switch that lets PowerOff run for a process that was
// already running, an "Immediate" option on a PowerOff step, and a boot loop breaker (bootLoopLimit) that holds PowerOff back for
// a rule that keeps powering the machine off at boot until the operator re-arms it. The contract commit that adds the three
// config fields, the acknowledgement store and the held-back state is engine-side work that is not on this branch yet, so the
// screen reaches them through the small things in this file and nothing else in the screen names them:
//   * ScoutPowerOffFields   reads and writes the config fields by name, and says whether this build's contract has them;
//   * IScoutPowerOffGate    records the acknowledgement, lists the rules held back and re-arms one (a fake in tests, an adapter
//                           over the real store once it lands);
//   * ScoutPowerOffText     the four consequences, word for word from the decision (the second one names the limit).
// When the contract lands, ScoutPowerOffFields can become direct property access and the texts can come from ScoutWarnings.

/// <summary>
/// Reads and writes <c>ScoutRuleConfig.PowerOffOnRunningMatch</c>, <c>ScoutRuleConfig.BootLoopLimit</c> and
/// <c>ScoutStepConfig.Immediate</c> by name. When the contract does not have them (this branch today) <see cref="Supported"/>
/// is false: the screen can show the switch and walk through the acknowledgement, but it refuses to save a rule that has either
/// option on or a limit other than the default, because the file could not hold it.
/// </summary>
public static class ScoutPowerOffFields
{
    private static readonly PropertyInfo? RuleProperty = Find(typeof(ScoutRuleConfig), "PowerOffOnRunningMatch", typeof(bool));
    private static readonly PropertyInfo? LimitProperty = Find(typeof(ScoutRuleConfig), "BootLoopLimit", typeof(int));
    private static readonly PropertyInfo? StepProperty = Find(typeof(ScoutStepConfig), "Immediate", typeof(bool));

    /// <summary>The range of <c>bootLoopLimit</c> and its default, as the owner set them (decision 1b).</summary>
    public const int BootLoopMin = 1, BootLoopMax = 10, BootLoopDefault = 2;

    private static PropertyInfo? Find(Type type, string name, Type valueType)
    {
        var p = type.GetProperty(name, BindingFlags.Public | BindingFlags.Instance);
        return p is { CanRead: true, CanWrite: true } && p.PropertyType == valueType ? p : null;
    }

    /// <summary>True when the contract has all three fields, so a rule that uses them can be written to the file and read back.</summary>
    public static bool Supported => RuleProperty is not null && StepProperty is not null && LimitProperty is not null;

    public static bool ReadRuleSwitch(ScoutRuleConfig rule) => RuleProperty?.GetValue(rule) is true;
    public static void WriteRuleSwitch(ScoutRuleConfig rule, bool on) => RuleProperty?.SetValue(rule, on);
    public static int ReadBootLoopLimit(ScoutRuleConfig rule) => LimitProperty?.GetValue(rule) is int n ? n : BootLoopDefault;
    public static void WriteBootLoopLimit(ScoutRuleConfig rule, int limit) => LimitProperty?.SetValue(rule, limit);
    public static bool ReadImmediate(ScoutStepConfig step) => StepProperty?.GetValue(step) is true;
    public static void WriteImmediate(ScoutStepConfig step, bool on) => StepProperty?.SetValue(step, on);
}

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
