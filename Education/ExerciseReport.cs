namespace BruceEDR.Education;

/// <summary>How an incident ended for the learner.</summary>
public enum IncidentOutcome
{
    /// <summary>An attack, contained with a right action that was the first one chosen.</summary>
    Contained,
    /// <summary>An attack, contained with a right action after one or more wrong ones.</summary>
    ContainedAfterWrongAction,
    /// <summary>An attack the learner acted on but never contained with a right action.</summary>
    NotContained,
    /// <summary>An attack the learner never acted on.</summary>
    Missed,
    /// <summary>An attack the learner closed as a false positive and never contained.</summary>
    DismissedRealAttack,
    /// <summary>The false-positive control, marked as one and left alone.</summary>
    FalsePositiveHandled,
    /// <summary>The false-positive control, left alone without a decision.</summary>
    FalsePositiveIgnored,
    /// <summary>The false-positive control, contained as if it were an attack.</summary>
    FalsePositiveContained
}

/// <summary>One line of an incident's walkthrough: an attack step, or something the learner did.</summary>
public sealed record WalkthroughEntry
{
    /// <summary>Exercise clock.</summary>
    public required TimeSpan At { get; init; }
    /// <summary>True for a learner action, false for an attack step.</summary>
    public bool ByLearner { get; init; }
    /// <summary>The story line for this step, from the scenario; empty for the steps the story does not single out.</summary>
    public string Narration { get; init; } = "";
    /// <summary>The signal in plain words, or the learner's action.</summary>
    public string Event { get; init; } = "";
    public string SignalKind { get; init; } = "";
    public int Pid { get; init; }
    public string Process { get; init; } = "";
    public IReadOnlyList<RuleHit> Rules { get; init; } = Array.Empty<RuleHit>();
    /// <summary>WARN or QUARANTINE when this step raised a verdict.</summary>
    public string Verdict { get; init; } = "";
    /// <summary>The step did not happen because the attack was contained first.</summary>
    public bool Prevented { get; init; }
    /// <summary>The first step of the attack.</summary>
    public bool AttackStart { get; init; }
}

/// <summary>Everything the report says about one incident.</summary>
public sealed record IncidentReport
{
    public required int Number { get; init; }
    public required string Id { get; init; }
    public required string Title { get; init; }
    public required IncidentInfo Info { get; init; }
    public bool FalsePositiveControl => Info.FalsePositive;
    public required IncidentOutcome Outcome { get; init; }

    /// <summary>Exercise clock at the first attack step.</summary>
    public required TimeSpan AttackStartsAt { get; init; }
    public TimeSpan? FirstAlertAt { get; init; }
    public ExerciseVerdict? FirstAlert { get; init; }
    public TimeSpan? AcknowledgedAt { get; init; }
    public TimeSpan? TriagedAt { get; init; }
    public TimeSpan? ContainedAt { get; init; }
    public ContainmentAction? ContainedWith { get; init; }
    public int? ContainedPid { get; init; }
    public TimeSpan? RecoveryStartedAt { get; init; }
    /// <summary>Recovery start plus the scenario's restore time.</summary>
    public TimeSpan? RecoveredAt { get; init; }
    public TimeSpan? MarkedFalsePositiveAt { get; init; }

    /// <summary>First alert minus the first attack step. Null when the engine raised no alert.</summary>
    public TimeSpan? TimeToDetect { get; init; }
    /// <summary>Acknowledgement minus the first alert (zero when acknowledged before the alert).</summary>
    public TimeSpan? TimeToAcknowledge { get; init; }
    /// <summary>The right containment minus the first alert (zero when contained before the alert).</summary>
    public TimeSpan? TimeToContain { get; init; }
    /// <summary>Recovered minus the first attack step: compared with the RTO.</summary>
    public TimeSpan? TimeToRecover { get; init; }
    /// <summary>Containment minus the first attack step; when never contained, up to the end of the exercise.</summary>
    public TimeSpan? DwellTime { get; init; }
    /// <summary>The attack was never contained, so <see cref="DwellTime"/> is a lower bound.</summary>
    public bool DwellOpenEnded { get; init; }

    /// <summary>Null for the false-positive control.</summary>
    public bool? RtoMet { get; init; }
    /// <summary>Null when the incident put no data at risk, and for the false-positive control.</summary>
    public bool? RpoMet { get; init; }
    /// <summary>Data lost, measured in time: from the last good backup to the damage. Zero when nothing was destroyed.</summary>
    public TimeSpan DataLossWindow { get; init; }
    public bool DamageDone { get; init; }
    public bool DataExposed { get; init; }

    public IReadOnlyList<LearnerAction> Actions { get; init; } = Array.Empty<LearnerAction>();
    public IReadOnlyList<WalkthroughEntry> Walkthrough { get; init; } = Array.Empty<WalkthroughEntry>();
}

/// <summary>Numbers across the whole set.</summary>
public sealed record SetMetrics
{
    public int Incidents { get; init; }
    public int Attacks { get; init; }
    public int FalsePositiveControls { get; init; }
    /// <summary>Attacks on which the engine raised at least one alert.</summary>
    public int AttacksDetected { get; init; }
    /// <summary>Attacks the learner contained with a right action.</summary>
    public int AttacksContained { get; init; }
    /// <summary>Attacks never acted on, or dismissed as false positives.</summary>
    public int Misses { get; init; }
    /// <summary>Attacks acted on but never contained with a right action.</summary>
    public int NotContained { get; init; }
    public int FalsePositivesHandled { get; init; }
    /// <summary>False-positive controls the learner contained.</summary>
    public int FalsePositivesContained { get; init; }
    public int WrongContainments { get; init; }
    public TimeSpan? Mttd { get; init; }
    public TimeSpan? Mtta { get; init; }
    /// <summary>Mean time to respond: first alert to the right containment.</summary>
    public TimeSpan? Mttr { get; init; }
    public TimeSpan? MeanTimeToRecover { get; init; }
    public TimeSpan? MeanDwell { get; init; }
    public int RtoMet { get; init; }
    public int RtoTotal { get; init; }
    public int RpoMet { get; init; }
    public int RpoTotal { get; init; }
}

/// <summary>One metric explained in words a learner understands.</summary>
public sealed record MetricExplanation(string Name, string Explanation);

/// <summary>The end report of an exercise. Bind to it, or export it with <see cref="ExerciseReportMarkdown"/>.</summary>
public sealed record ExerciseReport
{
    public required string SetName { get; init; }
    /// <summary>True when the whole starter set or a whole module was played, which is what earns a certificate.</summary>
    public required bool FullSet { get; init; }
    /// <summary>The module id (beginner, intermediate, advanced, mastery) when a whole module was played; null otherwise.</summary>
    public string? ModuleId { get; init; }
    public required DateOnly Date { get; init; }
    public required string Version { get; init; }
    /// <summary>How long the exercise ran on its own clock.</summary>
    public required TimeSpan Duration { get; init; }
    public required IReadOnlyList<IncidentReport> Incidents { get; init; }
    public required SetMetrics Metrics { get; init; }
    public required Grade Grade { get; init; }
    public IReadOnlyList<MetricExplanation> Explanations => ExerciseReportBuilder.Glossary;
    public string Honesty => ExerciseReportBuilder.HonestyNote;
}

/// <summary>Builds the end report from a finished session.</summary>
public static class ExerciseReportBuilder
{
    /// <summary>Said on every report: what these numbers are and are not.</summary>
    public const string HonestyNote =
        "These are simulated measurements from a lab replay. The incidents are BruceEDR's own recordings played on a clock; " +
        "nothing ran on this PC and nothing was contained on it. Real incidents have unclear start times, slower restores and " +
        "people to coordinate, so treat these numbers as practice, not as a benchmark of a real security team.";

    /// <summary>Every metric in the report, in one or two sentences.</summary>
    public static readonly IReadOnlyList<MetricExplanation> Glossary = new[]
    {
        new MetricExplanation("Time to detect (TTD)",
            "How long the attack ran before BruceEDR raised its first alert: from the first attack step to the first warn or contain verdict. The engine decides this, not you."),
        new MetricExplanation("Time to acknowledge (TTA)",
            "How long the first alert waited before you acted on it. In a security team this is the time an alert sits in the queue."),
        new MetricExplanation("Time to contain (TTC)",
            "From the first alert to the containment that actually stopped the attack. A wrong containment does not stop the clock."),
        new MetricExplanation("Dwell time",
            "How long the attacker was active: from the first attack step until it was contained. If it was never contained, it is at least as long as the rest of the exercise."),
        new MetricExplanation("Time to recover",
            "From the first attack step until the machine was back in service: your containment and recovery decision, plus the clean-up or restore time the scenario states."),
        new MetricExplanation("MTTD, MTTA, MTTR",
            "The M means mean: the average over the attack incidents that have a value. In this report MTTR is the mean time to respond (alert to containment); some teams use the R for recover, so the mean time to recover has its own line."),
        new MetricExplanation("RTO (recovery time objective)",
            "The longest the business can be without this machine or service. Met when your time to recover is within it."),
        new MetricExplanation("RPO (recovery point objective)",
            "The most data, measured in time, the business accepts to lose. When an attack destroys data, everything since the last good backup is lost; the RPO is met when that window is within it. Stolen data is not lost data: RPO does not measure theft."),
        new MetricExplanation("False positive",
            "An alert on something that is not an attack. Handled well means checked, marked as a false positive and not contained."),
        new MetricExplanation("Miss",
            "An attack you never acted on, or closed as a false positive."),
    };

    public static ExerciseReport Build(ExerciseSession session, DateOnly date, string version)
    {
        if (session.State != ExerciseState.Finished) throw new InvalidOperationException("the report is written once the exercise is over");
        return Build(session.SetName, session.FullSet, session.Elapsed, session.Progress(), date, version) with { ModuleId = session.Module?.Id };
    }

    /// <summary>The report from incident snapshots; <paramref name="end"/> is the exercise clock when it ended.</summary>
    public static ExerciseReport Build(string setName, bool fullSet, TimeSpan end, IReadOnlyList<IncidentProgress> progress, DateOnly date, string version)
    {
        var incidents = progress.Select(p => Incident(p, end)).ToList();
        var attacks = incidents.Where(i => !i.FalsePositiveControl).ToList();
        var metrics = new SetMetrics
        {
            Incidents = incidents.Count,
            Attacks = attacks.Count,
            FalsePositiveControls = incidents.Count - attacks.Count,
            AttacksDetected = attacks.Count(i => i.FirstAlertAt is not null),
            AttacksContained = attacks.Count(i => i.Outcome is IncidentOutcome.Contained or IncidentOutcome.ContainedAfterWrongAction),
            Misses = attacks.Count(i => i.Outcome is IncidentOutcome.Missed or IncidentOutcome.DismissedRealAttack),
            NotContained = attacks.Count(i => i.Outcome == IncidentOutcome.NotContained),
            FalsePositivesHandled = incidents.Count(i => i.Outcome == IncidentOutcome.FalsePositiveHandled),
            FalsePositivesContained = incidents.Count(i => i.Outcome == IncidentOutcome.FalsePositiveContained),
            WrongContainments = progress.Where(p => !p.Incident.Info.FalsePositive).Sum(p => p.WrongContainments),
            Mttd = Mean(attacks.Select(i => i.TimeToDetect)),
            Mtta = Mean(attacks.Select(i => i.TimeToAcknowledge)),
            Mttr = Mean(attacks.Select(i => i.TimeToContain)),
            MeanTimeToRecover = Mean(attacks.Select(i => i.TimeToRecover)),
            MeanDwell = Mean(attacks.Select(i => i.DwellTime)),
            RtoMet = attacks.Count(i => i.RtoMet == true),
            RtoTotal = attacks.Count(i => i.RtoMet is not null),
            RpoMet = attacks.Count(i => i.RpoMet == true),
            RpoTotal = attacks.Count(i => i.RpoMet is not null),
        };
        return new ExerciseReport
        {
            SetName = setName,
            FullSet = fullSet,
            Date = date,
            Version = version,
            Duration = end,
            Incidents = incidents,
            Metrics = metrics,
            Grade = GradeRubric.Score(incidents),
        };
    }

    private static IncidentReport Incident(IncidentProgress p, TimeSpan end)
    {
        var info = p.Incident.Info;
        var start = p.AttackStartsAt;
        TimeSpan? Since(TimeSpan? t, TimeSpan? from) => t is { } x && from is { } f ? (x < f ? TimeSpan.Zero : x - f) : null;

        TimeSpan? recoveredAt = p.RecoveryStartedAt is { } rs
            ? rs + (p.DamageDone ? info.Recovery.RestoreAfterDamage : info.Recovery.Restore)
            : null;
        bool contained = p.ContainedAt is not null;
        TimeSpan lossWindow = p.DamageDone && info.Recovery.DamageAt is { } dmg ? info.Recovery.BackupAge + dmg : TimeSpan.Zero;

        IncidentOutcome outcome;
        if (info.FalsePositive)
            outcome = contained ? IncidentOutcome.FalsePositiveContained
                    : p.MarkedFalsePositiveAt is not null ? IncidentOutcome.FalsePositiveHandled
                    : IncidentOutcome.FalsePositiveIgnored;
        else if (contained)
            outcome = p.FirstContainmentRight == true ? IncidentOutcome.Contained : IncidentOutcome.ContainedAfterWrongAction;
        else if (p.MarkedFalsePositiveAt is not null)
            outcome = IncidentOutcome.DismissedRealAttack;
        else
            outcome = p.Actions.Any(a => a.Accepted) ? IncidentOutcome.NotContained : IncidentOutcome.Missed;

        TimeSpan? timeToRecover = Since(recoveredAt, start);
        return new IncidentReport
        {
            Number = p.Number,
            Id = p.Incident.Id,
            Title = info.Title,
            Info = info,
            Outcome = outcome,
            AttackStartsAt = start,
            FirstAlertAt = p.FirstAlertAt,
            FirstAlert = p.FirstAlert,
            AcknowledgedAt = p.AcknowledgedAt,
            TriagedAt = p.TriagedAt,
            ContainedAt = p.ContainedAt,
            ContainedWith = p.ContainedWith,
            ContainedPid = p.ContainedPid,
            RecoveryStartedAt = p.RecoveryStartedAt,
            RecoveredAt = recoveredAt,
            MarkedFalsePositiveAt = p.MarkedFalsePositiveAt,
            TimeToDetect = Since(p.FirstAlertAt, start),
            TimeToAcknowledge = Since(p.AcknowledgedAt, p.FirstAlertAt),
            TimeToContain = info.FalsePositive ? null : Since(p.ContainedAt, p.FirstAlertAt),
            TimeToRecover = info.FalsePositive ? null : timeToRecover,
            DwellTime = info.FalsePositive ? null : contained ? Since(p.ContainedAt, start) : Since(end, start),
            DwellOpenEnded = !info.FalsePositive && !contained,
            RtoMet = info.FalsePositive ? null : timeToRecover is { } ttr && ttr <= info.Recovery.Rto,
            RpoMet = info.FalsePositive || info.Recovery.DamageAt is null ? null : lossWindow <= info.Recovery.Rpo,
            DataLossWindow = lossWindow,
            DamageDone = p.DamageDone,
            DataExposed = p.DataExposed,
            Actions = p.Actions,
            Walkthrough = Walkthrough(p),
        };
    }

    private static IReadOnlyList<WalkthroughEntry> Walkthrough(IncidentProgress p)
    {
        var info = p.Incident.Info;
        var story = info.Story.GroupBy(b => b.At).ToDictionary(g => g.Key, g => string.Join(" ", g.Select(b => b.Text)));
        var told = new HashSet<TimeSpan>();
        var list = new List<(TimeSpan At, int Order, WalkthroughEntry Entry)>();
        int order = 0;
        foreach (var s in p.Steps)
        {
            var sig = s.Step.Signal;
            string narration = story.TryGetValue(s.Step.At, out var text) && told.Add(s.Step.At) ? text : "";
            var hits = s.Outcome?.Hits ?? Array.Empty<RuleHit>();
            var verdict = s.Outcome?.Verdicts.LastOrDefault(v => v.Pid == sig.Pid) ?? s.Outcome?.Verdicts.LastOrDefault();
            list.Add((s.At, order++, new WalkthroughEntry
            {
                At = s.At,
                Narration = narration,
                Event = ExerciseStreamFormat.Describe(sig),
                SignalKind = sig.Kind.ToString(),
                Pid = sig.Pid,
                Process = sig.ProcessName,
                Rules = hits,
                Verdict = verdict?.Verdict.ToUpperInvariant() ?? "",
                Prevented = s.Prevented,
                AttackStart = s.Step.At == info.AttackStart && !list.Any(e => e.Entry.AttackStart),
            }));
        }
        foreach (var a in p.Actions)
            list.Add((a.At, order++, new WalkthroughEntry
            {
                At = a.At,
                ByLearner = true,
                Pid = a.Pid ?? 0,
                Event = a.Accepted
                    ? $"You {Describe(a)}" + (a.Correct == true ? ": right, the attack is stopped" : a.Correct == false ? (info.FalsePositive ? ": this was not an attack" : ": not one of the right answers, the attack went on") : "")
                    : $"You tried to {a.Kind}: refused. {a.Message}",
            }));
        // Learner actions sort after the step at the same instant: the step is what they were reacting to.
        return list.OrderBy(x => x.At).ThenBy(x => x.Entry.ByLearner).ThenBy(x => x.Order).Select(x => x.Entry).ToList();
    }

    private static string Describe(LearnerAction a) => a.Kind switch
    {
        LearnerActionKind.Acknowledge => "acknowledged the incident",
        LearnerActionKind.Triage => "triaged it",
        LearnerActionKind.Contain => "contained it with " + a.Containment + (a.Pid is { } p && a.Containment is { } c && ExerciseCatalog.NeedsPid(c) ? $" on pid {p}" : ""),
        LearnerActionKind.Recover => "started recovery",
        _ => "marked it as a false positive"
    };

    private static TimeSpan? Mean(IEnumerable<TimeSpan?> values)
    {
        var list = values.Where(v => v is not null).Select(v => v!.Value.Ticks).ToList();
        return list.Count == 0 ? null : TimeSpan.FromTicks((long)Math.Round(list.Average(), MidpointRounding.AwayFromZero));
    }
}
