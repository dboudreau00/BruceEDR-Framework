using System.Globalization;

namespace BruceEDR.Education;

/// <summary>How much of a part one response earns, by how long it took. The first band the time fits wins.</summary>
public sealed record SpeedBand(TimeSpan Within, double Fraction);

/// <summary>One part of the grade: its points and, in words, exactly how they are earned.</summary>
public sealed record RubricPart(string Id, string Name, int Points, string HowScored);

/// <summary>A letter and the lowest percentage that earns it.</summary>
public sealed record GradeBand(string Letter, int MinPercent, string Meaning);

/// <summary>One part as a learner scored it.</summary>
public sealed record GradePart
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required int MaxPoints { get; init; }
    /// <summary>Points earned, to one decimal.</summary>
    public required double Points { get; init; }
    /// <summary>False when no incident in the set is scored on this part (a single incident with no data at risk, say).</summary>
    public required bool Applicable { get; init; }
    /// <summary>Per incident: what it earned on this part and why.</summary>
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();
}

/// <summary>The grade for a finished exercise.</summary>
public sealed record Grade
{
    public required IReadOnlyList<GradePart> Parts { get; init; }
    /// <summary>Points earned across the parts that apply.</summary>
    public required double Points { get; init; }
    /// <summary>Points available across the parts that apply.</summary>
    public required int MaxPoints { get; init; }
    /// <summary>Points over available points, as a whole percentage.</summary>
    public required int Percent { get; init; }
    public required string Letter { get; init; }
    public required string Meaning { get; init; }
}

/// <summary>
/// The grading rubric, published as data so a learner can see exactly why they got their grade (docs/EDUCATION.md
/// prints the same table). Every part is scored per incident and averaged, so a set of ten and a single incident are
/// graded the same way. Parts no incident is scored on are left out and the percentage is taken over the rest.
/// All times are on the exercise clock, so running the exercise faster makes it harder.
/// </summary>
public static class GradeRubric
{
    public static readonly IReadOnlyList<SpeedBand> AcknowledgeBands = new[]
    {
        new SpeedBand(TimeSpan.FromMinutes(2), 1.0),
        new SpeedBand(TimeSpan.FromMinutes(5), 0.75),
        new SpeedBand(TimeSpan.FromMinutes(15), 0.5),
        new SpeedBand(TimeSpan.MaxValue, 0.25),
    };

    public static readonly IReadOnlyList<SpeedBand> ContainBands = new[]
    {
        new SpeedBand(TimeSpan.FromMinutes(5), 1.0),
        new SpeedBand(TimeSpan.FromMinutes(15), 0.75),
        new SpeedBand(TimeSpan.FromMinutes(30), 0.5),
        new SpeedBand(TimeSpan.MaxValue, 0.25),
    };

    public static readonly IReadOnlyList<RubricPart> Parts = new[]
    {
        new RubricPart("acknowledge", "Acknowledge speed", 15,
            "Per attack: time from the first alert to your first action on it. Within 2 min full marks, 5 min 75%, 15 min 50%, later 25%, never 0."),
        new RubricPart("contain-speed", "Containment speed", 20,
            "Per attack: time from the first alert to the right containment. Within 5 min full marks, 15 min 75%, 30 min 50%, later 25%, never 0."),
        new RubricPart("contain-right", "Right containment", 20,
            "Per attack: your first containment was a right one 100%; right only after a wrong one 50%; never right 0."),
        new RubricPart("rto", "Recovery time (RTO)", 10,
            "Per attack: back in service within the scenario's RTO 100%, otherwise 0 (never recovered counts as missed)."),
        new RubricPart("rpo", "Data loss (RPO)", 10,
            "Per attack that puts data at risk: data lost within the scenario's RPO 100%, otherwise 0. Attacks that put no data at risk are not scored here."),
        new RubricPart("false-positives", "False positives", 15,
            "Per false-positive control: marked as a false positive and not contained 100%; left alone without a decision 50%; contained 0."),
        new RubricPart("misses", "No missed attacks", 10,
            "Per attack: you acted on it (acknowledged, triaged or contained) 100%; never acted on it, or closed it as a false positive, 0."),
    };

    public static readonly IReadOnlyList<GradeBand> Bands = new[]
    {
        new GradeBand("A", 90, "Excellent: fast, right and calm"),
        new GradeBand("B", 80, "Good: a few slow or wrong calls"),
        new GradeBand("C", 70, "Fair: the basics are there"),
        new GradeBand("D", 60, "Needs practice"),
        new GradeBand("F", 0, "Not yet: replay the incidents and read the walkthrough"),
    };

    /// <summary>The fraction of a part a time earns, from <paramref name="bands"/>; 0 when there is no time (never done).</summary>
    public static double ForTime(TimeSpan? t, IReadOnlyList<SpeedBand> bands)
    {
        if (t is not { } v) return 0;
        foreach (var b in bands) if (v <= b.Within) return b.Fraction;
        return 0;
    }

    public static GradeBand BandFor(int percent) => Bands.First(b => percent >= b.MinPercent);

    /// <summary>Scores a set of incident reports against the rubric. Deterministic: the same reports always give the same grade.</summary>
    public static Grade Score(IReadOnlyList<IncidentReport> incidents)
    {
        var attacks = incidents.Where(i => !i.FalsePositiveControl).ToList();
        var controls = incidents.Where(i => i.FalsePositiveControl).ToList();
        var parts = new List<GradePart>();

        foreach (var part in Parts)
        {
            var scored = new List<(IncidentReport I, double F, string Why)>();
            switch (part.Id)
            {
                case "acknowledge":
                    foreach (var i in attacks)
                    {
                        var t = i.FirstAlertAt is null ? i.AcknowledgedAt is null ? (TimeSpan?)null : TimeSpan.Zero : i.TimeToAcknowledge;
                        scored.Add((i, ForTime(t, AcknowledgeBands), t is null ? "never acted on" : "after " + ExerciseStreamFormat.Duration(t.Value)));
                    }
                    break;
                case "contain-speed":
                    foreach (var i in attacks)
                    {
                        var t = i.ContainedAt is null ? null : i.FirstAlertAt is null ? TimeSpan.Zero : i.TimeToContain;
                        scored.Add((i, ForTime(t, ContainBands), t is null ? "never contained" : "after " + ExerciseStreamFormat.Duration(t.Value)));
                    }
                    break;
                case "contain-right":
                    foreach (var i in attacks)
                        scored.Add(i.Outcome switch
                        {
                            IncidentOutcome.Contained => (i, 1.0, "first choice right"),
                            IncidentOutcome.ContainedAfterWrongAction => (i, 0.5, "right after a wrong choice"),
                            _ => (i, 0.0, "never contained with a right action")
                        });
                    break;
                case "rto":
                    foreach (var i in attacks)
                        scored.Add((i, i.RtoMet == true ? 1 : 0, i.TimeToRecover is { } r
                            ? $"recovered in {ExerciseStreamFormat.Duration(r)}, target {ExerciseStreamFormat.Duration(i.Info.Recovery.Rto)}"
                            : "never recovered"));
                    break;
                case "rpo":
                    foreach (var i in attacks.Where(a => a.RpoMet is not null))
                        scored.Add((i, i.RpoMet == true ? 1 : 0, i.DamageDone
                            ? $"lost {ExerciseStreamFormat.Duration(i.DataLossWindow)} of data, target {ExerciseStreamFormat.Duration(i.Info.Recovery.Rpo)}"
                            : "contained before any data was destroyed"));
                    break;
                case "false-positives":
                    foreach (var i in controls)
                        scored.Add(i.Outcome switch
                        {
                            IncidentOutcome.FalsePositiveHandled => (i, 1.0, "marked as a false positive"),
                            IncidentOutcome.FalsePositiveIgnored => (i, 0.5, "left alone without a decision"),
                            _ => (i, 0.0, "contained although it was not an attack")
                        });
                    break;
                case "misses":
                    foreach (var i in attacks)
                        scored.Add(i.Outcome is IncidentOutcome.Missed or IncidentOutcome.DismissedRealAttack
                            ? (i, 0.0, i.Outcome == IncidentOutcome.Missed ? "never acted on" : "closed as a false positive")
                            : (i, 1.0, "acted on"));
                    break;
            }

            bool applicable = scored.Count > 0;
            double points = applicable ? Round1(part.Points * scored.Average(s => s.F)) : 0;
            parts.Add(new GradePart
            {
                Id = part.Id,
                Name = part.Name,
                MaxPoints = part.Points,
                Points = points,
                Applicable = applicable,
                Notes = scored.Select(s => $"#{s.I.Number:00}: {s.Why} ({(int)Math.Round(s.F * 100, MidpointRounding.AwayFromZero)}%)").ToList(),
            });
        }

        var counted = parts.Where(p => p.Applicable).ToList();
        int max = counted.Sum(p => p.MaxPoints);
        double total = Round1(counted.Sum(p => p.Points));
        int percent = max == 0 ? 0 : (int)Math.Round(total * 100 / max, MidpointRounding.AwayFromZero);
        var band = BandFor(percent);
        return new Grade { Parts = parts, Points = total, MaxPoints = max, Percent = percent, Letter = band.Letter, Meaning = band.Meaning };
    }

    /// <summary>Points as the report and the certificate print them: one decimal, a dot as the separator.</summary>
    public static string FormatPoints(double p) => p.ToString("0.0", CultureInfo.InvariantCulture);

    private static double Round1(double v) => Math.Round(v, 1, MidpointRounding.AwayFromZero);
}
