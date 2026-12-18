using System.Globalization;
using System.Text;

namespace BruceEDR.Education;

/// <summary>The end report as Markdown, for a file a learner keeps or hands in. Stable: the same report gives the same text.</summary>
public static class ExerciseReportMarkdown
{
    public static string Render(ExerciseReport r)
    {
        var sb = new StringBuilder();
        void L(string s = "") => sb.Append(s).Append('\n');

        L("# BruceEDR exercise report");
        L();
        L($"- Exercise set: {r.SetName}{(r.FullSet ? "" : " (part of the set)")}");
        if (r.ModuleId is { } moduleId && Modules.TryParse(moduleId, out var module)) L($"- Module: {module.Name}");
        L($"- Incidents: {r.Metrics.Incidents} ({r.Metrics.Attacks} attack(s), {r.Metrics.FalsePositiveControls} false-positive control(s))");
        L($"- Date: {r.Date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}");
        L($"- BruceEDR version: {r.Version}");
        L($"- Exercise length: {ExerciseStreamFormat.Duration(r.Duration)} on the exercise clock");
        L();
        L("> " + r.Honesty);
        L();

        L("## Grade");
        L();
        L($"**{r.Grade.Letter}** ({r.Grade.Percent}%, {GradeRubric.FormatPoints(r.Grade.Points)} of {r.Grade.MaxPoints} points): {r.Grade.Meaning}.");
        L();
        L("| Part | Points | Max | How it is scored |");
        L("| --- | --- | --- | --- |");
        foreach (var p in r.Grade.Parts)
        {
            var rule = GradeRubric.Parts.First(x => x.Id == p.Id);
            L($"| {p.Name} | {(p.Applicable ? GradeRubric.FormatPoints(p.Points) : "not scored")} | {p.MaxPoints} | {Cell(rule.HowScored)} |");
        }
        L();
        foreach (var p in r.Grade.Parts.Where(p => p.Applicable))
            L($"- {p.Name}: {string.Join("; ", p.Notes)}");
        L();
        L("Grade bands: " + string.Join(", ", GradeRubric.Bands.Select(b => $"{b.Letter} from {b.MinPercent}%")) + ".");
        L();

        L("## Across the set");
        L();
        var m = r.Metrics;
        L("| Measure | Value |");
        L("| --- | --- |");
        L($"| Mean time to detect (MTTD) | {D(m.Mttd)} |");
        L($"| Mean time to acknowledge (MTTA) | {D(m.Mtta)} |");
        L($"| Mean time to respond (MTTR, alert to containment) | {D(m.Mttr)} |");
        L($"| Mean time to recover | {D(m.MeanTimeToRecover)} |");
        L($"| Mean dwell time | {D(m.MeanDwell)} |");
        L($"| Attacks the engine alerted on | {m.AttacksDetected} of {m.Attacks} |");
        L($"| Attacks you contained | {m.AttacksContained} of {m.Attacks} |");
        L($"| Attacks acted on but not contained | {m.NotContained} |");
        L($"| Missed attacks | {m.Misses} |");
        L($"| Wrong containments tried | {m.WrongContainments} |");
        L($"| False positives handled | {m.FalsePositivesHandled} of {m.FalsePositiveControls} |");
        L($"| False positives contained | {m.FalsePositivesContained} |");
        L($"| RTO met | {m.RtoMet} of {m.RtoTotal} |");
        L($"| RPO met | {m.RpoMet} of {m.RpoTotal} (only attacks that put data at risk) |");
        L();

        L("## Incident by incident");
        foreach (var i in r.Incidents) Incident(i, L);

        L();
        L("## What the measures mean");
        L();
        foreach (var e in r.Explanations) L($"- **{e.Name}**: {e.Explanation}");
        return sb.ToString();
    }

    private static void Incident(IncidentReport i, Action<string> L)
    {
        var info = i.Info;
        L("");
        L($"### {i.Number}. {i.Title}");
        L("");
        L($"Difficulty: {info.Difficulty.ToString().ToLowerInvariant()}. ATT&CK: {string.Join(", ", info.Techniques)}. Outcome: **{OutcomeText(i.Outcome)}**.");
        L("");
        L(info.Summary);
        L("");
        L("What to notice:");
        L("");
        foreach (var n in info.Notice) L("- " + n);
        L("");
        L("| Measure | Value |");
        L("| --- | --- |");
        L($"| Attack started | {ExerciseStreamFormat.Clock(i.AttackStartsAt)} |");
        L($"| First alert | {(i.FirstAlert is { } a ? $"{ExerciseStreamFormat.Clock(i.FirstAlertAt!.Value)}, {a.Verdict.ToUpperInvariant()} on {a.ProcessName} (pid {a.Pid})" : "none")} |");
        L($"| Time to detect | {D(i.TimeToDetect)} |");
        L($"| Time to acknowledge | {D(i.TimeToAcknowledge)} |");
        if (!i.FalsePositiveControl)
        {
            L($"| Time to contain | {D(i.TimeToContain)}{(i.ContainedWith is { } c ? $" ({c}{(i.ContainedPid is { } p && ExerciseCatalog.NeedsPid(c) ? $" on pid {p}" : "")})" : "")} |");
            L($"| Dwell time | {(i.DwellOpenEnded ? "at least " : "")}{D(i.DwellTime)} |");
            L($"| Time to recover | {D(i.TimeToRecover)} (RTO {ExerciseStreamFormat.Duration(info.Recovery.Rto)}: {Met(i.RtoMet)}) |");
            L($"| Data lost | {(i.RpoMet is null ? "none at risk" : i.DamageDone ? ExerciseStreamFormat.Duration(i.DataLossWindow) + " of work since the last good backup" : "none")}{(i.RpoMet is null ? "" : $" (RPO {ExerciseStreamFormat.Duration(info.Recovery.Rpo)}: {Met(i.RpoMet)})")} |");
            L($"| Data left the machine | {(info.ExposureAt is null ? "not part of this attack" : i.DataExposed ? "yes" : "no, contained before the upload")} |");
        }
        else
        {
            L($"| Your decision | {OutcomeText(i.Outcome)} |");
        }
        L("");
        if (!i.FalsePositiveControl)
        {
            L($"Recovery targets. RTO: {info.Recovery.RtoReason} RPO: {info.Recovery.RpoReason}");
            L("");
        }
        L("Walkthrough:");
        L("");
        L("| Time | Process | What happened | Rules that scored | Verdict |");
        L("| --- | --- | --- | --- | --- |");
        foreach (var w in i.Walkthrough)
        {
            if (w.ByLearner)
            {
                L($"| {ExerciseStreamFormat.Clock(w.At)} | you | {Cell(w.Event)} | | |");
                continue;
            }
            string what = (w.AttackStart ? "**Attack starts.** " : "") + (w.Narration.Length > 0 ? w.Narration + " " : "") + "`" + Code(w.Event) + "`";
            if (w.Prevented) what = "(did not happen: contained first) " + what;
            string rules = string.Join(", ", w.Rules.Select(h => $"{h.RuleId} {h.Points.ToString("+0;-0;0", CultureInfo.InvariantCulture)}" + (h.Pid != w.Pid ? $" (pid {h.Pid})" : "")));
            L($"| {ExerciseStreamFormat.Clock(w.At)} | {Cell(w.Process)} ({w.Pid}) | {Cell(what)} | {Cell(rules)} | {w.Verdict} |");
        }
        L("");
        L("The right containment: " + info.BestContainment);
        L("");
        L("What a security team would have done: " + info.SocResponse);
    }

    public static string OutcomeText(IncidentOutcome o) => o switch
    {
        IncidentOutcome.Contained => "contained with the right action",
        IncidentOutcome.ContainedAfterWrongAction => "contained, after a wrong action first",
        IncidentOutcome.NotContained => "acted on but never contained",
        IncidentOutcome.Missed => "missed: never acted on",
        IncidentOutcome.DismissedRealAttack => "missed: closed as a false positive, but it was an attack",
        IncidentOutcome.FalsePositiveHandled => "false positive, marked and left alone",
        IncidentOutcome.FalsePositiveIgnored => "false positive, left alone without a decision",
        _ => "false positive, but contained as an attack"
    };

    private static string Met(bool? b) => b switch { true => "met", false => "missed", _ => "not scored" };

    private static string D(TimeSpan? t) => t is { } v ? ExerciseStreamFormat.Duration(v) : "none";

    private static string Cell(string s) => s.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    private static string Code(string s) => s.Replace("`", "'").Replace("|", "\\|");
}
