using System.Text.RegularExpressions;
using BruceEDR.Assistant;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The built-in explainer is the default, no-key way a learner meets the flagship scenario, so what it says
/// is part of the product. These replay the shipped infostealer trace through the real engine and the shipped
/// rule pack, turn the result into an incident the way the app does, and read what the explainer writes.
/// </summary>
public class ExplainerTests
{
    private static IncidentCase InfostealerReplay(bool replay = true, bool monitorOnly = true)
    {
        var run = TeachingFixtures.Replay(TeachingFixtures.RepoFile("Replay", "scenarios", "infostealer-chain.jsonl"), TeachingFixtures.ShippedRules());
        var snap = run.Engine.SnapshotOne(4816);
        Assert.NotNull(snap);
        return IncidentCase.From(snap!, replay ? "Replay" : "Live", replay, run.Scenario.StartUtc, containAt: 70, monitorOnly: monitorOnly);
    }

    private static Narration Explain(IncidentCase c, string persona)
        => Narration.Parse(PretrainedTriageHarness.Render(c, Personas.Get(persona)));

    [Fact]
    public void The_Step_That_Sends_The_Data_Out_Is_Explained_As_The_Connection_Not_As_The_Archive()
    {
        var c = InfostealerReplay();
        int last = c.Steps.Count;
        Assert.Contains("Outbound to 203.0.113.77:443", c.Steps[^1].Evidence[0]);

        string teacher = Explain(c, "teacher").Steps[last];
        Assert.Contains("outbound network connection", teacher);
        Assert.Contains("collect, stage, exfiltrate", teacher);
        Assert.DoesNotContain("compressed archive", teacher);

        string mom = Explain(c, "mom").Steps[last];
        Assert.Contains("connecting over the internet", mom);
        Assert.DoesNotContain("packed files", mom);

        // The step that really packed the files is still told as the archive step.
        var archiveStep = c.Steps.First(s => s.Evidence.Any(e => e.Contains("Archive created in a staging directory")));
        Assert.Contains("compressed archive", Explain(c, "teacher").Steps[archiveStep.Number]);
    }

    [Fact]
    public void A_Dynamic_Dns_Name_Is_Not_Called_A_Generated_One()
    {
        var c = InfostealerReplay();
        var dnsStep = c.Steps.First(s => s.Evidence.Any(e => e.Contains("dynamic-DNS", StringComparison.OrdinalIgnoreCase)));

        string teacher = Explain(c, "teacher").Steps[dnsStep.Number];
        Assert.Contains("Dynamic DNS", teacher);
        Assert.Contains("move their server and keep the same name", teacher);
        Assert.DoesNotContain("dynamically generated", teacher);
        Assert.DoesNotContain("DGA", teacher);

        string network = Explain(c, "network").Steps[dnsStep.Number];
        Assert.Contains("dynamic-DNS", network);
    }

    [Fact]
    public void A_Generated_Looking_Name_Is_Explained_As_A_Generated_Name()
    {
        var c = InfostealerReplay();
        var generated = new IncidentStep
        {
            Number = 1, Points = 15, ScoreAfter = 15, Stage = "Command and Control",
            Title = "Resolved a likely algorithmically generated domain 'qxzvbnmwklp.example' (score 0.91)",
            Evidence = new[] { "+15 Resolved a likely algorithmically generated domain 'qxzvbnmwklp.example' (score 0.91)" },
            Techniques = new[] { "T1568.002" },
        };
        string text = Narration.Parse(PretrainedTriageHarness.Render(c with { Steps = new[] { generated } }, Personas.Get("teacher"))).Steps[1];

        Assert.Contains("DGA", text);
        Assert.Contains("one hit is a lead, not proof", text);
        Assert.DoesNotContain("Dynamic DNS", text);
    }

    [Fact]
    public void A_Beacon_Is_Explained_As_A_Beacon_And_Does_Not_Hand_Over_A_Bundle_That_Was_Never_Made()
    {
        var run = TeachingFixtures.Replay(TeachingFixtures.RepoFile("Replay", "scenarios", "rat-beacon.jsonl"), TeachingFixtures.ShippedRules());
        var c = IncidentCase.From(run.Engine.SnapshotOne(6620)!, "Replay", true, run.Scenario.StartUtc, containAt: 70, monitorOnly: true);
        var beacon = c.Steps.First(s => s.Evidence.Any(e => e.Contains("median cadence")));

        string teacher = Explain(c, "teacher").Steps[beacon.Number];
        Assert.Contains("steady rhythm", teacher);
        Assert.Contains("Update checkers and telemetry agents look the same", teacher);

        var mom = Explain(c, "mom");
        Assert.Contains("steady beat", mom.Steps[beacon.Number]);
        // This trace stages no archive, so no step may talk about handing one over.
        Assert.DoesNotContain(mom.Steps.Values, s => s.Contains("bundle"));
    }

    private static readonly Regex AdvisesEnforce = new(@"(?i)enforce mode|enforcement|active blocking", RegexOptions.CultureInvariant);

    [Fact]
    public void No_Reader_Is_Told_To_Switch_Enforce_Mode_On()
    {
        // A replay, a live detection in monitor mode and a live one that was contained: three different
        // NEXT branches for each of five readers. The set-up screen recommends monitor mode first, so no
        // branch may argue with it.
        var cases = new[]
        {
            InfostealerReplay(),
            InfostealerReplay(replay: false, monitorOnly: true) with { State = "Would contain" },
            InfostealerReplay(replay: false, monitorOnly: false) with { State = "Contained" },
        };
        foreach (var c in cases)
            foreach (var p in Personas.All)
            {
                string text = PretrainedTriageHarness.Render(c, p);
                Assert.False(AdvisesEnforce.IsMatch(text), $"{p.Id} / {c.Source} / {c.State}: {AdvisesEnforce.Match(text).Value}");
            }
    }

    [Fact]
    public void The_Teacher_Replay_Next_Lines_Are_Checks_An_Analyst_Would_Make()
    {
        var c = InfostealerReplay();
        var next = Explain(c, "teacher").Next;

        Assert.Equal(2, next.Count);
        Assert.Contains("winword.exe", next[0]);
        Assert.Contains("powershell.exe", next[0]);
        Assert.Contains("Decode the -enc payload", next[0]);
        Assert.Contains("false positive", next[1]);
        Assert.Contains("who signed the program", next[1]);
        Assert.DoesNotContain(next, n => n.Contains("Compare each numbered step") || n.Contains("Try switching between"));
    }

    [Fact]
    public void The_Teacher_Replay_Checks_Follow_The_Evidence_Not_A_Fixed_Script()
    {
        // A trace with no credential store and no connection gets the autostart check instead.
        var c = InfostealerReplay() with
        {
            CommandLine = "tool.exe --quiet",
            RemoteEndpoints = Array.Empty<string>(),
            Steps = new[]
            {
                new IncidentStep
                {
                    Number = 1, Points = 40, ScoreAfter = 40, Stage = "Persistence",
                    Title = "Wrote an autostart registry key: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    Evidence = new[] { "+40 Wrote an autostart registry key: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
                    Techniques = new[] { "T1547.001" },
                }
            }
        };
        var next = Explain(c, "teacher").Next;

        Assert.Contains("Read the full command line", next[0]);
        Assert.DoesNotContain("-enc", next[0]);
        Assert.Contains("autostart entry", next[1]);
    }
}
