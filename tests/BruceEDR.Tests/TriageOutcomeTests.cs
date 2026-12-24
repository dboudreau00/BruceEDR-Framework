using BruceEDR.Assistant;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The explanation must say what happened to a process that was ended, suspended or released by hand, or that ended.</summary>
public sealed class TriageOutcomeTests
{
    [Theory]
    [InlineData("Terminated", true, false, "a person ended the program")]
    [InlineData("Terminated", true, true, "BruceEDR ended the program")]
    [InlineData("Suspended", false, false, "a person suspended the program")]
    [InlineData("Ended", true, false, "BruceEDR did not stop it")]
    [InlineData("Released", false, true, "a person released the program")]
    public void The_Explanation_Says_Who_Stopped_It(string state, bool monitorOnly, bool automatic, string expected)
    {
        var c = new IncidentCase
        {
            ProcessName = "loot.exe", State = state, MonitorOnly = monitorOnly, Automatic = automatic, Score = 45, ContainAt = 70,
            Steps = Array.Empty<IncidentStep>()
        };

        string digest = IncidentDigest.Render(c, true);
        Assert.Contains(expected, digest);
        Assert.DoesNotContain("nothing was stopped", digest);

        foreach (var persona in Personas.All)
        {
            string text = PretrainedTriageHarness.Render(c, persona);
            Assert.DoesNotContain("did not freeze", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("once its cumulative score", text);
            Assert.DoesNotContain("before it crossed the full freeze threshold", text);
            if (state is "Terminated" or "Ended")
            {
                Assert.DoesNotContain("still running", text);
                Assert.DoesNotContain("frozen program", text);
            }
        }
    }

    [Fact]
    public void A_Monitor_Mode_Verdict_Still_Says_Nothing_Was_Stopped() =>
        Assert.Contains("nothing was stopped",
            IncidentDigest.Render(new IncidentCase { State = "Would contain", MonitorOnly = true, Steps = Array.Empty<IncidentStep>() }, true));
}
