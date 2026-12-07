using BruceEDR.Activity;
using BruceEDR.Assistant;
using BruceEDR.Core;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A contain verdict whose containment was skipped read "Would contain" on the process map, in the triage
/// case (and so in the AI context and the offline explainer) and in the console, even in enforce mode, where
/// nothing is "would": the playbook only logged it, or the guard refused it. The Dashboard row had been fixed
/// alone; these pin the other screens to the same word.
/// </summary>
public sealed class ContainmentWordTests
{
    private static readonly DateTime T0 = new(2026, 12, 7, 10, 0, 0, DateTimeKind.Utc);

    private static ProfileSnapshot Snap(bool contained, bool skipped) => new()
    {
        Pid = 100, ProcessName = "bad.exe", ImagePath = @"C:\Users\u\bad.exe", Score = 90,
        Contained = contained, ContainmentSkipped = skipped, Trusted = false, SuspendedByAnalyst = false, Terminated = false,
        Reasons = new[] { "[+90] reason" }, StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = T0, LastUpdatedUtc = T0, StartedUtc = T0, StartSeen = true,
    };

    [Theory]
    [InlineData(true, false, true, "Contained")]
    [InlineData(true, false, false, "Contained")]
    [InlineData(true, true, true, "Would contain")]
    [InlineData(true, true, false, "Not contained")]
    [InlineData(false, false, false, "")]
    public void The_word_follows_what_was_done_and_the_mode(bool contained, bool skipped, bool monitorOnly, string word)
        => Assert.Equal(word, ContainmentWord.Of(Snap(contained, skipped), monitorOnly));

    [Fact]
    public void The_process_map_does_not_say_would_contain_in_enforce_mode()
    {
        var m = new ActivityModel(new ActivityModelOptions());
        m.Observe(new Signal { Kind = SignalKind.ProcessStart, Pid = 100, ParentPid = 4, ProcessName = "bad.exe", ImagePath = @"C:\Users\u\bad.exe", TimestampUtc = T0 });

        m.ApplyProfiles(new[] { Snap(true, true) }, containAt: 70, monitorOnly: false);
        Assert.Equal("Not contained", m.Snapshot().Processes.Last(p => p.Pid == 100).State);

        m.ApplyProfiles(new[] { Snap(true, true) }, containAt: 70, monitorOnly: true);
        Assert.Equal("Would contain", m.Snapshot().Processes.Last(p => p.Pid == 100).State);
    }

    [Fact]
    public void A_triage_case_in_enforce_mode_is_not_told_the_run_was_monitor_only()
    {
        var enforce = IncidentCase.From(Snap(true, true), "Live", false, T0, 70, monitorOnly: false);
        Assert.Equal("Not contained", enforce.State);
        var offline = PretrainedTriageHarness.Render(enforce, Personas.Get("mom"));
        Assert.DoesNotContain("watch-only", offline, StringComparison.OrdinalIgnoreCase);

        var monitor = IncidentCase.From(Snap(true, true), "Live", false, T0, 70, monitorOnly: true);
        Assert.Equal("Would contain", monitor.State);
    }

    [Fact]
    public void The_Glossary_Names_All_Three_Words()
    {
        string glossary = File.ReadAllText(TeachingFixtures.RepoFile("docs", "GLOSSARY.md"));
        Assert.Contains("`Contained`, `Would contain` and `Not contained`", glossary);
    }
}
