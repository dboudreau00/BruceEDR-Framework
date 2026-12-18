using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Replay;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// One observation, one score. 3.4.6 scored the same signal with a built-in heuristic and a pack rule (a Run value
/// 40 + 25, a staged archive 30 + 30, a stealer's first command line 190), and several behaviours added up without
/// bound per process. The heavier of the two now counts, once, and every repeating behaviour stops after a few targets.
/// </summary>
public sealed class OneObservationTests
{
    private const string RunKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Dropper = @"C:\Users\u\AppData\Local\Temp\dropper.exe";

    private static Sim Dropping(out int pid)
    {
        pid = 900;
        var sim = new Sim(Aggressive);
        sim.Start(pid, 4, "dropper.exe", Dropper, Unsigned(false, Dropper));
        return sim;
    }

    [Fact]
    public void A_Run_value_counts_once_however_many_rules_describe_it_and_however_often_it_is_written()
    {
        var sim = Dropping(out int pid);
        sim.Reg(pid, RunKey, "Updater");
        Assert.Equal(40, sim.Score(pid));               // was 65: builtin-run-key 40 + run-key-write 25

        sim.Reg(pid, RunKey, "Updater");
        sim.Reg(pid, RunKey, "Updater");
        Assert.Equal(40, sim.Score(pid));               // the same value again is not more persistence

        for (int i = 0; i < 10; i++) sim.Reg(pid, RunKey, "Value" + i);
        Assert.Equal(120, sim.Score(pid));              // three values at most: it was 65 per write, without end
    }

    [Fact]
    public void Without_rule_packs_the_built_in_checks_score_as_they_always_did()
    {
        var engine = new DetectionEngine(new EngineOptions(), _ => false, EngineDependencies.Empty);
        engine.Ingest(new Signal { Kind = SignalKind.ProcessStart, Pid = 900, ProcessName = "dropper.exe", ImagePath = Dropper, TimestampUtc = DateTime.UtcNow });
        engine.Ingest(new Signal { Kind = SignalKind.RegistryWrite, Pid = 900, RegistryKey = RunKey, RegistryValue = "Updater", Detail = "set-value", TimestampUtc = DateTime.UtcNow });
        Assert.Equal(40, engine.SnapshotOne(900)!.Score);
    }

    [Fact]
    public void Staging_scores_once_and_every_archive_is_still_kept_for_the_vault()
    {
        var sim = Dropping(out int pid);
        for (int i = 0; i < 6; i++) sim.File(pid, $@"C:\ProgramData\Package Cache\{{GUID{i}}}\payload{i}.cab", "create");

        var snap = sim.Engine.SnapshotOne(pid)!;
        Assert.Equal(6, snap.StagedArchives.Count);     // containment still quarantines all six
        Assert.Equal(30, snap.Score);                    // was 360: 30 + 30 for each of six; then 90 for the first three
    }

    [Fact]
    public void A_paste_site_resolved_again_and_again_scores_once()
    {
        var sim = Dropping(out int pid);
        for (int i = 0; i < 4; i++) { sim.At(i * 75); sim.Dns(pid, "pastebin.com"); }
        Assert.Equal(40, sim.Score(pid));               // was 160: paste-service-contact on every lookup
    }

    [Fact]
    public void A_stolen_browser_store_still_reaches_contain_with_each_read_counted_once()
    {
        var sim = Dropping(out int pid);
        const string Ud = @"C:\Users\u\AppData\Local\Google\Chrome\User Data";
        sim.File(pid, Ud + @"\Local State");            // builtin 35 and chromium-local-state-key-access 40: 40
        sim.File(pid, Ud + @"\Default\Login Data");     // builtin 35 and browser-login-data-access 45: 45
        sim.File(pid, Ud + @"\Default\Login Data-journal");
        Assert.Equal(85, sim.Score(pid));
        Assert.Equal("Q", sim.VerdictOf(pid, out _, out _));
    }

    [Fact]
    public void The_infostealer_replay_is_still_contained_on_its_first_command_line_counted_once()
    {
        var scenario = TeachingFixtures.WithoutRuleExpectations(
            TraceFormat.Load(Path.Combine(AppContext.BaseDirectory, "Replay", "scenarios", "infostealer-chain.jsonl")));
        var result = new TraceReplay(clock => new ScenarioEngine(clock)).Run(scenario);

        Assert.True(result.Success, string.Join("; ", result.UnmetExpectations));
        var first = result.Verdicts.First(v => v.Pid == 4816);
        Assert.Equal("Quarantine", first.Verdict);
        // Office parent (rule 45, the built-in 45 is the same observation) and the encoded, hidden PowerShell command
        // line (rule 40; the built-in's -nop, -w hidden and -enc and the stealth-flags rule describe the same line).
        Assert.Equal(85, first.Score);                  // was 190
    }
}
