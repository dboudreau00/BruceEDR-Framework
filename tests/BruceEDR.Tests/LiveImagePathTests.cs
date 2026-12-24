using BruceEDR.Core;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// A live process start (the kernel's own event) names the image without its folder: "svchost.exe", not
/// "C:\Windows\System32\svchost.exe". The rules that judge where a program runs from used to read that bare name as "not in
/// the Windows folder", so every svchost.exe and conhost.exe a fresh install started warned at 55 (found in the lab). The
/// engine now reads the full path from the process itself when a rule asks for it, and a rule that cannot get one does not
/// judge the folder. Replays carry full paths, so only a test that feeds the bare name can show this. Pids and paths are
/// invented; nothing on this PC is opened.
/// </summary>
public sealed class LiveImagePathTests
{
    private const string Services = @"C:\Windows\System32\services.exe";
    private const string Svchost = @"C:\Windows\System32\svchost.exe";
    private const string Conhost = @"C:\Windows\System32\conhost.exe";
    private const string Eventvwr = @"C:\Windows\System32\eventvwr.exe";
    private const string Mmc = @"C:\Windows\System32\mmc.exe";
    private const string Masquerade = "system-process-name-masquerade";
    private const string Uac = "uac-bypass-auto-elevate-hijack";

    private static Sim Machine()
    {
        var sim = new Sim(Neutral);
        sim.Start(700, 600, "services.exe", Services, SignedAdmin("Microsoft Windows", Services), trusted: true, serviceAccount: true);
        return sim;
    }

    /// <summary>
    /// A process start as the kernel reports it: only the file name. <paramref name="really"/> is where the process runs from,
    /// which the engine can read only while the process exists (<c>null</c>: it had already exited, nothing can be read).
    /// </summary>
    private static void StartByName(Sim sim, int pid, int parent, string name, string? really, ImageStanding? standing = null)
    {
        sim.Names[pid] = name;
        if (really is not null)
        {
            sim.Images[pid] = really;
            sim.Standings[pid] = standing ?? SignedAdmin("Microsoft Windows", really);
        }
        sim.Feed(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = parent, ProcessName = name, ImagePath = name });
        sim.Tick();
    }

    private static int Points(Sim sim, int pid, string ruleId)
        => sim.Engine.SnapshotOne(pid)?.ReasonLog.Where(r => r.RuleId == ruleId).Sum(r => r.Points) ?? 0;

    [Theory]
    [InlineData("svchost.exe", Svchost)]
    [InlineData("conhost.exe", Conhost)]
    public void A_system_process_started_by_name_is_not_called_a_masquerade_while_it_runs_from_the_windows_folder(string name, string really)
    {
        var sim = Machine();
        StartByName(sim, 1000, 700, name, really);
        Assert.Equal(0, Points(sim, 1000, Masquerade));
        Assert.Equal(0, sim.Score(1000));
    }

    [Theory]
    [InlineData("svchost.exe")]
    [InlineData("conhost.exe")]
    [InlineData("runtimebroker.exe")]
    public void A_system_process_that_had_exited_before_its_folder_could_be_read_is_not_judged_by_its_folder(string name)
    {
        var sim = Machine();
        StartByName(sim, 1000, 700, name, really: null);
        Assert.Equal(0, Points(sim, 1000, Masquerade));
        Assert.Equal(0, sim.Score(1000));
    }

    [Fact]
    public void A_program_called_svchost_that_runs_from_a_user_folder_is_still_caught_when_it_is_started_by_name()
    {
        var sim = Machine();
        const string fake = @"C:\Users\alex\AppData\Roaming\Updater\svchost.exe";
        StartByName(sim, 1000, 700, "svchost.exe", fake, Unsigned(admin: false, fake));
        Assert.Equal(55, Points(sim, 1000, Masquerade));
    }

    [Fact]
    public void The_parent_checks_do_not_need_a_folder()
    {
        var sim = Machine();
        // svchost.exe started by Explorer, and the folder could not be read: the parent alone says it is not the real one.
        sim.Start(900, 4, "explorer.exe", @"C:\Windows\explorer.exe", SignedAdmin("Microsoft Windows", @"C:\Windows\explorer.exe"), trusted: true);
        StartByName(sim, 1000, 900, "svchost.exe", really: null);
        Assert.Equal(55, Points(sim, 1000, Masquerade));
    }

    [Fact]
    public void Event_Viewer_starting_mmc_is_not_a_uac_bypass_when_mmc_runs_from_the_windows_folder()
    {
        var sim = Machine();
        sim.Start(800, 700, "eventvwr.exe", Eventvwr, SignedAdmin("Microsoft Windows", Eventvwr), trusted: true);
        StartByName(sim, 1000, 800, "mmc.exe", Mmc);
        Assert.Equal(0, Points(sim, 1000, Uac));
    }

    [Fact]
    public void A_child_of_a_uac_auto_elevating_program_that_runs_from_a_user_folder_is_still_caught()
    {
        var sim = Machine();
        sim.Start(800, 700, "eventvwr.exe", Eventvwr, SignedAdmin("Microsoft Windows", Eventvwr), trusted: true);
        const string payload = @"C:\Users\alex\Downloads\payload.exe";
        StartByName(sim, 1000, 800, "payload.exe", payload, Unsigned(admin: false, payload));
        Assert.Equal(55, Points(sim, 1000, Uac));
    }

    [Fact]
    public void A_child_of_a_uac_auto_elevating_program_that_had_exited_before_its_folder_was_read_is_not_judged()
    {
        var sim = Machine();
        sim.Start(800, 700, "eventvwr.exe", Eventvwr, SignedAdmin("Microsoft Windows", Eventvwr), trusted: true);
        StartByName(sim, 1000, 800, "conhost.exe", really: null);
        Assert.Equal(0, Points(sim, 1000, Uac));
    }

    [Fact]
    public void A_full_path_on_the_signal_is_never_replaced_by_a_lookup()
    {
        var sim = Machine();
        // A start that already carries its full path (a replay, a recording) is judged by it as before.
        sim.Start(1000, 700, "svchost.exe", @"C:\Users\alex\AppData\Roaming\svchost.exe", Unsigned(admin: false, @"C:\Users\alex\AppData\Roaming\svchost.exe"));
        Assert.Equal(55, Points(sim, 1000, Masquerade));
    }

    [Fact]
    public void Every_shipped_replay_scenario_that_names_a_system_process_still_ends_as_it_did()
    {
        // The shipped scenarios and education incidents carry full paths; the guard here is the gate's own replay run, which
        // fails when a masquerade scenario stops scoring. This test pins the rule's own JSON: a full path is demanded.
        string pack = File.ReadAllText(TeachingFixtures.RepoFile("rules", "detection", "00-core-lolbin.json"));
        int at = pack.IndexOf("\"id\": \"" + Masquerade + "\"", StringComparison.Ordinal);
        Assert.True(at > 0);
        string rule = pack[at..Math.Min(pack.Length, at + 2500)];
        Assert.Contains(@"""(?i)^(?:[a-z]:\\\\|", rule);
    }
}
