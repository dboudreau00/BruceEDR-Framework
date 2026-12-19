using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// Who may open LSASS without being scored (#113). The two LSASS rule packs used to skip an opener by its process name as well
/// as by the verified Windows component, so a dumper copied to a user folder and called msmpeng.exe, werfault.exe, csrss.exe or
/// lsass.exe was not seen by them. They now decide by the verified image only (the <c>platform</c> field: the genuine file at its
/// own place in a folder no standard user can write, started the way Windows starts it), so a renamed copy scores. Pids and paths
/// are invented; nothing on this PC is opened. In the replay-alone collection because the rule regexes have a wall-clock budget.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class LsassOpenerIdentityTests
{
    private const int Lsass = 700;
    private const uint ReadMask = 0x1410;     // QUERY_LIMITED_INFORMATION | VM_READ: what a dumper and Task Manager ask for
    private const uint FullMask = 0x1FFFFF;   // PROCESS_ALL_ACCESS
    private const string VmRead = "lsass-handle-with-vm-read";
    private const string WriteOrInject = "lsass-handle-with-write-or-inject";
    private const string Win = @"C:\Windows\System32\";
    private const string UserFolder = @"C:\Users\alex\AppData\Local\Temp\";
    private const string DefenderEngine = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.3-0\MsMpEng.exe";

    private static Sim Machine()
    {
        var sim = new Sim(Aggressive);
        sim.Names[Lsass] = "lsass.exe";
        return sim;
    }

    private static bool Fired(Sim sim, int pid, string rule)
        => sim.Engine.SnapshotOne(pid)?.ReasonLog.Any(r => r.RuleId == rule && r.Points > 0) ?? false;

    private static string Why(Sim sim, int pid)
        => string.Join(" | ", sim.Engine.SnapshotOne(pid)?.Reasons ?? Array.Empty<string>());

    /// <summary>A process start as the kernel reports it: the file name only, the folder read from the process when a rule asks.</summary>
    private static void StartByName(Sim sim, int pid, string name, string really, bool serviceAccount, ImageStanding standing)
    {
        sim.Names[pid] = name;
        sim.Images[pid] = really;
        sim.Standings[pid] = standing;
        if (serviceAccount) sim.ServiceAccount.Add(pid);
        sim.Feed(new Signal { Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = 600, ProcessName = name, ImagePath = name });
        sim.Tick();
    }

    // (the opener's file name, where Windows keeps it)
    public static IEnumerable<object[]> ReadExclusions() => new[]
    {
        new object[] { "msmpeng.exe", DefenderEngine },
        new object[] { "werfault.exe", Win + "WerFault.exe" },
        new object[] { "wermgr.exe", Win + "wermgr.exe" },
        new object[] { "csrss.exe", Win + "csrss.exe" },
        new object[] { "lsass.exe", Win + "lsass.exe" },
        new object[] { "services.exe", Win + "services.exe" },
    };

    public static IEnumerable<object[]> WriteExclusions() => new[]
    {
        new object[] { "lsass.exe", Win + "lsass.exe" },
        new object[] { "services.exe", Win + "services.exe" },
        new object[] { "wininit.exe", Win + "wininit.exe" },
    };

    [Theory]
    [MemberData(nameof(ReadExclusions))]
    public void A_dumper_called_by_a_name_the_read_rule_used_to_skip_scores_when_it_is_not_the_genuine_file(string name, string genuine)
    {
        var sim = Machine();
        string copy = UserFolder + Path.GetFileName(genuine);
        sim.Start(900, 4, name, copy, Unsigned(admin: false, copy), serviceAccount: true);
        sim.Open(900, Lsass, ReadMask);
        Assert.True(Fired(sim, 900, VmRead), $"{name} in a user folder was not scored by {VmRead}: {Why(sim, 900)}");
    }

    [Theory]
    [MemberData(nameof(WriteExclusions))]
    public void A_dumper_called_by_a_name_the_write_rule_used_to_skip_scores_when_it_is_not_the_genuine_file(string name, string genuine)
    {
        var sim = Machine();
        string copy = UserFolder + Path.GetFileName(genuine);
        sim.Start(900, 4, name, copy, Unsigned(admin: false, copy), serviceAccount: true);
        sim.Open(900, Lsass, FullMask);
        Assert.True(Fired(sim, 900, WriteOrInject), $"{name} in a user folder was not scored by {WriteOrInject}: {Why(sim, 900)}");
    }

    [Theory]
    [MemberData(nameof(ReadExclusions))]
    public void The_genuine_component_at_its_own_place_is_still_left_alone_by_the_read_rule(string name, string genuine)
    {
        var sim = Machine();
        sim.Start(900, 600, name, genuine, SignedAdmin("Microsoft Windows", genuine), serviceAccount: true);
        sim.Open(900, Lsass, ReadMask);
        Assert.False(Fired(sim, 900, VmRead), $"the genuine {name} was scored by {VmRead}: {Why(sim, 900)}");
    }

    [Theory]
    [MemberData(nameof(WriteExclusions))]
    public void The_genuine_component_at_its_own_place_is_still_left_alone_by_the_write_rule(string name, string genuine)
    {
        var sim = Machine();
        sim.Start(900, 600, name, genuine, SignedAdmin("Microsoft Windows", genuine), serviceAccount: true);
        sim.Open(900, Lsass, FullMask);
        Assert.False(Fired(sim, 900, WriteOrInject), $"the genuine {name} was scored by {WriteOrInject}: {Why(sim, 900)}");
    }

    [Theory]
    [MemberData(nameof(ReadExclusions))]
    public void The_same_holds_when_the_start_names_only_the_file(string name, string genuine)
    {
        // A live process start carries no folder: the engine reads it from the process. The genuine file is left alone, and a copy
        // that only shares the name is not, whatever the start said.
        var real = Machine();
        StartByName(real, 900, name, genuine, serviceAccount: true, SignedAdmin("Microsoft Windows", genuine));
        real.Open(900, Lsass, ReadMask);
        Assert.False(Fired(real, 900, VmRead), $"the genuine {name}, started by name, was scored: {Why(real, 900)}");

        var copy = Machine();
        string copyPath = UserFolder + Path.GetFileName(genuine);
        StartByName(copy, 900, name, copyPath, serviceAccount: true, Unsigned(admin: false, copyPath));
        copy.Open(900, Lsass, ReadMask);
        Assert.True(Fired(copy, 900, VmRead), $"a copy of {name}, started by name, was not scored: {Why(copy, 900)}");
    }

    [Fact]
    public void A_component_that_runs_as_the_signed_in_user_is_not_the_service_instance_whatever_its_folder()
    {
        // Windows runs these as services. The genuine file started by a standard user is not that instance.
        var sim = Machine();
        const string file = Win + "csrss.exe";
        sim.Start(900, 4, "csrss.exe", file, SignedAdmin("Microsoft Windows", file), serviceAccount: false);
        sim.Open(900, Lsass, ReadMask);
        Assert.True(Fired(sim, 900, VmRead), Why(sim, 900));
    }

    [Fact]
    public void The_two_lsass_rules_decide_by_the_verified_image_and_never_by_a_process_name()
    {
        foreach (string id in new[] { VmRead, WriteOrInject })
        {
            var rule = ShippedRules().Rules.Single(r => r.Id == id);
            var byName = rule.Detection.SelectMany(c => c.None).Where(c => c.Field.Equals("processName", StringComparison.OrdinalIgnoreCase)).ToArray();
            Assert.True(byName.Length == 0, $"{id} still excludes by process name: {string.Join("; ", byName.SelectMany(c => c.Values))}");
            Assert.Contains(rule.Detection.SelectMany(c => c.None), c => c.Field.Equals("platform", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void Every_platform_name_the_lsass_rules_exclude_is_a_Windows_component_in_the_table()
    {
        // The names the pack used to skip by name now have to be known to the table, or a genuine one would be scored.
        var listed = new[] { VmRead, WriteOrInject }
            .SelectMany(id => ShippedRules().Rules.Single(r => r.Id == id).Detection)
            .SelectMany(c => c.None)
            .Where(c => c.Field.Equals("platform", StringComparison.OrdinalIgnoreCase))
            .SelectMany(c => c.Values).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

        Assert.NotEmpty(listed);
        // The one name that is not a table component is the Windows Installer's service instance (InstallerServiceTests).
        Assert.All(listed, n => Assert.True(
            PlatformImages.Names.Contains(n, StringComparer.OrdinalIgnoreCase) ||
            n.Equals(PlatformImages.InstallerServiceName, StringComparison.OrdinalIgnoreCase),
            n + " is excluded by an LSASS rule but the platform table does not know it"));
    }
}
