using Microsoft.Win32;
using BruceEDR.Companions;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// #109: the Repair key an upgrade or a repair creates must not survive a full uninstall. The key goes with the last value it holds, and
/// HKLM\SOFTWARE\BruceEDR with it when nothing else is in it. These run the real registry code on a scratch key under HKCU (a test cannot
/// write HKLM unelevated), through the very class the machine's key uses, together with the service installer they serve.
/// </summary>
public sealed class RepairKeyTests : IDisposable
{
    private readonly string _top = @"Software\BruceEDR-Test-" + Guid.NewGuid().ToString("N");

    /// <summary>Stands for HKLM\SOFTWARE\BruceEDR, which holds the installer's own Version value while BruceEDR is installed.</summary>
    private string Parent => _top + @"\BruceEDR";

    /// <summary>Stands for HKLM\SOFTWARE\BruceEDR\Repair.</summary>
    private string Repair => Parent + @"\Repair";

    public void Dispose() => Registry.CurrentUser.DeleteSubKeyTree(_top, throwOnMissingSubKey: false);

    private RegistryServiceMemory Memory() => new(Registry.CurrentUser, Repair, _ => null);

    private static bool Exists(string path)
    {
        using var key = Registry.CurrentUser.OpenSubKey(path);
        return key is not null;
    }

    private static int Values(string path)
    {
        using var key = Registry.CurrentUser.OpenSubKey(path);
        return key?.ValueCount ?? 0;
    }

    private static CompanionDescriptor D(string name) => new(name, "BruceEDR" + name, "BruceEDR " + name, "test", "BruceEDR." + name + ".exe");

    private static readonly CompanionDescriptor Scout = D("Scout"), Forwarder = D("Forwarder"), AvBridge = D("AvBridge");
    private static readonly CompanionDescriptor[] Three = { Scout, Forwarder, AvBridge };

    private static string Exe(CompanionDescriptor d) => @"C:\Program Files\BruceEDR\companions\" + d.ExeName;
    private const string Config = @"C:\Program Files\BruceEDR\bruce.config.json";

    /// <summary>The service manager for several services: absent (no entry), stopped (1) or running (4).</summary>
    private sealed class Farm
    {
        public readonly Dictionary<string, int> State = new(StringComparer.OrdinalIgnoreCase);

        public (int, string) Run(string tool, string[] args)
        {
            string svc = args.Length > 1 ? args[1] : "";
            switch (args[0])
            {
                case "query":
                case "queryex":
                    return State.TryGetValue(svc, out int s)
                        ? (0, $"SERVICE_NAME: {svc}\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : {s}  {(s == 4 ? "RUNNING" : "STOPPED")}\n")
                        : (1060, "");
                case "create": State[svc] = 1; return (0, "");
                case "start": if (State.TryGetValue(svc, out int now) && now == 4) return (1056, ""); State[svc] = 4; return (0, "");
                case "stop": State[svc] = 1; return (0, "");
                case "delete": State.Remove(svc); return (0, "");
                default: return (0, "");
            }
        }
    }

    private static CompanionServiceInstaller Installer(Farm farm, RegistryServiceMemory memory)
        => new(new StringWriter(), new StringWriter(), farm.Run, memory: memory);

    // ------------------------------------------------------------------ the key goes with its last value

    [Fact]
    public void The_key_goes_with_its_last_value_and_the_parent_with_it_when_nothing_else_is_in_it()
    {
        var memory = Memory();
        memory.Write("BruceEDRScout", 1);
        Assert.True(Exists(Repair));

        memory.Delete("BruceEDRScout");

        Assert.False(Exists(Repair));
        Assert.False(Exists(Parent));
        memory.Delete("BruceEDRScout");                        // nothing there: not an error
        Assert.Null(memory.Read("BruceEDRScout"));
    }

    [Fact]
    public void The_key_stays_while_another_value_is_in_it()
    {
        var memory = Memory();
        memory.Write("BruceEDRScout", 1);
        memory.Write("BruceEDRForwarder", 1);

        memory.Delete("BruceEDRScout");

        Assert.True(Exists(Repair));
        Assert.Equal(1, memory.Read("BruceEDRForwarder"));
        memory.Delete("BruceEDRForwarder");
        Assert.False(Exists(Repair));
    }

    [Fact]
    public void The_parent_stays_when_it_holds_a_value_of_its_own_the_installer_s_version_or_an_isolation_marker()
    {
        using (var parent = Registry.CurrentUser.CreateSubKey(Parent))
        {
            parent.SetValue("Version", "3.11.1");                // what the installed package writes
            parent.SetValue("IsolationApplied", "2026-12-18");   // what a host isolation writes
        }
        var memory = Memory();
        memory.Write("BruceEDRScout", 1);

        memory.Delete("BruceEDRScout");

        Assert.False(Exists(Repair));
        Assert.True(Exists(Parent));
        Assert.Equal(2, Values(Parent));
    }

    [Fact]
    public void An_empty_key_a_version_before_this_one_left_goes_with_the_first_value_forgotten()
    {
        Registry.CurrentUser.CreateSubKey(Repair).Dispose();     // what the 3.9.3 to 3.11.0 installers left behind
        Assert.True(Exists(Repair));

        Memory().Delete("BruceEDRScout");

        Assert.False(Exists(Repair));
        Assert.False(Exists(Parent));
    }

    [Fact]
    public void A_value_written_meanwhile_keeps_the_key()
    {
        // MachineRepairKey checks again just before it deletes: a repair that wrote a value between the two steps is not undone.
        var memory = Memory();
        memory.Write("BruceEDRScout", 1);
        var key = new BruceEDR.Hosting.MachineRepairKey(Registry.CurrentUser, Repair, Parent);
        Assert.False(key.ExistsEmpty);
        Assert.Null(key.Delete());
        Assert.True(Exists(Repair));
        Assert.Equal(1, memory.Read("BruceEDRScout"));
    }

    // ------------------------------------------------------------------ what an upgrade and a repair still need

    [Fact]
    public void An_upgrade_still_finds_what_the_old_version_recorded_and_the_last_record_takes_the_key_with_it()
    {
        var farm = new Farm { State = { ["BruceEDRScout"] = 4, ["BruceEDRForwarder"] = 1, ["BruceEDRAvBridge"] = 4 } };
        var memory = Memory();

        // The version being replaced removes its services, recording first whether each one ran.
        foreach (var d in Three) Assert.Equal(0, Installer(farm, memory).Uninstall(d, rememberForUpgrade: true));
        Assert.True(Exists(Repair));
        Assert.Equal(3, Values(Repair));
        Assert.Empty(farm.State);

        // The new version installs them, each reading its own record once; the others' records are still there after each read.
        int left = 3;
        foreach (var d in Three)
        {
            Assert.Equal(0, Installer(farm, memory).Install(d, Exe(d), Config, afterUpgrade: true));
            left--;
            Assert.Equal(left, Values(Repair));
        }

        Assert.Equal(4, farm.State["BruceEDRScout"]);
        Assert.Equal(1, farm.State["BruceEDRForwarder"]);        // the administrator's choice, kept
        Assert.Equal(4, farm.State["BruceEDRAvBridge"]);
        Assert.False(Exists(Repair));                            // the last record took the key with it
        Assert.False(Exists(Parent));                            // and the parent, which held nothing else yet (the package writes its Version value later)
    }

    [Fact]
    public void A_repair_still_remembers_a_running_service_and_leaves_no_key_once_it_is_started_again_and_after_a_cancel()
    {
        var farm = new Farm { State = { ["BruceEDRScout"] = 4, ["BruceEDRForwarder"] = 1 } };
        var memory = Memory();

        Assert.Equal(0, Installer(farm, memory).Repair(Scout, resume: false));       // PauseScoutService
        Assert.Equal(0, Installer(farm, memory).Repair(Forwarder, resume: false));   // stopped before: nothing recorded for it
        Assert.Equal(1, memory.Read("BruceEDRScout"));
        Assert.Null(memory.Read("BruceEDRForwarder"));
        Assert.True(Exists(Repair));
        Assert.Equal(1, Values(Repair));

        Assert.Equal(0, Installer(farm, memory).Repair(Scout, resume: true));        // ResumeScoutService
        Assert.Equal(0, Installer(farm, memory).Repair(Forwarder, resume: true));
        Assert.Equal(4, farm.State["BruceEDRScout"]);
        Assert.Equal(1, farm.State["BruceEDRForwarder"]);                            // stays stopped
        Assert.False(Exists(Repair));

        // The same repair cancelled after the resume: the stop writes the record again, the rollback's resume uses it up.
        Assert.Equal(0, Installer(farm, memory).StopForRollback(Scout));
        Assert.True(Exists(Repair));
        Assert.Equal(0, Installer(farm, memory).Repair(Scout, resume: true));
        Assert.Equal(4, farm.State["BruceEDRScout"]);
        Assert.False(Exists(Repair));
        Assert.False(Exists(Parent));
    }

    [Fact]
    public void A_repair_of_services_that_were_all_stopped_creates_no_key_at_all()
    {
        var farm = new Farm { State = { ["BruceEDRScout"] = 1 } };
        var memory = Memory();

        Assert.Equal(0, Installer(farm, memory).Repair(Scout, resume: false));
        Assert.Equal(0, Installer(farm, memory).Repair(Scout, resume: true));

        Assert.False(Exists(Repair));
        Assert.False(Exists(Parent));
    }

    // ------------------------------------------------------------------ an uninstall

    [Fact]
    public void A_removal_that_is_not_an_upgrade_forgets_what_was_recorded_for_the_service_and_leaves_no_key_behind()
    {
        var farm = new Farm { State = { ["BruceEDRScout"] = 4 } };
        var memory = Memory();
        memory.Write("BruceEDRScout", 1);                                           // a repair record whose resume could not start the service
        memory.Write("BruceEDRScout.BeforeUpgrade", "stopped " + DateTime.UtcNow.ToString("O"));

        Assert.Equal(0, Installer(farm, memory).Uninstall(Scout));

        Assert.False(Exists(Repair));
        Assert.False(Exists(Parent));
        Assert.Empty(farm.State);
    }

    [Fact]
    public void A_removal_forgets_only_its_own_service_s_records()
    {
        var farm = new Farm { State = { ["BruceEDRScout"] = 4, ["BruceEDRForwarder"] = 1 } };
        var memory = Memory();
        memory.Write("BruceEDRScout", 1);
        memory.Write("BruceEDRForwarder", 1);

        Assert.Equal(0, Installer(farm, memory).Uninstall(Scout));                  // REMOVE=Scout

        Assert.True(Exists(Repair));
        Assert.Equal(1, memory.Read("BruceEDRForwarder"));
        Assert.Null(memory.Read("BruceEDRScout"));
    }

    [Fact]
    public void A_full_uninstall_after_an_upgrade_leaves_nothing_under_the_BruceEDR_key()
    {
        // The 3.11.0 lab (A3): install, upgrade with a stopped companion, uninstall, and the empty Repair key was still there.
        var farm = new Farm { State = { ["BruceEDRScout"] = 4, ["BruceEDRForwarder"] = 1, ["BruceEDRAvBridge"] = 4 } };
        var memory = Memory();
        foreach (var d in Three) Installer(farm, memory).Uninstall(d, rememberForUpgrade: true);          // the old package, removed by the upgrade
        foreach (var d in Three) Installer(farm, memory).Install(d, Exe(d), Config, afterUpgrade: true);  // the new package
        Registry.CurrentUser.CreateSubKey(Parent).Dispose();                                              // its Version value comes later (WriteRegistryValues)
        using (var parent = Registry.CurrentUser.OpenSubKey(Parent, writable: true)) parent!.SetValue("Version", "3.11.1");

        foreach (var d in Three) Assert.Equal(0, Installer(farm, memory).Uninstall(d));                   // the full uninstall's service removals
        using (var parent = Registry.CurrentUser.OpenSubKey(Parent, writable: true)) parent!.DeleteValue("Version");   // Windows Installer's RemoveRegistryValues

        Assert.False(Exists(Repair));                       // nothing of ours left; Windows Installer removes the empty parent itself
        using var left = Registry.CurrentUser.OpenSubKey(Parent);
        Assert.Equal(0, left!.SubKeyCount);
        Assert.Equal(0, left.ValueCount);
    }
}
