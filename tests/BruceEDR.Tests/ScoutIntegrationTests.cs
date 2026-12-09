using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Scout;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The Scout tab's view model on the engine's real <see cref="ScoutService"/> (offline, or backed by an engine on fakes), in a
/// temp folder. These cross the seam the two halves were built on separately: what the engine writes is what the tab shows.
/// Every actuator is a fake; the machine's own Scout folder is never used.
/// </summary>
public class ScoutIntegrationTests
{
    private static ScoutRuleConfig Rule(string id, string mode, string[] names, params ScoutStepConfig[] steps)
        => new() { Id = id, Mode = mode, Names = names, Steps = steps };

    private static ScoutStepConfig Step(string id, string action, int after = 0) => new() { Id = id, Action = action, AfterSeconds = after };

    /// <summary>A config file, an engine rig on fakes and the offline service on the same private folder.</summary>
    private sealed class Seam : IDisposable
    {
        public readonly ScoutRig Rig;
        public readonly string ConfigPath;
        public readonly ScoutService Offline;

        public Seam(ScoutConfig scout)
        {
            Rig = new ScoutRig(scout);
            ConfigPath = Path.Combine(Rig.Dir, "bruce.config.json");
            ConfigLoader.Save(new BruceConfig { Scout = scout, Response = new ResponseConfig { IsolationAllowlist = new[] { "10.0.0.5" } } }, ConfigPath);
            Offline = ScoutService.Offline(ConfigPath, Rig.Paths, Rig.Act, Rig.Password, "the desktop app", installDirectory: Rig.Dir);
        }

        public ScoutViewModel View(IScoutService service)
        {
            var vm = new ScoutViewModel(ConfigPath) { CurrentAccountName = @"LAB\admin" };
            vm.AttachService(service);
            return vm;
        }

        /// <summary>What a running service leaves every 30 s for the desktop app (the engine's own status, as WriteStatusFile writes it).</summary>
        public void ServiceReports(DateTime? writtenUtc = null)
        {
            Directory.CreateDirectory(Rig.Paths.Root);
            File.WriteAllBytes(Rig.Paths.Status, ScoutJson.Bytes(new ScoutStatusFile { WrittenUtc = writtenUtc ?? DateTime.UtcNow, Status = Rig.Engine.Status() }));
        }

        public void Dispose() => Rig.Dispose();
    }

    // -------------------------------------------------------------- item 1: the wiring
    [Fact]
    public void With_No_Engine_Running_The_Offline_Service_Shows_Not_Watching_And_Creates_No_Folder()
    {
        string dir = Links.NewDir();
        try
        {
            string config = Path.Combine(dir, "bruce.config.json");
            ConfigLoader.Save(new BruceConfig { Scout = new ScoutConfig { Mode = ScoutModes.Armed } }, config);
            var paths = new ScoutPaths(Path.Combine(dir, "scout"), "Local\\BruceEDR-Scout-Test-" + Guid.NewGuid().ToString("N"),
                p => { Directory.CreateDirectory(p); return null; });
            var svc = ScoutService.Offline(config, paths, new FakeScoutActuators(), new PasswordUnlockFactor(paths, 1000), "the desktop app");
            var vm = new ScoutViewModel(config);
            vm.AttachService(svc);
            vm.RefreshStatus();

            Assert.Equal("SCOUT: NOT WATCHING", vm.StatusBarText);
            Assert.StartsWith("NOT watching: no engine is running", vm.HeaderText);
            Assert.Equal("Scout is NOT watching", vm.TrayLine);
            Assert.False(Directory.Exists(paths.Root), "reading Scout's state must never create its folder");
        }
        finally { Links.Clean(dir); }
    }

    [Fact]
    public void While_The_Service_Writes_Its_Status_File_The_Offline_Service_Shows_It_Watching_In_The_Service()
    {
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.DryRun, Rules = new[] { Rule("r1", ScoutModes.DryRun, new[] { "mimikatz.exe" }, Step("s1", ScoutActions.Log)) } });
        seam.ServiceReports();
        var vm = seam.View(seam.Offline);

        Assert.Equal("SCOUT: dry run (1 rule)", vm.StatusBarText);
        Assert.Equal("Scout runs in the BruceEDR service.", vm.HeaderText);
    }

    [Fact]
    public void A_Status_File_Older_Than_Two_Minutes_Is_Not_Watching_Whatever_It_Says()
    {
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.DryRun, Rules = new[] { Rule("r1", ScoutModes.DryRun, new[] { "mimikatz.exe" }, Step("s1", ScoutActions.Log)) } });
        seam.ServiceReports(DateTime.UtcNow.AddMinutes(-3));
        var vm = seam.View(seam.Offline);

        Assert.Equal("SCOUT: NOT WATCHING", vm.StatusBarText);
        Assert.StartsWith("NOT watching: no engine is running", vm.HeaderText);
    }

    // -------------------------------------------------------------- item 2: running processes for the arming confirmation
    [Fact]
    public void The_Arming_Confirmation_Lists_What_The_Engines_Own_Process_Reader_Finds()
    {
        var scout = new ScoutConfig { Mode = ScoutModes.Armed, Rules = new[] { Rule("dumpers", ScoutModes.DryRun, new[] { "mimikatz.exe" }, Step("s1", ScoutActions.Kill)) } };
        using var seam = new Seam(scout);
        seam.Rig.Reader.List.Add(new ScoutRunningProcess(4816, "mimikatz.exe", @"C:\Users\x\Downloads\MIMIKATZ.EXE", DateTime.UtcNow));
        seam.Rig.Reader.List.Add(new ScoutRunningProcess(10, "notepad.exe", @"C:\Windows\notepad.exe", DateTime.UtcNow));
        var vm = seam.View(ScoutService.ForEngine(seam.Rig.Engine, "test"));
        vm.SetRuleMode(vm.SelectedRule!, ScoutModes.Armed);

        Assert.False(vm.Save());                                         // it asks first

        var info = Assert.Single(vm.PendingArm!.Rules);
        Assert.Equal(new[] { "pid 4816  mimikatz.exe" }, info.Running);
        Assert.Empty(seam.Rig.Act.Calls);                               // listing acts on nothing
    }

    [Fact]
    public void When_The_Engine_Cannot_List_Processes_The_Confirmation_Says_It_Could_Not_Instead_Of_None()
    {
        var scout = new ScoutConfig { Mode = ScoutModes.Armed, Rules = new[] { Rule("dumpers", ScoutModes.DryRun, new[] { "mimikatz.exe" }, Step("s1", ScoutActions.Kill)) } };
        using var seam = new Seam(scout);
        seam.Rig.Reader.Problem = "access denied";
        var vm = seam.View(ScoutService.ForEngine(seam.Rig.Engine, "test"));
        vm.SetRuleMode(vm.SelectedRule!, ScoutModes.Armed);
        vm.Save();

        var info = Assert.Single(vm.PendingArm!.Rules);
        Assert.True(info.ScanFailed);
        Assert.False(info.NothingRunning);
        Assert.Equal("access denied", info.ScanProblem);
    }

    [Fact]
    public void The_Wiring_Hands_The_Tab_The_Engines_Service_Or_The_Offline_One()
    {
        string wiring = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Services", "ScoutWiring.cs"));
        Assert.Contains("ForEngine(Composition engine) => engine.Scout;", wiring);
        Assert.Contains("ScoutService.Offline(configPath, OfflineCaller)", wiring);
    }
}
