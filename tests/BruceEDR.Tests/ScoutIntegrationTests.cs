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
            Offline = ScoutService.Offline(ConfigPath, Rig.Paths, ScoutUnlockCommand.Handler(Rig.Act), Rig.Password, "the desktop app", installDirectory: Rig.Dir);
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
            var svc = ScoutService.Offline(config, paths, ScoutUnlockCommand.Handler(new FakeScoutActuators()), new PasswordUnlockFactor(paths, 1000), "the desktop app");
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
        Assert.Equal("Scout runs in the BruceEDRScout service.", vm.HeaderText);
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
        var vm = seam.View(ScoutEngineService.For(seam.Rig.Engine, "test"));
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
        var vm = seam.View(ScoutEngineService.For(seam.Rig.Engine, "test"));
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

    // -------------------------------------------------------------- item 8: where the engine runs, and as whom
    [Theory]
    [InlineData(ScoutEngineHosts.Service, "Scout runs in the BruceEDRScout service.", "SYSTEM", "SYSTEM", "SYSTEM")]
    [InlineData(ScoutEngineHosts.App, "Scout runs in this app.", "ADMINISTRATOR", "the signed-in administrator", "the signed-in administrator")]
    [InlineData(ScoutEngineHosts.Console, "Scout runs in a companion console (BruceEDR.Scout.exe --console).", "ADMINISTRATOR",
        "the administrator who started the console", "the administrator who started the console")]
    public void Each_Engine_Host_Is_Named_Exactly_And_So_Is_The_Account_Its_Commands_Run_As(string host, string header, string chip, string phrase, string engineAccount)
    {
        Assert.Equal(engineAccount, ScoutText.Account(host));

        var scout = new ScoutConfig { Mode = ScoutModes.DryRun, AllowCustomCommands = true, Rules = new[] { Rule("r1", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Log)) } };
        using var seam = new Seam(scout);
        seam.Rig.EngineHost = host;
        seam.Rig.Restart();
        var vm = seam.View(ScoutEngineService.For(seam.Rig.Engine, "test"));

        Assert.Equal(host, vm.Status.EngineHost);
        Assert.Equal(header, vm.HeaderText);
        Assert.Equal(chip, vm.AccountShort);
        Assert.Equal(phrase, vm.AccountPhrase);
        Assert.StartsWith("CUSTOM COMMANDS: " + chip, vm.CustomChipText);
        Assert.Contains("CUSTOM COMMANDS: " + chip, ScoutText.Status(vm.Status));   // the console's own status says the same
    }

    [Fact]
    public void Where_The_Hosting_Code_Says_Scout_Runs_Is_One_Of_The_Three_Names_The_App_Knows()
    {
        // The engine runs in the Scout companion, which is never inside the desktop app: SYSTEM under its service, the administrator in a console.
        string companion = File.ReadAllText(TeachingFixtures.RepoFile("Companions", "BruceEDR.Scout", "ScoutCompanion.cs"));
        Assert.Contains("IsSystem() ? ScoutEngineHosts.Service : ScoutEngineHosts.Console", companion);
    }

    [Theory]
    [InlineData("")]
    [InlineData("the BruceEDR service")]
    [InlineData("THIS APP (ADMINISTRATOR)")]
    public void An_Engine_Host_The_App_Does_Not_Know_Names_Both_Accounts_Rather_Than_Guess(string host)
    {
        using var seam = new Seam(new ScoutConfig());
        var fake = new FakeScoutService { StatusValue = new ScoutStatus { Watching = true, EngineHost = host } };
        var vm = seam.View(fake);
        Assert.Equal("SYSTEM OR ADMINISTRATOR", vm.AccountShort);
        Assert.Equal("SYSTEM or the signed-in administrator", vm.AccountPhrase);
        Assert.Equal("SYSTEM (under the service) or the signed-in administrator (under the app)", ScoutText.Account(host));
    }

    // -------------------------------------------------------------- item 9: what a RunCommand dry run shows
    private static ScoutConfig CommandRule(string name) => new()
    {
        Mode = ScoutModes.DryRun, AllowHostActions = true, AllowCustomCommands = true,
        Rules = new[]
        {
            Rule("collect", ScoutModes.DryRun, new[] { name },
                new ScoutStepConfig { Id = "s1", Action = ScoutActions.RunCommand, Command = "collect.ps1", Arguments = new[] { "-Quick", "two words" }, TimeoutSeconds = 45 })
        }
    };

    private static string Between(string text, string from, string to)
    {
        int a = text.IndexOf(from, StringComparison.Ordinal);
        Assert.True(a >= 0, $"'{from}' not in: {text}");
        int b = text.IndexOf(to, a + from.Length, StringComparison.Ordinal);
        return b < 0 ? text[(a + from.Length)..] : text[(a + from.Length)..b];
    }

    [Theory]
    [InlineData(ScoutEngineHosts.Service, "SYSTEM")]
    [InlineData(ScoutEngineHosts.App, "the signed-in administrator")]
    [InlineData(ScoutEngineHosts.Console, "the administrator who started the console")]
    public void Test_This_Rule_Shows_The_Program_Arguments_Account_And_File_Check_Of_A_RunCommand_Step(string host, string account)
    {
        const string name = "mimi&kat%z.exe";                     // a matched name with cmd metacharacters in it
        using var seam = new Seam(CommandRule(name));
        string script = Path.Combine(seam.Rig.Dir, "scout", "commands", "collect.ps1");
        Directory.CreateDirectory(Path.GetDirectoryName(script)!);
        File.WriteAllText(script, "Write-Output 'collected'");
        string sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(script)));
        seam.Rig.EngineHost = host;
        seam.Rig.Restart();
        var svc = ScoutEngineService.For(seam.Rig.Engine, "test");
        Assert.True(svc.AcknowledgeCustomCommands(ScoutWarnings.CustomCommandsPhrase).Ok);
        var vm = seam.View(svc);

        vm.RunTest();

        var row = Assert.Single(vm.TestRows);
        Assert.Equal("Would run (dry run)", row.OutcomeText);
        string m = row.Message;
        string powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        Assert.StartsWith($"dry run: nothing is done. run {script} as {account} through {powershell}; ", m);
        Assert.Contains("; arguments: '-Quick' 'two words'; ", m);
        Assert.Contains("; timeout 45 s; ", m);
        Assert.Contains("; file check: passed, only administrators can change it; ", m);
        Assert.Contains("; SHA-256 now " + sha + ";", m);
        Assert.Contains("BRUCE_SCOUT_PROCESS_NAME=" + name, m);         // the matched name is only in the environment

        string commandLine = Between(m, "; command line: ", "; timeout");
        Assert.Contains("-NoProfile", commandLine);
        Assert.Contains("\"two words\"", commandLine);
        Assert.DoesNotContain("mimi", commandLine);
        Assert.DoesNotContain("matched program", commandLine);
        Assert.DoesNotContain("mimi", Between(m, "nothing is done. run ", "; command line: "));   // nor in the program or the arguments
        Assert.Empty(seam.Rig.Act.FakeLaunch.Plans);                         // nothing was started
    }

    [Fact]
    public void A_RunCommand_Step_A_Switch_Skips_Still_Shows_What_It_Would_Run_And_A_Failed_File_Check_Says_So()
    {
        using var seam = new Seam(CommandRule("a.exe"));
        seam.Rig.CommandProblem = "a standard account can change it: BUILTIN\\Users can write the folder";
        var vm = seam.View(ScoutEngineService.For(seam.Rig.Engine, "test"));   // custom commands not acknowledged

        vm.RunTest();

        var row = Assert.Single(vm.TestRows);
        Assert.Equal("Skipped", row.OutcomeText);
        Assert.Contains("not acknowledged", row.Message);
        Assert.Contains("; once allowed it would run " + Path.Combine(seam.Rig.Dir, "scout", "commands", "collect.ps1") + " as SYSTEM", row.Message);
        Assert.Contains("file check: FAILED, a standard account can change it: BUILTIN\\Users can write the folder, so the step would be refused when it runs", row.Message);
        Assert.Empty(seam.Rig.Act.FakeLaunch.Plans);
    }

    // -------------------------------------------------------------- item 7: lockdown drift, engine lines to banner
    [Fact]
    public void The_Lockdown_Banner_Shows_The_Engines_Drift_Lines_And_Marks_The_One_Scout_Stopped_Reapplying()
    {
        var scout = new ScoutConfig
        {
            Mode = ScoutModes.Armed, AllowHostActions = true,
            Rules = new[] { Rule("cut", ScoutModes.Armed, new[] { "a.exe" }, Step("s1", ScoutActions.NetworkCut)) }
        };
        using var seam = new Seam(scout);
        seam.Rig.Start(1, "a.exe", DateTime.UtcNow.AddSeconds(-1));
        seam.Rig.WaitRuns(1);
        var guid = Guid.Parse("11111111-1111-1111-1111-111111111111");
        void UndoByHand() { lock (seam.Rig.Act.DisabledAdapters) seam.Rig.Act.DisabledAdapters.Remove(guid); seam.Rig.Engine.Lockdown.CheckDrift(reapply: true); }
        var vm = seam.View(ScoutEngineService.For(seam.Rig.Engine, "test"));

        UndoByHand();
        UndoByHand();
        vm.RefreshStatus();

        Assert.True(vm.ShowLockdown);
        Assert.True(vm.HasDrift);
        var line = Assert.Single(vm.DriftLines);
        Assert.Equal("network adapter 'Ethernet0' was re-enabled by hand; Scout re-applied it 2 times", line.Text);
        Assert.False(line.Stopped);
        Assert.False(vm.DriftStopped);

        for (int i = 0; i < 4; i++) UndoByHand();
        vm.RefreshStatus();

        line = Assert.Single(vm.DriftLines);
        Assert.Equal("lockdown keeps being undone: Scout stopped re-applying network adapter 'Ethernet0' disabled", line.Text);
        Assert.True(line.Stopped);
        Assert.True(vm.DriftStopped);
    }

    // -------------------------------------------------------------- what is shown is what runs
    private static ScoutRuleConfig ArmedRule(string id = "r1", params ScoutStepConfig[] steps)
        => Rule(id, ScoutModes.Armed, new[] { "a.exe" }, steps.Length > 0 ? steps : new[] { Step("s1", ScoutActions.Kill) });

    /// <summary>Writes the file as if it was saved a while ago, so a running Scout has had its time to take it over.</summary>
    private static void SaveEarlier(Seam seam, Action<BruceConfig> change)
    {
        var cfg = ConfigLoader.Load(seam.ConfigPath);
        change(cfg);
        ConfigLoader.Save(cfg, seam.ConfigPath);
        File.SetLastWriteTimeUtc(seam.ConfigPath, DateTime.UtcNow.AddMinutes(-1));
    }

    [Fact]
    public void A_Running_Scout_That_Refused_The_Saved_File_Is_Shown_As_It_Runs_And_The_Difference_Is_Said()
    {
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.Armed, Rules = new[] { ArmedRule() } });
        SaveEarlier(seam, c => { c.Scout.Mode = ScoutModes.Off; c.Scout.Rules = Array.Empty<ScoutRuleConfig>(); });   // refused by the engine: it keeps its armed rule
        seam.ServiceReports();

        var status = seam.Offline.Status();
        Assert.Equal(ScoutModes.Armed, status.Mode);
        Assert.Equal(1, status.ArmedRules);
        Assert.Contains(status.Problems, p => p.Contains("has not taken over the saved settings"));
        Assert.Contains("ARMED (1 rule)", seam.View(seam.Offline).StatusBarText);

        // With no Scout reporting, the file is all there is, and there is nothing to compare it with.
        seam.ServiceReports(DateTime.UtcNow.AddMinutes(-10));
        status = seam.Offline.Status();
        Assert.Equal(ScoutModes.Off, status.Mode);
        Assert.DoesNotContain(status.Problems, p => p.Contains("has not taken over"));
    }

    [Fact]
    public void A_File_That_Says_Armed_Does_Not_Make_A_Scout_In_Dry_Run_Look_Armed_And_Agreement_Is_Not_A_Problem()
    {
        var rule = ArmedRule();
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.DryRun, Rules = new[] { rule } });
        SaveEarlier(seam, _ => { });
        seam.ServiceReports();
        Assert.DoesNotContain(seam.Offline.Status().Problems, p => p.Contains("has not taken over"));

        SaveEarlier(seam, c => c.Scout.Mode = ScoutModes.Armed);
        var status = seam.Offline.Status();
        Assert.Equal(0, status.ArmedRules);
        Assert.Equal(1, status.DryRunRules);
        Assert.Contains(status.Problems, p => p.Contains("has not taken over"));
    }

    [Fact]
    public void The_Starter_Rules_Count_Also_When_No_Scout_Reports()
    {
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.DryRun, LoadStarterRules = true });
        Directory.CreateDirectory(Path.Combine(seam.Rig.Dir, "scout"));
        File.WriteAllText(Path.Combine(seam.Rig.Dir, "scout", "starter-rules.json"),
            "{\"rules\":[{\"id\":\"starter\",\"mode\":\"dryrun\",\"names\":[\"x.exe\",\"y.exe\"],\"steps\":[{\"id\":\"s1\",\"action\":\"Log\"}]}]}");
        var status = seam.Offline.Status();
        Assert.Equal(1, status.DryRunRules);
        Assert.Equal(2, status.Names);
    }

    // -------------------------------------------------------------- the tab reads the file as the engine does
    private sealed class NothingRuns : IScoutRunningProcessSource
    {
        public ScoutRunningScan Find(IReadOnlyCollection<string> names) => ScoutRunningScan.Found(Array.Empty<ScoutRunningProcess>());
    }

    private static ScoutViewModel Quiet(Seam seam)
    {
        var vm = seam.View(seam.Offline);
        vm.ProcessSource = new NothingRuns();
        return vm;
    }

    [Fact]
    public void Capitals_The_Engine_Accepts_Are_Known_To_The_Tab_And_Arming_Asks_And_Names_The_Steps()
    {
        var rule = ArmedRule("dumpers", Step("s1", "kill"), Step("s2", "networkcut"), Step("s3", "poweroff"), Step("s4", "Teleport"));
        rule.Mode = "Armed";
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.DryRun, AllowHostActions = true, Rules = new[] { rule } });
        var vm = Quiet(seam);

        var row = vm.SelectedRule!;
        Assert.True(row.IsArmed);
        Assert.Equal(new[] { ScoutActions.Kill, ScoutActions.NetworkCut, ScoutActions.PowerOff, "Teleport" }, row.Steps.Select(s => s.Action));
        Assert.True(row.HasHostSteps);
        Assert.Equal(new[] { true, true }, new[] { vm.BuildArmRequest().Rules[0].HostSteps.Any(h => h.Contains("Step 2")), vm.BuildArmRequest().Rules[0].HostSteps.Any(h => h.Contains("Step 3")) });

        row.RemoveStep(row.Steps[3]);
        vm.SetGlobalMode(ScoutModes.Armed);
        Assert.False(vm.Save());
        Assert.NotNull(vm.PendingArm);
    }

    [Fact]
    public void An_Error_On_A_Step_Without_An_Id_Is_Shown_On_The_Rule_And_Stops_The_Save()
    {
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.DryRun, Rules = new[] { Rule("by-hand", ScoutModes.DryRun, new[] { "a.exe" }, Step("", ScoutActions.Log)) } });
        var vm = Quiet(seam);

        Assert.Contains(vm.SelectedRule!.Issues, i => i.IsError && i.Message.Contains("no id"));
        Assert.True(vm.ProblemCount > 0);
        vm.SelectedRule.Note = "an edit";
        Assert.False(vm.Save());
        Assert.True(vm.MessageIsError);
    }

    [Fact]
    public void A_Saved_File_That_The_Running_Programs_Refuse_Is_Not_Reported_As_Applied()
    {
        // Two ids that are one to the loader, behind a check that lets them pass: the file is judged by the loader, as in every program.
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.DryRun, Rules = new[] { Rule("r1", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Log), Step("s1 ", ScoutActions.Log)) } });
        Assert.Contains(ConfigLoader.Load(seam.ConfigPath).Issues, i => i.IsError);
        var vm = seam.View(new FakeScoutService());
        vm.SelectedRule!.Note = "an edit";

        Assert.True(vm.Save(), vm.Message);
        Assert.True(vm.MessageIsError);
        Assert.Contains("refuse this file", vm.Message);
    }

    [Fact]
    public void Rules_Added_To_The_File_By_Hand_Show_Up_And_A_Save_Never_Undoes_Them()
    {
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.DryRun, Rules = new[] { Rule("one", ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.Log)) } });
        var vm = Quiet(seam);
        SaveEarlier(seam, c => c.Scout.Rules = c.Scout.Rules.Append(Rule("two", ScoutModes.DryRun, new[] { "b.exe" }, Step("s1", ScoutActions.Log))).ToArray());
        vm.RefreshStatus();
        Assert.Equal(new[] { "one", "two" }, vm.Rules.Select(r => r.Id));

        // With an edit that is not saved, the page keeps the edit and refuses to write over the file.
        vm.Rules[1].Note = "an edit";
        SaveEarlier(seam, c => { c.Scout.Rules[0].Mode = ScoutModes.Armed; c.Response.Mode = ResponseModes.Monitor; });
        File.SetLastWriteTimeUtc(seam.ConfigPath, DateTime.UtcNow.AddMinutes(-2));
        vm.RefreshStatus();
        Assert.Equal("an edit", vm.Rules[1].Note);
        Assert.False(vm.Save());
        Assert.Contains("changed outside this page", vm.Message);
        Assert.Equal(ScoutModes.Armed, ConfigLoader.Load(seam.ConfigPath).Scout.Rules[0].Mode);

        Assert.True(vm.LoadFromDisk());
        Assert.True(vm.Rules[0].IsArmed);
    }

    [Fact]
    public void Renaming_An_Armed_Rule_Asks_Because_Scout_Treats_It_As_A_New_One()
    {
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.Armed, Rules = new[] { ArmedRule() } });
        var vm = Quiet(seam);
        vm.SelectedRule!.Id = "R1";   // only the capitals: the same rule to the engine
        Assert.True(vm.Save(), vm.Message);
        vm.SelectedRule!.Id = "renamed";
        Assert.False(vm.Save());
        Assert.NotNull(vm.PendingArm);
        Assert.True(vm.ConfirmArm(), vm.Message);
        Assert.Equal("renamed", ConfigLoader.Load(seam.ConfigPath).Scout.Rules.Single().Id);
    }

    [Fact]
    public void Recent_Triggers_Follow_A_Run_That_Was_Still_Going_When_It_Was_First_Read()
    {
        using var seam = new Seam(new ScoutConfig { Mode = ScoutModes.Armed, AllowHostActions = true, Rules = new[] { ArmedRule("r1", Step("s1", ScoutActions.Log), Step("s2", ScoutActions.Kill)) } });
        var vm = Quiet(seam);
        int reads = 0;
        // The page looks while the second step runs.
        seam.Rig.Act.OnCall = c => { if (c.StartsWith("Kill")) { vm.RefreshStatus(); reads++; } };
        seam.Rig.Start(1, "a.exe", DateTime.UtcNow.AddSeconds(-1));
        seam.Rig.WaitRuns(1);
        Assert.Equal(1, reads);
        Assert.NotEqual(ScoutStepOutcome.Done, vm.History.Single().Run.Steps[1].Outcome);
        vm.History.Single().IsExpanded = true;

        vm.RefreshStatus();

        Assert.Equal(new[] { ScoutStepOutcome.Done, ScoutStepOutcome.Done }, vm.History.Single().Run.Steps.Select(s => s.Outcome));
        Assert.True(vm.History.Single().IsExpanded);
        var row = vm.History.Single();
        vm.RefreshStatus();
        Assert.Same(row, vm.History.Single());   // nothing changed, so the list is left alone
    }

    // -------------------------------------------------------------- the pickers use the engine's own choices
    [Fact]
    public void The_Adapter_And_Command_Pickers_Ask_The_Engines_Own_Selection_And_Checks()
    {
        string sources = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "Services", "ScoutSources.cs"));
        // The kind of adapter is still the engine's choice; only "switched on now" is left out of it, so a disabled one is offered.
        Assert.Contains("ScoutAdapterPicker.Choices(ScoutAdapterList.Read(pnpIds: false), PnpAdapters())", sources);
        string picker = File.ReadAllText(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui", "ViewModels", "ScoutEditor", "ScoutSources.cs"));
        Assert.Contains("ScoutChoices.AdaptersToCut(all.Select(a => a with { AdminUp = true }), null, out _)", picker);
        Assert.Contains("ScoutChoices.CutTypes.Contains(r.InterfaceType)", picker);
        Assert.Contains("ScoutCommandPath.CommandsFolder(AppContext.BaseDirectory)", sources);
        Assert.Contains("ScoutCommandPath.ShapeProblem(name) ?? ScoutCommandPath.MachineProblem(", sources);
        // No second opinion of its own: the app's old ways of choosing adapters and checking files are gone.
        Assert.DoesNotContain("NetworkInterface.", sources);
        Assert.DoesNotContain("KernelPolicy.WriteRisk", sources);
        Assert.DoesNotContain("\".ps1\"", sources);
    }

    // -------------------------------------------------------------- item 5: the power-off acknowledgement, held back, re-arm
    private static ScoutConfig PowerOffRule(string id = "lab-tripwire")
        => new() { Mode = ScoutModes.DryRun, Rules = new[] { Rule(id, ScoutModes.DryRun, new[] { "a.exe" }, Step("s1", ScoutActions.PowerOff)) } };

    [Fact]
    public void Every_Consequence_The_Modal_Shows_Is_The_Contracts_Text_For_Every_Boot_Limit()
    {
        using var seam = new Seam(PowerOffRule());
        var vm = seam.View(seam.Offline);
        var rule = vm.SelectedRule!;
        for (int limit = ScoutLimits.BootLoopLimit.Min; limit <= ScoutLimits.BootLoopLimit.Max; limit++)
        {
            rule.BootLoopLimitText = limit.ToString(System.Globalization.CultureInfo.InvariantCulture);
            vm.RequestPowerOffOnRunningMatch(rule, true);
            var shown = vm.PowerOffModal!.Consequences.Select(c => c.Text).ToArray();
            var contract = Enumerable.Range(0, ScoutWarnings.PowerOffStages.Count).Select(i => ScoutWarnings.PowerOffStageText(i, limit)).ToArray();
            Assert.Equal(contract, shown);
            Assert.Equal(contract.Length, vm.PowerOffModal.Count);
            vm.CancelPowerOff();
        }

        // No screen file keeps its own copy of the words.
        foreach (var file in Directory.GetFiles(TeachingFixtures.RepoFile("gui", "BruceEDR.Gui"), "*.*", SearchOption.AllDirectories)
                     .Where(f => (f.EndsWith(".cs") || f.EndsWith(".xaml")) && !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar)
                                 && !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar)))
        {
            string text = File.ReadAllText(file);
            Assert.DoesNotContain("Unsaved work in every program is lost", text);
            Assert.DoesNotContain("rename it to a watched name and power this machine off", text);
            Assert.DoesNotContain("Scout held back power-off for", text);
        }
    }

    [Fact]
    public void The_Modals_Four_Ticks_Record_The_Engines_Acknowledgement()
    {
        using var seam = new Seam(PowerOffRule());
        var vm = seam.View(seam.Offline);
        var rule = vm.SelectedRule!;
        Assert.False(new ScoutPowerOffAckStore(seam.Rig.Paths).IsAcknowledged);

        vm.RequestPowerOffOnRunningMatch(rule, true);
        foreach (var c in vm.PowerOffModal!.Consequences) c.IsTicked = true;
        Assert.True(vm.ConfirmPowerOff(), vm.Message);

        Assert.True(rule.PowerOffOnRunningMatch);
        Assert.True(new ScoutPowerOffAckStore(seam.Rig.Paths).IsAcknowledged);
        Assert.True(seam.Offline.Status().PowerOffAcknowledged);
    }

    [Fact]
    public void A_Rule_The_Engine_Holds_Back_Shows_The_Engines_Banner_And_Rearm_Clears_It_In_The_Engine()
    {
        using var seam = new Seam(PowerOffRule("lab-tripwire"));
        Directory.CreateDirectory(seam.Rig.Paths.Root);
        var hold = new ScoutBootLoop.Hold { RuleId = "lab-tripwire", Count = 3, SinceUtc = DateTime.UtcNow };
        File.WriteAllBytes(Path.Combine(seam.Rig.Paths.Root, "poweroffs.json"), ScoutJson.Bytes(new ScoutBootLoop.Log { Held = new[] { hold } }));
        var vm = seam.View(seam.Offline);

        var row = Assert.Single(vm.HeldBack);
        Assert.Equal(ScoutBootLoop.Banner(hold), row.Text);                      // the engine's words, as they are
        Assert.Equal("lab-tripwire", row.RuleId);
        Assert.Equal(3, row.Boots);
        Assert.True(vm.RearmCommand.CanExecute(row));

        vm.RearmCommand.Execute(row);

        Assert.False(new ScoutBootLoop(seam.Rig.Paths).IsHeld("lab-tripwire"));
        Assert.Empty(vm.HeldBack);
        Assert.False(vm.MessageIsError, vm.Message);
    }

    [Theory]
    [InlineData("r1")]
    [InlineData("dumpers: the old ones")]
    [InlineData("x-1.2_3")]
    public void The_Held_Back_Line_Gives_Back_Exactly_The_Rule_It_Was_Written_For(string ruleId)
    {
        string line = ScoutBootLoop.Banner(new ScoutBootLoop.Hold { RuleId = ruleId, Count = 4 });
        var row = new ScoutHoldRow(line);
        Assert.Equal(ruleId, row.RuleId);
        Assert.Equal(4, row.Boots);
    }

    [Fact]
    public void A_Held_Back_Line_That_Does_Not_Fit_The_Contracts_Words_Gets_No_Rearm_Button()
    {
        using var env = new Seam(PowerOffRule());
        var vm = env.View(env.Offline);
        var row = new ScoutHoldRow("Scout held back power-off for r1 because of something else");
        Assert.Equal("", row.RuleId);
        Assert.False(vm.RearmCommand.CanExecute(row));
        Assert.False(vm.Rearm(row));
    }
}
