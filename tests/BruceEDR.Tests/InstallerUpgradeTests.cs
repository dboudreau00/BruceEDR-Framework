using System.Xml.Linq;
using BruceEDR.Activity;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What an MSI upgrade does to a PC. The package is not built or run here (installing it on a development PC is out of the
/// question), so these read installer/Package.wxs as XML and hold it to what the owner needs: an upgrade must not leave the
/// PC without the service it had, and an install over an older copy must replace the rule packs it ships. The built MSI's
/// tables were read back with the Windows Installer COM API, and the checks to run on a VM are in the hand-back.
/// </summary>
public class InstallerUpgradeTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";

    [Theory]
    [InlineData("Scout")]
    [InlineData("Forwarder")]
    [InlineData("AvBridge")]
    public void Optional_Services_Share_Runtime_And_Install_On_Upgrade(string name)
    {
        var doc = Package();
        var feature = doc.Descendants(Wix + "Feature").Single(x => Attr(x, "Id") == name);
        Assert.Equal("Package", feature.Parent!.Name.LocalName);     // a feature of its own, not a child of a group (#105, InstallerLookTests)
        if (name == "AvBridge")
        {
            // Selected on every install (decision D6): the shipped config's Defender detections and second opinion need it.
            Assert.Equal("1", Attr(feature, "Level"));
            Assert.Null(feature.Element(Wix + "Level"));
        }
        else
        {
            Assert.Equal("2", Attr(feature, "Level"));
            Assert.Equal("WIX_UPGRADE_DETECTED", Attr(feature.Element(Wix + "Level")!, "Condition"));
        }
        Assert.Equal("SharedRuntime", Attr(feature.Element(Wix + "ComponentGroupRef")!, "Id"));
        Assert.Equal(4, feature.Elements(Wix + "ComponentRef").Count());
        var actions = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom");
        foreach (string verb in new[] { "Pause", "Resume" })
        {
            string id = verb + name + "Service";
            string condition = Attr(actions.Single(x => Attr(x, "Action") == id), "Condition");
            Assert.Contains("REINSTALL~=\"ALL\"", condition);
            Assert.Contains("!" + name + "=3", condition);
            Assert.Equal(condition, Attr(doc.Descendants(Wix + "SetProperty").Single(x => Attr(x, "Id") == id), "Condition"));
        }
        CheckRepairRollback(doc, "Rollback" + name + "Repair", "Pause" + name + "Service", "Resume" + name + "Service");
        var install = actions.Single(x => Attr(x, "Action") == "Install" + name + "Service");
        Assert.Equal("InstallFiles", Attr(install, "After"));
        Assert.Contains("&" + name + "=3", Attr(install, "Condition"));
        var remove = actions.Single(x => Attr(x, "Action") == "Remove" + name + "Service");
        Assert.Equal("RemoveFiles", Attr(remove, "Before"));
        Assert.Contains("&" + name + "=2", Attr(remove, "Condition"));
        Assert.Equal("check", Attr(CustomAction(doc, "CheckScoutRemoval"), "Return"));
    }

    private static void CheckRepairRollback(XDocument doc, string rollback, string stop, string restore)
    {
        var actions = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom");
        var undo = actions.Single(x => Attr(x, "Action") == rollback);
        var pause = actions.Single(x => Attr(x, "Action") == stop);
        XElement Command(string id) => doc.Descendants(Wix + "SetProperty").Single(x => Attr(x, "Id") == id);
        Assert.Equal("rollback", Attr(CustomAction(doc, rollback), "Execute"));
        Assert.Equal(stop, Attr(undo, "Before"));
        Assert.Equal(Attr(pause, "Condition"), Attr(undo, "Condition"));
        Assert.Equal(Attr(undo, "Condition"), Attr(Command(rollback), "Condition"));
        // The same command, but for the word that lets an install take a service of another folder over: an undo never does.
        Assert.Equal(Attr(Command(restore), "Value").Replace(" --take-over [BruceNoUndoArg]", ""), Attr(Command(rollback), "Value"));
    }

    // ------------------------------------------------------------ D6: the antivirus bridge on a fresh install

    [Fact]
    public void A_fresh_install_selects_the_antivirus_bridge_and_an_upgrade_keeps_the_choice_the_PC_had()
    {
        var doc = Package();
        XElement Feature(string id) => doc.Descendants(Wix + "Feature").Single(x => Attr(x, "Id") == id);

        // The shipped config switches on Microsoft Defender's detections and the second opinion, which only the bridge does
        // (AvBridgeNotice): a package that leaves the bridge out by default ships a config that silently does nothing.
        var shipped = BruceEDR.Configuration.ConfigLoader.Load(TeachingFixtures.RepoFile("bruce.config.json"));
        Assert.NotEmpty(BruceEDR.Security.AvBridgeNotice.Wanted(shipped.Integrations));
        Assert.Equal("1", Attr(Feature("AvBridge"), "Level"));
        Assert.DoesNotContain(doc.Descendants(Wix + "Property"), p => Attr(p, "Id") == "INSTALLLEVEL");

        // Scout and the Forwarder stay out of a fresh install; nothing in the shipped config needs them.
        foreach (string optional in new[] { "Scout", "Forwarder" })
        {
            Assert.Equal("2", Attr(Feature(optional), "Level"));
            Assert.Equal("1", Attr(Feature(optional).Element(Wix + "Level")!, "Value"));
        }
        Assert.False(shipped.Telemetry.Syslog.Enabled || shipped.Telemetry.Webhook.Enabled);
        Assert.Equal(BruceEDR.Configuration.ScoutModes.Off, shipped.Scout.Mode);

        // An upgrade keeps what the PC had: MigrateFeatureStates (WiX MajorUpgrade, MigrateFeatures defaults to yes) sets each
        // feature of the new package to its state in the installed one, so a 3.10.1 install without the bridge stays without it.
        var upgrade = Assert.Single(doc.Descendants(Wix + "MajorUpgrade"));
        Assert.Null(upgrade.Attribute("MigrateFeatures"));

        // The service follows the feature: installed and started when the feature is being installed and was not there before
        // (a fresh install, an upgrade that keeps it, a feature added later), removed when only the feature is removed.
        var actions = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").ToList();
        Assert.Equal("NOT (!AvBridge=3) AND &AvBridge=3", Attr(actions.Single(a => Attr(a, "Action") == "InstallAvBridgeService"), "Condition"));
        Assert.Equal("!AvBridge=3 AND &AvBridge=2", Attr(actions.Single(a => Attr(a, "Action") == "RemoveAvBridgeService"), "Condition"));
        Assert.EndsWith("BruceEDR.AvBridge.exe\" --install --take-over [BruceUpgradeInstallArg] [BruceNoUndoArg]",
            Attr(doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == "InstallAvBridgeService"), "Value"));
    }

    private static XDocument Package() => XDocument.Load(TeachingFixtures.RepoFile("installer", "Package.wxs"));

    private static string Attr(XElement e, string name) => (string?)e.Attribute(name) ?? "";

    private static XElement CustomAction(XDocument doc, string id)
        => doc.Descendants(Wix + "CustomAction").Single(c => Attr(c, "Id") == id);

    // ------------------------------------------------------------ F21: the service comes back

    [Fact]
    public void The_Package_Reads_Whether_The_Service_Existed_Before_The_Old_Product_Is_Removed()
    {
        var prop = Package().Descendants(Wix + "Property").Single(p => Attr(p, "Id") == "BRUCE_SERVICE_PATH");
        var search = prop.Elements(Wix + "RegistrySearch").First();

        // AppSearch runs before MajorUpgrade's RemoveExistingProducts, so this is the state the PC was in when the upgrade began.
        Assert.Equal("HKLM", Attr(search, "Root"));
        Assert.Equal(@"SYSTEM\CurrentControlSet\Services\BruceEDR", Attr(search, "Key"));
        Assert.Equal("ImagePath", Attr(search, "Name"));
        Assert.Equal("always64", Attr(search, "Bitness"));
        Assert.Equal("yes", Attr(prop, "Secure"));   // read client side, used by an elevated deferred action

        // A service with another name is found by the note the install command leaves (ServiceConfigTests has the other half).
        var other = Assert.Single(prop.Elements(Wix + "RegistrySearch").Skip(1));
        Assert.Equal(("HKLM", "always64"), (Attr(other, "Root"), Attr(other, "Bitness")));
        Assert.Equal(BruceEDR.Companions.RegistryServiceMemory.KeyPath, Attr(other, "Key"));
        Assert.Equal(BruceEDR.Hosting.ServiceConfigRecord.OtherNameValue, Attr(other, "Name"));
    }

    [Fact]
    public void After_The_Files_Are_In_Place_An_Upgrade_Runs_Install_Again_When_The_Service_Existed()
    {
        var doc = Package();
        var action = CustomAction(doc, "RestoreBruceService");
        Assert.Equal("WixQuietExec", Attr(action, "DllEntry"));
        Assert.Equal("deferred", Attr(action, "Execute"));
        Assert.Equal("no", Attr(action, "Impersonate"));    // as SYSTEM, like the removal
        Assert.Equal("ignore", Attr(action, "Return"));     // never fatal: the install command says what it could not do

        var set = doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == "RestoreBruceService");
        // after-upgrade: a service that had a config of its own keeps it (ServiceConfigTests). take-over: one of another folder is noted first
        // (ServiceUndoTests).
        Assert.Equal("\"[InstallDir]BruceEDR.exe\" --install --no-pause --after-upgrade --take-over [BruceNoUndoArg]", Attr(set, "Value").Replace("&quot;", "\""));
        Assert.Equal("execute", Attr(set, "Sequence"));

        var step = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").Single(c => Attr(c, "Action") == "RestoreBruceService");
        Assert.Equal("InstallFiles", Attr(step, "After"));
        // When the service existed and this is an install, or a repair (which removed it first, below); an uninstall must
        // leave it removed.
        Assert.Equal("BRUCE_SERVICE_PATH AND (NOT Installed OR (REINSTALL AND NOT REMOVE~=\"ALL\"))", Attr(step, "Condition").Replace("&quot;", "\""));
        Assert.Equal(Attr(step, "Condition"), Attr(set, "Condition"));
    }

    [Fact]
    public void A_Repair_Stops_And_Removes_The_Service_Before_Its_Files_Are_Replaced()
    {
        // The 3.7.2 VM check: a repair replaced the running service's files in use and asked for a restart.
        var doc = Package();
        CheckRepairRollback(doc, "RollbackBruceRepair", "StopBruceForRepair", "RestoreBruceService");
        var action = CustomAction(doc, "StopBruceForRepair");
        Assert.Equal("deferred", Attr(action, "Execute"));
        Assert.Equal("no", Attr(action, "Impersonate"));
        Assert.Equal("ignore", Attr(action, "Return"));
        var set = doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == "StopBruceForRepair");
        Assert.Equal("\"[InstallDir]BruceEDR.exe\" --uninstall --no-pause --remember-for-upgrade", Attr(set, "Value").Replace("&quot;", "\""));
        var step = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").Single(c => Attr(c, "Action") == "StopBruceForRepair");
        Assert.Equal("RemoveFiles", Attr(step, "Before"));
        // A repair, or an install over a copy from the zip whose service runs. In an upgrade the old package takes the service away.
        Assert.Equal("BRUCE_SERVICE_PATH AND ((Installed AND REINSTALL AND NOT REMOVE~=\"ALL\") OR (NOT Installed AND NOT WIX_UPGRADE_DETECTED))", Attr(step, "Condition"));
        Assert.Equal(Attr(step, "Condition"), Attr(set, "Condition"));
    }

    [Fact]
    public void The_Package_Does_Not_Use_Restart_Manager()
    {
        // Restart Manager counted the running service's files as needing a reboot, which the package never needs.
        var prop = Package().Descendants(Wix + "Property").Single(p => Attr(p, "Id") == "MSIRESTARTMANAGERCONTROL");
        Assert.Equal("Disable", Attr(prop, "Value"));
    }

    [Fact]
    public void Removal_Still_Stops_And_Deletes_The_Service_Before_Its_Files_Go()
    {
        // Putting it back is only needed because the old package removes it first, so no file is in use when it is replaced.
        var doc = Package();
        var set = doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == "RemoveBruceService");
        Assert.Contains("--uninstall --no-pause", Attr(set, "Value"));

        var step = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").Single(c => Attr(c, "Action") == "RemoveBruceService");
        Assert.Equal("RemoveFiles", Attr(step, "Before"));
        Assert.Contains("REMOVE~=\"ALL\"", Attr(step, "Condition"));
        // The firewall clean-up stays a full-uninstall step.
        var fw = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").Single(c => Attr(c, "Action") == "RemoveBruceFirewallRules");
        Assert.Contains("NOT UPGRADINGPRODUCTCODE", Attr(fw, "Condition"));
    }

    [Fact]
    public void The_Finish_Page_Does_Not_Say_Nothing_Is_Monitored_When_The_Service_Is_Put_Back()
    {
        var doc = Package();
        var props = doc.Descendants(Wix + "Property").Where(p => Attr(p, "Id") == "WIXUI_EXITDIALOGOPTIONALCHECKBOXTEXT").ToList();
        string normal = Attr(Assert.Single(props), "Value");
        Assert.DoesNotContain("nothing is monitored", normal);
        Assert.Contains("the app monitors nothing until you press Start", normal);

        var upgraded = doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == "WIXUI_EXITDIALOGOPTIONALCHECKBOXTEXT");
        Assert.Equal("BRUCE_SERVICE_PATH", Attr(upgraded, "Condition"));
        Assert.Equal("ui", Attr(upgraded, "Sequence"));
        // The text is set before anything is installed, so it may not promise what the service does afterwards: a config that does not
        // load, or a service another program holds open, leaves the PC without it.
        Assert.Contains("check that the service you had is monitoring again", Attr(upgraded, "Value"));
        Assert.DoesNotContain("stays monitored", Attr(upgraded, "Value"));
        Assert.DoesNotContain("is put back", Attr(upgraded, "Value"));
    }

    // ------------------------------------------------------------ F5: an install over a zip copy replaces the packs

    private static IEnumerable<XElement> RemoveRows(XDocument doc)
        => doc.Descendants(Wix + "Component").Single(c => Attr(c, "Id") == "ReplaceShippedContent").Elements(Wix + "RemoveFile");

    private static string[] Shipped(string folder, string pattern)
        => Directory.GetFiles(TeachingFixtures.RepoFile(folder.Split('/')), pattern).Select(Path.GetFileName).Select(n => n!).OrderBy(n => n, StringComparer.Ordinal).ToArray();

    private static string[] Removed(XDocument doc, string directoryId)
        => RemoveRows(doc).Where(r => Attr(r, "Directory") == directoryId).Select(r => Attr(r, "Name")).OrderBy(n => n, StringComparer.Ordinal).ToArray();

    [Fact]
    public void Every_Shipped_Rule_Pack_Safe_Process_List_And_Scenario_Is_Deleted_By_Name_Before_It_Is_Written()
    {
        var doc = Package();

        // The test is the drift guard: a new pack that is not on the list would be kept stale by an install over a zip copy.
        Assert.Equal(Shipped("rules/detection", "*.json"), Removed(doc, "ShippedRulesDetectionDir"));
        Assert.Equal(Shipped("rules", "*.yar"), Removed(doc, "ShippedRulesDir"));
        Assert.Equal(Shipped("rules/sigma", "*.yml"), Removed(doc, "ShippedRulesSigmaDir"));
        Assert.Equal(Shipped("safe-processes", "*.json"), Removed(doc, "ShippedSafeProcessesDir"));
        Assert.Equal(Shipped("scout", "*.json"), Removed(doc, "ShippedScoutDir"));
        Assert.Equal(Shipped("Replay/scenarios", "*.jsonl"), Removed(doc, "ShippedScenariosDir"));
        Assert.NotEmpty(Removed(doc, "ShippedRulesDetectionDir"));
    }

    [Fact]
    public void Nothing_An_Operator_Adds_Is_Ever_Deleted_Only_Exact_Shipped_Names()
    {
        var doc = Package();
        foreach (var row in RemoveRows(doc))
        {
            string name = Attr(row, "Name");
            Assert.DoesNotContain('*', name);   // a wildcard in rules\detection would delete the packs an operator wrote
            Assert.DoesNotContain('?', name);
            Assert.Equal("install", Attr(row, "On"));   // on install only: an uninstall must not delete what other components own
        }
    }

    [Fact]
    public void The_Old_Framework_Dependent_Layout_Is_Cleaned_Up_By_Name()
    {
        var doc = Package();
        var legacy = Removed(doc, "InstallDir");

        Assert.Equal(new[]
        {
            "BruceEDR.Gui.deps.json", "BruceEDR.Gui.dll", "BruceEDR.Gui.runtimeconfig.json",
            "BruceEDR.deps.json", "BruceEDR.dll", "BruceEDR.runtimeconfig.json",
        }.OrderBy(n => n, StringComparer.Ordinal), legacy);
    }

    [Fact]
    public void The_Cleanup_Folders_Are_Declared_Under_The_Install_Folder_With_The_Names_The_Build_Uses()
    {
        var doc = Package();
        XElement Dir(string id) => doc.Descendants(Wix + "Directory").Single(d => Attr(d, "Id") == id);

        Assert.Equal("rules", Attr(Dir("ShippedRulesDir"), "Name"));
        Assert.Equal("detection", Attr(Dir("ShippedRulesDetectionDir"), "Name"));
        Assert.Equal("ShippedRulesDir", Attr(Dir("ShippedRulesDetectionDir").Parent!, "Id"));
        Assert.Equal("sigma", Attr(Dir("ShippedRulesSigmaDir"), "Name"));
        Assert.Equal("ShippedRulesDir", Attr(Dir("ShippedRulesSigmaDir").Parent!, "Id"));
        Assert.Equal("safe-processes", Attr(Dir("ShippedSafeProcessesDir"), "Name"));
        Assert.Equal("Replay", Attr(Dir("ShippedReplayDir"), "Name"));
        Assert.Equal("scenarios", Attr(Dir("ShippedScenariosDir"), "Name"));
        Assert.Equal("ShippedReplayDir", Attr(Dir("ShippedScenariosDir").Parent!, "Id"));

        // The staged tree has the same folder names (publish-release.ps1 copies them).
        string script = File.ReadAllText(TeachingFixtures.RepoFile("publish-release.ps1"));
        Assert.Contains("(Join-Path $stage \"rules\")", script);
        Assert.Contains("(Join-Path $stage \"safe-processes\")", script);
        Assert.Contains("(Join-Path $stage \"scout\")", script);
        Assert.Equal("scout", Attr(Dir("ShippedScoutDir"), "Name"));
        Assert.Equal("commands", Attr(Dir("ScoutCommandsDir"), "Name"));
        Assert.Equal("blocked", Attr(Dir("ScoutBlockedDir"), "Name"));
        Assert.Equal("ShippedScoutDir", Attr(Dir("ScoutCommandsDir").Parent!, "Id"));
        Assert.Contains("(Join-Path $stage \"Replay/scenarios\")", script);
    }

    [Fact]
    public void The_Cleanup_Component_Is_Part_Of_The_Feature_And_Keyed_On_A_Registry_Value()
    {
        var doc = Package();
        var feature = doc.Descendants(Wix + "Feature").Single(f => Attr(f, "Id") == "Core");
        Assert.Contains(feature.Elements(Wix + "ComponentRef"), r => Attr(r, "Id") == "ReplaceShippedContent");

        var component = doc.Descendants(Wix + "Component").Single(c => Attr(c, "Id") == "ReplaceShippedContent");
        Assert.NotEqual("", Attr(component, "Guid"));
        Assert.Equal("HKLM", Attr(component.Element(Wix + "RegistryValue")!, "Root"));
        Assert.Equal("yes", Attr(component.Element(Wix + "RegistryValue")!, "KeyPath"));
    }

    // ------------------------------------------------------------ #102: removing Scout during a lockdown says why, at the dialog

    [Fact]
    public void Removing_Scout_During_A_Lockdown_Is_Refused_Before_Anything_Changes_With_The_Reason_And_The_Unlock_Command()
    {
        var doc = Package();

        // The lockdown record the Scout program's own check reads, looked for by AppSearch.
        var prop = doc.Descendants(Wix + "Property").Single(p => Attr(p, "Id") == "BRUCE_SCOUT_LOCKDOWN");
        Assert.Equal("yes", Attr(prop, "Secure"));          // found by the wizard (client side), used by the server's sequence
        var folder = Assert.Single(prop.Elements(Wix + "DirectorySearch"));
        Assert.Equal(@"[CommonAppDataFolder]BruceEDR\scout", Attr(folder, "Path"));
        Assert.Equal("0", Attr(folder, "Depth"));
        Assert.Equal("state.json", Attr(Assert.Single(folder.Elements(Wix + "FileSearch")), "Name"));
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Assert.Equal(Path.Combine(programData, "BruceEDR", "scout", "state.json"), BruceEDR.Scout.ScoutPaths.Machine.State, ignoreCase: true);

        // An error action (Windows Installer type 19): immediate, shows its text in the wizard or writes it to the log, ends with 1603.
        var refuse = CustomAction(doc, "RefuseScoutRemoval");
        Assert.Equal("", Attr(refuse, "Execute"));
        Assert.Equal("", Attr(refuse, "DllEntry"));
        string text = Attr(refuse, "Error");
        Assert.Contains("lockdown", text);
        Assert.Contains("nothing was changed", text);
        Assert.Contains("\"[CompanionDir]BruceEDR.Scout.exe\" --scout-unlock", text);
        Assert.DoesNotContain('\u2014', text);
        Assert.DoesNotContain('\u2013', text);
        // WixUI's error box has room for about seven lines of fifty characters (ErrorText, 205 x 60 dialog units).
        Assert.True(text.Replace("[CompanionDir]", @"C:\Program Files\BruceEDR\companions\").Length <= 300, text);

        // After CostFinalize (feature states known, CompanionDir resolved) and before InstallValidate: nothing has changed yet.
        var actions = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").ToList();
        var step = actions.Single(c => Attr(c, "Action") == "RefuseScoutRemoval");
        Assert.Equal("CostFinalize", Attr(step, "After"));
        var check = actions.Single(c => Attr(c, "Action") == "CheckScoutRemoval");
        // Either the record (an elevated window can see it) or the note any window can see (the next test).
        Assert.Equal("(BRUCE_SCOUT_LOCKDOWN OR BRUCE_SCOUT_LOCKDOWN_NOTE) AND " + Attr(check, "Condition"), Attr(step, "Condition"));
        Assert.Equal("!Scout=3 AND &Scout=2", Attr(check, "Condition"));

        // The check as SYSTEM stays and fails closed: it also sees the file when the wizard could not (a window without elevation).
        var deferred = CustomAction(doc, "CheckScoutRemoval");
        Assert.Equal("deferred", Attr(deferred, "Execute"));
        Assert.Equal("no", Attr(deferred, "Impersonate"));
        Assert.Equal("check", Attr(deferred, "Return"));
        Assert.Equal("RemoveScoutService", Attr(check, "Before"));
        Assert.Contains("BruceEDR.Scout.exe", CheckCommand(doc));
        Assert.Contains(" --lockdown-active", CheckCommand(doc));      // and what it answers: the next test runs it
    }

    private static string CheckCommand(XDocument doc) => Attr(doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == "CheckScoutRemoval"), "Value");

    [Theory]
    [InlineData("missing", false, 0)]      // gone or damaged, and no lockdown on record: BruceEDR can be repaired, upgraded and removed
    [InlineData("empty", false, 0)]
    [InlineData("damaged", false, 0)]
    [InlineData("missing", true, 1)]       // a lockdown on record is never passed over, whatever became of the program
    [InlineData("damaged", true, 1)]
    [InlineData("answers 0", false, 0)]
    [InlineData("answers 0", true, 1)]
    [InlineData("answers 1", false, 1)]    // the program's own refusal
    public void The_Lockdown_Check_Refuses_A_Lockdown_And_Lets_A_Missing_Or_Damaged_Program_Be_Removed(string program, bool record, int expected)
    {
        string root = Path.Combine(Path.GetTempPath(), "bruce lockdown (check) & " + Guid.NewGuid().ToString("N"));
        string companions = Path.Combine(root, "companions"), scout = Path.Combine(root, "BruceEDR", "scout");
        Directory.CreateDirectory(companions);
        Directory.CreateDirectory(scout);
        try
        {
            // Stand-ins for the Scout program: Windows' own doskey ends with 0 and ping with 1 when they are given an option they do not know.
            string exe = Path.Combine(companions, "BruceEDR.Scout.exe");
            byte[] Tool(string name) => File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, name)).Concat(new byte[120_000]).ToArray();
            if (program == "empty") File.WriteAllBytes(exe, Array.Empty<byte>());
            else if (program == "damaged") File.WriteAllBytes(exe, new byte[150_000]);
            else if (program != "missing") File.WriteAllBytes(exe, Tool(program == "answers 0" ? "doskey.exe" : "ping.exe"));
            if (record) File.WriteAllText(Path.Combine(scout, "state.json"), "{}");

            string command = CheckCommand(Package()).Replace("[System64Folder]", Environment.SystemDirectory + "\\")
                .Replace("[CompanionDir]", companions + "\\").Replace("[CommonAppDataFolder]", root + "\\");
            int split = command.IndexOf("\" ", StringComparison.Ordinal);
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(command[1..split], command[(split + 2)..])
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            })!;
            p.StandardInput.Close();
            var output = p.StandardOutput.ReadToEndAsync();
            var error = p.StandardError.ReadToEndAsync();
            bool ended = p.WaitForExit(120_000);
            if (!ended) p.Kill(entireProcessTree: true);
            Assert.True(ended, "the check did not end");
            Assert.Equal(expected, p.ExitCode);
        }
        finally { try { Directory.Delete(root, recursive: true); } catch { } }
    }

    // ------------------------------------------------------------ an installation that fails or is cancelled is undone

    [Fact]
    public void Only_The_Lockdown_Check_Can_Stop_An_Installation()
    {
        // A companion program that was gone or damaged failed the commands it was asked to run, and with them every repair, uninstall and upgrade.
        var fatal = Package().Descendants(Wix + "CustomAction").Where(c => Attr(c, "Execute") is "deferred" or "rollback" && Attr(c, "Return") != "ignore")
            .Select(c => Attr(c, "Id")).Where(i => !i.StartsWith("BruceTest", StringComparison.Ordinal));
        Assert.Equal(new[] { "CheckScoutRemoval" }, fatal);
    }

    [Fact]
    public void The_Old_Version_Is_Removed_Inside_The_Transaction_Behind_The_Actions_That_Put_Its_Services_Back()
    {
        var doc = Package();
        // With the default (afterInstallValidate) the old version was removed for good before the new one began.
        Assert.Equal("afterInstallExecute", Attr(Assert.Single(doc.Descendants(Wix + "MajorUpgrade")), "Schedule"));

        // InstallInitialize, the PutBack actions, InstallExecute (which runs the script they are in), then the removal. A rollback runs in
        // the reverse order, so they run when the old files are back.
        var sequence = doc.Descendants(Wix + "InstallExecuteSequence").Elements().ToList();
        string[] order = { "PutBackAvBridgeService", "PutBackForwarderService", "PutBackScoutService", "PutBackBruceServicePlain", "PutBackBruceService" };
        string before = "InstallInitialize";
        foreach (string id in order)
        {
            var step = sequence.Single(s => Attr(s, "Action") == id);
            Assert.Equal(before, Attr(step, "After"));
            Assert.Equal("rollback", Attr(CustomAction(doc, id), "Execute"));
            Assert.Equal("no", Attr(CustomAction(doc, id), "Impersonate"));
            var set = doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == id);
            Assert.Equal(Attr(step, "Condition"), Attr(set, "Condition"));
            before = id;
        }
        var execute = Assert.Single(sequence, s => s.Name.LocalName == "InstallExecute");
        Assert.Equal((before, "NOT Installed"), (Attr(execute, "After"), Attr(execute, "Condition")));

        // They run the old version's programs. Up to 3.11.2 the agent refuses an option it does not know, so the plain command follows
        // (it stands first, a rollback being the other way round).
        string Command(string id) => Attr(doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == id), "Value");
        Assert.Equal("\"[InstallDir]BruceEDR.exe\" --install --no-pause --after-upgrade", Command("PutBackBruceService"));
        Assert.Equal("\"[InstallDir]BruceEDR.exe\" --install --no-pause", Command("PutBackBruceServicePlain"));
        // Only for those: a later version has done the work, and the plain command would move a service of another folder to this one.
        Assert.Equal("BRUCE_SERVICE_PATH AND WIX_UPGRADE_DETECTED", Attr(sequence.Single(s => Attr(s, "Action") == "PutBackBruceService"), "Condition"));
        Assert.Equal("BRUCE_SERVICE_PATH AND BRUCE_BEFORE_3_11_3", Attr(sequence.Single(s => Attr(s, "Action") == "PutBackBruceServicePlain"), "Condition"));
        var asks = Assert.Single(doc.Descendants(Wix + "UpgradeVersion"));
        Assert.Equal(("BRUCE_BEFORE_3_11_3", "3.11.3", "no", "yes"), (Attr(asks, "Property"), Attr(asks, "Maximum"), Attr(asks, "IncludeMaximum"), Attr(asks, "OnlyDetect")));
        Assert.Equal(Attr(doc.Descendants(Wix + "Package").Single(), "UpgradeCode"), Attr(asks.Parent!, "Id"));
        Assert.Equal("yes", Attr(doc.Descendants(Wix + "Property").Single(p => Attr(p, "Id") == "BRUCE_BEFORE_3_11_3"), "Secure"));
        foreach (string name in new[] { "Scout", "Forwarder", "AvBridge" })
        {
            Assert.Equal($"\"[CompanionDir]BruceEDR.{name}.exe\" --install --after-upgrade", Command($"PutBack{name}Service"));
            string property = $"BRUCE_{name.ToUpperInvariant()}_SERVICE";
            Assert.Equal(property + " AND NOT Installed", Attr(sequence.Single(s => Attr(s, "Action") == $"PutBack{name}Service"), "Condition"));
            var found = doc.Descendants(Wix + "Property").Single(p => Attr(p, "Id") == property);
            Assert.Equal("yes", Attr(found, "Secure"));
            Assert.Equal(@"SYSTEM\CurrentControlSet\Services\BruceEDR" + name, Attr(Assert.Single(found.Elements(Wix + "RegistrySearch")), "Key"));
        }
    }

    [Fact]
    public void Every_Action_That_Installs_Or_Removes_A_Service_Has_A_Rollback_Partner()
    {
        var doc = Package();
        var steps = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").ToList();
        XElement Step(string id) => steps.Single(s => Attr(s, "Action") == id);
        string Command(string id) => Attr(doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == id), "Value");
        foreach (string name in new[] { "Scout", "Forwarder", "AvBridge" })
        {
            string install = $"Install{name}Service", remove = $"Remove{name}Service";
            Assert.Equal(install, Attr(Step("Rollback" + install), "Before"));
            Assert.Equal(Attr(Step(install), "Condition"), Attr(Step("Rollback" + install), "Condition"));
            Assert.EndsWith("--uninstall --undo [BruceUpgradeUndoArg]", Command("Rollback" + install));
            // Scout's stands behind the lockdown check, so a refused removal has nothing to undo.
            if (name == "Scout") Assert.Equal("CheckScoutRemoval", Attr(Step("Rollback" + remove), "After"));
            else Assert.Equal(remove, Attr(Step("Rollback" + remove), "Before"));
            Assert.Equal($"BRUCE_{name.ToUpperInvariant()}_SERVICE AND {Attr(Step(remove), "Condition")} AND NOT UPGRADINGPRODUCTCODE", Attr(Step("Rollback" + remove), "Condition"));
            // As it was, from the note its removal made (ServiceUndoTests).
            Assert.EndsWith("--install --after-upgrade", Command("Rollback" + remove));
            // A program that is gone cannot remove its service: Windows does, directly after the attempt.
            Assert.Equal(remove, Attr(Step($"Sweep{name}Service"), "After"));
            Assert.Equal(Attr(Step(remove), "Condition"), Attr(Step($"Sweep{name}Service"), "Condition"));
            Assert.Equal($"\"[System64Folder]sc.exe\" delete BruceEDR{name}", Command($"Sweep{name}Service"));
        }
        Assert.Equal("RemoveBruceService", Attr(Step("RollbackRemoveBruceService"), "Before"));
        // In the removal an upgrade does, the new package's PutBack actions do it: twice would start a companion that was stopped.
        Assert.Equal("BRUCE_SERVICE_PATH AND REMOVE~=\"ALL\" AND NOT UPGRADINGPRODUCTCODE", Attr(Step("RollbackRemoveBruceService"), "Condition"));
        Assert.EndsWith("--install --no-pause --after-upgrade", Command("RollbackRemoveBruceService"));
        foreach (var action in doc.Descendants(Wix + "CustomAction").Where(c => Attr(c, "Id").StartsWith("Rollback", StringComparison.Ordinal)))
            Assert.Equal("rollback", Attr(action, "Execute"));
    }

    [Fact]
    public void The_Last_Page_Of_A_Failed_Or_Cancelled_Installation_Does_Not_Say_Nothing_Was_Changed()
    {
        XNamespace wxl = "http://wixtoolset.org/schemas/v4/wxl";
        var texts = XDocument.Load(TeachingFixtures.RepoFile("installer", "Package.en-us.wxl")).Descendants(wxl + "String").ToDictionary(s => Attr(s, "Id"), s => Attr(s, "Value"));
        foreach (string id in new[] { "UserExitDescription1", "FatalErrorDescription1" })
        {
            Assert.DoesNotContain("not been modified", texts[id]);
            Assert.Contains("check that this PC is monitored", texts[id]);
            Assert.InRange(texts[id].Length, 1, 175);      // the room WixUI's own sentence takes
        }
    }

    [Fact]
    public void A_Full_Uninstall_Closes_The_App_Before_The_Clean_Up_That_It_Would_Refuse()
    {
        var doc = Package();
        var steps = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").ToList();
        XElement Step(string id) => steps.Single(s => Attr(s, "Action") == id);
        Assert.Equal("CloseBruceApp", Attr(Step("RemoveBruceFirewallRules"), "After"));
        Assert.Equal("RemoveBruceService", Attr(Step("CloseBruceApp"), "After"));
        Assert.Equal(Attr(Step("RemoveBruceFirewallRules"), "Condition"), Attr(Step("CloseBruceApp"), "Condition"));
        Assert.EndsWith("taskkill.exe\" /F /IM BruceEDR.Gui.exe", Attr(doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == "CloseBruceApp"), "Value"));
    }

    [Fact]
    public void The_Lab_Hook_That_Makes_A_Package_Fail_Is_Not_In_A_Release()
    {
        string package = File.ReadAllText(TeachingFixtures.RepoFile("installer", "Package.wxs"));
        int from = package.IndexOf("<?ifdef BruceTestHook ?>", StringComparison.Ordinal), to = package.IndexOf("<?endif ?>", StringComparison.Ordinal);
        Assert.InRange(from, 0, to);
        Assert.DoesNotContain("BruceTest", package[..from]);
        Assert.DoesNotContain("BRUCE_TEST", package[..from]);
        Assert.DoesNotContain("BruceTest", package[to..]);
        Assert.DoesNotContain("BRUCE_TEST", package[to..]);
        string project = File.ReadAllText(TeachingFixtures.RepoFile("installer", "BruceEDR.Installer.wixproj"));
        Assert.Contains("<OutputName Condition=\"'$(InstallerTestHook)' == 'true'\">$(OutputName)-TESTHOOK</OutputName>", project);
        Assert.DoesNotContain("TestHook", File.ReadAllText(TeachingFixtures.RepoFile("publish-release.ps1")));
    }

    // ------------------------------------------------------------ the release script

    [Fact]
    public void The_Release_Script_Ships_Only_What_Is_Committed_And_Leaves_No_Older_Package_Behind()
    {
        string script = File.ReadAllText(TeachingFixtures.RepoFile("publish-release.ps1"));
        int gate = script.IndexOf("dotnet build \"$root/BruceEDR.sln\"", StringComparison.Ordinal);
        Assert.InRange(script.IndexOf("foreach ($old in $zip, $msi)", StringComparison.Ordinal), 0, gate);     // before anything can fail
        Assert.InRange(script.IndexOf("git -C $root status --porcelain", StringComparison.Ordinal), 0, gate);
        Assert.DoesNotContain("(Join-Path $root \"intel/geo\")", script);                                      // by name, not the folder with its downloads
        foreach (string file in Directory.GetFiles(TeachingFixtures.RepoFile("intel", "geo")).Select(f => Path.GetFileName(f)!)) Assert.Contains("\"" + file + "\"", script);
        Assert.Contains("(Join-Path $companions \"BruceEDR.$unit.exe\") --version", script);
        // A check that could not run is a failure, here and in CI, which runs the same script.
        string verify = File.ReadAllText(TeachingFixtures.RepoFile("tools", "verify.ps1"));
        Assert.DoesNotContain("SKIPPED", verify);
        Assert.Contains("$failures.Add(\"rules + replay (self-test)\")", verify);
    }

    [Fact]
    public void The_Lockdown_Note_Is_Searched_For_Where_A_Window_That_Is_Not_Elevated_Can_Look()
    {
        // #102: the Scout folder is SYSTEM and Administrators only, and a process that is not elevated gets access denied from FindFirstFile
        // there even for an exact name (proved with a medium-integrity process), so the search for state.json finds nothing from such a
        // window. The note is in a folder of its own that every account may list; this is the package's half of that, the store's half is in
        // ScoutLockdownMarkerTests.
        var doc = Package();
        var prop = doc.Descendants(Wix + "Property").Single(p => Attr(p, "Id") == "BRUCE_SCOUT_LOCKDOWN_NOTE");
        Assert.Equal("yes", Attr(prop, "Secure"));          // found by the wizard (client side), used by the server's sequence
        var folder = Assert.Single(prop.Elements(Wix + "DirectorySearch"));
        Assert.Equal(@"[CommonAppDataFolder]BruceEDR\scout\public", Attr(folder, "Path"));
        Assert.Equal("0", Attr(folder, "Depth"));
        Assert.Equal(BruceEDR.Scout.ScoutPaths.MarkerFileName, Attr(Assert.Single(folder.Elements(Wix + "FileSearch")), "Name"));

        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var machine = BruceEDR.Scout.ScoutPaths.Machine;
        Assert.Equal(Path.Combine(programData, "BruceEDR", "scout", "public", "scout-lockdown.flag"), machine.LockdownMarker, ignoreCase: true);
        // A folder of its own, one level below the private one: searching the private folder itself would find nothing from such a window.
        Assert.Equal(machine.Root, Path.GetDirectoryName(machine.PublicFolder), ignoreCase: true);
        Assert.NotEqual(Attr(doc.Descendants(Wix + "DirectorySearch").Single(d => Attr(d, "Id") == "ScoutStateFolder"), "Path"), Attr(folder, "Path"));

        // The searches are public, upper case and secure, so the server side sees what the client side found.
        var secure = doc.Descendants(Wix + "Property").Where(p => Attr(p, "Id").StartsWith("BRUCE_SCOUT_LOCKDOWN", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, secure.Count);
        Assert.All(secure, p => { Assert.Equal("yes", Attr(p, "Secure")); Assert.Equal(Attr(p, "Id").ToUpperInvariant(), Attr(p, "Id")); });
    }

    [Fact]
    public void The_Companions_Page_Says_What_The_Installer_Does_When_A_Lockdown_Is_In_Force()
    {
        string page = File.ReadAllText(TeachingFixtures.RepoFile("docs", "COMPANIONS.md"));
        // The note the installer looks for, under the folder and the name the code and the package use.
        Assert.Contains(@"scout\public\" + BruceEDR.Scout.ScoutPaths.MarkerFileName, page);
        Assert.Contains("works from a window that is not elevated too", page);
        Assert.Contains("holds no secret", page);
        Assert.Contains("still refuses, a step later and as SYSTEM", page);
        Assert.DoesNotContain("The installer can only see the lockdown record when it runs with administrator rights", page);   // the limit it had
    }

    // ------------------------------------------------------------ #103: an upgrade keeps a stopped companion stopped

    [Theory]
    [InlineData("Scout")]
    [InlineData("Forwarder")]
    [InlineData("AvBridge")]
    public void An_upgrade_has_the_old_version_record_whether_the_service_ran_and_the_new_one_read_it(string name)
    {
        var doc = Package();
        XElement Set(string id) => doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == id);

        // The removal half runs in the version being replaced, the install half in the new one (CompanionServiceInstaller).
        Assert.EndsWith($"BruceEDR.{name}.exe\" --uninstall [BruceUpgradeUninstallArg] [BruceUndoArg]", Attr(Set("Remove" + name + "Service"), "Value"));
        Assert.EndsWith($"BruceEDR.{name}.exe\" --install --take-over [BruceUpgradeInstallArg] [BruceNoUndoArg]", Attr(Set("Install" + name + "Service"), "Value"));

        var remember = Set("BruceUpgradeUninstallArg");
        Assert.Equal("--remember-for-upgrade", Attr(remember, "Value"));
        Assert.Equal("UPGRADINGPRODUCTCODE", Attr(remember, "Condition"));     // only when an upgrade removes this version
        var read = Set("BruceUpgradeInstallArg");
        Assert.Equal("--after-upgrade", Attr(read, "Value"));
        Assert.Equal("WIX_UPGRADE_DETECTED", Attr(read, "Condition"));          // a fresh install and a feature added later start the service
        foreach (var arg in new[] { remember, read })
        {
            Assert.Equal("execute", Attr(arg, "Sequence"));
            Assert.Equal("CostFinalize", Attr(arg, "After"));                    // set before the commands that use them are put together
            Assert.Contains(Attr(arg, "Id"), char.IsLower);                       // private: a command line cannot add words to a SYSTEM command
        }
    }

    [Fact]
    public void The_Companions_Page_Says_Plainly_What_An_Upgrade_Does_To_A_Stopped_Service_And_The_Words_It_Quotes_Are_The_Code_s()
    {
        string page = File.ReadAllText(TeachingFixtures.RepoFile("docs", "COMPANIONS.md"));
        Assert.Contains("A companion service you stopped stays stopped through a repair or an upgrade", page);
        Assert.Contains("an upgrade from 3.9.2 or earlier (those versions keep no record, so their stopped services are started again)", page);
        Assert.Contains("A fresh install, and a feature added later, always start the service", page);
        Assert.Contains("The core service is not a companion and does not follow this rule", page);
        Assert.Contains("A repair you cancel half way is undone the same way", page);
        Assert.Contains("leave no BruceEDR key in the registry", page);
        Assert.Contains("An empty key that 3.9.3 to 3.11.0 left behind", page);
        Assert.Contains("no file is left to be deleted at the next restart", page);
        Assert.Contains("whether they were running or not", page);
        Assert.Contains("A new MSI install selects the antivirus bridge and leaves Scout and the Forwarder out", page);
        Assert.DoesNotContain("A new MSI install defaults to core only", page);   // true until 3.11.0 (the bridge is selected now)

        // The sentence the installer's log shows is quoted from the code, not remembered.
        string code = File.ReadAllText(TeachingFixtures.RepoFile("Companions", "CompanionService.cs"));
        Assert.Contains("installed and left stopped, as it was before the upgrade", code);
        Assert.Contains("installed and left stopped, as it was before the upgrade", page);
        Assert.Contains("(a version before 3.9.3 keeps none)", code);

        // The core service really is started every time (ServiceControl.Install ends in sc start), which is what the page says.
        string hosting = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Hosting.cs"));
        Assert.Contains("int start = Sc(\"start\", svc);", hosting);
    }

    // ------------------------------------------------------------ #108: a cancelled repair does not leave a service holding files

    [Theory]
    [InlineData("Scout")]
    [InlineData("Forwarder")]
    [InlineData("AvBridge")]
    public void A_Service_A_Repair_Starts_Again_Is_Stopped_Before_A_Rollback_Puts_The_Old_Files_Back(string name)
    {
        var doc = Package();
        var actions = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").ToList();
        XElement Set(string id) => doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == id);
        string undo = "RollbackResume" + name + "Service", resume = "Resume" + name + "Service";

        // A rollback action: runs only when the install is rolled back, as SYSTEM, never fatal. Windows Installer wants it to PRECEDE the
        // deferred action it undoes, and a rollback runs in the reverse order, so it runs before the files are put back.
        var action = CustomAction(doc, undo);
        Assert.Equal("rollback", Attr(action, "Execute"));
        Assert.Equal("no", Attr(action, "Impersonate"));
        Assert.Equal("ignore", Attr(action, "Return"));
        var step = actions.Single(c => Attr(c, "Action") == undo);
        Assert.Equal(resume, Attr(step, "Before"));
        var resumeStep = actions.Single(c => Attr(c, "Action") == resume);
        Assert.Equal("InstallFiles", Attr(resumeStep, "After"));              // it undoes a start that happens once the files are written
        Assert.Equal(Attr(resumeStep, "Condition"), Attr(step, "Condition"));
        Assert.Equal(Attr(step, "Condition"), Attr(Set(undo), "Condition"));
        Assert.Equal("execute", Attr(Set(undo), "Sequence"));
        string command = Attr(Set(undo), "Value").Replace("&quot;", "\"");
        Assert.Equal("\"[CompanionDir]BruceEDR." + name + ".exe\" --stop-for-rollback", command);

        // It stops the service and does nothing else: the rollback resume (scheduled before the pause) starts it again from the old files,
        // so it must not remove the service, and it must not be the pause, which deletes the record that resume needs.
        Assert.DoesNotContain("--uninstall", command);
        Assert.DoesNotContain("--pause-for-repair", command);
        var restart = actions.Single(c => Attr(c, "Action") == "Rollback" + name + "Repair");
        Assert.Equal("Pause" + name + "Service", Attr(restart, "Before"));
        Assert.Contains("--resume-after-repair", Attr(Set("Rollback" + name + "Repair"), "Value"));
    }

    [Fact]
    public void The_Core_Service_A_Repair_Starts_Again_Is_Removed_Before_A_Rollback_Puts_The_Old_Files_Back()
    {
        var doc = Package();
        var actions = doc.Descendants(Wix + "InstallExecuteSequence").Elements(Wix + "Custom").ToList();
        XElement Set(string id) => doc.Descendants(Wix + "SetProperty").Single(s => Attr(s, "Id") == id);

        var action = CustomAction(doc, "RollbackRestoreBruceService");
        Assert.Equal("rollback", Attr(action, "Execute"));
        Assert.Equal("no", Attr(action, "Impersonate"));
        Assert.Equal("ignore", Attr(action, "Return"));
        var step = actions.Single(c => Attr(c, "Action") == "RollbackRestoreBruceService");
        Assert.Equal("RestoreBruceService", Attr(step, "Before"));
        // Whenever RestoreBruceService runs, an upgrade included: its old version is put back in the same transaction now.
        Assert.Equal(Attr(actions.Single(c => Attr(c, "Action") == "RestoreBruceService"), "Condition"), Attr(step, "Condition"));
        Assert.Equal(Attr(step, "Condition"), Attr(Set("RollbackRestoreBruceService"), "Condition"));
        Assert.Equal("\"[InstallDir]BruceEDR.exe\" --uninstall --no-pause --remember-for-upgrade --undo [BruceOldReturnsArg]", Attr(Set("RollbackRestoreBruceService"), "Value").Replace("&quot;", "\""));
        // RollbackBruceRepair (create and start it again) is scheduled before StopBruceForRepair, so a rollback runs it after the files are back.
        Assert.Equal("StopBruceForRepair", Attr(actions.Single(c => Attr(c, "Action") == "RollbackBruceRepair"), "Before"));
        Assert.Equal("--install --no-pause --after-upgrade", Attr(Set("RollbackBruceRepair"), "Value").Replace("&quot;", "\"").Split("BruceEDR.exe\" ")[1]);
    }

    [Fact]
    public void Every_Action_That_Starts_A_Service_After_The_Files_Are_Written_In_A_Repair_Has_A_Rollback_Stop_Scheduled_Before_It()
    {
        // The drift guard: a companion added to the package later gets the same pair, or this names it.
        var doc = Package();
        var ids = doc.Descendants(Wix + "CustomAction").Select(c => Attr(c, "Id")).ToHashSet();
        var resumes = ids.Where(i => i.StartsWith("Resume", StringComparison.Ordinal) && i.EndsWith("Service", StringComparison.Ordinal)).ToList();
        Assert.Equal(3, resumes.Count);
        foreach (string resume in resumes) Assert.Contains("Rollback" + resume, ids);
        Assert.Contains("RollbackRestoreBruceService", ids);
    }

    // ------------------------------------------------------------ things XML itself rejects

    [Fact]
    public void No_Comment_In_The_Package_Contains_A_Double_Hyphen()
    {
        // XML forbids it, and the build fails with WIX0104, which is easy to do when a comment quotes a command line.
        foreach (var comment in Package().DescendantNodes().OfType<XComment>())
            Assert.DoesNotContain("--", comment.Value);
    }

    // ------------------------------------------------------------ F11: the set-up screen

    [Fact]
    public void The_Set_Up_Screen_Says_When_The_Service_Is_Monitoring_And_Why_Start_Is_Refused()
    {
        Assert.Equal("", ServiceNotice.Describe(false, false));
        string running = ServiceNotice.Describe(true, false);
        Assert.Contains("BruceEDR Windows service is running and monitoring this PC", running);
        Assert.Contains("monitor mode", running);
        Assert.Contains("Only one engine can run at a time", running);
        Assert.Contains("sc stop BruceEDR", running);
        Assert.Contains("schtasks /End /TN BruceEDRWatchdog", running);
        Assert.Contains("replaying a recorded attack needs no engine", running);
        Assert.Contains("enforce mode", ServiceNotice.Describe(true, true));

        Assert.Equal("Nothing is being monitored yet.", ServiceNotice.Headline(false));
        Assert.Equal("The BruceEDR service is already monitoring this PC.", ServiceNotice.Headline(true));
        Assert.Contains("The Guard", ServiceNotice.Describe(true, false, "Guard"));
    }

    [Fact]
    public void The_Set_Up_View_Model_Reads_The_Service_Each_Time_It_Loads_And_The_Screen_Shows_It()
    {
        string root = Path.Combine(TeachingFixtures.RepoRoot(), "gui", "BruceEDR.Gui");
        string vm = File.ReadAllText(Path.Combine(root, "ViewModels", "SetupViewModel.cs"));
        Assert.Contains("ReadServiceState(c.Service.ServiceName, c.Response.IsEnforcing);", vm);
        Assert.Contains("new System.ServiceProcess.ServiceController(", vm);

        string xaml = File.ReadAllText(Path.Combine(root, "Views", "SetupView.xaml"));
        Assert.Contains("Text=\"{Binding Setup.SetupHeadline}\"", xaml);
        Assert.Contains("Binding Setup.HasServiceNotice", xaml);
        Assert.DoesNotContain("Text=\"Nothing is being monitored yet.\"", xaml);
    }

    [Fact]
    public void The_Readme_Says_What_An_Upgrade_Now_Does_To_The_Service()
    {
        string readme = File.ReadAllText(TeachingFixtures.RepoFile("README.md"));
        Assert.DoesNotContain("run `--install` again after an upgrade", readme);
        Assert.DoesNotContain("defaults to Core on new PCs", readme);
        Assert.Contains("On a new PC the installer selects Core and the antivirus bridge", readme);
        Assert.Contains("or that you cancel is undone", readme);
        Assert.Contains("An upgrade of an install that had the service then puts it", readme);
        Assert.Contains("the shipped rule packs, safe-process lists and scenarios are replaced by name", readme);
    }
}
