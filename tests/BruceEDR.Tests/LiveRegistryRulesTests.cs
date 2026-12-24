using BruceEDR.Core;
using BruceEDR.Driver;
using BruceEDR.Response;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The registry rules meet live data (#132). Until the monitor learned to place a value write by its key, no live value write
/// reached them, so the rules that read Run keys, services, Image File Execution Options and Defender's and the system's policy
/// keys had only ever seen replays. Windows itself writes some of those keys on a clean PC: Group Policy and device management
/// (the services host), servicing (TrustedInstaller and TiWorker), and Defender keeping its own state (its engine and MpCmdRun).
/// A verified component, the genuine file at its own place started the way Windows starts it, is not scored for that. A program
/// anyone could have dropped, and the shells and script engines that write whatever they are handed, are scored as before. Pids and
/// paths are invented; nothing on this PC is opened. The shapes are the live ones: a process start that names only the file, the
/// process by its name without an extension, and keys as <c>HKLM\...</c> or <c>HKU\&lt;sid&gt;\...</c> with the value's name on the end.
/// In the replay-alone collection because the rule regexes have a wall-clock budget.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class LiveRegistryRulesTests
{
    private const string Ms = "Microsoft Windows";
    private const string Sys = @"C:\Windows\System32\";
    private const string ServicesExe = Sys + "services.exe";
    private const string Svchost = Sys + "svchost.exe";
    private const string TrustedInstaller = @"C:\Windows\servicing\TrustedInstaller.exe";
    private const string TiWorker = @"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.10248_none_51ad9cac74a02bdd\TiWorker.exe";
    private const string MpCmdRun = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe";
    private const string MsMpEng = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MsMpEng.exe";
    private const string Ps = Sys + @"WindowsPowerShell\v1.0\powershell.exe";
    private const string Reg = Sys + "reg.exe";
    private const string Msiexec = Sys + "msiexec.exe";
    private const string Alex = @"C:\Users\alex";
    private const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    private const string UserRun = @"HKU\" + Sid + @"\Software\Microsoft\Windows\CurrentVersion\Run";
    private const string MachineRun = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string DefenderPolicy = @"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender";
    private const string DefenderState = @"HKLM\SOFTWARE\Microsoft\Windows Defender";
    private const string SystemPolicy = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string Ifeo = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    private const string Services = @"HKLM\SYSTEM\ControlSet001\Services";
    private const int ServicesPid = 700;
    private const int TrustedInstallerPid = 800;

    /// <summary>A machine where the genuine services.exe is running, as the parent that makes a service instance a service instance.</summary>
    private static Sim Machine()
    {
        var sim = new Sim(Neutral);
        // Not marked protected here (a real services.exe is): the checks under test, not the rule that drops a protected process's points, do the work.
        sim.Start(ServicesPid, 600, "services.exe", ServicesExe, SignedAdmin(Ms, ServicesExe), trusted: true, serviceAccount: true);
        return sim;
    }

    private static void StartServicing(Sim sim)
    {
        sim.StartLive(TrustedInstallerPid, ServicesPid, "TrustedInstaller.exe", TrustedInstaller, SignedAdmin(Ms, TrustedInstaller),
            @"C:\Windows\servicing\TrustedInstaller.exe", trusted: true, serviceAccount: true);
        sim.StartLive(801, TrustedInstallerPid, "TiWorker.exe", TiWorker, SignedAdmin(Ms, TiWorker), "TiWorker.exe -Embedding", trusted: true, serviceAccount: true);
    }

    private static void StartServicesHost(Sim sim, int pid = 1000)
        => sim.StartLive(pid, ServicesPid, "svchost.exe", Svchost, SignedAdmin(Ms, Svchost), "svchost.exe -k netsvcs -p -s gpsvc", trusted: true, serviceAccount: true);

    private static int PointsOf(Sim sim, int pid, string ruleId)
        => sim.Engine.SnapshotOne(pid)?.ReasonLog.Where(r => r.RuleId == ruleId).Sum(r => r.Points) ?? 0;

    private static string Why(Sim sim, int pid) => string.Join(" | ", sim.Engine.SnapshotOne(pid)?.Reasons ?? Array.Empty<string>());

    /// <summary>Group Policy as the services host applies it: Defender policy values, each a different target.</summary>
    private static void ApplyDefenderPolicy(Sim sim, int pid, string process)
    {
        sim.RegLive(pid, process, DefenderPolicy + @"\Spynet", "SpynetReporting");
        sim.RegLive(pid, process, DefenderPolicy + @"\Spynet", "SubmitSamplesConsent");
        sim.RegLive(pid, process, DefenderPolicy + @"\Scan", "ScheduleDay");
    }

    // ===================================================================== Windows applying its own settings is not scored

    [Fact]
    public void The_services_host_applying_a_Defender_policy_is_not_scored_for_it()
    {
        var sim = Machine();
        StartServicesHost(sim);
        ApplyDefenderPolicy(sim, 1000, "svchost");
        Assert.True(sim.Score(1000) == 0, Why(sim, 1000));        // 105 before: three values at 35

        // The same value at every policy refresh.
        var again = Machine();
        StartServicesHost(again);
        for (int i = 0; i < 3; i++) { again.Tick(5400); again.RegLive(1000, "svchost", DefenderPolicy + @"\Spynet", "SpynetReporting"); }
        Assert.True(again.Score(1000) == 0, Why(again, 1000));
    }

    [Fact]
    public void Group_policy_setting_the_user_account_control_values_is_not_scored_for_a_verified_services_host()
    {
        // The two the monitor reports (Monitoring/RegistryMonitor.cs lists them as defence-evasion fragments).
        var sim = Machine();
        StartServicesHost(sim);
        sim.RegLive(1000, "svchost", SystemPolicy, "ConsentPromptBehaviorAdmin");
        sim.RegLive(1000, "svchost", SystemPolicy, "EnableLUA");
        Assert.True(sim.Score(1000) == 0, Why(sim, 1000));
    }

    [Fact]
    public void Servicing_writing_a_service_image_path_is_not_scored_for_it()
    {
        var sim = Machine();
        StartServicing(sim);
        sim.RegLive(801, "TiWorker", Services + @"\vmbus", "ImagePath");
        sim.RegLive(801, "TiWorker", Services + @"\Dnscache\Parameters", "ServiceDll");
        sim.RegLive(TrustedInstallerPid, "TrustedInstaller", Services + @"\TrustedInstaller", "ImagePath");
        Assert.True(sim.Score(801) == 0, Why(sim, 801));          // 40 and 50 before: the built-in check had no exclusion at all
        Assert.True(sim.Score(TrustedInstallerPid) == 0, Why(sim, TrustedInstallerPid));
    }

    [Fact]
    public void Servicing_registering_an_autostart_entry_of_a_Windows_component_is_not_scored_for_it()
    {
        var sim = Machine();
        StartServicing(sim);
        sim.RegLive(801, "TiWorker", MachineRun, "SecurityHealth");
        sim.RegLive(801, "TiWorker", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "Cleanup");
        Assert.True(sim.Score(801) == 0, Why(sim, 801));
    }

    [Fact]
    public void The_service_control_manager_writing_a_service_key_for_its_caller_is_not_scored()
    {
        var sim = Machine();
        sim.RegLive(ServicesPid, "services", Services + @"\VendorSvc", "ImagePath");
        Assert.True(sim.Score(ServicesPid) == 0, Why(sim, ServicesPid));   // 40 before: only the pack rule had left it out
    }

    [Fact]
    public void Defender_updating_its_own_signature_keys_is_not_scored_for_it()
    {
        var sim = Machine();
        sim.StartLive(900, ServicesPid, "MpCmdRun.exe", MpCmdRun, SignedAdmin(Ms, MpCmdRun),
            "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26070.9-0\\MpCmdRun.exe\" -SignatureUpdate", trusted: true, serviceAccount: true);
        sim.RegLive(900, "MpCmdRun", DefenderState + @"\Signature Updates", "AVSignatureVersion");
        sim.RegLive(900, "MpCmdRun", DefenderState + @"\Signature Updates", "ASSignatureVersion");
        sim.RegLive(900, "MpCmdRun", DefenderState + @"\Signature Updates", "SignaturesLastUpdated");
        Assert.True(sim.Score(900) == 0, Why(sim, 900));

        // And the engine itself, which keeps its own state under the same key (and the keys the monitor reports for real-time protection).
        sim.StartLive(901, ServicesPid, "MsMpEng.exe", MsMpEng, SignedAdmin(Ms, MsMpEng), trusted: true, serviceAccount: true);
        sim.RegLive(901, "MsMpEng", DefenderState + @"\Scan", "LastQuickScanTime");
        sim.RegLive(901, "MsMpEng", DefenderState + @"\Real-Time Protection", "LastKnownGood");
        Assert.True(sim.Score(901) == 0, Why(sim, 901));
    }

    // ===================================================================== what stays scored

    [Fact]
    public void The_same_writes_by_a_file_that_only_has_the_name_are_scored()
    {
        const string dropped = Alex + @"\AppData\Local\Temp\";
        foreach (var (name, process) in new[] { ("svchost.exe", "svchost"), ("TiWorker.exe", "TiWorker"), ("MpCmdRun.exe", "MpCmdRun") })
        {
            var sim = Machine();
            string image = dropped + name;
            sim.StartLive(1000, ServicesPid, name, image, Unsigned(admin: false, image), serviceAccount: true);
            ApplyDefenderPolicy(sim, 1000, process);
            Assert.True(PointsOf(sim, 1000, "builtin-impair-defenses") == 105, $"{name}: {Why(sim, 1000)}");
        }

        const string copy = dropped + "TiWorker.exe";
        var service = Machine();
        service.StartLive(1000, ServicesPid, "TiWorker.exe", copy, Unsigned(admin: false, copy), serviceAccount: true);
        service.RegLive(1000, "TiWorker", Services + @"\EvilSvc", "ImagePath");
        Assert.Equal(50, PointsOf(service, 1000, "service-imagepath-write"));

        var run = Machine();
        run.StartLive(1000, ServicesPid, "TiWorker.exe", copy, Unsigned(admin: false, copy), serviceAccount: true);
        run.RegLive(1000, "TiWorker", MachineRun, "Updater");
        Assert.Equal(40, PointsOf(run, 1000, "builtin-run-key"));
    }

    [Fact]
    public void The_genuine_file_started_by_a_person_and_not_by_Windows_is_scored()
    {
        // Anyone can run System32\svchost.exe or MpCmdRun.exe: only the instance Windows started is the component.
        var sim = Machine();
        sim.Start(900, 4, "explorer.exe", @"C:\Windows\explorer.exe", SignedAdmin(Ms, @"C:\Windows\explorer.exe"), trusted: true);
        sim.StartLive(1000, 900, "svchost.exe", Svchost, SignedAdmin(Ms, Svchost), trusted: true, serviceAccount: false);
        ApplyDefenderPolicy(sim, 1000, "svchost");
        Assert.Equal(105, PointsOf(sim, 1000, "builtin-impair-defenses"));

        var mp = Machine();
        mp.StartLive(1001, 900, "MpCmdRun.exe", MpCmdRun, SignedAdmin(Ms, MpCmdRun), trusted: true, serviceAccount: false);
        ApplyDefenderPolicy(mp, 1001, "MpCmdRun");
        Assert.Equal(105, PointsOf(mp, 1001, "builtin-impair-defenses"));
    }

    [Fact]
    public void A_script_host_a_registry_editor_and_an_unsigned_program_writing_the_policy_are_scored_in_full()
    {
        const string tool = Alex + @"\AppData\Roaming\x\x.exe";
        foreach (var (name, process, image, standing, signed) in new[]
        {
            ("powershell.exe", "powershell", Ps, SignedAdmin(Ms, Ps), true),
            ("reg.exe", "reg", Reg, SignedAdmin(Ms, Reg), true),
            ("x.exe", "x", tool, Unsigned(false, tool), false),
        })
        {
            var sim = Machine();
            sim.StartLive(1000, 900, name, image, standing, trusted: signed);
            // Three targets: the engine counts a built-in check up to three times for one process.
            sim.RegLive(1000, process, DefenderPolicy + @"\Spynet", "SpynetReporting");
            sim.RegLive(1000, process, DefenderPolicy + @"\Scan", "ScheduleDay");
            sim.RegLive(1000, process, SystemPolicy, "EnableLUA");
            Assert.True(PointsOf(sim, 1000, "builtin-impair-defenses") == 105, $"{name}: {Why(sim, 1000)}");
        }
    }

    [Fact]
    public void Each_verified_component_is_let_off_only_the_keys_it_writes()
    {
        // The services host applies policy; it does not install services or register autostart entries.
        var host = Machine();
        StartServicesHost(host);
        host.RegLive(1000, "svchost", MachineRun, "Updater");
        Assert.Equal(25, host.Score(1000));                         // a signed program's Run value, the same as for any other
        var service = Machine();
        StartServicesHost(service);
        service.RegLive(1000, "svchost", Services + @"\EvilSvc", "ImagePath");
        Assert.Equal(50, service.Score(1000));

        // The service control manager writes service keys; it does not apply policy.
        var scm = Machine();
        scm.RegLive(ServicesPid, "services", DefenderPolicy + @"\Spynet", "SpynetReporting");
        Assert.Equal(35, PointsOf(scm, ServicesPid, "builtin-impair-defenses"));

        // Defender keeps its own state; it does not install services.
        var defender = Machine();
        defender.StartLive(901, ServicesPid, "MsMpEng.exe", MsMpEng, SignedAdmin(Ms, MsMpEng), trusted: true, serviceAccount: true);
        defender.RegLive(901, "MsMpEng", Services + @"\EvilSvc", "ImagePath");
        Assert.Equal(50, defender.Score(901));
    }

    [Fact]
    public void A_path_added_to_Defenders_exclusions_is_scored_whoever_writes_it_a_verified_component_included()
    {
        // The exclusions are the one key an attacker adds to before dropping a payload, and Defender writes them for whoever asks it
        // to. A verified component is let off for its own bookkeeping, never for this.
        var host = Machine();
        StartServicesHost(host);
        host.RegLive(1000, "svchost", DefenderState + @"\Exclusions\Paths", @"C:\Users\alex\AppData\Local\Temp");
        Assert.Equal(65, PointsOf(host, 1000, "defender-exclusion-added"));
        Assert.Equal(65, host.Score(1000));                          // the built-in's 35 and the rule's 65 are one observation

        var engine = Machine();
        engine.StartLive(901, ServicesPid, "MsMpEng.exe", MsMpEng, SignedAdmin(Ms, MsMpEng), trusted: true, serviceAccount: true);
        engine.RegLive(901, "MsMpEng", DefenderPolicy + @"\Exclusions\Paths", @"C:\Users\alex\Downloads");
        Assert.Equal(65, engine.Score(901));

        // A key the exclusion rule does not name (it asks for \Microsoft\Windows Defender\Exclusions) but the built-in check does: the
        // check's own 35, not let off for a verified component either.
        var other = Machine();
        StartServicesHost(other);
        other.RegLive(1000, "svchost", @"HKLM\SOFTWARE\Policies\Vendor\Windows Defender\Exclusions\Paths", @"C:\Users\alex\Downloads");
        Assert.Equal(35, PointsOf(other, 1000, "builtin-impair-defenses"));
    }

    [Fact]
    public void Servicing_is_not_let_off_the_hijack_rules_which_windows_does_not_write_in_its_ordinary_work()
    {
        var sim = Machine();
        StartServicing(sim);
        sim.RegLive(801, "TiWorker", Ifeo + @"\sethc.exe", "Debugger");
        sim.RegLive(801, "TiWorker", @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit");
        sim.RegLive(801, "TiWorker", @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs");
        Assert.Equal(65, PointsOf(sim, 801, "ifeo-debugger-write"));
        Assert.Equal(60, PointsOf(sim, 801, "winlogon-hook-write"));
        Assert.Equal(60, PointsOf(sim, 801, "appinit-dll-write"));
    }

    [Fact]
    public void Msiexec_the_host_is_not_let_off_the_service_rule_so_an_install_that_writes_the_key_itself_scores()
    {
        // The Windows Installer is a program that runs whatever the package says: it stays off the platform list. An MSI that registers
        // a service does it through the service control manager, which is excused; one that writes the key itself scores 50.
        var sim = Machine();
        sim.StartLive(1000, ServicesPid, "msiexec.exe", Msiexec, SignedAdmin(Ms, Msiexec), @"C:\Windows\system32\msiexec.exe /V", trusted: true, serviceAccount: true);
        sim.RegLive(1000, "msiexec", Services + @"\VendorSvc", "ImagePath");
        Assert.Equal(50, sim.Score(1000));                          // the pack rule had left it out by name; the built-in alone scored 40
        Assert.True(sim.Engine.SnapshotOne(1000)!.VerdictScore < 50);   // and a trusted signer's discount still applies
        Assert.Empty(sim.Verdicts);
    }

    // ===================================================================== Run keys, IFEO, services: the cases that must keep scoring

    [Fact]
    public void A_signed_program_writing_its_own_run_value_scores_25_in_the_live_shape()
    {
        string spotify = Alex + @"\AppData\Roaming\Spotify\Spotify.exe";
        var sim = Machine();
        sim.StartLive(1000, 900, "Spotify.exe", spotify, SignedUser("Spotify AB", spotify));
        sim.RegLive(1000, "Spotify", UserRun, "Spotify");
        Assert.Equal(25, sim.Score(1000));
    }

    [Fact]
    public void An_unsigned_program_writing_a_run_value_scores_40()
    {
        string tool = Alex + @"\AppData\Roaming\Updater\svc.exe";
        var sim = Machine();
        sim.StartLive(1000, 900, "svc.exe", tool, Unsigned(false, tool));
        sim.RegLive(1000, "svc", UserRun, "Updater");
        Assert.Equal(40, sim.Score(1000));
    }

    [Fact]
    public void A_registry_editor_writing_a_run_value_scores_50_whoever_signed_it()
    {
        var sim = Machine();
        sim.StartLive(1000, 900, "reg.exe", Reg, SignedAdmin(Ms, Reg), "reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater /d C:\\x.exe", trusted: true);
        sim.RegLive(1000, "reg", UserRun, "Updater");
        Assert.Equal(50, PointsOf(sim, 1000, "run-key-write-from-lolbin"));
        Assert.Equal(50, sim.Score(1000));
    }

    [Fact]
    public void An_installer_writing_a_run_value_stays_below_the_warn_line_alone()
    {
        // The Windows Installer's service instance, as an MSI install of a signed product: the rate of a program that is not a signed
        // one (40), under the neutral warn line of 50 and, with Microsoft trusted, discounted below it.
        var sim = Machine();
        sim.StartLive(1000, ServicesPid, "msiexec.exe", Msiexec, SignedAdmin(Ms, Msiexec), @"C:\Windows\system32\msiexec.exe /V", trusted: true, serviceAccount: true);
        sim.RegLive(1000, "msiexec", MachineRun, "VendorTray");
        var snap = sim.Engine.SnapshotOne(1000)!;
        Assert.Equal(40, snap.Score);
        Assert.True(snap.VerdictScore < 50, snap.VerdictScore.ToString());
        Assert.Empty(sim.Verdicts);
    }

    [Fact]
    public void A_registry_editor_setting_an_IFEO_debugger_scores_65()
    {
        var sim = Machine();
        sim.StartLive(1000, 900, "reg.exe", Reg, SignedAdmin(Ms, Reg), "reg.exe add \"HKLM\\...\\Image File Execution Options\\sethc.exe\" /v Debugger /d C:\\Windows\\System32\\cmd.exe", trusted: true);
        sim.RegLive(1000, "reg", Ifeo + @"\sethc.exe", "Debugger");
        Assert.Equal(65, PointsOf(sim, 1000, "ifeo-debugger-write"));
        Assert.Equal(65, sim.Score(1000));
    }

    [Fact]
    public void An_unsigned_program_creating_a_service_image_path_scores_50()
    {
        string tool = Alex + @"\AppData\Roaming\x\x.exe";
        var sim = Machine();
        sim.StartLive(1000, 900, "x.exe", tool, Unsigned(false, tool));
        sim.RegLive(1000, "x", Services + @"\EvilSvc", "ImagePath");
        Assert.Equal(50, PointsOf(sim, 1000, "service-imagepath-write"));
        Assert.Equal(50, sim.Score(1000));
    }

    // ===================================================================== the UAC bypass is the user's hive

    [Fact]
    public void An_ms_settings_command_written_into_a_users_own_classes_still_scores_55()
    {
        var sim = Machine();
        sim.StartLive(1000, 900, "reg.exe", Reg, SignedAdmin(Ms, Reg), "reg.exe add x", trusted: true);
        // The default value of the key: no value name, so the key is the whole name. The monitor shows HKU\<sid>_Classes as the user's Software\Classes.
        sim.Feed(new Signal
        {
            Kind = SignalKind.RegistryWrite, Pid = 1000, ProcessName = "reg",
            RegistryKey = @"HKU\" + Sid + @"\Software\Classes\ms-settings\Shell\Open\command", RegistryValue = null, Detail = "set-value"
        });
        Assert.Equal(55, PointsOf(sim, 1000, "uac-bypass-auto-elevate-hijack"));
    }

    [Fact]
    public void The_machine_wide_class_handlers_servicing_registers_are_not_a_uac_bypass()
    {
        // HKLM\SOFTWARE\Classes\mscfile\shell\open\command is where Windows registers the handler for .msc files, and servicing
        // rewrites it with updates. The bypass is the per-user copy, which needs no administrator rights; this one needs them.
        var sim = Machine();
        StartServicing(sim);
        sim.Feed(new Signal
        {
            Kind = SignalKind.RegistryWrite, Pid = 801, ProcessName = "TiWorker",
            RegistryKey = @"HKLM\SOFTWARE\Classes\mscfile\Shell\Open\command", RegistryValue = null, Detail = "set-value"
        });
        Assert.Equal(0, sim.Score(801));                            // 55 before, undiscounted: a warning on every cumulative update

        // Nor is anyone else's write there.
        var other = Machine();
        other.StartLive(1000, 900, "reg.exe", Reg, SignedAdmin(Ms, Reg), "reg.exe add x", trusted: true);
        other.Feed(new Signal
        {
            Kind = SignalKind.RegistryWrite, Pid = 1000, ProcessName = "reg",
            RegistryKey = @"HKLM\SOFTWARE\Classes\Folder\Shell\Open\command", RegistryValue = null, Detail = "set-value"
        });
        Assert.Equal(0, PointsOf(other, 1000, "uac-bypass-auto-elevate-hijack"));
    }

    // ===================================================================== the lists, and where they are written down

    private static string[] Sorted(IEnumerable<string> names) => names.OrderBy(n => n, StringComparer.Ordinal).ToArray();

    [Fact]
    public void The_components_that_write_each_part_of_the_registry_are_the_listed_ones_and_no_host_is_among_them()
    {
        Assert.Equal(new[] { "services.exe", "tiworker.exe", "trustedinstaller.exe" }, Sorted(PlatformImages.WritersOf(RegistryAreas.Services)));
        Assert.Equal(new[] { "tiworker.exe", "trustedinstaller.exe" }, Sorted(PlatformImages.WritersOf(RegistryAreas.Autostart)));
        Assert.Equal(new[] { "mpcmdrun.exe", "msmpeng.exe", "nissrv.exe", "svchost.exe", "tiworker.exe", "trustedinstaller.exe" },
            Sorted(PlatformImages.WritersOf(RegistryAreas.Settings)));

        var all = PlatformImages.WritersOf(RegistryAreas.Services | RegistryAreas.Autostart | RegistryAreas.Settings);
        Assert.DoesNotContain(all, name => ProgramHosts.IsHost(name));
        Assert.DoesNotContain("msiexec.exe", PlatformImages.Names, StringComparer.OrdinalIgnoreCase);
        Assert.False(PlatformImages.Writes("msiexec.exe", RegistryAreas.Services | RegistryAreas.Autostart | RegistryAreas.Settings));
        Assert.False(PlatformImages.Writes("explorer.exe", RegistryAreas.Settings));
        Assert.False(PlatformImages.Writes("svchost.exe", RegistryAreas.Autostart));
        Assert.False(PlatformImages.Writes(null, RegistryAreas.Settings));
        Assert.False(PlatformImages.Writes("svchost.exe", RegistryAreas.None));
        Assert.True(PlatformImages.Writes("SVCHOST.EXE", RegistryAreas.Settings));
    }

    private static string[] PlatformNone(string ruleId, int clause = 0)
    {
        var rule = ShippedRules().Rules.Single(r => r.Id == ruleId);
        var none = rule.Detection.SelectMany(c => c.None).ToArray();
        Assert.DoesNotContain(none, c => c.Field.Equals("processName", StringComparison.OrdinalIgnoreCase));   // never a name
        return Sorted(rule.Detection[clause].None.Where(c => c.Field.Equals("platform", StringComparison.OrdinalIgnoreCase)).SelectMany(c => c.Values));
    }

    [Fact]
    public void The_rules_that_leave_out_a_verified_component_name_the_same_ones_as_the_code_and_never_a_process_name()
    {
        Assert.Equal(Sorted(PlatformImages.WritersOf(RegistryAreas.Services)), PlatformNone("service-imagepath-write"));
        Assert.Equal(Sorted(PlatformImages.WritersOf(RegistryAreas.Autostart)), PlatformNone("run-key-write"));
        // The policy key (Policies\Explorer\Run) is Group Policy's to write, through the services host; the Run key itself is not.
        Assert.Equal(Sorted(PlatformImages.WritersOf(RegistryAreas.Autostart).Append("svchost.exe")), PlatformNone("run-key-write", clause: 1));
        // So is a Startup folder pointed somewhere else (User Shell Folders): folder redirection writes it.
        Assert.Equal(Sorted(PlatformImages.WritersOf(RegistryAreas.Autostart).Append("svchost.exe")), PlatformNone("run-key-write", clause: 2));
        Assert.Equal(3, ShippedRules().Rules.Single(r => r.Id == "run-key-write").Detection.Count);
        Assert.Single(ShippedRules().Rules.Single(r => r.Id == "service-imagepath-write").Detection);
        Assert.DoesNotContain("msiexec.exe", PlatformNone("service-imagepath-write"), StringComparer.OrdinalIgnoreCase);
    }

    private static readonly PlatformImages.Roots Roots = new(@"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\ProgramData");
    private static readonly Func<string, string?> AdminOnly = _ => null;

    [Theory]
    [InlineData(@"C:\Windows\servicing\TrustedInstaller.exe", "trustedinstaller.exe")]
    [InlineData(@"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.10248_none_51ad9cac74a02bdd\TiWorker.exe", "tiworker.exe")]
    [InlineData(@"C:\Windows\WinSxS\x86_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.10248_none_f58f0128bc42baa7\TiWorker.exe", "tiworker.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe", "mpcmdrun.exe")]
    [InlineData(@"C:\Program Files\Windows Defender\MpCmdRun.exe", "mpcmdrun.exe")]
    public void The_servicing_and_Defender_programs_are_known_by_their_own_file_in_their_own_folder(string path, string expected)
        => Assert.Equal(expected, PlatformImages.Identify(path, Roots, AdminOnly));

    [Theory]
    [InlineData(@"C:\Users\alex\AppData\Local\Temp\TiWorker.exe")]
    [InlineData(@"C:\Windows\System32\TiWorker.exe")]
    [InlineData(@"C:\Windows\servicing\TiWorker.exe")]
    [InlineData(@"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack-onecore_31bf3856ad364e35_10.0.26100.10248_none_da44c3c8cf2df25a\TiWorker.exe")]
    [InlineData(@"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.10248_none_51ad9cac74a02bdd\sub\TiWorker.exe")]
    [InlineData(@"C:\Windows\WinSxS\TiWorker.exe")]
    [InlineData(@"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.10248_none_51ad9cac74a02bdd\TrustedInstaller.exe")]
    [InlineData(@"C:\Windows\Temp\TrustedInstaller.exe")]
    [InlineData(@"C:\Windows\System32\TrustedInstaller.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\MpCmdRun.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\sub\MpCmdRun.exe")]
    [InlineData(@"C:\Users\alex\MpCmdRun.exe")]
    public void A_look_alike_of_the_servicing_and_Defender_programs_is_not_one(string path)
        => Assert.Null(PlatformImages.Identify(path, Roots, AdminOnly));

    [Fact]
    public void A_folder_a_standard_user_can_write_is_not_the_servicing_or_Defender_folder_whatever_it_is_called()
    {
        Func<string, string?> risk = _ => "writable by Users";
        Assert.Null(PlatformImages.Identify(@"C:\Windows\servicing\TrustedInstaller.exe", Roots, risk));
        Assert.Null(PlatformImages.Identify(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe", Roots, risk));
    }

    [Fact]
    public void They_are_a_component_only_as_an_instance_Windows_started_so_a_person_who_runs_the_file_is_not_one()
    {
        Assert.True(PlatformImages.IsWindowsInstance("tiworker.exe", new LiveProcess("TiWorker", TiWorker, ServiceAccount: true)));
        Assert.False(PlatformImages.IsWindowsInstance("tiworker.exe", new LiveProcess("TiWorker", TiWorker, ServiceAccount: false)));
        Assert.True(PlatformImages.IsWindowsInstance("mpcmdrun.exe", new LiveProcess("MpCmdRun", MpCmdRun, ServiceAccount: true)));
        Assert.False(PlatformImages.IsWindowsInstance("mpcmdrun.exe", new LiveProcess("MpCmdRun", MpCmdRun, ServiceAccount: false)));
        Assert.False(PlatformImages.IsWindowsInstance("mpcmdrun.exe", new LiveProcess("MpCmdRun", MpCmdRun)));
    }

    [Fact]
    public void The_real_servicing_and_Defender_files_on_this_machine_are_identified()
    {
        // Read-only: asks the real permissions of the real files, if they are here. The ACL walk has to pass on what Windows ships.
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var roots = PlatformImages.Roots.Current();
        var found = new List<(string Path, string Expected)>();
        string ti = Path.Combine(win, "servicing", "TrustedInstaller.exe");
        if (File.Exists(ti)) found.Add((ti, "trustedinstaller.exe"));
        string winsxs = Path.Combine(win, "WinSxS");
        if (Directory.Exists(winsxs))
            foreach (var prefix in new[] { "amd64", "x86" })
                foreach (var dir in Directory.EnumerateDirectories(winsxs, prefix + "_microsoft-windows-servicingstack_31bf3856ad364e35_*").Take(2))
                    if (File.Exists(Path.Combine(dir, "TiWorker.exe"))) found.Add((Path.Combine(dir, "TiWorker.exe"), "tiworker.exe"));
        string platform = Path.Combine(roots.ProgramData, "Microsoft", "Windows Defender", "Platform");
        if (Directory.Exists(platform))
            foreach (var version in Directory.GetDirectories(platform))
                if (File.Exists(Path.Combine(version, "MpCmdRun.exe"))) found.Add((Path.Combine(version, "MpCmdRun.exe"), "mpcmdrun.exe"));
        string inbox = Path.Combine(roots.ProgramFiles, "Windows Defender", "MpCmdRun.exe");
        if (File.Exists(inbox)) found.Add((inbox, "mpcmdrun.exe"));

        foreach (var (path, expected) in found)
            Assert.Equal(expected, PlatformImages.Identify(path, roots, KernelPolicy.WriteRisk));
    }

    [Fact]
    public void The_rules_readme_says_how_the_registry_rules_treat_windows_itself()
    {
        string readme = System.Text.RegularExpressions.Regex.Replace(
            File.ReadAllText(TeachingFixtures.RepoFile("rules", "detection", "README.md")), @"\s+", " ");
        Assert.Contains("## Registry rules and what Windows writes itself", readme);
        Assert.Contains("A verified Windows component", readme);
        Assert.Contains("never with a process name", readme);
        Assert.Contains("`msiexec.exe` is not a platform component", readme);
        Assert.Contains("A path added to Defender's exclusions, whoever writes it", readme);
        foreach (string name in PlatformImages.WritersOf(RegistryAreas.Services | RegistryAreas.Autostart | RegistryAreas.Settings))
            Assert.Contains("`" + name + "`", readme);
    }
}
