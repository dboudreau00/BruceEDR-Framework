using System.Reflection;
using System.Text.Json;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Hosting;
using BruceEDR.Monitoring;
using BruceEDR.Response;
using BruceEDR.Security;
using Xunit;
using static BruceEDR.Tests.FirstInstallScoreTests;

namespace BruceEDR.Tests;

/// <summary>
/// The narrow exemption for the Windows Installer's own service instance (#96). During an upgrade, the files-in-use check of
/// the installer service (msiexec.exe /V, under SYSTEM, started by services.exe) opens LSASS with PROCESS_ALL_ACCESS twenty-four
/// times, and the agent warned about it. Only that instance is let off, only for LSASS, and only while every fact holds: the
/// genuine msiexec.exe at its own place, a service account, the real services.exe as its parent, and exactly the command line
/// <c>msiexec.exe /V</c>. msiexec stays on the shared host list: the client a user starts, msiexec started any other way and any
/// other program with the same access are scored as before. Pids and paths are invented; nothing on this PC is opened. In the
/// replay-alone collection because the rule regexes have a wall-clock budget.
/// </summary>
[Collection(ReplayAloneCollection.Name)]
public sealed class InstallerServiceTests
{
    private const int ServicesPid = 700;
    private const int Lsass = 640;
    private const int Explorer = 900;
    private const int Notepad = 1500;
    private const uint AllAccess = 0x001F_FFFF;   // what the installer service asked for, twenty-four times
    private const string ServicesExe = @"C:\Windows\System32\services.exe";
    private const string ExplorerExe = @"C:\Windows\explorer.exe";
    private const string NotepadExe = @"C:\Windows\System32\notepad.exe";
    private const string Msiexec = @"C:\Windows\System32\msiexec.exe";
    private const string ServiceLine = @"C:\Windows\system32\msiexec.exe /V";
    private const string UserFolder = @"C:\Users\alex\AppData\Local\Temp\";

    private static readonly string[] LsassRules = { "builtin-lsass-access", "lsass-handle-with-vm-read", "lsass-handle-with-write-or-inject" };

    private static Sim Machine()
    {
        var sim = new Sim(Aggressive);
        sim.Names[Lsass] = "lsass.exe";
        sim.Start(ServicesPid, 600, "services.exe", ServicesExe, SignedAdmin("Microsoft Windows", ServicesExe), trusted: true, serviceAccount: true);
        sim.Start(Explorer, 4, "explorer.exe", ExplorerExe, SignedAdmin("Microsoft Windows", ExplorerExe), trusted: true);
        sim.Start(Notepad, Explorer, "notepad.exe", NotepadExe, SignedAdmin("Microsoft Windows", NotepadExe), trusted: true);
        return sim;
    }

    private static int LsassPoints(Sim sim, int pid)
        => sim.Engine.SnapshotOne(pid)?.ReasonLog.Where(r => Array.IndexOf(LsassRules, r.RuleId) >= 0).Sum(r => r.Points) ?? 0;

    private static string Why(Sim sim, int pid) => string.Join(" | ", sim.Engine.SnapshotOne(pid)?.Reasons ?? Array.Empty<string>());

    /// <summary>The installer service as it really starts: the genuine file, SYSTEM, started by services.exe, <c>/V</c>.</summary>
    private static void StartService(Sim sim, int pid = 2000, string commandLine = ServiceLine)
        => sim.Start(pid, ServicesPid, "msiexec.exe", Msiexec, SignedAdmin("Microsoft Windows", Msiexec), commandLine, trusted: true, serviceAccount: true);

    // ===================================================================== the instance that is let off

    [Theory]
    [InlineData(AllAccess)]               // the evidence: files-in-use check, 0x1fffff
    [InlineData(0x1410u)]                 // a read, as a dumper asks
    [InlineData(0x0020u)]                 // VM_WRITE
    [InlineData(0x0002u)]                 // CREATE_THREAD
    [InlineData(0x0200_0000u)]            // MAXIMUM_ALLOWED
    [InlineData(0x1000_0000u)]            // GENERIC_ALL
    public void The_installer_service_opening_LSASS_with_any_mask_scores_nothing_for_it(uint mask)
    {
        var sim = Machine();
        StartService(sim);
        sim.Open(2000, Lsass, mask);
        Assert.True(LsassPoints(sim, 2000) == 0, Why(sim, 2000));
        Assert.Equal(0, sim.Score(2000));
        Assert.DoesNotContain(sim.Verdicts, v => v.Snapshot.Pid == 2000);
    }

    [Theory]
    [InlineData(@"C:\Windows\system32\msiexec.exe /V")]
    [InlineData("\"C:\\Windows\\system32\\msiexec.exe\" /V")]
    [InlineData("msiexec.exe /V")]
    [InlineData("MSIEXEC.EXE /v")]
    [InlineData("msiexec /V")]
    [InlineData("  C:\\Windows\\System32\\msiexec.exe   /V  ")]
    public void The_command_line_is_read_without_regard_to_case_quotes_or_path(string commandLine)
    {
        var sim = Machine();
        StartService(sim, commandLine: commandLine);
        sim.Open(2000, Lsass, AllAccess);
        Assert.True(LsassPoints(sim, 2000) == 0, commandLine + ": " + Why(sim, 2000));
    }

    [Fact]
    public void A_start_that_names_only_the_file_and_an_access_event_without_a_command_line_are_the_same_instance()
    {
        // The kernel's start names the file ("msiexec.exe"); the process-access provider names the process without the
        // extension ("msiexec") and carries no command line and no folder. What the engine knows is the start's command line
        // and what Windows says about the process now.
        var sim = Machine();
        sim.Names[2000] = "msiexec.exe";
        sim.Images[2000] = Msiexec;
        sim.Parents[2000] = ServicesPid;
        sim.Standings[2000] = SignedAdmin("Microsoft Windows", Msiexec);
        sim.ServiceAccount.Add(2000);
        sim.Feed(new Signal { Kind = SignalKind.ProcessStart, Pid = 2000, ParentPid = ServicesPid, ProcessName = "msiexec.exe", ImagePath = "msiexec.exe", CommandLine = ServiceLine });
        sim.Tick();
        sim.Feed(new Signal
        {
            Kind = SignalKind.ProcessAccess, Pid = 2000, ProcessName = "msiexec", TargetPid = Lsass, DesiredAccess = AllAccess,
            Detail = "open-process:" + MonitorSupport.DescribeAccessMask(AllAccess)
        });
        Assert.True(LsassPoints(sim, 2000) == 0, Why(sim, 2000));
    }

    [Fact]
    public void The_whole_upgrade_replayed_raises_nothing()
    {
        // 24 handles in two bursts, as the lab recorded (the new package's validation, then the old one's removal).
        var sim = Machine();
        StartService(sim);
        for (int burst = 0; burst < 2; burst++)
        {
            sim.At(30 + burst * 90);
            for (int i = 0; i < 12; i++) sim.Open(2000, Lsass, AllAccess);
        }
        Assert.Equal(0, LsassPoints(sim, 2000));
        Assert.Equal(0, sim.Score(2000));
        Assert.Empty(sim.Verdicts);
    }

    // ===================================================================== everything else is scored as before

    private static void AssertScored(Sim sim, int pid, string what)
        => Assert.True(LsassPoints(sim, pid) >= 60, $"{what}: nothing scored for LSASS. {Why(sim, pid)}");

    [Fact]
    public void The_msiexec_a_user_starts_is_scored_whatever_it_is_asked_to_do()
    {
        // The installer client: started by Explorer or a shell, as the user.
        foreach (string commandLine in new[] { @"msiexec.exe /i C:\Users\alex\Downloads\setup.msi", ServiceLine, "msiexec.exe /V" })
        {
            var sim = Machine();
            sim.Start(2000, Explorer, "msiexec.exe", Msiexec, SignedAdmin("Microsoft Windows", Msiexec), commandLine, trusted: true);
            sim.Open(2000, Lsass, AllAccess);
            AssertScored(sim, 2000, "a user-started msiexec with: " + commandLine);
        }
    }

    [Fact]
    public void Msiexec_running_as_SYSTEM_but_started_by_anything_other_than_services_is_scored()
    {
        // The service account alone is not it: PsExec, a scheduled task or a script can run the real msiexec as SYSTEM.
        var sim = Machine();
        const string psexec = @"C:\Windows\PSEXESVC.exe";
        sim.Start(800, ServicesPid, "PSEXESVC.exe", psexec, SignedAdmin("Sysinternals", psexec), serviceAccount: true);
        sim.Start(2000, 800, "msiexec.exe", Msiexec, SignedAdmin("Microsoft Windows", Msiexec), ServiceLine, trusted: true, serviceAccount: true);
        sim.Open(2000, Lsass, AllAccess);
        AssertScored(sim, 2000, "msiexec /V as SYSTEM under another parent");
    }

    [Fact]
    public void Msiexec_started_by_services_but_under_an_ordinary_account_is_scored()
    {
        // A service can be set to log on as a person. Its token is then not a service account, and it is not the installer
        // service Windows runs.
        var sim = Machine();
        sim.Start(2000, ServicesPid, "msiexec.exe", Msiexec, SignedAdmin("Microsoft Windows", Msiexec), ServiceLine, trusted: true, serviceAccount: false);
        sim.Open(2000, Lsass, AllAccess);
        AssertScored(sim, 2000, "msiexec /V under a user account");
    }

    [Theory]
    [InlineData("msiexec.exe")]
    [InlineData(@"msiexec.exe /i C:\ProgramData\x\evil.msi /qn")]
    [InlineData("msiexec.exe /V /extra")]
    [InlineData("msiexec.exe /V extra")]
    [InlineData("msiexec.exe /Vx")]
    [InlineData("msiexec.exe /y")]
    [InlineData("msiexec.exe -V")]
    [InlineData("")]
    public void The_installer_service_started_with_another_command_line_is_scored(string commandLine)
    {
        var sim = Machine();
        StartService(sim, commandLine: commandLine);
        sim.Open(2000, Lsass, AllAccess);
        AssertScored(sim, 2000, "command line '" + commandLine + "'");
    }

    [Fact]
    public void A_copy_of_msiexec_in_a_user_folder_is_scored_even_with_every_other_fact_right()
    {
        var sim = Machine();
        const string copy = UserFolder + "msiexec.exe";
        sim.Start(2000, ServicesPid, "msiexec.exe", copy, Unsigned(admin: false, copy), ServiceLine, serviceAccount: true);
        sim.Open(2000, Lsass, AllAccess);
        AssertScored(sim, 2000, "a copy of msiexec.exe in a user folder");

        // The same for a copy in a folder of the Windows folder that standard users cannot write to but that is not System32.
        var other = Machine();
        const string wrongPlace = @"C:\Windows\System32\wbem\msiexec.exe";
        other.Start(2001, ServicesPid, "msiexec.exe", wrongPlace, SignedAdmin("Microsoft Windows", wrongPlace), ServiceLine, serviceAccount: true);
        other.Open(2001, Lsass, AllAccess);
        AssertScored(other, 2001, "msiexec.exe in System32\\wbem");
    }

    [Fact]
    public void Another_program_that_only_has_the_command_line_is_scored()
    {
        var sim = Machine();
        const string dumper = UserFolder + "dump.exe";
        sim.Start(2000, ServicesPid, "dump.exe", dumper, Unsigned(admin: false, dumper), ServiceLine, serviceAccount: true);
        sim.Open(2000, Lsass, AllAccess);
        AssertScored(sim, 2000, "a program with msiexec's command line");

        // And one that is signed and installed, started the same way: the exemption is not for "a service that opens LSASS".
        var tool = Machine();
        const string vendor = @"C:\Program Files\Vendor\agent.exe";
        tool.Start(2001, ServicesPid, "agent.exe", vendor, SignedAdmin("Vendor Ltd", vendor), ServiceLine, serviceAccount: true);
        tool.Open(2001, Lsass, AllAccess);
        AssertScored(tool, 2001, "a vendor service with msiexec's command line");
    }

    [Fact]
    public void A_services_exe_that_is_not_the_genuine_file_is_not_the_parent_the_real_service_has()
    {
        var sim = Machine();
        const string fake = UserFolder + "services.exe";
        sim.Start(810, 4, "services.exe", fake, Unsigned(admin: false, fake), serviceAccount: true);
        sim.Start(2000, 810, "msiexec.exe", Msiexec, SignedAdmin("Microsoft Windows", Msiexec), ServiceLine, trusted: true, serviceAccount: true);
        sim.Open(2000, Lsass, AllAccess);
        AssertScored(sim, 2000, "msiexec /V started by a services.exe in a user folder");
    }

    [Fact]
    public void The_exemption_is_for_LSASS_only_so_the_instance_opening_anything_else_with_injection_rights_is_still_scored()
    {
        var sim = Machine();
        StartService(sim);
        sim.Open(2000, Notepad, AllAccess);
        int points = sim.Engine.SnapshotOne(2000)!.ReasonLog.Where(r => r.RuleId == "builtin-cross-process-access").Sum(r => r.Points);
        Assert.True(points > 0, Why(sim, 2000));
    }

    [Fact]
    public void An_instance_that_had_already_exited_when_its_access_is_scored_is_not_let_off_because_it_cannot_be_looked_at()
    {
        // Fail closed: what Windows says about a pid now says nothing about the process that held it.
        var sim = Machine();
        StartService(sim);
        sim.At(5.0);
        sim.Stop(2000);
        sim.At(4.0);
        sim.Open(2000, Lsass, AllAccess);
        AssertScored(sim, 2000, "an exited installer service instance");
    }

    [Fact]
    public void An_engine_that_is_given_no_live_lookup_exempts_nothing()
    {
        // A replay and a test wire nothing: the default must be to score.
        var clock = new ManualClock(new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc));
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = 40, QuarantineThreshold = 70 }, _ => false, new EngineDependencies
        {
            Clock = clock, Tree = new ProcessTree(clock), Rules = ShippedRules(),
            ResolveProcessName = pid => pid == Lsass ? "lsass.exe" : null,
        });
        engine.Ingest(new Signal
        {
            Kind = SignalKind.ProcessStart, Pid = 2000, ParentPid = ServicesPid, ProcessName = "msiexec.exe", ImagePath = Msiexec,
            CommandLine = ServiceLine, TimestampUtc = clock.UtcNow
        });
        engine.Ingest(new Signal
        {
            Kind = SignalKind.ProcessAccess, Pid = 2000, TargetPid = Lsass, DesiredAccess = AllAccess, TimestampUtc = clock.UtcNow,
            Detail = "open-process:" + MonitorSupport.DescribeAccessMask(AllAccess)
        });
        Assert.True(engine.SnapshotOne(2000)!.ReasonLog.Any(r => Array.IndexOf(LsassRules, r.RuleId) >= 0 && r.Points > 0));
    }

    // ===================================================================== the identity itself

    private static readonly PlatformImages.Roots Roots = new(@"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\ProgramData");
    private static readonly Func<string, string?> AdminOnly = _ => null;
    private static readonly Func<string, string?> UserWritable = p => p + " can be changed by Users";

    private static LiveProcess Live(string? image, bool? serviceAccount = true, bool byServices = true)
        => new("msiexec", image, Protected: false, ServiceAccount: serviceAccount, StartedByServices: byServices);

    [Theory]
    [InlineData(@"C:\Windows\System32\msiexec.exe")]
    [InlineData(@"C:\WINDOWS\system32\MSIEXEC.EXE")]
    [InlineData(@"C:\Windows\SysWOW64\msiexec.exe")]
    public void The_instance_is_the_genuine_file_under_a_service_account_started_by_services(string image)
        => Assert.True(PlatformImages.IsInstallerService(Live(image), Roots, AdminOnly));

    [Fact]
    public void Each_fact_is_needed_on_its_own()
    {
        Assert.False(PlatformImages.IsInstallerService(Live(Msiexec, serviceAccount: false), Roots, AdminOnly));
        Assert.False(PlatformImages.IsInstallerService(Live(Msiexec, serviceAccount: null), Roots, AdminOnly));
        Assert.False(PlatformImages.IsInstallerService(Live(Msiexec, byServices: false), Roots, AdminOnly));
        Assert.False(PlatformImages.IsInstallerService(Live(Msiexec), Roots, UserWritable));
        Assert.False(PlatformImages.IsInstallerService(Live(null), Roots, AdminOnly));
        Assert.False(PlatformImages.IsInstallerService(Live(""), Roots, AdminOnly));
    }

    [Theory]
    [InlineData(@"C:\Users\alex\AppData\Local\Temp\msiexec.exe")]
    [InlineData(@"C:\Windows\System32\wbem\msiexec.exe")]
    [InlineData(@"C:\Windows\msiexec.exe")]
    [InlineData(@"C:\Windows\System32\msiexec2.exe")]
    [InlineData(@"C:\Windows\System32\cmd.exe")]
    [InlineData(@"D:\Windows\System32\msiexec.exe")]
    [InlineData(@"C:\Windows\System32\..\Temp\msiexec.exe")]
    [InlineData(@"\\attacker\share\msiexec.exe")]
    [InlineData("msiexec.exe")]
    public void A_look_alike_is_not_the_instance(string image)
        => Assert.False(PlatformImages.IsInstallerService(Live(image), Roots, AdminOnly));

    [Theory]
    [InlineData(@"C:\Windows\system32\msiexec.exe /V", true)]
    [InlineData("\"C:\\Windows\\system32\\msiexec.exe\" /V", true)]
    [InlineData("\"msiexec.exe\" /V", true)]
    [InlineData("msiexec.exe /V", true)]
    [InlineData("msiexec /V", true)]
    [InlineData("MSIEXEC.EXE /v", true)]
    [InlineData("\t msiexec.exe \t /V \t", true)]
    [InlineData(@"msiexec.exe /i C:\x.msi", false)]
    [InlineData("msiexec.exe", false)]
    [InlineData("msiexec.exe /V /x", false)]
    [InlineData("msiexec.exe /VV", false)]
    [InlineData("msiexec.exe /V\"", false)]
    [InlineData("evil.exe /V", false)]
    [InlineData("msiexec.exe.exe /V", false)]
    [InlineData("\"C:\\Windows\\system32\\msiexec.exe /V", false)]
    [InlineData("/V", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void The_command_line_is_msiexec_and_exactly_the_service_switch(string? commandLine, bool expected)
        => Assert.Equal(expected, PlatformImages.IsInstallerServiceCommandLine(commandLine));

    [Fact]
    public void Msiexec_stays_a_program_that_runs_whatever_it_is_given()
    {
        // It gets no exemption from its path or its signature: the shared host list and the platform table are untouched.
        Assert.True(ProgramHosts.IsHost("msiexec.exe"));
        Assert.DoesNotContain("msiexec.exe", PlatformImages.Names, StringComparer.OrdinalIgnoreCase);
        Assert.Null(PlatformImages.Identify(Msiexec, Roots, AdminOnly));
    }

    [Fact]
    public void The_live_lookup_is_false_for_this_process_and_for_pids_that_are_not_processes()
    {
        Assert.False(PlatformImages.IsInstallerService(Environment.ProcessId));
        Assert.False(PlatformImages.IsInstallerService(4));
        Assert.False(PlatformImages.IsInstallerService(0));
        Assert.False(PlatformImages.IsInstallerService(-1));
    }

    // ===================================================================== the packs and the words

    [Fact]
    public void Both_LSASS_pack_rules_name_the_service_instance_and_nothing_else_about_msiexec()
    {
        foreach (string id in new[] { "lsass-handle-with-vm-read", "lsass-handle-with-write-or-inject" })
        {
            var rule = ShippedRules().Rules.Single(r => r.Id == id);
            var platform = rule.Detection.SelectMany(c => c.None)
                .Where(c => c.Field.Equals("platform", StringComparison.OrdinalIgnoreCase)).SelectMany(c => c.Values).ToArray();
            Assert.Contains(PlatformImages.InstallerServiceName, platform, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(rule.Detection.SelectMany(c => c.None),
                c => c.Field.Equals("processName", StringComparison.OrdinalIgnoreCase) &&
                     c.Values.Concat(new[] { c.Value }).Contains("msiexec.exe", StringComparer.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void The_readme_says_what_the_msiexec_platform_name_means()
    {
        string readme = File.ReadAllText(TeachingFixtures.RepoFile("rules", "detection", "README.md"));
        Assert.Contains("msiexec.exe /V", readme);
        Assert.Contains("services.exe", readme);
    }

    // ===================================================================== the host

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-installer-service-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public void The_running_agent_is_wired_to_the_live_lookup()
    {
        // The engine tests above stop at the engine: they hand it a lookup. Whether the agent hands its engine the real one is a
        // fact about the composition, so build one and ask the engine it holds.
        Directory.CreateDirectory(_dir);
        try
        {
            string config = Path.Combine(_dir, "bruce.config.json");
            File.WriteAllText(config, JsonSerializer.Serialize(new
            {
                detection = new { enableRuleEngine = false },
                intel = new { enabled = false },
                response = new { mode = "monitor", useEncryptedVault = false },
                watchlist = new { enabled = false },
                telemetry = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") },
            }));
            using var comp = Composition.Build(config);

            var engine = typeof(BruceHost).GetField("_engine", BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(comp.Host);
            Assert.NotNull(engine);
            var deps = typeof(DetectionEngine).GetField("_deps", BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(engine) as EngineDependencies;
            Assert.NotNull(deps);
            Assert.NotNull(deps!.IdentifyInstallerService);
            Assert.False(deps.IdentifyInstallerService!(Environment.ProcessId));   // the test host is not the installer service
        }
        finally { try { Directory.Delete(_dir, recursive: true); } catch { } }
    }
}
