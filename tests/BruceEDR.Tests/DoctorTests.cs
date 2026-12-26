using BruceEDR.AvBridgeExe;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Hosting;
using BruceEDR.Security;
using BruceEDR.Security.Scan;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// <c>BruceEDR.exe --doctor</c>: the read-only preflight. Every check reads the machine through
/// <see cref="IDoctorSystem"/>, so these run them against a fake PC: nothing here asks the real service manager, the
/// real Task Scheduler or the real ETW, and nothing is started. The only real files are a config in a temp folder.
/// </summary>
public sealed class DoctorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-doctor-" + Guid.NewGuid().ToString("N"));

    public DoctorTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    /// <summary>A PC in the state a fresh, correct install is in. Each test changes one thing.</summary>
    private sealed class FakePc : IDoctorSystem, IAvBridgeSystem
    {
        public bool IsElevated { get; set; } = true;
        public Version OsVersion { get; set; } = new(10, 0, 26100);
        public bool Is64BitOs { get; set; } = true;
        public HashSet<string> MissingFolders { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> Risks { get; } = new(StringComparer.OrdinalIgnoreCase);
        public long? Free { get; set; } = 80L << 30;
        public Dictionary<string, DoctorServiceState> Services { get; } = new(StringComparer.OrdinalIgnoreCase);
        public DoctorTaskState Task { get; set; } = DoctorTaskState.NotFound;
        public EngineHolder? EngineHolder { get; set; }
        public bool EngineRunning => EngineHolder is not null;
        public TimeSpan? Heartbeat { get; set; }
        public List<string>? Sessions { get; set; } = new() { "EventLog-Application", "EventLog-System", "DiagLog" };
        public int EtwSessionLimit { get; set; } = 64;
        public (bool Active, DateTime? SinceUtc, string? Problem) Lockdown { get; set; } = (false, null, null);
        /// <summary>Microsoft Defender on, current, real-time protection on: what a fresh Windows 11 reports.</summary>
        public List<SecurityProductInfo> Products { get; set; } = new() { DefenderOn() };
        public string ProductsNote { get; set; } = "";
        public DoctorVendorList Vendors { get; set; } = new(12, Array.Empty<string>());
        public string? VendorsAskedFor { get; private set; }
        public DoctorDefenderLog DefenderLog { get; set; } = new(DoctorLogState.Readable);
        /// <summary>Null: the two built-in scanners, switched as the config says and both able to answer.</summary>
        public List<ScannerInfo>? ScannerList { get; set; }
        public string? ScannerRefusal { get; private set; }
        public string? SecretProblem { get; set; }
        public int SecretReads { get; private set; }

        public static SecurityProductInfo DefenderOn() => new()
        {
            Name = "Microsoft Defender Antivirus", State = SecurityProductStates.On, Enabled = true, UpToDate = true,
            RealTimeProtection = true, IsMicrosoftDefender = true, Source = "Windows Security Center"
        };

        public bool FileExists(string path) => File.Exists(path);
        public bool DirectoryExists(string path) => !MissingFolders.Contains(path) && !path.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase) ||
            (FoldersNamedLikeFiles && !MissingFolders.Contains(path));
        public bool FoldersNamedLikeFiles { get; set; }
        public Dictionary<string, string> LinkedPaths { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? FindLink(string path) => LinkedPaths.TryGetValue(path, out var l) ? l : null;
        public string? WriteRisk(string path) => Risks.TryGetValue(path, out var r) ? r : null;
        public long? FreeBytes(string path) => Free;
        public DoctorServiceState Service(string name) => Services.TryGetValue(name, out var s) ? s : DoctorServiceState.NotInstalled;
        public DoctorTaskState ScheduledTask(string name) => Task;
        public TimeSpan? HeartbeatAge(string path) => Heartbeat;
        public IReadOnlyList<string>? EtwSessions() => Sessions;
        public (bool Active, DateTime? SinceUtc, string? Problem) ScoutLockdown() => Lockdown;
        public BruceEDR.Companions.CompanionStatusReading ScoutCompanionReading { get; set; } = new(BruceEDR.Companions.CompanionFreshness.Missing, null, null);
        public BruceEDR.Companions.CompanionStatusReading ScoutCompanion() => ScoutCompanionReading;
        public SecurityProductReport SecurityProducts() => new(Products, ProductsNote, DateTime.UtcNow);
        public DoctorVendorList SecurityVendors(string file) { VendorsAskedFor = file; return Vendors; }
        public DoctorDefenderLog DefenderEventLog() => DefenderLog;
        public IReadOnlyList<ScannerInfo> Scanners(ScanConfig scan, string? externalRefusal)
        {
            ScannerRefusal = externalRefusal;
            return ScannerList ?? new List<ScannerInfo>
            {
                new() { Name = "AMSI", Kind = ScannerKinds.Amsi, Enabled = scan.UseAmsi, Available = scan.UseAmsi, Detail = scan.UseAmsi ? "Answered by: Microsoft Defender Antivirus." : "Switched off (integrations.scan.useAmsi)." },
                new() { Name = "Microsoft Defender", Kind = ScannerKinds.Defender, Enabled = scan.UseDefender, Available = scan.UseDefender, Detail = scan.UseDefender ? "Uses MpCmdRun.exe." : "Switched off (integrations.scan.useDefender)." },
            };
        }
        public string? WebhookSecretProblem(WebhookConfig webhook) { SecretReads++; return SecretProblem; }
        /// <summary>The Forwarder's status file: a correct install that sends to a SIEM has it running and connected.</summary>
        public CompanionStatusReading Forwarder { get; set; } = ForwarderReading(CompanionFreshness.Fresh);
        /// <summary>File sizes the doctor may ask about; a file not listed is not there.</summary>
        public Dictionary<string, long> Sizes { get; } = new(StringComparer.OrdinalIgnoreCase);
        public long? FileSize(string path) => Sizes.TryGetValue(path, out var size) ? size : null;
        /// <summary>The antivirus bridge's status file: not there, as on a PC that never had the bridge.</summary>
        public CompanionStatusReading Bridge { get; set; } = new(CompanionFreshness.Missing, null, null);
        public CompanionStatusReading CompanionStatus(string name)
            => name == CompanionNames.Forwarder ? Forwarder : name == CompanionNames.AvBridge ? Bridge : new(CompanionFreshness.Missing, null, null);
        public static CompanionStatusReading ForwarderReading(CompanionFreshness freshness, string hub = "connected", string state = "running", string? problem = null)
            => freshness is CompanionFreshness.Fresh or CompanionFreshness.Stale
                ? new(freshness, new CompanionStatus { Name = "forwarder", Version = "3.9.0", State = state, Hub = hub, LastProblem = problem, WrittenUtc = DateTime.UtcNow }, null)
                : new(freshness, null, freshness == CompanionFreshness.Missing ? null : "x");
        public (int Records, int PendingReview)? Suspensions { get; set; } = (0, 0);
        public (int Records, int PendingReview)? SuspensionRecords() => Suspensions;
        /// <summary>The three example rules the release ships, all loaded.</summary>
        public BruceEDR.Detection.Sigma.SigmaLoadResult Sigma { get; set; } = SigmaOf(loaded: 3);
        public string? SigmaAskedFor { get; private set; }
        public BruceEDR.Detection.Sigma.SigmaLoadResult SigmaRules(string folder) { SigmaAskedFor = folder; return Sigma; }

        public static BruceEDR.Detection.Sigma.SigmaLoadResult SigmaOf(int loaded, int leftOut = 0, int untrusted = 0, int unreadable = 0)
        {
            var rule = new BruceEDR.Detection.DetectionRule { Id = "sigma-x", Title = "x" };
            return new BruceEDR.Detection.Sigma.SigmaLoadResult
            {
                Outcomes = Enumerable.Range(0, loaded).Select(i => new BruceEDR.Detection.Sigma.SigmaOutcome { File = $"ok{i}.yml", Rule = rule with { Id = "sigma-" + i } })
                    .Concat(Enumerable.Range(0, leftOut).Select(i => new BruceEDR.Detection.Sigma.SigmaOutcome { File = $"out{i}.yml", Title = "t", Reason = "it uses the base64offset modifier" }))
                    .ToList(),
                Untrusted = Enumerable.Range(0, untrusted).Select(i => new BruceEDR.Detection.Sigma.SigmaFileProblem($"mine{i}.yml", "it can be changed by BUILTIN\\Users")).ToList(),
                Unreadable = Enumerable.Range(0, unreadable).Select(i => new BruceEDR.Detection.Sigma.SigmaFileProblem($"bad{i}.yml", "it is not valid YAML")).ToList(),
            };
        }
    }

    private string Config(string json = "{ \"response\": { \"mode\": \"monitor\" } }")
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, json);
        return path;
    }

    private (int Exit, string Output) Run(FakePc pc, string? config = null, IReadOnlyList<IDoctorCheck>? checks = null)
    {
        var w = new StringWriter();
        int exit = Doctor.Run(config ?? Config(), _dir, pc, checks ?? Doctor.Checks, w);
        return (exit, w.ToString());
    }

    private List<DoctorFinding> BridgeFindings<T>(FakePc pc, string? config = null) where T : IAvBridgeCheck, new()
    {
        var c = Doctor.BuildContext(config ?? Config(), _dir, pc);
        return new T().Run(new AvBridgeDoctorContext { Config = c.Config, ConfigPath = c.ConfigPath, ConfigExists = c.ConfigExists, System = pc }).ToList();
    }

    private List<DoctorFinding> Findings<TCheck>(FakePc pc, string? config = null) where TCheck : IDoctorCheck, new()
        => new TCheck().Run(Doctor.BuildContext(config ?? Config(), _dir, pc)).ToList();

    // ------------------------------------------------------------------ the answer as a whole

    [Fact]
    public void A_fresh_correct_install_is_ready_with_exit_code_0()
    {
        var (exit, output) = Run(new FakePc());

        Assert.True(exit == Doctor.ExitReady, output);
        Assert.Contains("Result: READY.", output);
        Assert.DoesNotContain("[WARN]", output);
        Assert.DoesNotContain("[FAIL]", output);
        Assert.Contains("Read-only: nothing is started, stopped or changed", output);
        Assert.Contains("         Tip: For monitoring that starts with Windows", output);   // optional things get a tip, not a fix
        Assert.DoesNotContain("Fix:", output);
        // Every area the preflight covers has a heading.
        foreach (string heading in new[]
                 {
                     "Administrator rights", "Windows version", "Configuration", "Folders and permissions", "Service, watchdog and engine",
                     "Event tracing (ETW)", "Kernel driver (optional)", "Outputs (where events go)", "Incident and audit logs", "Control API", "Scout (exact-name tripwires)", "Disk space",
                     "Security products (antivirus)", "Security vendor list (programs containment leaves alone)",
                     "Antivirus bridge (second opinion, Microsoft Defender detections, VirusTotal)", "Sigma rules"
                 })
            Assert.Contains(heading, output);
        // The webhook is off in a fresh install, so there is no secret to speak of.
        Assert.DoesNotContain("Webhook secret", output);
    }

    [Fact]
    public void A_warning_is_exit_code_1_and_a_problem_is_exit_code_2()
    {
        var notElevated = Run(new FakePc { IsElevated = false });
        Assert.Equal(Doctor.ExitWarnings, notElevated.Exit);
        Assert.Contains("Result: READY, with 1 warning.", notElevated.Output);

        var lowDisk = Run(new FakePc { IsElevated = false, Free = 50L << 20 });
        Assert.Equal(Doctor.ExitProblems, lowDisk.Exit);
        Assert.Contains("Result: NOT READY. 1 problem to fix first, and 1 warning.", lowDisk.Output);
    }

    [Fact]
    public void Every_warning_and_problem_comes_with_a_fix_whatever_state_the_PC_is_in()
    {
        string enforceEverything = Config("""
            {
              "response": { "mode": "enforce" },
              "detection": { "kernelBlocking": true },
              "telemetry": { "syslog": { "enabled": true, "host": "" }, "webhook": { "enabled": true, "url": "http://siem.example/hook", "secretHeader": "Authorization", "secretFile": "webhook.secret" } },
              "integrations": { "scan": { "scanners": [ { "name": "ClamAV", "path": "C:\\Program Files\\ClamAV\\clamdscan.exe", "arguments": [ "--no-summary", "{file}" ], "detectedExitCodes": [ 1 ], "cleanExitCodes": [ 0 ], "enabled": true } ] } },
              "api": { "control": { "enabled": true, "allowActions": true } },
              "scout": { "mode": "armed", "allowCustomCommands": true },
              "unknownSection": 1
            }
            """);
        var states = new List<FakePc>
        {
            new(),
            new() { IsElevated = false, OsVersion = new(10, 0, 14393), Free = 1L << 30 },
            new() { Is64BitOs = false, OsVersion = new(6, 1, 7601), Free = 10L << 20, Sessions = null },
            new() { Task = DoctorTaskState.Ready, Lockdown = (true, DateTime.UtcNow, null), Sessions = Enumerable.Range(0, 64).Select(i => "s" + i).ToList() },
            new() { Task = DoctorTaskState.Disabled, Lockdown = (false, null, "unreadable"), EngineHolder = EngineHolder.DesktopApp, Free = null },
        };
        states[3].Services["BruceEDR"] = DoctorServiceState.Stopped;
        states[4].Services["BruceEDR"] = DoctorServiceState.Running;
        states[4].Services["BruceFilter"] = DoctorServiceState.Stopped;
        states[2].Risks[_dir] = "can be changed by BUILTIN\\Users";
        states[2].Risks[FoldersCheck.DataFolder] = "is owned by a standard user";
        states[1].MissingFolders.Add(Path.Combine(_dir, "rules", "detection"));
        states[1].MissingFolders.Add(Path.Combine(_dir, "safe-processes"));
        // The other security products, in every state that is not "fine".
        states[1].Products = new();
        states[1].Vendors = new(0, new[] { "security-vendors.json not loaded: it can be changed by BUILTIN\\Users" });
        states[1].DefenderLog = new(DoctorLogState.Denied);
        states[1].SecretProblem = "the secret file cannot be read by this account";
        states[2].Products = new() { FakePc.DefenderOn() with { UpToDate = false }, FakePc.DefenderOn() with { Name = "Other AV", RealTimeProtection = false, IsMicrosoftDefender = false } };
        states[2].DefenderLog = new(DoctorLogState.Disabled);
        states[2].ScannerList = new() { new() { Name = "ClamAV", Kind = ScannerKinds.External, Enabled = true, Available = false, Detail = "C:\\Tools\\clamdscan.exe is refused: it can be changed by BUILTIN\\Users." } };
        states[2].SecretProblem = "the secret file does not exist";
        states[3].Products = new() { FakePc.DefenderOn() with { State = SecurityProductStates.Off, Enabled = false } };
        states[3].DefenderLog = new(DoctorLogState.Denied, "access is denied");
        states[4].DefenderLog = new(DoctorLogState.Unknown, "EventLogException: the service is not running");
        states[4].Vendors = new(3, Enumerable.Range(0, 14).Select(i => $"security-vendors.mine.json: entry {i} has no \"publisher\"; ignored").ToArray());
        // The Sigma rules folder: missing, and present with every kind of trouble.
        states[1].MissingFolders.Add(Path.Combine(_dir, "rules", "sigma"));
        states[2].Sigma = FakePc.SigmaOf(loaded: 0, leftOut: 4, untrusted: 2, unreadable: 1);

        int seen = 0;
        foreach (var pc in states)
            foreach (string config in new[] { Config(), enforceEverything })
            {
                var context = Doctor.BuildContext(config, _dir, pc);
                foreach (var check in Doctor.Checks)
                    foreach (var f in check.Run(context))
                    {
                        Assert.False(string.IsNullOrWhiteSpace(f.Text), check.Title);
                        if (f.Level is DoctorLevel.Warning or DoctorLevel.Problem)
                        {
                            seen++;
                            Assert.False(string.IsNullOrWhiteSpace(f.Fix), $"{check.Title}: '{f.Text}' has no fix");
                        }
                    }
            }
        Assert.True(seen >= 45, $"the states above should provoke many findings, saw {seen}");
    }

    [Fact]
    public void A_check_that_throws_is_a_warning_and_the_others_still_run()
    {
        var checks = new IDoctorCheck[] { new Throws(), new DiskSpaceCheck() };
        var (exit, output) = Run(new FakePc(), checks: checks);

        Assert.Equal(Doctor.ExitWarnings, exit);
        Assert.Contains("This check could not be completed (InvalidOperationException: boom).", output);
        Assert.Contains("Disk space", output);
    }

    private sealed class Throws : IDoctorCheck
    {
        public string Title => "Broken";
        public IEnumerable<DoctorFinding> Run(DoctorContext context) => throw new InvalidOperationException("boom");
    }

    // ------------------------------------------------------------------ adding a check

    private sealed class SecurityProductsStandIn : IDoctorCheck
    {
        public string Title => "Security products";
        public IEnumerable<DoctorFinding> Run(DoctorContext context)
        {
            yield return DoctorFinding.Ok("Microsoft Defender is on and up to date.");
        }
    }

    [Fact]
    public void A_new_check_is_one_more_entry_in_the_list()
    {
        var checks = Doctor.Checks.Append(new SecurityProductsStandIn()).ToList();
        var (exit, output) = Run(new FakePc(), checks: checks);

        Assert.Equal(Doctor.ExitReady, exit);
        Assert.Contains("Security products", output);
        Assert.Contains("[ OK ] Microsoft Defender is on and up to date.", output);
    }

    [Fact]
    public void The_shipped_list_has_each_check_once_and_is_one_line_per_check_in_the_source()
    {
        Assert.Equal(17, Doctor.Checks.Count);
        Assert.Equal(3, AvBridgeDoctor.Checks.Count);
        Assert.Equal(Doctor.Checks.Count, Doctor.Checks.Select(c => c.GetType()).Distinct().Count());
        Assert.Equal(Doctor.Checks.Count, Doctor.Checks.Select(c => c.Title).Distinct().Count());

        string source = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Doctor.cs"));
        foreach (var check in Doctor.Checks)
            Assert.Matches(@"(?m)^\s*new " + check.GetType().Name + @"\(\),\s*$", source);
    }

    // ------------------------------------------------------------------ read-only

    [Fact]
    public void The_doctor_and_its_view_of_the_PC_contain_nothing_that_starts_or_changes_anything()
    {
        string code = File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "Doctor.cs")) +
                      File.ReadAllText(TeachingFixtures.RepoFile("Hosting", "DoctorSystem.cs"));
        foreach (string forbidden in new[]
                 {
                     "Process.Start", "ProcessStartInfo", "new TraceEventSession", "EnableProvider", ".Stop()", ".Start()", "TryAcquire(",
                     "EnsurePrivateDirectory", "RequirePrivateDirectory", "CreateDirectory", "File.Write", "File.Create", "File.Delete", "File.Move",
                     "Directory.Delete", "SetValue(", "CreateSubKey", "DeleteSubKey", "writable: true", "ServiceControl.", "Composition.", "BruceHost",
                     "ResolveHeartbeatPath", "FolderProblem()", "RegisterTaskDefinition", ".Run(null)", "netsh", "ReplacePrivateFile", "WritePrivateFile",
                     // Nor anything that touches another security product or runs a scanner: the doctor asks what is
                     // there, scans no file, stores no secret, and changes no setting, exclusion or log.
                     ".Scan(", "MpPreference", "MpCmdRun.exe -", "Exclusion", "SaveChanges", "WebhookSecret.Write", "EventLogWatcher", "new EventLogReader",
                     "InvokeMethod", "ManagementClass"
                 })
            Assert.False(code.Contains(forbidden, StringComparison.Ordinal), $"the doctor must only read, but its source contains '{forbidden}'");
    }

    [Fact]
    public void Running_the_doctor_leaves_the_install_folder_as_it_was()
    {
        string config = Config();
        var before = Directory.GetFileSystemEntries(_dir, "*", SearchOption.AllDirectories).OrderBy(p => p).ToList();
        var stamp = File.GetLastWriteTimeUtc(config);

        Run(new FakePc(), config);
        Run(new FakePc { IsElevated = false }, config);

        Assert.Equal(before, Directory.GetFileSystemEntries(_dir, "*", SearchOption.AllDirectories).OrderBy(p => p).ToList());
        Assert.Equal(stamp, File.GetLastWriteTimeUtc(config));
    }

    // ------------------------------------------------------------------ elevation and Windows

    [Fact]
    public void Without_administrator_rights_the_doctor_says_so_and_does_not_guess_at_ETW()
    {
        var pc = new FakePc { IsElevated = false };
        var elevation = Assert.Single(Findings<ElevationCheck>(pc));
        Assert.Equal(DoctorLevel.Warning, elevation.Level);
        Assert.Contains("Run as administrator", elevation.Fix);

        var etw = Assert.Single(Findings<EtwCheck>(pc));
        Assert.Equal(DoctorLevel.Info, etw.Level);
        Assert.StartsWith("Not checked", etw.Text);
    }

    [Theory]
    [InlineData(10, 0, 26100, true, DoctorLevel.Ok)]
    [InlineData(10, 0, 19045, true, DoctorLevel.Ok)]
    [InlineData(10, 0, 17763, true, DoctorLevel.Ok)]
    [InlineData(10, 0, 14393, true, DoctorLevel.Warning)]
    [InlineData(6, 3, 9600, true, DoctorLevel.Problem)]
    [InlineData(10, 0, 26100, false, DoctorLevel.Problem)]
    public void The_Windows_version_is_judged_by_build_and_bitness(int major, int minor, int build, bool x64, DoctorLevel expected)
    {
        var findings = Findings<WindowsVersionCheck>(new FakePc { OsVersion = new(major, minor, build), Is64BitOs = x64 });
        Assert.Equal(expected, findings.Max(f => f.Level));
    }

    // ------------------------------------------------------------------ config

    [Fact]
    public void A_config_that_does_not_parse_is_a_problem_with_the_line_and_no_stack_trace()
    {
        string config = Config("{\n  \"response\": { \"mode\": \"monitor\" }\n  \"detection\": {}\n}");
        var (exit, output) = Run(new FakePc(), config);

        Assert.Equal(Doctor.ExitProblems, exit);
        Assert.Contains("cannot be read, so BruceEDR will not start. Where: line 3", output);
        Assert.Contains("Why:", output);
        Assert.DoesNotContain("   at ", output);
        Assert.DoesNotContain("Exception", output);
        // The other checks still ran, on the defaults.
        Assert.Contains("Disk space", output);
    }

    [Fact]
    public void A_mistyped_setting_is_a_warning_and_an_unusable_value_is_a_problem()
    {
        var typo = Findings<ConfigCheck>(new FakePc(), Config("{ \"respnse\": { \"mode\": \"monitor\" } }"));
        Assert.Contains(typo, f => f.Level == DoctorLevel.Warning && f.Text.StartsWith("Config: ", StringComparison.Ordinal));
        Assert.DoesNotContain(typo, f => f.Level == DoctorLevel.Problem);

        var bad = Findings<ConfigCheck>(new FakePc(), Config("{ \"response\": { \"mode\": \"enforced\" } }"));
        Assert.Contains(bad, f => f.Level == DoctorLevel.Problem && f.Text.Contains("mode", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_config_a_standard_user_can_change_is_a_problem_with_the_icacls_line()
    {
        string config = Config();
        var pc = new FakePc();
        pc.Risks[config] = "can be changed by BUILTIN\\Users";

        var problem = Assert.Single(Findings<ConfigCheck>(pc, config), f => f.Level == DoctorLevel.Problem);
        Assert.Contains("not admin-only: can be changed by BUILTIN\\Users", problem.Text);
        Assert.Contains("icacls \"" + config + "\" /setowner *S-1-5-32-544", problem.Fix);
        Assert.Contains("icacls \"" + config + "\" /inheritance:r", problem.Fix);
    }

    [Fact]
    public void A_missing_config_is_a_warning_and_enforce_mode_is_named()
    {
        var missing = Findings<ConfigCheck>(new FakePc(), Path.Combine(_dir, "nope.json"));
        Assert.Equal(DoctorLevel.Warning, Assert.Single(missing).Level);

        var enforce = Findings<ConfigCheck>(new FakePc(), Config("{ \"response\": { \"mode\": \"enforce\" } }"));
        Assert.Contains(enforce, f => f.Level == DoctorLevel.Info && f.Text.Contains("ENFORCE", StringComparison.Ordinal));
        Assert.DoesNotContain(enforce, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
    }

    [Fact]
    public void Revocation_checking_off_is_a_note_with_its_trade_off_instead_of_a_line_at_every_start()
    {
        var off = Findings<ConfigCheck>(new FakePc(), Config("{ \"allowlist\": { \"checkRevocation\": false } }"));
        var note = Assert.Single(off, f => f.Text.Contains("allowlist.checkRevocation", StringComparison.Ordinal));
        Assert.Equal(DoctorLevel.Info, note.Level);
        Assert.Contains("revoked", note.Text);
        Assert.Contains("network", note.Fix);                       // the trade-off: checking it asks over the network
        Assert.Contains("allowlist.checkRevocation to true", note.Fix);

        var on = Findings<ConfigCheck>(new FakePc(), Config("{ \"allowlist\": { \"checkRevocation\": true } }"));
        Assert.DoesNotContain(on, f => f.Text.Contains("checkRevocation", StringComparison.Ordinal) || f.Fix.Contains("checkRevocation", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ folders

    [Fact]
    public void Suspensions_left_by_an_earlier_run_are_a_warning_with_the_way_out()
    {
        var pc = new FakePc { Suspensions = (2, 1) };
        var w = Assert.Single(Findings<FoldersCheck>(pc), f => f.Text.Contains("on the record of what BruceEDR suspended"));
        Assert.Equal(DoctorLevel.Warning, w.Level);
        Assert.Contains("1 after an interrupted release", w.Text);
        Assert.Contains("--cleanup", w.Fix);

        Assert.DoesNotContain(Findings<FoldersCheck>(new FakePc()), f => f.Text.Contains("record of"));

        // Held by the engine that is monitoring now, they are containment working: information, not a warning.
        var held = Findings<FoldersCheck>(new FakePc { Suspensions = (1, 0), EngineHolder = EngineHolder.Service });
        Assert.Equal(DoctorLevel.Info, Assert.Single(held, f => f.Text.Contains("suspended by the BruceEDR engine")).Level);
        Assert.Contains(Findings<FoldersCheck>(new FakePc { IsElevated = false, Suspensions = null }),
            f => f.Text.StartsWith("Not checked: the record of processes BruceEDR suspended"));
    }

    [Fact]
    public void Without_administrator_rights_a_private_data_folder_is_not_checked_instead_of_called_wrong()
    {
        // A standard account cannot read the permissions of a folder that is private: that is the folder being right.
        var pc = new FakePc { IsElevated = false };
        pc.Risks[FoldersCheck.DataFolder] = "its permissions could not be read (UnauthorizedAccessException)";
        var findings = Findings<FoldersCheck>(pc);
        Assert.DoesNotContain(findings, f => f.Text.Contains("is not private"));
        Assert.Contains(findings, f => f.Text.StartsWith("Not checked: the permissions of BruceEDR's data folder"));

        pc.IsElevated = true;   // elevated, the same answer is a real problem
        Assert.Contains(Findings<FoldersCheck>(pc), f => f.Text.Contains("is not private"));
    }

    [Fact]
    public void A_user_writable_install_folder_a_missing_rule_folder_and_a_squatted_data_folder_are_each_named()
    {
        var pc = new FakePc();
        pc.Risks[_dir] = "can be changed by BUILTIN\\Users";
        pc.MissingFolders.Add(Path.Combine(_dir, "rules", "detection"));
        pc.Risks[FoldersCheck.DataFolder] = "is owned by LAB\\student";

        var findings = Findings<FoldersCheck>(pc);
        Assert.Contains(findings, f => f.Level == DoctorLevel.Warning && f.Text.Contains("--install refuses", StringComparison.Ordinal) && f.Fix.Contains("Program Files", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Problem && f.Text.Contains("rule packs folder", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Problem && f.Text.Contains("is owned by LAB\\student", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ rule packs a standard user can change (#116)

    private const string OutsideRules = @"D:\Policy\rules\detection";
    private string OutsideConfig(bool ruleEngine = true)
        => Config("{ \"detection\": { \"enableRuleEngine\": " + (ruleEngine ? "true" : "false") + ", \"rulesPath\": \"D:\\\\Policy\\\\rules\\\\detection\" } }");

    [Fact]
    public void A_rules_folder_outside_the_install_folder_that_a_standard_user_can_change_is_a_problem_with_the_fix()
    {
        var pc = new FakePc();
        pc.Risks[OutsideRules] = OutsideRules + @" can be changed by BUILTIN\Users";

        var finding = Assert.Single(Findings<FoldersCheck>(pc, OutsideConfig()),
            f => f.Level == DoctorLevel.Problem && f.Text.Contains("rule packs folder", StringComparison.Ordinal) && f.Text.Contains("can change it", StringComparison.Ordinal));
        Assert.Contains(@"can be changed by BUILTIN\Users", finding.Text);
        Assert.Contains("does not load the rule packs", finding.Text);
        Assert.Contains("Program Files", finding.Fix);
        // A problem makes the whole answer "not ready", so it cannot be missed.
        var (exit, output) = Run(pc, OutsideConfig());
        Assert.Equal(2, exit);
        Assert.Contains("does not load the rule packs", output);
    }

    [Fact]
    public void The_same_folder_is_fine_when_only_administrators_can_change_it()
    {
        var findings = Findings<FoldersCheck>(new FakePc(), OutsideConfig());
        Assert.DoesNotContain(findings, f => f.Level == DoctorLevel.Problem && f.Text.Contains("rule packs", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text.Contains("rule packs folder", StringComparison.Ordinal) &&
                                       f.Text.Contains("Only SYSTEM and administrators can change", StringComparison.Ordinal));
    }

    [Fact]
    public void The_shipped_rules_folder_under_the_install_folder_is_not_asked_about_here()
    {
        // The install folder has its own finding: a user-writable one is refused for monitoring altogether.
        var pc = new FakePc();
        pc.Risks[Path.Combine(_dir, "rules", "detection")] = "can be changed by BUILTIN\\Users";
        Assert.DoesNotContain(Findings<FoldersCheck>(pc), f => f.Level == DoctorLevel.Problem && f.Text.Contains("rule packs", StringComparison.Ordinal));
    }

    [Fact]
    public void With_the_rule_engine_off_no_pack_is_loaded_so_nothing_is_said_about_the_folder()
    {
        var pc = new FakePc();
        pc.Risks[OutsideRules] = OutsideRules + @" can be changed by BUILTIN\Users";
        Assert.DoesNotContain(Findings<FoldersCheck>(pc, OutsideConfig(ruleEngine: false)), f => f.Text.Contains("rule packs", StringComparison.Ordinal));
    }

    [Fact]
    public void A_data_folder_that_does_not_exist_yet_is_only_information()
    {
        var pc = new FakePc();
        pc.MissingFolders.Add(FoldersCheck.DataFolder);
        var finding = Assert.Single(Findings<FoldersCheck>(pc), f => f.Text.Contains("does not exist yet", StringComparison.Ordinal));
        Assert.Equal(DoctorLevel.Info, finding.Level);
    }

    // ------------------------------------------------------------------ service, watchdog, engine

    [Fact]
    public void A_service_that_is_not_installed_is_information_with_the_install_command()
    {
        var findings = Findings<ServiceCheck>(new FakePc());
        Assert.DoesNotContain(findings, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(findings, f => f.Text.Contains("is not installed", StringComparison.Ordinal) && f.Fix.Contains("--install", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Text == "No BruceEDR engine is monitoring right now.");
    }

    [Fact]
    public void The_install_tip_says_what_the_service_changes_for_the_app()
    {
        // U5: with the service the app runs no engine of its own; from 3.11.0 it follows what the service finds.
        var tip = Assert.Single(Findings<ServiceCheck>(new FakePc()), f => f.Fix.Contains("--install", StringComparison.Ordinal)).Fix;
        Assert.StartsWith("For monitoring that starts with Windows and survives a sign-out: BruceEDR.exe --install, as administrator.", tip);
        Assert.Contains("the app shows what the service finds", tip);
        Assert.Contains("Start", tip);
    }

    [Fact]
    public void A_running_service_with_a_fresh_heartbeat_and_a_running_watchdog_is_fine()
    {
        var pc = new FakePc { Heartbeat = TimeSpan.FromSeconds(3), Task = DoctorTaskState.Running, EngineHolder = EngineHolder.Service };
        pc.Services["BruceEDR"] = DoctorServiceState.Running;

        var findings = Findings<ServiceCheck>(pc);
        Assert.DoesNotContain(findings, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text.Contains("wrote its heartbeat 3 s ago", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Text == "Monitoring now: the BruceEDR service.");
    }

    [Fact]
    public void A_running_service_with_a_stale_heartbeat_is_alive_and_not_monitoring()
    {
        var pc = new FakePc { Heartbeat = TimeSpan.FromMinutes(10), Task = DoctorTaskState.Running };
        pc.Services["BruceEDR"] = DoctorServiceState.Running;
        Assert.Contains(Findings<ServiceCheck>(pc), f => f.Level == DoctorLevel.Warning && f.Text.Contains("600 s old", StringComparison.Ordinal) && f.Text.Contains("not monitoring", StringComparison.Ordinal));
    }

    [Fact]
    public void A_stopped_service_is_a_warning_unless_the_desktop_app_is_monitoring()
    {
        var alone = new FakePc { Task = DoctorTaskState.Running };
        alone.Services["BruceEDR"] = DoctorServiceState.Stopped;
        Assert.Contains(Findings<ServiceCheck>(alone), f => f.Level == DoctorLevel.Warning && f.Fix.StartsWith("sc start BruceEDR", StringComparison.Ordinal));

        var withApp = new FakePc { Task = DoctorTaskState.Running, EngineHolder = EngineHolder.DesktopApp };
        withApp.Services["BruceEDR"] = DoctorServiceState.Stopped;
        var findings = Findings<ServiceCheck>(withApp);
        Assert.DoesNotContain(findings, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(findings, f => f.Text.Contains("another BruceEDR engine is monitoring", StringComparison.Ordinal));
    }

    [Fact]
    public void Cleanup_is_not_reported_as_monitoring()
    {
        var pc = new FakePc { Task = DoctorTaskState.Running, EngineHolder = EngineHolder.Cleanup };
        pc.Services["BruceEDR"] = DoctorServiceState.Stopped;
        var findings = Findings<ServiceCheck>(pc);
        Assert.Contains(findings, f => f.Text.Contains("Cleanup is in progress", StringComparison.Ordinal));
        Assert.DoesNotContain(findings, f => f.Fix.StartsWith("sc start", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(DoctorTaskState.NotFound, "is not there")]
    [InlineData(DoctorTaskState.Ready, "is not running")]
    [InlineData(DoctorTaskState.Disabled, "is disabled")]
    public void An_installed_service_without_a_working_watchdog_is_a_warning(DoctorTaskState task, string says)
    {
        var pc = new FakePc { Task = task, Heartbeat = TimeSpan.FromSeconds(1) };
        pc.Services["BruceEDR"] = DoctorServiceState.Running;
        Assert.Contains(Findings<ServiceCheck>(pc), f => f.Level == DoctorLevel.Warning && f.Text.Contains(says, StringComparison.Ordinal));
    }

    [Fact]
    public void A_watchdog_task_without_its_service_is_a_leftover()
    {
        var pc = new FakePc { Task = DoctorTaskState.Ready };
        Assert.Contains(Findings<ServiceCheck>(pc), f => f.Level == DoctorLevel.Warning && f.Text.Contains("leftover", StringComparison.Ordinal) && f.Fix.Contains("--uninstall", StringComparison.Ordinal));
    }

    [Fact]
    public void The_service_name_comes_from_the_config()
    {
        var pc = new FakePc();
        pc.Services["MyEdr"] = DoctorServiceState.Stopped;
        var findings = Findings<ServiceCheck>(pc, Config("{ \"service\": { \"serviceName\": \"MyEdr\" } }"));
        Assert.Contains(findings, f => f.Text.Contains("'MyEdr' is installed but stopped", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ ETW

    [Fact]
    public void Room_for_the_sessions_is_reported_and_the_check_says_it_started_none()
    {
        var finding = Assert.Single(Findings<EtwCheck>(new FakePc()));
        Assert.Equal(DoctorLevel.Ok, finding.Level);
        Assert.Contains("3 of 64 event tracing sessions are in use", finding.Text);
        Assert.Contains("starts no session, so it cannot prove one will start", finding.Text);
    }

    [Fact]
    public void A_full_session_table_is_a_warning_with_the_logman_commands()
    {
        var pc = new FakePc { Sessions = Enumerable.Range(0, 62).Select(i => "other-" + i).ToList() };
        var warning = Assert.Single(Findings<EtwCheck>(pc), f => f.Level == DoctorLevel.Warning);
        Assert.Contains("allows 64 event tracing sessions on this PC and 62 are running. BruceEDR needs 5 more", warning.Text);
        Assert.Contains("logman query -ets", warning.Fix);

        // With only the core monitor configured, one slot is enough.
        var core = Findings<EtwCheck>(pc, Config("{ \"detection\": { \"enableExtendedMonitors\": false } }"));
        Assert.DoesNotContain(core, f => f.Level == DoctorLevel.Warning);
    }

    [Fact]
    public void Sessions_of_a_running_engine_are_fine_and_sessions_without_an_engine_are_leftovers()
    {
        var sessions = new List<string> { "EventLog-System", "BruceEDR-Kernel", "BruceEDR-Dns" };
        var running = Findings<EtwCheck>(new FakePc { Sessions = sessions, EngineHolder = EngineHolder.Service });
        // Changed: this used to pass as [ OK ], with registry changes, DNS and the rest unwatched.
        var gap = Assert.Single(running, f => f.Level == DoctorLevel.Warning);
        Assert.Contains("monitoring with 2 of its 5", gap.Text);
        Assert.Contains("registry changes (BruceEDR-Registry)", gap.Text);
        Assert.DoesNotContain("BruceEDR-Dns", gap.Text);

        var none = Findings<EtwCheck>(new FakePc { Sessions = new() { "EventLog-System" }, EngineHolder = EngineHolder.Service });
        Assert.Contains("file, image-load and network activity", Assert.Single(none, f => f.Level == DoctorLevel.Warning).Text);

        var leftover = Findings<EtwCheck>(new FakePc { Sessions = sessions });
        Assert.Contains(leftover, f => f.Level == DoctorLevel.Info && f.Text.Contains("left over from an earlier run", StringComparison.Ordinal));
    }

    [Fact]
    public void Sessions_that_cannot_be_listed_are_a_warning_not_a_pass()
    {
        Assert.Equal(DoctorLevel.Warning, Assert.Single(Findings<EtwCheck>(new FakePc { Sessions = null })).Level);
    }

    // ------------------------------------------------------------------ what the engine would refuse

    [Fact]
    public void A_watchlist_entry_an_exception_and_a_playbook_the_engine_throws_away_are_not_called_fine()
    {
        string config = Config("{ \"response\": { \"mode\": \"enforce\", \"playbookPath\": \"no-such-playbook.json\" }, " +
                               "\"watchlist\": { \"entries\": [ { \"type\": \"name\", \"value\": \"x.exe\", \"action\": \"quarentine\" } ] }, " +
                               "\"detection\": { \"exceptions\": [ { \"rule\": \"some-rule\", \"path\": \"tool.exe\" } ] } }");
        var found = Findings<ConfigCheck>(new FakePc(), config);
        Assert.DoesNotContain(found, f => f.Text.Contains("loads without a finding", StringComparison.Ordinal));
        Assert.Contains(found, f => f.Level == DoctorLevel.Warning && f.Text.Contains("watchlist:", StringComparison.Ordinal));
        Assert.Contains(found, f => f.Level == DoctorLevel.Warning && f.Text.Contains("exceptions:", StringComparison.Ordinal));
        Assert.Contains(found, f => f.Level == DoctorLevel.Problem && f.Text.Contains("no-such-playbook.json", StringComparison.Ordinal));

        var said = new StringWriter();
        Assert.True(SelfTest.CheckConfig(config, config, said, allowEmpty: false) >= 3);
        Assert.Contains("FAIL: watchlist:", said.ToString());
    }

    [Fact]
    public void An_error_behind_ten_warnings_is_still_a_problem()
    {
        string keys = string.Join(", ", Enumerable.Range(0, 11).Select(i => $"\"nothing{i}\": 1"));
        var found = Findings<ConfigCheck>(new FakePc(), Config("{ " + keys + ", \"detection\": { \"warnThreshold\": -5 } }"));
        Assert.Contains(found, f => f.Level == DoctorLevel.Problem && f.Text.Contains("warnThreshold", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_folder_or_a_linked_config_that_the_agent_refuses_is_not_called_fine()
    {
        string config = Config("{ \"detection\": { \"rulesPath\": \"..\\\\packs\", \"sigmaRulesPath\": \"..\\\\sigma\" }, " +
                               "\"response\": { \"safeProcessesPath\": \"..\\\\lists\" } }");
        var folders = Findings<FoldersCheck>(new FakePc(), config);
        Assert.Contains(folders, f => f.Level == DoctorLevel.Problem && f.Text.Contains("detection.rulesPath", StringComparison.Ordinal));
        Assert.Contains(folders, f => f.Level == DoctorLevel.Warning && f.Text.Contains("response.safeProcessesPath", StringComparison.Ordinal));
        Assert.Contains(Findings<SigmaRulesCheck>(new FakePc(), config), f => f.Level == DoctorLevel.Warning && f.Text.Contains("refuses it", StringComparison.Ordinal));

        var pc = new FakePc();
        string plain = Config();
        pc.LinkedPaths[Path.GetFullPath(plain)] = @"C:\linked";
        var found = Findings<ConfigCheck>(pc, plain);
        Assert.Contains(found, f => f.Level == DoctorLevel.Problem && f.Text.Contains("reached through a link", StringComparison.Ordinal));
        Assert.DoesNotContain(found, f => f.Text.Contains("Only SYSTEM and administrators can change the config", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("\"\"")]
    [InlineData("\"logs.jsonl\"")]
    public void An_incident_log_that_names_no_file_is_a_problem(string path)
    {
        var pc = new FakePc();
        string config = Config("{ \"telemetry\": { \"jsonlPath\": " + path + " } }");
        // The second is a folder of that name.
        var found = Findings<OutputsCheck>(path == "\"\"" ? pc : new FakePc { FoldersNamedLikeFiles = true }, config);
        Assert.Contains(found, f => f.Level == DoctorLevel.Problem && f.Text.Contains("telemetry.jsonlPath names no file", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("second opinion on a verdict, 0 scanner(s) can answer", "VirusTotal off", true)]
    [InlineData("second opinion on a verdict, 10 scanner(s) can answer", "VirusTotal on, no usable key", true)]
    [InlineData("second opinion on a verdict, 10 scanner(s) can answer", "VirusTotal on", false)]
    public void A_bridge_that_runs_without_a_scanner_or_a_key_is_not_an_OK(string scan, string samples, bool warns)
    {
        var status = new CompanionStatus
        {
            Name = "avbridge", Version = "3.11.0", Hub = "connected", WrittenUtc = DateTime.UtcNow,
            Detail = AvBridgeNotice.ScanPart + scan + AvBridgeNotice.DetailSeparator + AvBridgeNotice.SamplesPart + samples,
        };
        var pc = new FakePc { Bridge = new(CompanionFreshness.Fresh, status, null), EngineHolder = EngineHolder.Service };
        var finding = Assert.Single(Findings<AvBridgeCheck>(pc, Config("{ \"integrations\": { \"samples\": { \"virusTotal\": { \"enabled\": true } } } }")));
        Assert.Equal(warns ? DoctorLevel.Warning : DoctorLevel.Ok, finding.Level);
        if (!warns) Assert.Contains("VirusTotal: Today's number of requests is not known", finding.Text);
    }

    // ------------------------------------------------------------------ driver

    [Fact]
    public void A_missing_driver_matters_only_when_the_config_asks_for_kernel_blocking()
    {
        Assert.Equal(DoctorLevel.Info, Assert.Single(Findings<DriverCheck>(new FakePc())).Level);

        var wanted = Assert.Single(Findings<DriverCheck>(new FakePc(), Config("{ \"detection\": { \"kernelBlocking\": true } }")));
        Assert.Equal(DoctorLevel.Warning, wanted.Level);
        Assert.Contains("nothing is blocked in the kernel", wanted.Text);

        var loaded = new FakePc();
        loaded.Services[DriverCheck.DriverService] = DoctorServiceState.Running;
        var withoutService = Findings<DriverCheck>(loaded);
        Assert.Equal(DoctorLevel.Ok, withoutService[0].Level);
        Assert.Contains(withoutService, f => f.Level == DoctorLevel.Warning && f.Text.Contains("SYSTEM only"));
        loaded.Services["BruceEDR"] = DoctorServiceState.Running;
        Assert.Equal(DoctorLevel.Ok, Assert.Single(Findings<DriverCheck>(loaded)).Level);
    }

    [Theory]
    [InlineData("enforce")]
    [InlineData("monitor")]
    public void A_Loaded_Driver_Is_Not_Called_Protection_Because_The_Doctor_Cannot_See_Its_Policy(string mode)
    {
        // A driver loaded by hand starts empty and with blocking off, and the doctor may not ask it: only SYSTEM can.
        var pc = new FakePc();
        pc.Services[DriverCheck.DriverService] = DoctorServiceState.Running;
        pc.Services["BruceEDR"] = DoctorServiceState.Running;
        var finding = Assert.Single(Findings<DriverCheck>(pc,
            Config("{ \"detection\": { \"kernelBlocking\": true }, \"response\": { \"mode\": \"" + mode + "\" } }")));

        Assert.DoesNotContain("it refuses access", finding.Text);
        if (mode == "enforce") Assert.Contains("kernel enforcement ENABLED", finding.Text);
        else Assert.Contains("only blocks in enforce mode", finding.Text);
    }

    // ------------------------------------------------------------------ outputs

    [Fact]
    public void Without_a_SIEM_output_events_stay_in_the_incident_and_audit_logs_and_not_in_the_Windows_event_log()
    {
        // U16: verdicts are never written to the Windows event log; only start and clean-up failures are.
        var note = Assert.Single(Findings<OutputsCheck>(new FakePc()), f => f.Text.StartsWith("No SIEM output is on", StringComparison.Ordinal));
        Assert.Contains("the incident log (incidents.jsonl) and the audit log (audit.log)", note.Text);
        Assert.DoesNotContain("Windows event log", note.Text);
    }

    [Fact]
    public void No_SIEM_output_is_information_and_a_configured_one_is_named_without_sending_anything()
    {
        var none = Findings<OutputsCheck>(new FakePc());
        Assert.Contains(none, f => f.Level == DoctorLevel.Info && f.Text.StartsWith("No SIEM output is on", StringComparison.Ordinal));

        var both = Findings<OutputsCheck>(new FakePc(), Config("""
            { "telemetry": { "syslog": { "enabled": true, "host": "10.0.0.5", "port": 6514, "protocol": "tcp" },
                             "webhook": { "enabled": true, "url": "https://siem.example/services/collector?token=SECRET-IN-URL" } } }
            """));
        Assert.DoesNotContain(both, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(both, f => f.Text.Contains("10.0.0.5:6514 over tcp", StringComparison.Ordinal));
        Assert.Contains(both, f => f.Text.Contains("sends to siem.example", StringComparison.Ordinal));
        // Only the host is printed: a token carried in the address must not land in a pasted doctor report.
        Assert.DoesNotContain(both, f => f.Text.Contains("SECRET-IN-URL", StringComparison.Ordinal));
    }

    private const string SyslogOn = "{ \"telemetry\": { \"syslog\": { \"enabled\": true, \"host\": \"10.0.0.5\", \"port\": 514, \"protocol\": \"udp\" } } }";

    [Fact]
    public void A_SIEM_output_that_is_on_while_the_Forwarder_is_not_running_is_a_warning_with_the_fix()
    {
        foreach (var freshness in new[] { CompanionFreshness.Missing, CompanionFreshness.Stale, CompanionFreshness.Damaged })
        {
            var pc = new FakePc { Forwarder = FakePc.ForwarderReading(freshness) };
            var finding = Assert.Single(Findings<OutputsCheck>(pc, Config(SyslogOn)), f => f.Level == DoctorLevel.Warning);
            Assert.Contains("Forwarder", finding.Text);
            Assert.Contains("nothing is being sent", finding.Text);
            Assert.Contains("BruceEDR.Forwarder.exe --install", finding.Fix);
        }
    }

    [Fact]
    public void A_running_Forwarder_is_ok_and_one_that_reports_a_problem_or_has_lost_the_core_is_a_warning()
    {
        var ok = Findings<OutputsCheck>(new FakePc(), Config(SyslogOn));
        Assert.Contains(ok, f => f.Level == DoctorLevel.Ok && f.Text.StartsWith("The Forwarder (version 3.9.0) is running", StringComparison.Ordinal));
        Assert.DoesNotContain(ok, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);

        var failing = new FakePc { Forwarder = FakePc.ForwarderReading(CompanionFreshness.Fresh, state: "degraded", problem: "syslog udp 10.0.0.5:514 is failing") };
        Assert.Contains(Findings<OutputsCheck>(failing, Config(SyslogOn)), f => f.Level == DoctorLevel.Warning && f.Text.Contains("is failing", StringComparison.Ordinal));

        // Lost while an engine monitors: a warning. While nothing monitors, waiting for the core is what it should do.
        const string away = "the core did not answer; it is probably not running";
        var noCore = new FakePc { EngineHolder = EngineHolder.DesktopApp, Forwarder = FakePc.ForwarderReading(CompanionFreshness.Fresh, hub: "retrying", problem: away) };
        Assert.Contains(Findings<OutputsCheck>(noCore, Config(SyslogOn)), f => f.Level == DoctorLevel.Warning && f.Text.Contains("not connected to the core", StringComparison.Ordinal));
        var waiting = Findings<OutputsCheck>(new FakePc { Forwarder = FakePc.ForwarderReading(CompanionFreshness.Fresh, hub: "retrying", problem: away) }, Config(SyslogOn));
        Assert.Contains(waiting, f => f.Level == DoctorLevel.Ok && f.Text.Contains("waits for the core", StringComparison.Ordinal));
        Assert.DoesNotContain(waiting, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
    }

    [Fact]
    public void The_Forwarder_is_not_mentioned_while_no_SIEM_output_is_on_and_an_unreadable_status_is_only_information()
    {
        var off = new FakePc { Forwarder = FakePc.ForwarderReading(CompanionFreshness.Missing) };
        Assert.DoesNotContain(Findings<OutputsCheck>(off), f => f.Text.Contains("Forwarder", StringComparison.Ordinal));

        var unreadable = new FakePc { Forwarder = FakePc.ForwarderReading(CompanionFreshness.Unreadable) };
        var finding = Assert.Single(Findings<OutputsCheck>(unreadable, Config(SyslogOn)), f => f.Text.Contains("Forwarder", StringComparison.Ordinal));
        Assert.Equal(DoctorLevel.Info, finding.Level);
    }

    [Theory]
    [InlineData("", DoctorLevel.Problem)]
    [InlineData("siem.example/hook", DoctorLevel.Problem)]
    [InlineData("http://siem.example/hook", DoctorLevel.Warning)]
    [InlineData("http://127.0.0.1:9000/hook", DoctorLevel.Ok)]
    public void A_webhook_address_that_cannot_work_or_is_not_encrypted_is_called_out(string url, DoctorLevel expected)
    {
        var findings = Findings<OutputsCheck>(new FakePc(), Config("{ \"telemetry\": { \"webhook\": { \"enabled\": true, \"url\": \"" + url + "\" } } }"));
        Assert.Equal(expected, findings.Where(f => f.Text.Contains("webhook", StringComparison.OrdinalIgnoreCase)).Max(f => f.Level));
    }

    // ------------------------------------------------------------------ control API

    [Fact]
    public void The_control_API_is_off_by_default_and_a_non_loopback_address_is_a_problem()
    {
        Assert.Equal(DoctorLevel.Ok, Assert.Single(Findings<ControlApiCheck>(new FakePc())).Level);

        var exposed = Assert.Single(Findings<ControlApiCheck>(new FakePc(), Config("{ \"api\": { \"control\": { \"enabled\": true, \"address\": \"0.0.0.0\" } } }")));
        Assert.Equal(DoctorLevel.Problem, exposed.Level);
        Assert.Contains("127.0.0.1", exposed.Fix);
    }

    [Fact]
    public void A_control_API_that_may_act_is_a_warning_and_the_token_is_never_printed()
    {
        var findings = Findings<ControlApiCheck>(new FakePc(),
            Config("{ \"api\": { \"control\": { \"enabled\": true, \"allowActions\": true } } }"));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text.Contains("http://127.0.0.1:8787/", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Warning && f.Text.Contains("allowActions", StringComparison.Ordinal));

        // A token typed into the config, which every user can read, is refused, and still never printed.
        var inline = Findings<ControlApiCheck>(new FakePc(),
            Config("{ \"api\": { \"control\": { \"enabled\": true, \"token\": \"TOKEN-VALUE-123\" } } }"));
        Assert.Equal(DoctorLevel.Problem, Assert.Single(inline).Level);
        Assert.DoesNotContain(inline, f => (f.Text + f.Fix).Contains("TOKEN-VALUE-123", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ Scout

    [Fact]
    public void Scout_off_is_fine_and_a_lockdown_in_place_is_a_warning_with_the_unlock_command()
    {
        Assert.Equal(DoctorLevel.Ok, Assert.Single(Findings<ScoutCheck>(new FakePc())).Level);

        var locked = Findings<ScoutCheck>(new FakePc { Lockdown = (true, new DateTime(2026, 12, 12, 8, 0, 0, DateTimeKind.Utc), null) });
        Assert.Contains(locked, f => f.Level == DoctorLevel.Warning && f.Text.Contains("lockdown is in place since", StringComparison.Ordinal) && f.Fix.Contains("--scout-unlock", StringComparison.Ordinal));
    }

    [Fact]
    public void Armed_Scout_rules_and_custom_commands_are_named()
    {
        var findings = Findings<ScoutCheck>(new FakePc(), Config("""
            { "scout": { "mode": "armed", "allowCustomCommands": true,
                         "rules": [ { "id": "r1", "mode": "armed", "names": ["mimikatz.exe"], "steps": [ { "id": "s1", "action": "Log" } ] } ] } }
            """));
        Assert.Contains(findings, f => f.Text.Contains("armed with 1 armed rule(s)", StringComparison.Ordinal) && f.Text.Contains("even while the response mode is monitor", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Warning && f.Text.Contains("custom commands are allowed", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(BruceEDR.Companions.CompanionFreshness.Missing, DoctorLevel.Warning, "not installed", "add the feature 'Scout'")]
    [InlineData(BruceEDR.Companions.CompanionFreshness.Stale, DoctorLevel.Warning, "is not running", "sc start BruceEDRScout")]
    [InlineData(BruceEDR.Companions.CompanionFreshness.Fresh, DoctorLevel.Ok, "is running", "")]
    public void Scout_that_is_configured_needs_its_companion_and_the_doctor_says_which_state_it_is_in_and_what_to_do(
        BruceEDR.Companions.CompanionFreshness freshness, DoctorLevel level, string words, string fix)
    {
        var pc = new FakePc { ScoutCompanionReading = new BruceEDR.Companions.CompanionStatusReading(freshness, null, null) };
        var findings = Findings<ScoutCheck>(pc, Config("""
            { "scout": { "mode": "armed", "rules": [ { "id": "r1", "mode": "armed", "names": ["mimikatz.exe"], "steps": [ { "id": "s1", "action": "Log" } ] } ] } }
            """));

        var f = Assert.Single(findings, x => x.Text.Contains("Scout companion", StringComparison.Ordinal));
        Assert.Equal(level, f.Level);
        Assert.Contains(words, f.Text);
        Assert.Contains(fix, f.Fix);
        if (level == DoctorLevel.Warning) Assert.Contains("Scout is configured but the Scout companion", f.Text);
    }

    [Fact]
    public void A_Scout_that_runs_and_says_it_watches_nothing_is_a_warning_with_its_own_words()
    {
        var pc = new FakePc { ScoutCompanionReading = new BruceEDR.Companions.CompanionStatusReading(BruceEDR.Companions.CompanionFreshness.Fresh,
            new BruceEDR.Companions.CompanionStatus { Name = "scout", State = "degraded", LastProblem = "Scout is NOT watching: the process-start watcher stopped" }, null) };
        var findings = Findings<ScoutCheck>(pc, Config("""
            { "scout": { "mode": "armed", "rules": [ { "id": "r1", "mode": "armed", "names": ["mimikatz.exe"], "steps": [ { "id": "s1", "action": "Log" } ] } ] } }
            """));
        Assert.DoesNotContain(findings, x => x.Text.Contains("are being watched", StringComparison.Ordinal));
        Assert.Contains(findings, x => x.Level == DoctorLevel.Warning && x.Text.Contains("Scout is NOT watching: the process-start watcher stopped", StringComparison.Ordinal));
    }

    [Fact]
    public void Scout_that_is_off_says_nothing_about_a_companion_it_does_not_need()
    {
        var pc = new FakePc();
        Assert.DoesNotContain(Findings<ScoutCheck>(pc), f => f.Text.Contains("companion", StringComparison.Ordinal));
        Assert.DoesNotContain(Findings<ScoutCheck>(pc, Config("""{ "scout": { "mode": "off", "rules": [ { "id": "r1", "mode": "armed", "names": ["a.exe"], "steps": [ { "id": "s1", "action": "Log" } ] } ] } }""")),
            f => f.Text.Contains("companion", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ the antivirus bridge

    [Fact]
    public void A_bridge_that_is_not_installed_says_how_to_add_it_and_one_that_stopped_says_how_to_start_it()
    {
        // The shipped config switches on Defender's detections and the second opinion, which the bridge does.
        string asks = Config("""{ "integrations": { "defenderEvents": { "enabled": true }, "scan": { "secondOpinion": "onVerdict" } } }""");

        var missing = Assert.Single(Findings<AvBridgeCheck>(new FakePc(), asks));
        Assert.Equal(DoctorLevel.Info, missing.Level);                                  // a core-only install is a choice
        Assert.Contains("not installed", missing.Text);
        Assert.Contains("Apps, BruceEDR, Modify", missing.Fix);

        var pc = new FakePc { Bridge = new(CompanionFreshness.Stale, new CompanionStatus { Name = "avbridge", Version = "3.11.0", WrittenUtc = DateTime.UtcNow.AddHours(-3) }, null) };
        var stopped = Assert.Single(Findings<AvBridgeCheck>(pc, asks));
        Assert.Equal(DoctorLevel.Warning, stopped.Level);
        Assert.Contains("is not running now", stopped.Text);
        Assert.Contains("sc start BruceEDRAvBridge", stopped.Fix);
        Assert.DoesNotContain("Modify", stopped.Fix);
    }

    [Fact]
    public void A_fresh_install_whose_bridge_waits_for_the_core_is_ready_and_a_bridge_lost_while_monitoring_is_a_warning()
    {
        // The installer selects the bridge (D6), and until Start is pressed there is no core for it to connect to.
        var waiting = new CompanionStatusReading(CompanionFreshness.Fresh, new CompanionStatus
        {
            Name = "avbridge", Version = "3.11.0", State = CompanionStates.Running, Hub = "retrying",
            LastProblem = "the core did not answer; it is probably not running", WrittenUtc = DateTime.UtcNow
        }, null);
        var (exit, output) = Run(new FakePc { Bridge = waiting });
        Assert.True(exit == Doctor.ExitReady, output);
        Assert.Contains("waits for the core", output);

        var lost = Assert.Single(Findings<AvBridgeCheck>(new FakePc { Bridge = waiting, EngineHolder = EngineHolder.Service }));
        Assert.Equal(DoctorLevel.Warning, lost.Level);
        Assert.Contains("not connected to the core", lost.Text);
        Assert.Contains("the core did not answer", lost.Text);

        var degraded = Assert.Single(Findings<AvBridgeCheck>(new FakePc { Bridge = waiting with { Status = waiting.Status! with { State = CompanionStates.Degraded, LastProblem = "the Defender log cannot be read" } } }));
        Assert.Equal(DoctorLevel.Warning, degraded.Level);
        Assert.Contains("the Defender log cannot be read", degraded.Text);
    }

    // ------------------------------------------------------------------ the size of the logs

    private string IncidentLog => Path.Combine(_dir, "incidents.jsonl");
    private string AuditLog => Path.Combine(_dir, "audit.log");

    [Fact]
    public void Logs_that_roll_over_are_fine_and_one_past_half_of_the_limit_is_a_note()
    {
        var fresh = Assert.Single(Findings<LogFilesCheck>(new FakePc()));
        Assert.Equal(DoctorLevel.Ok, fresh.Level);
        Assert.Contains("roll over at 64 MB, keeping 5 older file(s)", fresh.Text);

        var pc = new FakePc();
        pc.Sizes[IncidentLog] = 40L << 20;
        pc.Sizes[AuditLog] = 10L << 20;
        var half = Assert.Single(Findings<LogFilesCheck>(pc));
        Assert.Equal(DoctorLevel.Info, half.Level);
        Assert.Contains(IncidentLog, half.Text);
        Assert.Contains("40 MB", half.Text);
        Assert.Contains("incidents.1.jsonl", half.Text);
    }

    [Fact]
    public void A_log_that_could_not_roll_over_is_a_warning_with_the_way_to_find_who_holds_it()
    {
        var pc = new FakePc();
        pc.Sizes[AuditLog] = 200L << 20;                    // more than twice the 64 MB it rolls over at
        var stuck = Assert.Single(Findings<LogFilesCheck>(pc));
        Assert.Equal(DoctorLevel.Warning, stuck.Level);
        Assert.Contains(AuditLog, stuck.Text);
        Assert.Contains("Resource Monitor", stuck.Fix);
    }

    [Fact]
    public void With_rolling_over_off_a_log_over_512_MB_is_a_warning_and_a_smaller_one_a_note()
    {
        string off = Config("""{ "telemetry": { "maxFileMegabytes": 0 } }""");
        var pc = new FakePc();
        pc.Sizes[IncidentLog] = 100L << 20;
        var note = Assert.Single(Findings<LogFilesCheck>(pc, off));
        Assert.Equal(DoctorLevel.Info, note.Level);
        Assert.Contains("telemetry.maxFileMegabytes is 0", note.Text);

        pc.Sizes[IncidentLog] = 600L << 20;
        var big = Assert.Single(Findings<LogFilesCheck>(pc, off));
        Assert.Equal(DoctorLevel.Warning, big.Level);
        Assert.Contains(IncidentLog, big.Text);
        Assert.Contains("never rolls over", big.Text);
        Assert.Contains("telemetry.maxFileMegabytes", big.Fix);
    }

    // ------------------------------------------------------------------ disk

    [Theory]
    [InlineData(100L << 20, DoctorLevel.Problem)]
    [InlineData(1L << 30, DoctorLevel.Warning)]
    [InlineData(40L << 30, DoctorLevel.Ok)]
    public void Free_space_is_judged_against_200_MB_and_2_GB(long free, DoctorLevel expected)
    {
        Assert.Equal(expected, Findings<DiskSpaceCheck>(new FakePc { Free = free }).Max(f => f.Level));
    }

    [Fact]
    public void Free_space_that_cannot_be_read_is_information()
    {
        Assert.All(Findings<DiskSpaceCheck>(new FakePc { Free = null }), f => Assert.Equal(DoctorLevel.Info, f.Level));
    }

    // ------------------------------------------------------------------ security products

    [Fact]
    public void An_antivirus_that_is_on_and_current_is_fine_and_the_doctor_says_what_it_never_does_to_it()
    {
        var findings = Findings<SecurityProductsCheck>(new FakePc());

        Assert.DoesNotContain(findings, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text.StartsWith("Microsoft Defender Antivirus: on, definitions up to date, real-time protection on", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Info && f.Text.Contains("never changes another security product", StringComparison.Ordinal) && f.Fix.Contains("docs/AV_COEXISTENCE.md", StringComparison.Ordinal));
    }

    [Fact]
    public void No_antivirus_protecting_the_PC_is_a_warning_and_never_a_problem()
    {
        // None installed.
        var none = new FakePc { Products = new(), ProductsNote = "no antivirus product was found" };
        var warning = Assert.Single(Findings<SecurityProductsCheck>(none), f => f.Level == DoctorLevel.Warning);
        Assert.StartsWith("No antivirus product was found on this PC.", warning.Text);
        Assert.Contains("is not an antivirus", warning.Text);
        Assert.Contains("Windows Security", warning.Fix);
        Assert.DoesNotContain(Findings<SecurityProductsCheck>(none), f => f.Text.StartsWith("About this answer", StringComparison.Ordinal));

        // Installed and switched off, snoozed or expired.
        foreach (string state in new[] { SecurityProductStates.Off, SecurityProductStates.Snoozed, SecurityProductStates.Expired })
        {
            var off = new FakePc { Products = new() { FakePc.DefenderOn() with { State = state, Enabled = false, RealTimeProtection = false } } };
            var findings = Findings<SecurityProductsCheck>(off);
            Assert.Contains(findings, f => f.Level == DoctorLevel.Warning && f.Text.StartsWith("None of the antivirus products above says it is protecting this PC.", StringComparison.Ordinal));
            Assert.DoesNotContain(findings, f => f.Level == DoctorLevel.Problem);
        }

        // The whole doctor: exit code 1, not 2.
        var (exit, output) = Run(none);
        Assert.True(exit == Doctor.ExitWarnings, output);
        Assert.Contains("Result: READY, with 1 warning.", output);
    }

    [Fact]
    public void Stale_definitions_and_real_time_protection_off_are_warnings_that_tell_the_user_to_fix_it_themselves()
    {
        var stale = Findings<SecurityProductsCheck>(new FakePc { Products = new() { FakePc.DefenderOn() with { UpToDate = false } } });
        var a = Assert.Single(stale, f => f.Level == DoctorLevel.Warning);
        Assert.Contains("definitions are out of date", a.Text);
        Assert.Contains("BruceEDR never updates or changes another product", a.Fix);

        var noRealTime = Findings<SecurityProductsCheck>(new FakePc { Products = new() { FakePc.DefenderOn() with { RealTimeProtection = false } } });
        var b = Assert.Single(noRealTime, f => f.Level == DoctorLevel.Warning);
        Assert.Contains("real-time protection is off", b.Text);
        Assert.Contains("BruceEDR never changes that setting", b.Fix);
    }

    [Fact]
    public void Defender_in_passive_mode_beside_another_antivirus_is_information()
    {
        var pc = new FakePc
        {
            Products = new()
            {
                new SecurityProductInfo { Name = "Contoso Endpoint Protection", State = SecurityProductStates.On, Enabled = true, UpToDate = true, Source = "Windows Security Center" },
                FakePc.DefenderOn() with { State = SecurityProductStates.Passive, Enabled = false, RealTimeProtection = false },
            }
        };
        var findings = Findings<SecurityProductsCheck>(pc);

        Assert.DoesNotContain(findings, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text.StartsWith("Contoso Endpoint Protection: on", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Info && f.Text.Contains("Passive mode is what Microsoft Defender does beside another antivirus", StringComparison.Ordinal));
    }

    [Fact]
    public void A_partial_answer_from_Windows_is_passed_on_and_detection_switched_off_is_respected()
    {
        var server = new FakePc { ProductsNote = "Windows Security Center is not available here (it does not exist on Windows Server), so only Microsoft Defender can be seen; another antivirus would not be listed" };
        Assert.Contains(Findings<SecurityProductsCheck>(server), f => f.Level == DoctorLevel.Info && f.Text.StartsWith("About this answer: Windows Security Center is not available here", StringComparison.Ordinal));

        var off = Assert.Single(Findings<SecurityProductsCheck>(new FakePc { Products = new() }, Config("{ \"integrations\": { \"securityProducts\": { \"detect\": false } } }")));
        Assert.Equal(DoctorLevel.Info, off.Level);
        Assert.Contains("--security-products", off.Fix);
    }

    // ------------------------------------------------------------------ vendor list

    [Fact]
    public void The_vendor_list_is_loaded_from_the_configured_path_and_its_count_is_reported()
    {
        var pc = new FakePc { Vendors = new(27, Array.Empty<string>()) };
        var finding = Assert.Single(Findings<SecurityVendorsCheck>(pc));

        Assert.Equal(DoctorLevel.Ok, finding.Level);
        Assert.StartsWith("27 security vendor publisher(s) loaded from ", finding.Text);
        Assert.Contains("never suspended, killed, firewall-blocked or quarantined", finding.Text);
        Assert.Equal(Path.Combine(_dir, "integrations", "security-vendors.json"), pc.VendorsAskedFor);
    }

    [Fact]
    public void A_vendor_list_that_did_not_load_is_one_warning_that_carries_the_reason()
    {
        var pc = new FakePc { Vendors = new(0, new[] { "security-vendors.json not loaded: it can be changed by BUILTIN\\Users" }) };
        var findings = Findings<SecurityVendorsCheck>(pc);

        var finding = Assert.Single(findings);
        Assert.Equal(DoctorLevel.Warning, finding.Level);
        Assert.StartsWith("No security vendor was loaded from ", finding.Text);
        Assert.Contains("(security-vendors.json not loaded: it can be changed by BUILTIN\\Users)", finding.Text);
        Assert.Contains("could then be contained", finding.Text);
        Assert.Contains("Program Files", finding.Fix);
    }

    [Fact]
    public void An_entry_that_was_ignored_is_a_warning_beside_the_count_and_a_long_list_is_cut()
    {
        var one = Findings<SecurityVendorsCheck>(new FakePc { Vendors = new(12, new[] { "security-vendors.mine.json: publisher 'Microsoft Corporation' signs Windows itself; the entry is ignored" }) });
        Assert.Contains(one, f => f.Level == DoctorLevel.Ok && f.Text.StartsWith("12 security vendor publisher(s)", StringComparison.Ordinal));
        Assert.Contains(one, f => f.Level == DoctorLevel.Warning && f.Text.Contains("the entry is ignored", StringComparison.Ordinal));

        var many = Findings<SecurityVendorsCheck>(new FakePc { Vendors = new(12, Enumerable.Range(0, 14).Select(i => "problem " + i).ToArray()) });
        Assert.Equal(11, many.Count(f => f.Level == DoctorLevel.Warning));
        Assert.Contains(many, f => f.Text == "Vendor list: 4 more problem(s).");
    }

    [Fact]
    public void A_vendor_list_that_is_switched_off_or_not_configured_is_said_and_not_loaded()
    {
        var pc = new FakePc();
        var off = Assert.Single(Findings<SecurityVendorsCheck>(pc, Config("{ \"integrations\": { \"securityProducts\": { \"protectFromContainment\": false } } }")));
        Assert.Equal(DoctorLevel.Info, off.Level);
        Assert.Contains("protectFromContainment is false", off.Text);

        var empty = Assert.Single(Findings<SecurityVendorsCheck>(pc, Config("{ \"integrations\": { \"securityProducts\": { \"vendorsPath\": \"\" } } }")));
        Assert.Equal(DoctorLevel.Info, empty.Level);
        Assert.Null(pc.VendorsAskedFor);
    }

    // ------------------------------------------------------------------ Defender event log

    [Fact]
    public void A_readable_Defender_log_is_fine_and_names_the_score()
    {
        var finding = Assert.Single(BridgeFindings<DefenderEventLogCheck>(new FakePc()));
        Assert.Equal(DoctorLevel.Ok, finding.Level);
        Assert.Contains("'Microsoft-Windows-Windows Defender/Operational' is there and can be read", finding.Text);
        Assert.Contains("+40 points", finding.Text);

        var noScore = Assert.Single(BridgeFindings<DefenderEventLogCheck>(new FakePc(), Config("{ \"integrations\": { \"defenderEvents\": { \"score\": 0 } } }")));
        Assert.Contains("adds no points", noScore.Text);
    }

    [Theory]
    [InlineData(DoctorLogState.NotFound, true, DoctorLevel.Info, "BruceEDR runs without it")]
    [InlineData(DoctorLogState.Disabled, true, DoctorLevel.Warning, "switched off")]
    [InlineData(DoctorLogState.Denied, false, DoctorLevel.Info, "without administrator rights")]
    [InlineData(DoctorLogState.Denied, true, DoctorLevel.Warning, "may not be read by this account")]
    [InlineData(DoctorLogState.Unknown, true, DoctorLevel.Info, "could not be told")]
    public void A_Defender_log_that_is_missing_is_quiet_and_one_that_is_off_or_closed_is_named(DoctorLogState state, bool elevated, DoctorLevel expected, string says)
    {
        var finding = Assert.Single(BridgeFindings<DefenderEventLogCheck>(new FakePc { IsElevated = elevated, DefenderLog = new(state) }));
        Assert.Equal(expected, finding.Level);
        Assert.Contains(says, finding.Text);
    }

    [Fact]
    public void Defender_events_switched_off_in_the_config_are_not_checked()
    {
        var finding = Assert.Single(BridgeFindings<DefenderEventLogCheck>(new FakePc { DefenderLog = new(DoctorLogState.Disabled) },
            Config("{ \"integrations\": { \"defenderEvents\": { \"enabled\": false } } }")));
        Assert.Equal(DoctorLevel.Info, finding.Level);
        Assert.StartsWith("Not read: integrations.defenderEvents.enabled is false", finding.Text);
    }

    // ------------------------------------------------------------------ scanners

    [Fact]
    public void Each_scanner_gets_a_line_and_scanners_that_can_answer_are_fine()
    {
        var findings = BridgeFindings<ScannersCheck>(new FakePc());

        Assert.DoesNotContain(findings, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text.StartsWith("The second opinion is on", StringComparison.Ordinal) && f.Text.Contains("adds 50 points", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text == "AMSI: Answered by: Microsoft Defender Antivirus.");
        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text == "Microsoft Defender: Uses MpCmdRun.exe.");
        Assert.Contains(findings, f => f.Text == "2 scanner(s) can answer. This check scanned nothing." && f.Fix.Contains("--scan <file>", StringComparison.Ordinal));
    }

    [Fact]
    public void A_configured_scanner_that_cannot_run_is_a_warning_and_a_missing_built_in_one_is_not()
    {
        var pc = new FakePc
        {
            ScannerList = new()
            {
                new() { Name = "AMSI", Kind = ScannerKinds.Amsi, Enabled = true, Available = false, Detail = "No antivirus on this machine is registered as an AMSI provider, so nothing answers." },
                new() { Name = "Microsoft Defender", Kind = ScannerKinds.Defender, Enabled = true, Available = true, Detail = "Uses MpCmdRun.exe." },
                new() { Name = "ClamAV", Kind = ScannerKinds.External, Enabled = true, Available = false, Detail = @"C:\Tools\clamdscan.exe is refused: it can be changed by BUILTIN\Users." },
                new() { Name = "Other", Kind = ScannerKinds.External, Enabled = false, Available = false, Detail = "Switched off ('enabled' is false)." },
            }
        };
        var findings = BridgeFindings<ScannersCheck>(pc);

        var warning = Assert.Single(findings, f => f.Level == DoctorLevel.Warning);
        Assert.StartsWith(@"The configured scanner ClamAV: C:\Tools\clamdscan.exe is refused", warning.Text);
        Assert.Contains("integrations.scan.scanners", warning.Fix);
        Assert.Contains("docs/AV_SCANNING.md", warning.Fix);
        Assert.Contains(findings, f => f.Level == DoctorLevel.Info && f.Text.StartsWith("AMSI: No antivirus on this machine is registered", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Level == DoctorLevel.Info && f.Text.StartsWith("Other: Switched off", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Text.StartsWith("1 scanner(s) can answer", StringComparison.Ordinal));
    }

    [Fact]
    public void No_scanner_that_can_answer_is_a_warning_only_while_a_second_opinion_is_asked_for()
    {
        var pc = new FakePc
        {
            ScannerList = new()
            {
                new() { Name = "AMSI", Kind = ScannerKinds.Amsi, Enabled = true, Available = false, Detail = "No provider." },
                new() { Name = "Microsoft Defender", Kind = ScannerKinds.Defender, Enabled = true, Available = false, Detail = "MpCmdRun.exe was not found." },
            }
        };
        var asked = Assert.Single(BridgeFindings<ScannersCheck>(pc), f => f.Level == DoctorLevel.Warning);
        Assert.StartsWith("No scanner can answer on this PC, so a verdict never gets a second opinion", asked.Text);
        Assert.Contains("\"off\"", asked.Fix);

        var notAsked = BridgeFindings<ScannersCheck>(pc, Config("{ \"integrations\": { \"scan\": { \"secondOpinion\": \"off\" } } }"));
        Assert.DoesNotContain(notAsked, f => f.Level is DoctorLevel.Warning or DoctorLevel.Problem);
        Assert.Contains(notAsked, f => f.Level == DoctorLevel.Info && f.Text.StartsWith("The second opinion is off", StringComparison.Ordinal));
    }

    [Fact]
    public void Scanners_named_by_a_config_a_standard_user_can_change_are_asked_about_as_refused()
    {
        string config = Config();
        var trusted = new FakePc();
        BridgeFindings<ScannersCheck>(trusted, config);
        Assert.Null(trusted.ScannerRefusal);

        var open = new FakePc();
        open.Risks[config] = "can be changed by BUILTIN\\Users";
        BridgeFindings<ScannersCheck>(open, config);
        Assert.Contains("is not protected (can be changed by BUILTIN\\Users), so no program it names is started", open.ScannerRefusal);
    }

    // ------------------------------------------------------------------ webhook secret

    private const string WebhookWithSecretFile =
        "{ \"telemetry\": { \"webhook\": { \"enabled\": true, \"url\": \"https://siem.example.net:8088/services/collector\", \"secretHeader\": \"Authorization\", \"secretFile\": \"C:\\\\ProgramData\\\\BruceEDR\\\\webhook.secret\" } } }";

    [Fact]
    public void With_the_webhook_off_the_secret_is_not_read_and_nothing_is_printed()
    {
        var pc = new FakePc { SecretProblem = "would be a problem" };
        Assert.Empty(Findings<WebhookSecretCheck>(pc));
        Assert.Equal(0, pc.SecretReads);
    }

    [Fact]
    public void A_webhook_without_a_secret_header_is_information()
    {
        var finding = Assert.Single(Findings<WebhookSecretCheck>(new FakePc(), Config("{ \"telemetry\": { \"webhook\": { \"enabled\": true, \"url\": \"https://siem.example.net/hook\" } } }")));
        Assert.Equal(DoctorLevel.Info, finding.Level);
        Assert.Contains("--set-webhook-secret", finding.Fix);
    }

    [Fact]
    public void A_secret_that_can_be_read_is_fine_and_its_value_is_not_in_the_answer()
    {
        var finding = Assert.Single(Findings<WebhookSecretCheck>(new FakePc(), Config(WebhookWithSecretFile)));
        Assert.Equal(DoctorLevel.Ok, finding.Level);
        Assert.Contains("can be read from the file C:\\ProgramData\\BruceEDR\\webhook.secret", finding.Text);
        Assert.Contains("Its value is not shown", finding.Text);
    }

    [Fact]
    public void A_secret_file_that_cannot_be_used_is_a_problem_because_the_webhook_sends_nothing()
    {
        var pc = new FakePc { SecretProblem = @"the secret file C:\ProgramData\BruceEDR\webhook.secret does not exist" };
        var finding = Assert.Single(Findings<WebhookSecretCheck>(pc, Config(WebhookWithSecretFile)));

        Assert.Equal(DoctorLevel.Problem, finding.Level);
        Assert.Contains("does not exist", finding.Text);
        Assert.Contains("BruceEDR sends nothing to the webhook until it can", finding.Text);
        Assert.Contains("--set-webhook-secret", finding.Fix);
        Assert.Contains("--test-outputs", finding.Fix);

        var (exit, _) = Run(pc, Config(WebhookWithSecretFile));
        Assert.Equal(Doctor.ExitProblems, exit);
    }

    [Fact]
    public void Without_administrator_rights_a_private_secret_file_is_not_called_broken()
    {
        var pc = new FakePc { IsElevated = false, SecretProblem = "the secret file cannot be read by this account" };
        var finding = Assert.Single(Findings<WebhookSecretCheck>(pc, Config(WebhookWithSecretFile)));

        Assert.Equal(DoctorLevel.Info, finding.Level);
        Assert.StartsWith("Not checked", finding.Text);
        Assert.Contains("administrator prompt", finding.Fix);
    }

    [Fact]
    public void A_secret_in_an_environment_variable_that_is_not_set_is_a_problem_naming_the_variable()
    {
        var pc = new FakePc { SecretProblem = "the environment variable BRUCE_HEC_TOKEN (telemetry.webhook.secretEnv) is not set for this process" };
        var finding = Assert.Single(Findings<WebhookSecretCheck>(pc, Config(
            "{ \"telemetry\": { \"webhook\": { \"enabled\": true, \"url\": \"https://siem.example.net/hook\", \"secretHeader\": \"Authorization\", \"secretEnv\": \"BRUCE_HEC_TOKEN\" } } }")));

        Assert.Equal(DoctorLevel.Problem, finding.Level);
        Assert.Contains("Set the variable BRUCE_HEC_TOKEN for the machine", finding.Fix);
    }

    [Fact]
    public void A_secret_that_would_cross_the_network_over_plain_http_is_named()
    {
        const string http = "{ \"telemetry\": { \"webhook\": { \"enabled\": true, \"url\": \"http://siem.example.net/hook\", \"secretHeader\": \"Authorization\", \"secretFile\": \"webhook.secret\"ALLOW } } }";

        var refused = Findings<WebhookSecretCheck>(new FakePc(), Config(http.Replace("ALLOW", "")));
        Assert.Contains(refused, f => f.Level == DoctorLevel.Problem && f.Text.Contains("refuses to send the 'Authorization' secret to siem.example.net", StringComparison.Ordinal));

        var allowed = Findings<WebhookSecretCheck>(new FakePc(), Config(http.Replace("ALLOW", ", \"allowSecretOverHttp\": true")));
        Assert.DoesNotContain(allowed, f => f.Level == DoctorLevel.Problem);
        Assert.Contains(allowed, f => f.Level == DoctorLevel.Warning && f.Text.Contains("over plain http", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ Sigma rules

    [Fact]
    public void The_sigma_check_reads_the_configured_folder_and_counts_what_loads()
    {
        var pc = new FakePc();
        var ok = Assert.Single(Findings<SigmaRulesCheck>(pc));
        Assert.Equal(DoctorLevel.Ok, ok.Level);
        Assert.Contains("3 Sigma rule(s) load from", ok.Text);
        Assert.Equal(Path.GetFullPath(Path.Combine(_dir, "rules", "sigma")), pc.SigmaAskedFor);
    }

    [Fact]
    public void Rules_left_out_are_a_note_but_refused_or_unreadable_files_are_warnings_with_a_fix()
    {
        var pc = new FakePc { Sigma = FakePc.SigmaOf(loaded: 2, leftOut: 5, untrusted: 1, unreadable: 1) };
        var findings = Findings<SigmaRulesCheck>(pc);

        Assert.Contains(findings, f => f.Level == DoctorLevel.Ok && f.Text.StartsWith("2 Sigma rule(s) load", StringComparison.Ordinal));
        var leftOut = Assert.Single(findings, f => f.Text.Contains("left out", StringComparison.Ordinal));
        Assert.Equal(DoctorLevel.Info, leftOut.Level);
        Assert.Contains("out0.yml: it uses the base64offset modifier", leftOut.Text);
        Assert.Contains("--sigma-report", leftOut.Fix);
        var untrusted = Assert.Single(findings, f => f.Text.Contains("a standard user can change them", StringComparison.Ordinal));
        Assert.Equal(DoctorLevel.Warning, untrusted.Level);
        Assert.Contains("mine0.yml", untrusted.Text);
        Assert.Contains("Program Files", untrusted.Fix);
        var unreadable = Assert.Single(findings, f => f.Text.Contains("could not be read", StringComparison.Ordinal));
        Assert.Equal(DoctorLevel.Warning, unreadable.Level);

        Assert.Equal(Doctor.ExitWarnings, Run(pc).Exit);
    }

    [Fact]
    public void A_missing_sigma_folder_warns_and_a_blank_path_or_a_rule_engine_that_is_off_is_only_said()
    {
        var pc = new FakePc();
        pc.MissingFolders.Add(Path.Combine(_dir, "rules", "sigma"));
        var missing = Assert.Single(Findings<SigmaRulesCheck>(pc));
        Assert.Equal(DoctorLevel.Warning, missing.Level);
        Assert.Contains("is missing", missing.Text);
        Assert.Null(pc.SigmaAskedFor);

        var off = Assert.Single(Findings<SigmaRulesCheck>(new FakePc(), Config("{ \"detection\": { \"sigmaRulesPath\": \"\" } }")));
        Assert.Equal(DoctorLevel.Info, off.Level);
        Assert.Contains("turned off", off.Text);

        var engineOff = Assert.Single(Findings<SigmaRulesCheck>(new FakePc(), Config("{ \"detection\": { \"enableRuleEngine\": false } }")));
        Assert.Equal(DoctorLevel.Info, engineOff.Level);

        var none = Assert.Single(Findings<SigmaRulesCheck>(new FakePc { Sigma = FakePc.SigmaOf(loaded: 0) }));
        Assert.Equal(DoctorLevel.Info, none.Level);
        Assert.Contains("No Sigma rule loads", none.Text);
    }

    // ------------------------------------------------------------------ the command line

    [Fact]
    public void Doctor_is_a_command_of_its_own_that_takes_a_config_and_no_other_command()
    {
        Assert.Equal(LaunchMode.Doctor, LaunchModes.Resolve(new[] { "--doctor" }, runningAsService: false));
        Assert.Equal(LaunchMode.Doctor, LaunchModes.Resolve(new[] { "--doctor", "--config", @"C:\x\bruce.config.json", "--no-pause" }, runningAsService: false));
        Assert.Equal(LaunchMode.Invalid, LaunchModes.Resolve(new[] { "--doctor", "--install" }, runningAsService: false));
        Assert.Contains("--doctor", LaunchModes.Problem(new[] { "--docter" }));
    }

    [Fact]
    public void The_program_runs_the_doctor_without_asking_for_elevation_and_documents_its_exit_codes()
    {
        string program = File.ReadAllText(TeachingFixtures.RepoFile("Program.cs"));
        int at = program.IndexOf("if (mode == LaunchMode.Doctor)", StringComparison.Ordinal);
        Assert.True(at > 0);
        string block = program.Substring(at, 220);
        Assert.Contains("Doctor.Run(configPath, Console.Out)", block);
        Assert.DoesNotContain("RequireElevation", block);
        Assert.Contains("exit code 0 ready, 1 warnings, 2 problems", program);
    }
}
