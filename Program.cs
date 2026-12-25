using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using BruceEDR.ConsoleUi;
using BruceEDR.Configuration;
using BruceEDR.Hosting;

// ----------------------------------------------------------- startup guards
if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("BruceEDR targets Windows only.");
    return 1;
}
if (!Environment.Is64BitProcess)
{
    Console.Error.WriteLine("Build and run as x64 (the memory scanner assumes a 64-bit address space).");
    return 1;
}

string configPath = ResolveConfigPath(args);

// ------------------------------------------------------------------- modes
// Precedence lives in LaunchModes.Resolve so it is tested; each branch below handles one mode.
var mode = LaunchModes.Resolve(args, WindowsServiceHelpers.IsWindowsService());

if (mode == LaunchMode.Help)
{
    PrintUsage();
    return 0;
}

// An option that does not exist is an error, not a bare launch: --consle used to open the desktop app and
// exit 0 as if it had worked.
if (mode == LaunchMode.Invalid)
{
    Console.Error.WriteLine("BruceEDR: " + LaunchModes.Problem(args) + ".");
    Console.Error.WriteLine("Run BruceEDR.exe --help for the options.");
    return 2;
}

// Offline verification: validate the shipped rule packs and replay every detection
// scenario. Needs no elevation and starts no monitor, so it is safe in CI and is the
// inner loop for anyone authoring a rule.
if (mode == LaunchMode.SelfTest)
    return BruceEDR.Hosting.SelfTest.Run(
        OptionValue(args, "--rules"),
        OptionValue(args, "--scenarios"),
        configPath: OptionValue(args, "--config"),
        sigmaPath: OptionValue(args, "--sigma"));

// Each Sigma rule in a folder, loaded or left out and why. Reads files only: no engine, no monitor, no administrator.
if (mode == LaunchMode.SigmaReport)
    return SigmaCommandLine.Report(LaunchModes.Value(args, "--sigma-report") ?? "", Console.Out);

// The education exercise: a replay of the shipped incidents through the engine in this console. Starts no monitor,
// needs no administrator and no config, changes nothing on this PC; it writes only the report and the certificate.
if (mode == LaunchMode.Exercise)
    return ExerciseCommandLine.Run(args, Console.In, Console.Out);
// The lessons and the learner's progress: files only, nothing started, nothing changed on this PC beyond the one small progress file.
if (mode == LaunchMode.Lessons)
    return ExerciseCommandLine.Lessons(args, Console.Out);
if (mode == LaunchMode.Progress)
    return ExerciseCommandLine.Progress(args, Console.Out);
if (mode == LaunchMode.RuleChallenge)
    return RuleChallengeCommandLine.Run(args, Console.Out);
if (mode == LaunchMode.VerifyCertificate)
    return ExerciseCommandLine.Verify(LaunchModes.Value(args, "--verify-certificate") ?? "", Console.Out);

// An --install that names no config keeps the one the service is registered with, or was until the installer's upgrade or repair removed it
// a moment ago: the config beside the program would drop the operator's settings without a word.
bool afterUpgrade = args.Contains("--after-upgrade", StringComparer.OrdinalIgnoreCase);
bool takeOver = args.Contains("--take-over", StringComparer.OrdinalIgnoreCase);
// The installer undoes something: the service comes back as it was noted, and one of another folder is not this program's to change.
if (mode == LaunchMode.Install && afterUpgrade && !takeOver && IsElevated() && ServiceControl.PutBack(configPath) is { } putBack)
    return putBack;
if (mode == LaunchMode.Install && OptionValue(args, "--config") is null && IsElevated())
    configPath = ServiceControl.ConfigToKeep(configPath, afterUpgrade) ?? configPath;

// A config that does not parse: say which line and why, in every mode that cannot work without it. (The modes that
// must run anyway, such as --uninstall, --watchdog and --cleanup, load it leniently; --selftest and --doctor report it
// themselves; the service writes the reason to the event log.)
if (mode is LaunchMode.Console or LaunchMode.Install && ConfigPreflight.Problem(configPath) is { } unusableConfig)
{
    Console.Error.WriteLine(unusableConfig);
    if (mode == LaunchMode.Install && IsElevated()) ServiceControl.ReportInstall(2, unusableConfig);
    WaitForKeyIfOwnConsole();
    return 2;
}

if (mode == LaunchMode.Install)
{
    if (!RequireElevation()) { WaitForKeyIfOwnConsole(); return 1; }
    // A service registered against a config that is not there would start on defaults, or not at all.
    if (OptionValue(args, "--config") is { } named && !File.Exists(named))
    {
        Console.Error.WriteLine($"The config '{named}' does not exist, so no service was installed. Check the path after --config.");
        WaitForKeyIfOwnConsole();
        return 1;
    }
    int rc = ServiceControl.ReportInstall(
        ServiceControl.Install(ConfigLoader.Load(configPath, m => Console.Error.WriteLine("config: " + m)), configPath, out bool serviceRuns, takeOver,
            noUndo: args.Contains("--no-undo", StringComparer.OrdinalIgnoreCase)), serviceRuns: serviceRuns);
    WaitForKeyIfOwnConsole();
    return rc;
}
if (mode == LaunchMode.Uninstall)
{
    if (!RequireElevation()) { WaitForKeyIfOwnConsole(); return 1; }
    // Not strict: a broken config must not leave a service and a SYSTEM task registered
    // against an exe the uninstaller is about to delete.
    int rc = ServiceControl.Uninstall(ConfigLoader.Load(configPath, strict: false),
        rememberForUpgrade: args.Contains("--remember-for-upgrade", StringComparer.OrdinalIgnoreCase),
        rememberForUndo: args.Contains("--remember-for-undo", StringComparer.OrdinalIgnoreCase),
        undo: args.Contains("--undo", StringComparer.OrdinalIgnoreCase),
        oldVersionReturns: args.Contains("--old-version-returns", StringComparer.OrdinalIgnoreCase));
    WaitForKeyIfOwnConsole();
    return rc;
}
if (mode == LaunchMode.Watchdog)
{
    if (!RequireElevation()) { WaitForKeyIfOwnConsole(); return 1; }
    return Watchdog.Run(configPath);
}
// Outbound blocks outlive the agent. This removes every rule BruceEDR created (and lifts
// isolation BruceEDR applied); the MSI uninstaller runs it too.
if (mode == LaunchMode.Cleanup)
{
    if (!RequireElevation()) { WaitForKeyIfOwnConsole(); return 1; }
    var (cleaned, resumed) = BruceEDR.Response.SuspendLedger.Cleanup();
    Console.WriteLine(cleaned.Ok ? cleaned.Message : "cleanup incomplete: " + cleaned.Message);
    Console.WriteLine(resumed.Ok ? resumed.Message : "cleanup incomplete: " + resumed.Message);
    if (!cleaned.Ok || !resumed.Ok)
    {
        // The MSI runs this command without a console. Leave an operator-visible failure after uninstall.
        try
        {
            EventLog.WriteEntry("BruceEDR",
                $"Cleanup incomplete. Firewall: {cleaned.Message} Suspensions: {resumed.Message}",
                EventLogEntryType.Error, 1001);
        }
        catch (Exception ex) { Console.Error.WriteLine($"Could not write the cleanup failure to the Application log: {ex.Message}"); }
    }
    WaitForKeyIfOwnConsole();
    return cleaned.Ok && resumed.Ok ? 0 : 1;
}

// The quarantine vault while no engine runs (U12): list what containment moved, or put one file back where it was.
// Takes the one-engine lock and refuses while an engine holds the vault. 0 done, 1 nothing done, 2 an engine holds it.
if (mode == LaunchMode.Vault)
{
    if (!RequireElevation()) { WaitForKeyIfOwnConsole(); return 1; }
    int rc = VaultCommandLine.Run(configPath, args, Console.Out);
    WaitForKeyIfOwnConsole();
    return rc;
}
// Accept a lost or damaged head anchor of the audit log. Shows what the check found and asks (--yes skips the question).
// 0 the log checks out, 1 nothing done or the log is still not intact.
if (mode == LaunchMode.AuditAck)
{
    if (!RequireElevation()) { WaitForKeyIfOwnConsole(); return 1; }
    int rc = AuditAckCommandLine.Run(configPath, args, Console.In, Console.Out);
    WaitForKeyIfOwnConsole();
    return rc;
}
// Remove BruceEDR's data from this PC (U20): lists what it deletes and what it keeps, and asks (--yes skips the question).
// Never the config or the program files. 0 done, 1 declined or not all deleted, 2 refused (something still runs).
if (mode == LaunchMode.Purge)
{
    if (!RequireElevation()) { WaitForKeyIfOwnConsole(); return 1; }
    int rc = PurgeCommandLine.Run(configPath, args, Console.In, Console.Out);
    WaitForKeyIfOwnConsole();
    return rc;
}

// The preflight. Read-only: it starts no monitor, session or service and changes nothing, so it needs no
// administrator (it says which checks it could not make without one). 0 ready, 1 warnings, 2 problems.
if (mode == LaunchMode.Doctor)
{
    int rc = Doctor.Run(configPath, Console.Out);
    WaitForKeyIfOwnConsole();
    return rc;
}

// Scout commands. None starts an engine (Scout's is the companion BruceEDR.Scout.exe). The dry run needs no administrator, the others
// say so when they do. The ones that only read or write Scout's files run here; the unlock is passed to the companion's program.
if (mode == LaunchMode.ScoutTest)
    return ScoutCommandLine.Test(configPath, LaunchModes.Value(args, "--scout-test") ?? "", Console.Out);
if (mode == LaunchMode.ScoutSetPassword) { int rc = ScoutCommandLine.SetPassword(configPath); WaitForKeyIfOwnConsole(); return rc; }
if (mode == LaunchMode.ScoutUnlock) { int rc = ScoutCommandLine.Unlock(configPath, args); WaitForKeyIfOwnConsole(); return rc; }
if (mode == LaunchMode.ScoutAckCommands) { int rc = ScoutCommandLine.AcknowledgeCommands(configPath); WaitForKeyIfOwnConsole(); return rc; }
if (mode == LaunchMode.ScoutAckPowerOff) { int rc = ScoutCommandLine.AcknowledgePowerOff(configPath); WaitForKeyIfOwnConsole(); return rc; }
if (mode == LaunchMode.ScoutRearm) { int rc = ScoutCommandLine.Rearm(configPath, LaunchModes.Value(args, "--scout-rearm") ?? ""); WaitForKeyIfOwnConsole(); return rc; }

// What antivirus this PC has and how BruceEDR treats it. Read only; starts no engine and needs no administrator.
if (mode == LaunchMode.SecurityProducts)
{
    int rc = BruceEDR.Security.SecurityProductsCommandLine.Run(configPath, Console.Out);
    WaitForKeyIfOwnConsole();
    return rc;
}
// Output commands. Both belong to the Forwarder companion since 3.9 and keep working here: the core runs BruceEDR.Forwarder.exe
// with the same arguments on this console and returns its exit code, or says which installer feature to add.
// --test-outputs is the one command that sends anything: one marked test event to each output the config switches on.
if (mode is LaunchMode.TestOutputs or LaunchMode.SetWebhookSecret)
{
    var forwarded = args.Any(a => string.Equals(a, "--config", StringComparison.OrdinalIgnoreCase)) ? args : args.Concat(new[] { "--config", configPath }).ToArray();
    int rc = BruceEDR.Companions.CompanionPassThrough.Run(BruceEDR.Companions.CompanionNames.Forwarder, forwarded, Console.Out, Console.In);
    WaitForKeyIfOwnConsole();
    return rc;
}
// Turn a Windows event recording into a replay scenario. Reads one file and writes one new file; starts no engine.
if (mode == LaunchMode.ConvertReplay)
{
    var (recording, scenarioOut) = LaunchModes.TwoValues(args, "--convert-replay");
    return ReplayConvert.Run(recording, scenarioOut, Console.Out);
}
// The antivirus commands belong to the antivirus bridge companion since 3.9 and keep working here: the core runs
// BruceEDR.AvBridge.exe with the same arguments on this console and returns its exit code (0 nothing found, 3 detected, 2 not
// scanned or not sent), or says which installer feature to add.
//   --scan <file>        ask the installed antivirus about one file (integrations.scan); changes nothing
//   --lookup <file|sha256>   look one SHA-256 up at VirusTotal; sends the hash only
//   --submit <file> --service <name>   upload one file after a confirmation, when allowUpload is on
//   --set-virustotal-key, --set-unpacme-key   store a key where only SYSTEM and Administrators can read it
if (mode is LaunchMode.Scan or LaunchMode.SetVirusTotalKey or LaunchMode.SetUnpacMeKey or LaunchMode.Lookup or LaunchMode.Submit)
{
    var forwarded = args.Any(a => string.Equals(a, "--config", StringComparison.OrdinalIgnoreCase)) ? args : args.Concat(new[] { "--config", configPath }).ToArray();
    int rc = BruceEDR.Companions.CompanionPassThrough.Run(BruceEDR.Companions.CompanionNames.AvBridge, forwarded, Console.Out, Console.In);
    if (mode is LaunchMode.SetVirusTotalKey or LaunchMode.SetUnpacMeKey) WaitForKeyIfOwnConsole();
    return rc;
}

// Running under the SCM -> Windows Service host (no interactive console).
if (mode == LaunchMode.Service)
{
    // An empty, truncated or mistyped config used to throw here, outside any handler: the
    // process crashed, and the SCM reported only a 30 s "did not respond in a timely fashion".
    // Say why in the event log and exit at once with a failing code.
    BruceConfig svcCfg;
    try { svcCfg = ConfigLoader.Load(configPath, patience: ConfigLoader.StartPatience); }
    catch (Exception ex)
    {
        ReportServiceStartFailure($"BruceEDR did not start: {ex.Message}");
        return 1;
    }
    Host.CreateDefaultBuilder(args)
        .UseWindowsService(o => o.ServiceName = svcCfg.Service.ServiceName)
        .ConfigureServices(services =>
        {
            services.AddSingleton(new WorkerOptions(configPath));
            services.AddHostedService<BruceWorker>();
        })
        .Build()
        .Run();
    // BruceWorker sets a failing code when it refuses to start or no monitor starts, so the
    // SCM's recovery actions and anyone reading the exit status see a failure, not a success.
    return Environment.ExitCode;
}

// A bare launch (a double-click in Explorer) never starts monitoring. It opens the
// desktop app, which has its own set-up and Start steps. The live console agent is
// opt-in with --console.
if (mode == LaunchMode.DesktopApp)
    return OpenDesktopApp(OptionValue(args, "--config"));
// Default deny: only an explicit --console reaches the live agent below.
if (mode != LaunchMode.Console)
    return 1;

// ---------------------------------------------------- interactive console mode
// Not elevated (e.g. --console from a normal terminal): request UAC and relaunch,
// so the app doesn't just flash a console and vanish.
if (!IsElevated())
{
    Console.WriteLine("BruceEDR needs administrator rights (ETW, process access, quarantine).");
    Console.WriteLine("Requesting elevation - please accept the UAC prompt...");
    if (RelaunchElevated(args))
        return 0;   // an elevated instance is starting in a new window

    Console.Error.WriteLine();
    Console.Error.WriteLine("Elevation was declined or unavailable.");
    Console.Error.WriteLine("Start BruceEDR from an elevated terminal, or right-click");
    Console.Error.WriteLine("BruceEDR.exe -> \"Run as administrator\".");
    WaitForKeyIfOwnConsole();
    return 1;
}

// One click in a QuickEdit console starts a selection that blocks every console write,
// and the agent's threads write while they work: the whole agent would stall until Esc.
// The previous mode is restored on the way out, since the console may be the caller's.
uint? savedInputMode = NativeConsole.DisableQuickEdit();

Composition? composition = null;
int shuttingDown = 0;
void Shutdown()
{
    if (Interlocked.Exchange(ref shuttingDown, 1) == 1) return;
    try { composition?.Dispose(); }
    catch (Exception ex) { Console.Error.WriteLine(ex.Message); }
    NativeConsole.RestoreInputMode(savedInputMode);
}

Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    Console.WriteLine();
    Console.WriteLine("Shutting down...");
    Shutdown();
    Environment.Exit(0);
};
AppDomain.CurrentDomain.ProcessExit += (_, _) => Shutdown();

try
{
    try { composition = Composition.BuildForMonitoring(configPath, BruceEDR.Core.EngineHolder.Console); }
    catch (EngineStartRefusedException refused)
    {
        // Another engine on this PC, or a config a standard user could change: a plain reason,
        // not a stack trace.
        Console.Error.WriteLine(refused.Message);
        Shutdown();
        WaitForKeyIfOwnConsole();
        return 2;
    }
    composition.SessionDirectory = composition.ConfiguredSessionDirectory;

    if (!composition.Host.Start())
    {
        Console.Error.WriteLine(composition.Host.StartProblem + " Nothing to do; exiting.");
        Shutdown();
        WaitForKeyIfOwnConsole();
        return 2;
    }

    composition.Log.Info($"BruceEDR active (console mode). Monitors: {composition.Host.ActiveMonitors}.");
    composition.Log.Info($"Config: {configPath}");
    composition.Log.Info("Type 'help' for commands, 'quit' to exit.");
    if (savedInputMode is not null)
        composition.Log.Info("QuickEdit selection is off while the agent runs, so a click in this window cannot pause it.");

    using var console = new AnalystConsole(composition.Host, composition.Log,
        reloadConfig: composition.ReloadConfig,
        verifyAudit: composition.VerifyAudit,
        composition: composition);
    console.Run();

    Shutdown();
    if (console.EndedByEndOfInput && Console.IsInputRedirected)
    {
        Console.Error.WriteLine("Input ended: stdin is not a terminal, so the console agent stopped. It needs an " +
                                "interactive window; for unattended monitoring install the service (--install).");
        return 1;
    }
    return 0;
}
catch (Exception ex) when (ConfigPreflight.IsConfigFailure(ex))
{
    // The file was readable a moment ago (the check above) and is not now: still a message, not a stack trace.
    Console.Error.WriteLine(ConfigPreflight.Describe(configPath, ex));
    Shutdown();
    WaitForKeyIfOwnConsole();
    return 2;
}
catch (Exception ex)
{
    Console.Error.WriteLine();
    Console.Error.WriteLine("Fatal error during startup:");
    Console.Error.WriteLine(ex.Message);
    Console.Error.WriteLine(ex.StackTrace);
    Shutdown();
    WaitForKeyIfOwnConsole();
    return 3;
}

// -------------------------------------------------------------------- locals
// Before the service host exists there is no logger, so the reason goes straight to the
// Application event log under the source the service host itself writes with.
static void ReportServiceStartFailure(string message)
{
    try { EventLog.WriteEntry("BruceEDR", message, EventLogEntryType.Error, 1000); }
    catch { /* the event log itself unavailable; the failing exit code still tells the SCM */ }
    try { Console.Error.WriteLine(message); } catch { }
}

static string ResolveConfigPath(string[] args)
    => OptionValue(args, "--config") ?? Path.Combine(AppContext.BaseDirectory, "bruce.config.json");

/// <summary>Value that follows <paramref name="name"/>, or null when the flag is absent.</summary>
static string? OptionValue(string[] args, string name)
{
    for (int i = 0; i < args.Length - 1; i++)
        if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
            return args[i + 1];
    return null;
}

static bool IsElevated()
{
    if (!OperatingSystem.IsWindows()) return false;
    try
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
    catch { return false; }
}

static bool RequireElevation()
{
    if (IsElevated()) return true;
    Console.Error.WriteLine("Run as Administrator (ETW kernel session, process access, and service control require elevation).");
    return false;
}

// Relaunch this exe elevated via the UAC "runas" verb. Returns true if a new
// (elevated) process was started; false if the user declined UAC or it failed.
static bool RelaunchElevated(string[] args)
{
    try
    {
        string? exe = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exe)) return false;

        // Resolve a relative --config against the CALLER's cwd here, in the non-elevated
        // parent, before relaunch. The elevated child's working directory is forced to the
        // exe folder (a "runas" child does not inherit our cwd -- it defaults to System32),
        // so a forwarded relative path would otherwise resolve to the wrong place and the
        // elevated instance would silently run with the default posture.
        var forwarded = (string[])args.Clone();
        for (int i = 0; i < forwarded.Length - 1; i++)
            if (string.Equals(forwarded[i], "--config", StringComparison.OrdinalIgnoreCase))
                forwarded[i + 1] = Path.GetFullPath(forwarded[i + 1]);

        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = AppContext.BaseDirectory,
            Arguments = string.Join(' ', forwarded.Select(a => a.Contains(' ') ? $"\"{a}\"" : a))
        };
        Process.Start(psi);
        return true;
    }
    catch (System.ComponentModel.Win32Exception) { return false; }  // 1223 = UAC declined
    catch { return false; }
}

// Opens BruceEDR.Gui.exe from beside this exe (installed layout) or from gui\ (older
// release zips). The GUI's manifest asks for elevation itself. An explicit --config is
// forwarded, so an old shortcut that names a config still gets that config.
static int OpenDesktopApp(string? explicitConfig)
{
    string dir = AppContext.BaseDirectory;
    string? gui = new[] { Path.Combine(dir, "BruceEDR.Gui.exe"), Path.Combine(dir, "gui", "BruceEDR.Gui.exe") }
        .FirstOrDefault(File.Exists);
    if (gui is not null)
    {
        try
        {
            Process.Start(new ProcessStartInfo(gui)
            {
                UseShellExecute = true,
                WorkingDirectory = Path.GetDirectoryName(gui)!,
                Arguments = explicitConfig is null ? "" : $"--config \"{Path.GetFullPath(explicitConfig)}\""
            });
            if (!ConsoleOwnedBySelf())
                Console.WriteLine("Opened the BruceEDR desktop app. To run the agent in this terminal instead, use --console.");
            return 0;
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            Console.WriteLine("The administrator prompt was declined; BruceEDR was not opened.");
            WaitForKeyIfOwnConsole();
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Could not open the BruceEDR desktop app: " + ex.Message);
        }
    }

    Console.WriteLine("BruceEDR does not start monitoring from a double-click.");
    Console.WriteLine("Open BruceEDR.Gui.exe to set it up and start it, or run");
    Console.WriteLine("  BruceEDR.exe --console");
    Console.WriteLine("from an elevated terminal for the live console agent. --help lists every option.");
    WaitForKeyIfOwnConsole();
    return 1;
}

// Keep a double-clicked window open long enough to read the message. If we were
// launched from an existing terminal, don't block (the shell window persists).
static void WaitForKeyIfOwnConsole()
{
    try
    {
        // Installers and scripts: an MSI custom action can run us on a hidden console that
        // nobody can press Enter on, which would hang the uninstall.
        if (Console.IsInputRedirected || Console.IsOutputRedirected) return;
        if (Environment.GetCommandLineArgs().Any(a => string.Equals(a, "--no-pause", StringComparison.OrdinalIgnoreCase))) return;
        if (!ConsoleOwnedBySelf()) return;
        Console.WriteLine();
        Console.Write("Press Enter to close...");
        Console.ReadLine();
    }
    catch { /* never fail on the way out */ }
}

static bool ConsoleOwnedBySelf()
{
    try
    {
        var buf = new uint[8];
        uint count = NativeConsole.GetConsoleProcessList(buf, (uint)buf.Length);
        return count <= 1;   // only this process attached => fresh console (double-click)
    }
    catch { return false; }
}

static void PrintUsage()
{
    Console.WriteLine(
        "BruceEDR - user-mode behavioural EDR agent\n" +
        "Usage:\n" +
        "  BruceEDR.exe                    open the desktop app (never starts monitoring by itself)\n" +
        "  BruceEDR.exe --console          run the live agent here with the analyst console\n" +
        "  BruceEDR.exe --install          install + start the Windows Service (+ watchdog task)\n" +
        "  BruceEDR.exe --uninstall        stop + remove the service and watchdog task\n" +
        "  BruceEDR.exe --watchdog         run the heartbeat watchdog (used by the scheduled task)\n" +
        "  BruceEDR.exe --cleanup          remove every firewall rule BruceEDR created and resume every process it suspended (admin)\n" +
        "  BruceEDR.exe --doctor           check whether this PC is ready, with a fix per finding; starts and changes nothing\n" +
        "                                  (exit code 0 ready, 1 warnings, 2 problems; run it as administrator to check everything)\n" +
        "  BruceEDR.exe --vault <command>  the quarantine vault, with no engine monitoring (admin):\n" +
        "                                  list            the files containment moved into it, with their ids\n" +
        "                                  restore <id>    put one back where it was; never over a file that is there now\n" +
        "      --force                          with restore: move a file that is there now aside first (its name gets .before-restore- and the time)\n" +
        "  BruceEDR.exe --audit-ack        accept a lost or damaged head anchor of the audit log: shows what the check found, asks (--yes skips the\n" +
        "                                  question), and anchors the log again; works beside the running service (admin)\n" +
        "  BruceEDR.exe --purge            delete BruceEDR's data from this PC: the app's data for this account, %ProgramData%\\BruceEDR,\n" +
        "                                  the incident and audit logs, triage packages; lists them and asks first; keeps the config and\n" +
        "                                  the program files (admin, with nothing of BruceEDR's running)\n" +
        "      --include-vault                  also delete the quarantine vault\n" +
        "      --yes                            skip the question (scripts)\n" +
        "  BruceEDR.exe --selftest         check the config, rule packs, Sigma rules and safe-process lists, and replay the scenarios (no admin)\n" +
        "      --allow-empty                    pass even when a folder or file to check is missing\n" +
        "      --rules <dir>                    override the detection rule directory\n" +
        "      --scenarios <dir>                override the replay scenario directory\n" +
        "      --sigma <dir>                    override the Sigma rule directory (rules\\sigma)\n" +
        "      --verbose                        print each scenario's summary and the rule behind every reason\n" +
        "                                  (a scenario is a .jsonl file, or a recording: .evtx, Sysmon .xml, or a .json or .zip event export)\n" +
        "  BruceEDR.exe --convert-replay <recording> <scenario.jsonl>   turn a .evtx, Sysmon .xml or .json/.zip event export\n" +
        "                                  into a replay scenario; starts no engine, never overwrites a file (no admin)\n" +
        "  BruceEDR.exe --sigma-report <folder>      list each Sigma rule in a folder as loaded or left out, and why; starts nothing (no admin)\n" +
        "                                  (exit code 1 only when a rule file cannot be read at all)\n" +
        "  BruceEDR.exe --scout-test <rule-id|name>   Scout dry run: the steps and times that would run; executes nothing (no admin)\n" +
        "  BruceEDR.exe --scout-set-password          set or replace the Scout unlock password at a prompt (admin)\n" +
        "  BruceEDR.exe --scout-unlock                lift a Scout lockdown with the unlock password, through BruceEDR.Scout.exe (admin)\n" +
        "  BruceEDR.exe --scout-ack-commands          read the custom commands warning and type the phrase (admin)\n" +
        "  BruceEDR.exe --scout-ack-poweroff          accept the four PowerOff override consequences, one at a time (admin)\n" +
        "  BruceEDR.exe --scout-rearm <rule-id>       lift the boot loop breaker's hold on a rule's PowerOff (admin)\n" +
        "  BruceEDR.exe --security-products           list the antivirus products on this PC and their state; changes nothing (no admin)\n" +
        "  BruceEDR.exe --scan <file>      ask the installed antivirus about one file (AMSI, Microsoft Defender, configured scanners);\n" +
        "                                  changes nothing; exit code 0 nothing detected, 3 detected, 2 not scanned or a scanner failed\n" +
        "  BruceEDR.exe --test-outputs     send one marked test event to every output that is on (event log, syslog, webhook) and say what happened\n" +
        "  BruceEDR.exe --set-webhook-secret   store the webhook's token where only SYSTEM and Administrators can read it (admin)\n" +
        "  BruceEDR.exe --exercise [<incident>]   play the starter set of ten education incidents (or one) as a timed exercise here, then write\n" +
        "                                  a report, and a certificate for the whole set; a replay: starts no monitor, changes nothing (no admin)\n" +
        "      --module <name>                  play one module's incidents in order instead (beginner, intermediate, advanced or mastery); the report\n" +
        "                                  and certificate carry the module's name, and your result is remembered (see --progress)\n" +
        "      --progress                       also remember this exercise's result (done anyway with --module)\n" +
        "      --speed <n>                      run the exercise clock n times faster than real time (1 to 100)\n" +
        "      --learner <file>                 play a scripted learner (a JSON script, or model-answer) instead of typing\n" +
        "      --out <dir>                      where to write the report and the certificate\n" +
        "  BruceEDR.exe --verify-certificate <file>   check that an exercise certificate was not edited (the starter set's or a module's)\n" +
        "  BruceEDR.exe --lessons [<id>]   list the education lessons, or print one with its check questions; reads files only (no admin)\n" +
        "      --answers <list>                 grade your answers to that lesson's questions, one option number each, for example --answers 1,0,2;\n" +
        "                                  exit code 0 passed, 1 not passed; add --progress to remember the result\n" +
        "  BruceEDR.exe --progress         print your education progress in plain words (lessons passed, incidents played, what to do next)\n" +
        "      --reset                          forget it: delete the progress file\n" +
        "  BruceEDR.exe --rule-challenge [<id>]   the Mastery rule-writing challenges: list them, or show one (rc-01 to rc-05); a replay, nothing runs (no admin)\n" +
        "      --events                         read the events of the replay a rule can match on\n" +
        "      --hint <n>                       hint 1, 2 or 3 (each helps more)\n" +
        "      --rule <file>                    check a rule file you wrote and print the grade out of 100\n" +
        "      --reveal                         show the reference rule\n" +
        "  BruceEDR.exe --set-virustotal-key   store the VirusTotal API key where only SYSTEM and Administrators can read it (admin)\n" +
        "  BruceEDR.exe --set-unpacme-key      store the UnpacMe API key the same way (admin; UnpacMe is not reached in this version)\n" +
        "  BruceEDR.exe --lookup <file|sha256>  look one SHA-256 up at VirusTotal; sends the hash only, never the file\n" +
        "                                  (exit code 0 not flagged or unknown, 3 detected, 2 not sent or failed)\n" +
        "  BruceEDR.exe --submit <file>    upload one file after a confirmation; needs allowUpload in integrations.samples\n" +
        "      --service <virustotal|unpacme>   where the file goes (required for --submit)\n" +
        "      --yes                            skip the confirmation question (scripts)\n" +
        "  BruceEDR.exe --config <path>    use a specific bruce.config.json\n" +
        "      --no-pause                       never wait for Enter on exit (installers, scripts)\n" +
        "  (started by the SCM)                 runs as a Windows Service automatically\n");
}

static class NativeConsole
{
    private const int StdInputHandle = -10;
    private const uint EnableQuickEditMode = 0x0040;
    private const uint EnableExtendedFlags = 0x0080;

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint GetConsoleProcessList(uint[] lpdwProcessList, uint dwProcessCount);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

    /// <summary>Turns QuickEdit off. Returns the mode to restore, or null when nothing changed.</summary>
    public static uint? DisableQuickEdit()
    {
        try
        {
            IntPtr h = GetStdHandle(StdInputHandle);
            if (h == IntPtr.Zero || h == new IntPtr(-1)) return null;
            if (!GetConsoleMode(h, out uint mode) || (mode & EnableQuickEditMode) == 0) return null;
            return SetConsoleMode(h, (mode & ~EnableQuickEditMode) | EnableExtendedFlags) ? mode : null;
        }
        catch { return null; }
    }

    public static void RestoreInputMode(uint? mode)
    {
        if (mode is null) return;
        // QuickEdit changes are ignored unless ENABLE_EXTENDED_FLAGS accompanies them.
        try { SetConsoleMode(GetStdHandle(StdInputHandle), mode.Value | EnableExtendedFlags); } catch { }
    }
}
