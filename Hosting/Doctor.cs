using BruceEDR.Api;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Monitoring;
using BruceEDR.Security;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

/// <summary>How much one finding of <c>--doctor</c> matters.</summary>
public enum DoctorLevel
{
    /// <summary>Checked and fine.</summary>
    Ok,
    /// <summary>Something to know: an optional part that is not set up, or a check that could not be made from here.</summary>
    Info,
    /// <summary>BruceEDR works, but not as well as it could, or not in every mode. Exit code 1.</summary>
    Warning,
    /// <summary>BruceEDR will not start, or will not do what the config asks. Exit code 2.</summary>
    Problem
}

/// <summary>One line of the doctor's answer: what was found, in plain words, and what to do about it.</summary>
/// <param name="Level">How much it matters.</param>
/// <param name="Text">What was found. A full sentence a learner can read without the source.</param>
/// <param name="Fix">The next step, or empty when there is nothing to do. A command where one exists.</param>
public sealed record DoctorFinding(DoctorLevel Level, string Text, string Fix = "")
{
    public static DoctorFinding Ok(string text) => new(DoctorLevel.Ok, text);
    public static DoctorFinding Info(string text, string fix = "") => new(DoctorLevel.Info, text, fix);
    public static DoctorFinding Warning(string text, string fix) => new(DoctorLevel.Warning, text, fix);
    public static DoctorFinding Problem(string text, string fix) => new(DoctorLevel.Problem, text, fix);
}

/// <summary>
/// One preflight check. A check reads; it never starts a monitor, an ETW session or a service, never creates a file
/// or a folder, and never changes a setting. Everything it learns about the machine comes through
/// <see cref="DoctorContext.System"/>, so a test runs it against a fake. To add a check, write the class and add one
/// line to <see cref="Doctor.Checks"/>.
/// </summary>
public interface IDoctorCheck
{
    /// <summary>The heading its findings are printed under.</summary>
    string Title { get; }

    /// <summary>The findings, most important first. An empty answer prints nothing.</summary>
    IEnumerable<DoctorFinding> Run(DoctorContext context);
}

/// <summary>What every check is handed.</summary>
public sealed class DoctorContext
{
    /// <summary>The config file the doctor was pointed at (it may not exist).</summary>
    public required string ConfigPath { get; init; }
    /// <summary>The folder BruceEDR.exe runs from; relative paths in the config are resolved against it.</summary>
    public required string InstallDirectory { get; init; }
    /// <summary>The config as the agent would load it. Built-in defaults when the file is missing or cannot be read.</summary>
    public required BruceConfig Config { get; init; }
    /// <summary>True when the file exists.</summary>
    public bool ConfigExists { get; init; }
    /// <summary>Why the file could not be read, in the words <see cref="ConfigPreflight"/> prints; null when it loaded.</summary>
    public string? ConfigProblem { get; init; }
    /// <summary>The machine, read-only.</summary>
    public required IDoctorSystem System { get; init; }

    /// <summary>A path from the config, resolved the way the agent resolves it.</summary>
    public string Resolve(string path)
        => string.IsNullOrWhiteSpace(path) ? InstallDirectory
            : Path.IsPathRooted(path) ? Path.GetFullPath(path) : Path.GetFullPath(Path.Combine(InstallDirectory, path));

    /// <summary>True for a relative path that leads out of the install folder. The agent refuses such a folder, found or not.</summary>
    public bool LeavesInstallFolder(string path) => PolicyRefusals.LeavesFolder(InstallDirectory, path);
}

/// <summary>The state of a Windows service or driver, as far as the doctor cares.</summary>
public enum DoctorServiceState { NotInstalled, Stopped, Running, Changing, Unknown }

/// <summary>The state of the watchdog scheduled task.</summary>
public enum DoctorTaskState { NotFound, Disabled, Ready, Running, Unknown }

/// <summary>
/// Everything the doctor reads from the machine. Every member only reads. The real one is
/// <see cref="WindowsDoctorSystem"/>; the tests use a fake.
/// </summary>
public interface IDoctorSystem
{
    bool IsElevated { get; }
    Version OsVersion { get; }
    bool Is64BitOs { get; }
    bool FileExists(string path);
    bool DirectoryExists(string path);
    /// <summary>Who else can change the file, or create files in the folder: null when only SYSTEM and administrators can.</summary>
    string? WriteRisk(string path);
    /// <summary>The link (junction or symbolic link) the path goes through, or null: the agent refuses a config reached through one.</summary>
    string? FindLink(string path);
    /// <summary>Free bytes on the drive that holds <paramref name="path"/>; null when it cannot be read.</summary>
    long? FreeBytes(string path);
    DoctorServiceState Service(string name);
    DoctorTaskState ScheduledTask(string name);
    /// <summary>Who holds the one-engine-per-PC lock; null when nobody does or it cannot be told.</summary>
    EngineHolder? EngineHolder { get; }
    /// <summary>True when some BruceEDR engine is monitoring.</summary>
    bool EngineRunning { get; }
    /// <summary>How old the service's heartbeat is; null when there is none or it cannot be read.</summary>
    TimeSpan? HeartbeatAge(string path);
    /// <summary>The names of the ETW sessions running now; null when they cannot be listed.</summary>
    IReadOnlyList<string>? EtwSessions();
    /// <summary>How many ETW sessions Windows allows at once on this PC.</summary>
    int EtwSessionLimit { get; }
    /// <summary>Whether a Scout lockdown is recorded, and since when; Problem is set when the record cannot be read.</summary>
    (bool Active, DateTime? SinceUtc, string? Problem) ScoutLockdown();
    /// <summary>Whether the Scout companion (BruceEDR.Scout.exe) is running, from the status file it writes. Reads one file; asks nothing.</summary>
    BruceEDR.Companions.CompanionStatusReading ScoutCompanion() => BruceEDR.Companions.CompanionStatusFile.Read(BruceEDR.Companions.CompanionNames.Scout);
    /// <summary>The antivirus products Windows reports, and their state. Asks Windows; changes nothing about any product.</summary>
    SecurityProductReport SecurityProducts();
    /// <summary>
    /// The security vendor list at <paramref name="file"/> as the agent would load it: how many publishers it gives,
    /// and every reason a file or an entry was left out.
    /// </summary>
    DoctorVendorList SecurityVendors(string file);
    /// <summary>
    /// Why the secret the webhook is configured to send cannot be read, in the words the agent logs; null when it can
    /// be read or none is asked for. The secret itself never leaves this call.
    /// </summary>
    string? WebhookSecretProblem(WebhookConfig webhook);

    /// <summary>What the status file of the companion <paramref name="name"/> says: fresh, stale, missing or damaged. Reads one small file.</summary>
    CompanionStatusReading CompanionStatus(string name) => CompanionStatusFile.Read(name);

    /// <summary>The record of processes BruceEDR suspended: (records, waiting for a manual check), or null when it cannot be read from here.</summary>
    (int Records, int PendingReview)? SuspensionRecords();

    /// <summary>The size of a file in bytes; null when it is not there or cannot be read. Reads its length only.</summary>
    long? FileSize(string path)
    {
        try { var file = new FileInfo(path); return file.Exists ? file.Length : null; }
        catch { return null; }
    }

    /// <summary>
    /// The Sigma rules in <paramref name="folder"/> as the agent would load them, its check that only administrators can
    /// change a file included: loaded, left out and why, refused, unreadable. Reads the files; runs no rule.
    /// </summary>
    BruceEDR.Detection.Sigma.SigmaLoadResult SigmaRules(string folder);
}

/// <summary>What loading the security vendor list gave.</summary>
/// <param name="Publishers">Distinct publishers that were loaded.</param>
/// <param name="Problems">Why a file or an entry was not used; empty when everything loaded.</param>
public sealed record DoctorVendorList(int Publishers, IReadOnlyList<string> Problems);

/// <summary>The state of Microsoft Defender's Operational event log, as far as the doctor cares.</summary>
public enum DoctorLogState
{
    /// <summary>There, switched on, and this account may read it.</summary>
    Readable,
    /// <summary>This PC has no such log: Defender is not installed or was removed.</summary>
    NotFound,
    /// <summary>There, but this account may not read it.</summary>
    Denied,
    /// <summary>There, but switched off, so nothing is written to it.</summary>
    Disabled,
    Unknown
}

/// <summary>The Defender event log's state and, where there is one, the reason in plain words.</summary>
public sealed record DoctorDefenderLog(DoctorLogState State, string Detail = "");

/// <summary>
/// <c>BruceEDR.exe --doctor</c>: a read-only preflight that says, a line at a time with the fix beside it, whether
/// this PC is ready to run BruceEDR. It starts nothing and changes nothing, so it is safe to run on any machine, as
/// any user, while BruceEDR is running or not. Where being sure would mean starting something (an ETW session, the
/// service), it reports what can be known without that and says so.
///
/// Exit code: 0 ready, 1 ready with warnings, 2 not ready.
/// </summary>
public static class Doctor
{
    /// <summary>
    /// The checks, in the order they are printed. Adding one is one line here.
    /// </summary>
    public static IReadOnlyList<IDoctorCheck> Checks { get; } = new IDoctorCheck[]
    {
        new ElevationCheck(),
        new WindowsVersionCheck(),
        new ConfigCheck(),
        new FoldersCheck(),
        new SigmaRulesCheck(),
        new ServiceCheck(),
        new EtwCheck(),
        new DriverCheck(),
        new SecurityProductsCheck(),
        new SecurityVendorsCheck(),
        new AvBridgeCheck(),
        new OutputsCheck(),
        new LogFilesCheck(),
        new WebhookSecretCheck(),
        new ControlApiCheck(),
        new ScoutCheck(),
        new DiskSpaceCheck(),
    };

    public const int ExitReady = 0;
    public const int ExitWarnings = 1;
    public const int ExitProblems = 2;

    /// <summary>Runs every check against this PC and prints the answer.</summary>
    public static int Run(string configPath, TextWriter output)
        => Run(configPath, AppContext.BaseDirectory, new WindowsDoctorSystem(), Checks, output);

    /// <summary>Test seam: the install folder, the machine and the checks are the caller's.</summary>
    internal static int Run(string configPath, string installDirectory, IDoctorSystem system, IReadOnlyList<IDoctorCheck> checks, TextWriter output)
    {
        var context = BuildContext(configPath, installDirectory, system);
        output.WriteLine("BruceEDR doctor: is this PC ready?");
        output.WriteLine("Read-only: nothing is started, stopped or changed by this command.");

        int warnings = 0, problems = 0;
        foreach (var check in checks)
        {
            List<DoctorFinding> findings;
            try { findings = check.Run(context).ToList(); }
            catch (Exception ex)
            {
                // One check that cannot run must not hide the others, and must not read as a pass.
                findings = new List<DoctorFinding>
                {
                    DoctorFinding.Warning($"This check could not be completed ({ex.GetType().Name}: {ex.Message}).",
                        "Run the doctor again from an administrator prompt; if it still fails, report it with this line.")
                };
            }
            if (findings.Count == 0) continue;

            output.WriteLine();
            output.WriteLine(check.Title);
            foreach (var f in findings)
            {
                output.WriteLine($"  {Tag(f.Level)} {f.Text}");
                // A warning or a problem has a fix; a note about something optional has a tip.
                if (!string.IsNullOrWhiteSpace(f.Fix))
                    output.WriteLine($"         {(f.Level is DoctorLevel.Warning or DoctorLevel.Problem ? "Fix" : "Tip")}: {f.Fix}");
                if (f.Level == DoctorLevel.Warning) warnings++;
                if (f.Level == DoctorLevel.Problem) problems++;
            }
        }

        output.WriteLine();
        output.WriteLine(problems > 0
            ? $"Result: NOT READY. {Count(problems, "problem")} to fix first{(warnings > 0 ? $", and {Count(warnings, "warning")}" : "")}."
            : warnings > 0
                ? $"Result: READY, with {Count(warnings, "warning")}. BruceEDR will run; read the warnings above."
                : "Result: READY.");
        return problems > 0 ? ExitProblems : warnings > 0 ? ExitWarnings : ExitReady;
    }

    internal static DoctorContext BuildContext(string configPath, string installDirectory, IDoctorSystem system)
    {
        bool exists = system.FileExists(configPath);
        string? problem = null;
        BruceConfig config;
        try { config = exists ? ConfigLoader.Load(configPath) : Defaults(); }
        catch (Exception ex)
        {
            problem = ConfigPreflight.Describe(configPath, ex);
            config = Defaults();
        }
        return new DoctorContext
        {
            ConfigPath = configPath, InstallDirectory = installDirectory, Config = config,
            ConfigExists = exists, ConfigProblem = problem, System = system
        };
    }

    private static BruceConfig Defaults()
    {
        var c = new BruceConfig();
        c.ClampAndValidate();
        return c;
    }

    private static string Tag(DoctorLevel level) => level switch
    {
        DoctorLevel.Ok => "[ OK ]",
        DoctorLevel.Info => "[INFO]",
        DoctorLevel.Warning => "[WARN]",
        _ => "[FAIL]"
    };

    private static string Count(int n, string noun) => n == 1 ? $"1 {noun}" : $"{n} {noun}s";

    /// <summary>Megabytes or gigabytes, whichever reads better.</summary>
    internal static string Size(long bytes)
        => bytes >= 1L << 30
            ? (bytes / (double)(1L << 30)).ToString("0.#", System.Globalization.CultureInfo.InvariantCulture) + " GB"
            : $"{bytes / (1L << 20)} MB";
}

// ====================================================================== the checks

/// <summary>Monitoring needs administrator rights; the doctor itself does not, but then it can see less.</summary>
internal sealed class ElevationCheck : IDoctorCheck
{
    public string Title => "Administrator rights";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        if (c.System.IsElevated)
            yield return DoctorFinding.Ok("This window runs as administrator, which monitoring needs (event tracing, process access, the service).");
        else
            yield return DoctorFinding.Warning(
                "This window does not run as administrator. BruceEDR needs administrator rights to monitor, and some checks below could not be made without them.",
                "Open the terminal with 'Run as administrator' and run BruceEDR.exe --doctor again.");
    }
}

/// <summary>Windows 10 version 1809 or later, 64-bit.</summary>
internal sealed class WindowsVersionCheck : IDoctorCheck
{
    /// <summary>Windows 10 version 1809 and Windows Server 2019.</summary>
    internal const int OldestTestedBuild = 17763;
    /// <summary>Windows 11 starts here (Windows Server 2022 is build 20348).</summary>
    internal const int Windows11Build = 22000;

    public string Title => "Windows version";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var v = c.System.OsVersion;
        if (!c.System.Is64BitOs)
            yield return DoctorFinding.Problem("This is 32-bit Windows. BruceEDR is built for 64-bit Windows only.",
                "Use a 64-bit Windows 10 or 11 PC or virtual machine.");
        if (v.Major < 10)
            yield return DoctorFinding.Problem($"This is Windows {v.Major}.{v.Minor}. BruceEDR needs Windows 10, Windows 11 or Windows Server 2019 or later.",
                "Use a Windows 10 or 11 PC or virtual machine.");
        else if (v.Build < OldestTestedBuild)
            yield return DoctorFinding.Warning($"This Windows build ({v.Build}) is older than Windows 10 version 1809. BruceEDR is not tested on it and some event sources may be missing.",
                "Update Windows, or use a current Windows 10 or 11 virtual machine.");
        else if (c.System.Is64BitOs)
            yield return DoctorFinding.Ok($"{(v.Build >= Windows11Build ? "Windows 11 generation" : "Windows 10 generation")} (build {v.Build}), 64-bit.");
    }
}

/// <summary>The config file: there, readable, without findings, and only changeable by administrators.</summary>
internal sealed class ConfigCheck : IDoctorCheck
{
    public string Title => "Configuration";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        if (!c.ConfigExists)
        {
            yield return DoctorFinding.Warning($"No config file at {c.ConfigPath}. BruceEDR would start on its built-in defaults (monitor mode).",
                "Put bruce.config.json beside BruceEDR.exe (the release has one), or pass --config <path>.");
            yield break;
        }
        if (c.ConfigProblem is { } unreadable)
        {
            yield return DoctorFinding.Problem(
                $"The config file {c.ConfigPath} cannot be read, so BruceEDR will not start. " + OneLine(unreadable),
                "Fix the line named above, then run BruceEDR.exe --selftest.");
            yield break;
        }

        // Errors first: the list is cut, and an unusable value must not hide behind ten unknown keys.
        var issues = c.Config.Issues.OrderByDescending(i => i.IsError).ToList();
        foreach (var issue in issues.Take(10))
            yield return issue.IsError
                ? DoctorFinding.Problem("Config: " + issue.Message, "Correct that setting in bruce.config.json, then run BruceEDR.exe --selftest.")
                : DoctorFinding.Warning("Config: " + issue.Message, "Correct or remove that setting in bruce.config.json.");
        if (issues.Count > 10)
        {
            string more = $"Config: {issues.Count - 10} more finding(s).";
            const string full = "Run BruceEDR.exe --selftest for the full list.";
            yield return issues[10].IsError ? DoctorFinding.Problem(more, full) : DoctorFinding.Warning(more, full);
        }

        // What the loader accepts and the engine then throws away: a watchlist entry, an exception, the playbook.
        var refused = PolicyRefusals.Of(c.Config, c.InstallDirectory, DetectionExceptionList.AdminOnly);
        foreach (var (text, builtInPlaybook) in refused)
            yield return builtInPlaybook && c.Config.Response.IsEnforcing
                ? DoctorFinding.Problem("Config: " + text + ". The built-in playbook, which suspends, blocks and ends processes, would act instead.",
                    "Correct response.playbookPath or the playbook file.")
                : DoctorFinding.Warning("Config: " + text, "Correct or remove it in bruce.config.json.");
        if (issues.Count == 0 && refused.Count == 0)
            yield return DoctorFinding.Ok($"{c.ConfigPath} loads without a finding.");

        if (c.System.FindLink(c.ConfigPath) is { } link)
            yield return DoctorFinding.Problem(
                $"The config file is reached through a link ({link}), so the service, --console and the desktop app's Start all refuse it.",
                "Use a plain file in a plain folder: copy the config to where the link leads from, or name the real path after --config.");
        else if (c.System.WriteRisk(c.ConfigPath) is { } risk)
            yield return DoctorFinding.Problem(
                $"The config file is not admin-only: {risk}. Whoever can change it can switch BruceEDR off, so the service, --console and the desktop app's Start all refuse it.",
                $"From an administrator prompt: icacls \"{c.ConfigPath}\" /setowner *S-1-5-32-544   then   " +
                $"icacls \"{c.ConfigPath}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *S-1-5-32-545:R   " +
                @"(Administrators own it, users can only read it). If the line above names a folder, not the file, copy the whole BruceEDR folder to C:\Program Files\BruceEDR and run it from there.");
        else
            yield return DoctorFinding.Ok("Only SYSTEM and administrators can change the config file.");

        yield return c.Config.Response.IsEnforcing
            ? DoctorFinding.Info("Response mode is ENFORCE: the playbook suspends, blocks and quarantines by itself. Use it in a virtual machine until you trust your tuning.")
            : DoctorFinding.Ok("Response mode is monitor: detections are reported and nothing is suspended, blocked or ended automatically.");

        // Said here once rather than at every start of the engine, where a new user could not act on it (U14).
        if (!c.Config.Allowlist.CheckRevocation)
            yield return DoctorFinding.Info(
                "Signatures are checked without asking whether the signer's certificate was revoked (allowlist.checkRevocation is false). " +
                "That needs no network, which suits a lab or an offline PC, and a program signed with a revoked certificate still counts as signed.",
                "On a PC that can reach the internet, set allowlist.checkRevocation to true: each signature check then asks the certificate " +
                "authority over the network, and where it cannot be reached the check is slow or fails. Stricter still: list the publishers' " +
                "thumbprints in allowlist.thumbprints and set allowlist.allowSubjectMatch to false.");
    }

    /// <summary>The multi-line message of <see cref="ConfigPreflight"/> folded into one line: where and why.</summary>
    private static string OneLine(string message)
    {
        var parts = message.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => l.StartsWith("Where:", StringComparison.Ordinal) || l.StartsWith("Why:", StringComparison.Ordinal))
            .Select(l => System.Text.RegularExpressions.Regex.Replace(l, @"\s+", " "));
        return string.Join(" ", parts);
    }
}

/// <summary>The install folder, the shipped content, and BruceEDR's data folder under ProgramData.</summary>
internal sealed class FoldersCheck : IDoctorCheck
{
    /// <summary>True when <paramref name="candidate"/> is <paramref name="folder"/> or sits below it (Windows paths compare without case).</summary>
    private static bool IsInside(string folder, string candidate)
    {
        try
        {
            string f = Path.GetFullPath(folder).TrimEnd('\\', '/');
            string c = Path.GetFullPath(candidate).TrimEnd('\\', '/');
            return string.Equals(f, c, StringComparison.OrdinalIgnoreCase) || c.StartsWith(f + "\\", StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    public string Title => "Folders and permissions";

    internal static string DataFolder => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) is { Length: > 0 } pd ? pd : @"C:\ProgramData", "BruceEDR");

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var sys = c.System;
        if (sys.WriteRisk(c.InstallDirectory) is { } risk)
            yield return DoctorFinding.Warning(
                $"The folder BruceEDR runs from can be changed by a standard user ({risk}). Monitoring from here is refused (the service, --console and the desktop app's Start), and --install refuses to register a SYSTEM service from here.",
                @"Copy the whole folder to C:\Program Files\BruceEDR (or use the MSI) and run it from there.");
        else
            yield return DoctorFinding.Ok($"Only administrators can change the install folder {c.InstallDirectory}.");

        var d = c.Config.Detection;
        if (d.EnableRuleEngine && c.LeavesInstallFolder(d.RulesPath))
            yield return DoctorFinding.Problem(
                $"detection.rulesPath '{d.RulesPath}' resolves outside the agent directory, so BruceEDR refuses it and only the built-in checks run.",
                "Name the folder by its full path, or set detection.rulesPath back to rules/detection.");
        else if (d.EnableRuleEngine)
        {
            string rules = c.Resolve(d.RulesPath);
            yield return sys.DirectoryExists(rules)
                ? DoctorFinding.Ok($"Detection rule packs folder found: {rules}.")
                : DoctorFinding.Problem($"The detection rule packs folder {rules} is missing, so only the built-in checks would run.",
                    "Restore the rules folder from the release, or correct detection.rulesPath.");

            // A rule pack is policy: it adds detections and, with a negative score, lets a program through. The running agent loads
            // packs only from where no standard user can write them when that is outside the install folder (the install folder has its
            // own finding above), as it does for Sigma rules (#116).
            if (sys.DirectoryExists(rules) && !IsInside(c.InstallDirectory, rules))
                yield return sys.WriteRisk(rules) is { } packRisk
                    ? DoctorFinding.Problem(
                        $"The detection rule packs folder {rules} is outside the install folder and a standard user can change it ({packRisk}), so the running BruceEDR does not load the rule packs from it. A rule pack anyone can edit could make BruceEDR score, and in enforce mode contain, any program, or let any program through (a negative score is an allowlist).",
                        @"Keep the rule packs where only administrators can write: the rules\detection folder of a BruceEDR installed under C:\Program Files (the MSI puts it there), or take the write permission away from that folder for everyone but SYSTEM and Administrators, or set detection.rulesPath back to rules/detection.")
                    : DoctorFinding.Ok($"Only SYSTEM and administrators can change the rule packs folder {rules}.");
        }
        if (c.LeavesInstallFolder(c.Config.Response.SafeProcessesPath))
            yield return DoctorFinding.Warning(
                $"response.safeProcessesPath '{c.Config.Response.SafeProcessesPath}' resolves outside the agent directory, so BruceEDR refuses it: " +
                "no program on those lists is kept from containment.",
                "Name the folder by its full path, or set response.safeProcessesPath back to safe-processes.");
        else if (!string.IsNullOrWhiteSpace(c.Config.Response.SafeProcessesPath))
        {
            string safe = c.Resolve(c.Config.Response.SafeProcessesPath);
            yield return sys.DirectoryExists(safe)
                ? DoctorFinding.Ok($"Safe-process lists folder found: {safe}.")
                : DoctorFinding.Warning($"The safe-process lists folder {safe} is missing. In enforce mode a Windows helper that is on those lists could then be suspended.",
                    "Restore the safe-processes folder from the release, or correct response.safeProcessesPath.");
        }

        string data = DataFolder;
        if (!sys.DirectoryExists(data))
            yield return DoctorFinding.Info($"{data} does not exist yet. BruceEDR creates it, private to SYSTEM and administrators, the first time it monitors.");
        else if (sys.WriteRisk(data) is { } dataRisk && !sys.IsElevated && dataRisk.Contains("could not be read", StringComparison.OrdinalIgnoreCase))
            // A private folder is one a standard account cannot even read the permissions of: that is the folder
            // being right, not wrong. Only an elevated run can say more.
            yield return DoctorFinding.Info($"Not checked: the permissions of BruceEDR's data folder {data} cannot be read without administrator rights, which is what a private folder looks like from here. Run the doctor as administrator to check it.");
        else if (sys.WriteRisk(data) is { } dataRisk2)
            yield return DoctorFinding.Problem(
                $"BruceEDR's data folder {data} is not private ({dataRisk2}). BruceEDR refuses to keep its heartbeat, control token and Scout state in a folder someone else controls.",
                $"From an administrator prompt, with BruceEDR stopped: rmdir /s /q \"{data}\" (BruceEDR creates it again, private). Copy anything you want to keep out of it first.");
        else
            yield return DoctorFinding.Ok($"BruceEDR's data folder {data} is private to SYSTEM and administrators.");

        switch (sys.SuspensionRecords())
        {
            case null:
                yield return DoctorFinding.Info(sys.IsElevated
                    ? "The record of processes BruceEDR suspended could not be read."
                    : "Not checked: the record of processes BruceEDR suspended can only be read as administrator.");
                break;
            case { Records: > 0 } r when sys.EngineRunning && r.PendingReview == 0:
                // An engine that is monitoring holds what it suspended on purpose: that is containment working.
                yield return DoctorFinding.Info(
                    $"{r.Records} process(es) are suspended by the BruceEDR engine that is monitoring now. Release them on its Dashboard when you are done with them.");
                break;
            case { Records: > 0 } r:
                yield return DoctorFinding.Warning(
                    $"{r.Records} process(es) are on the record of what BruceEDR suspended" +
                    (r.PendingReview > 0 ? $", {r.PendingReview} after an interrupted release (check those in Resource Monitor)" : "") +
                    ". If no BruceEDR engine is holding them on purpose, they are frozen programs.",
                    "Release them on the Dashboard of the engine that suspended them, or stop BruceEDR and run BruceEDR.exe --cleanup as administrator.");
                break;
        }
    }
}

/// <summary>
/// The Sigma rules folder (detection.sigmaRulesPath): how many rules load, how many are left out because BruceEDR cannot
/// match them exactly, and which files are refused because a standard user can change them or cannot be read at all.
/// </summary>
internal sealed class SigmaRulesCheck : IDoctorCheck
{
    public string Title => "Sigma rules";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var d = c.Config.Detection;
        if (!d.EnableRuleEngine)
        {
            yield return DoctorFinding.Info("Not checked: the rule engine is off (detection.enableRuleEngine), so no Sigma rule is loaded.");
            yield break;
        }
        if (string.IsNullOrWhiteSpace(d.SigmaRulesPath))
        {
            yield return DoctorFinding.Info("Sigma rules are turned off: detection.sigmaRulesPath is empty.",
                "Set it to rules/sigma to run the Sigma rules beside the rule packs (docs/DETECTION_LAB.md).");
            yield break;
        }

        if (c.LeavesInstallFolder(d.SigmaRulesPath))
        {
            yield return DoctorFinding.Warning(
                $"detection.sigmaRulesPath '{d.SigmaRulesPath}' resolves outside the agent directory, so BruceEDR refuses it and no Sigma rule runs.",
                "Name the folder by its full path, or set detection.sigmaRulesPath back to rules/sigma.");
            yield break;
        }

        string folder = c.Resolve(d.SigmaRulesPath);
        if (!c.System.DirectoryExists(folder))
        {
            yield return DoctorFinding.Warning($"The Sigma rules folder {folder} is missing, so no Sigma rule runs.",
                "Restore rules\\sigma from the release, or set detection.sigmaRulesPath to empty to turn Sigma rules off.");
            yield break;
        }

        var sigma = c.System.SigmaRules(folder);
        yield return sigma.LoadedCount > 0
            ? DoctorFinding.Ok($"{sigma.LoadedCount} Sigma rule(s) load from {folder} and run beside the rule packs.")
            : DoctorFinding.Info($"No Sigma rule loads from {folder}.",
                "Add Sigma rules (.yml) there to run them beside the rule packs; docs/DETECTION_LAB.md says which ones BruceEDR can match.");

        if (sigma.LeftOutCount > 0)
        {
            var first = sigma.Outcomes.First(o => !o.Loaded);
            yield return DoctorFinding.Info(
                $"{sigma.LeftOutCount} Sigma rule(s) are left out because BruceEDR cannot match them exactly (for example {first.File}: {first.Reason}). That is expected of a community rule set.",
                $"BruceEDR.exe --sigma-report \"{folder}\" lists every rule and why.");
        }
        if (sigma.Untrusted.Count > 0)
            yield return DoctorFinding.Warning(
                $"{sigma.Untrusted.Count} Sigma rule file(s) are not loaded because a standard user can change them (for example {sigma.Untrusted[0]}). A rule anyone can edit could make BruceEDR score, and in enforce mode contain, any program.",
                @"Keep Sigma rules where only administrators can write: the rules\sigma folder of a BruceEDR installed under C:\Program Files (the MSI puts it there).");
        if (sigma.Unreadable.Count > 0)
            yield return DoctorFinding.Warning(
                $"{sigma.Unreadable.Count} Sigma rule file(s) could not be read (for example {sigma.Unreadable[0]}), so their rules do not run.",
                $"Correct or remove them; BruceEDR.exe --sigma-report \"{folder}\" names the problem in each.");
    }
}

/// <summary>The Windows service, its watchdog task, and who is monitoring right now.</summary>
internal sealed class ServiceCheck : IDoctorCheck
{
    internal const string WatchdogTask = "BruceEDRWatchdog";

    public string Title => "Service, watchdog and engine";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var sys = c.System;
        string name = c.Config.Service.ServiceName;
        var state = sys.Service(name);
        var task = sys.ScheduledTask(WatchdogTask);
        var holder = sys.EngineHolder;
        bool otherEngine = holder is EngineHolder.DesktopApp or EngineHolder.Console;
        string noAdmin = sys.IsElevated ? "" : " without administrator rights";

        yield return holder switch
        {
            EngineHolder.Cleanup => DoctorFinding.Info("Cleanup is in progress. Monitoring can start when it finishes."),
            EngineHolder.Service => DoctorFinding.Info("Monitoring now: the BruceEDR service."),
            EngineHolder.DesktopApp => DoctorFinding.Info("Monitoring now: the BruceEDR desktop app."),
            EngineHolder.Console => DoctorFinding.Info("Monitoring now: a BruceEDR console agent (--console)."),
            _ => sys.EngineRunning
                ? DoctorFinding.Info("A BruceEDR engine is monitoring now (which one could not be told from here).")
                : DoctorFinding.Info("No BruceEDR engine is monitoring right now.")
        };

        switch (state)
        {
            case DoctorServiceState.NotInstalled:
                yield return DoctorFinding.Info(
                    $"The service '{name}' is not installed. That is fine for trying BruceEDR in the desktop app or with --console.",
                    "For monitoring that starts with Windows and survives a sign-out: BruceEDR.exe --install, as administrator. The service " +
                    "then does the monitoring instead of the app: the app shows what the service finds, and its own Start stays off while the service runs.");
                break;
            case DoctorServiceState.Running:
            {
                var age = sys.HeartbeatAge(c.Config.Service.HeartbeatPath);
                var stale = TimeSpan.FromSeconds(c.Config.Service.WatchdogStaleSeconds);
                if (age is { } a && a <= stale)
                    yield return DoctorFinding.Ok($"The service '{name}' is running and wrote its heartbeat {Math.Max(0, (int)a.TotalSeconds)} s ago.");
                else if (!sys.IsElevated && age is null)
                    yield return DoctorFinding.Info($"The service '{name}' is running. Its heartbeat could not be read without administrator rights, so whether it is monitoring was not checked.");
                else
                    yield return DoctorFinding.Warning(
                        $"The service '{name}' is running but its heartbeat is {(age is { } old ? $"{(int)old.TotalSeconds} s old" : "missing")}: it is alive and not monitoring.",
                        "Read the reason in Event Viewer > Windows Logs > Application (source BruceEDR). The watchdog restarts the service; if it keeps happening, run BruceEDR.exe --selftest.");
                break;
            }
            case DoctorServiceState.Stopped:
                yield return holder == EngineHolder.Cleanup
                    ? DoctorFinding.Info($"The service '{name}' is stopped during cleanup. Check again when cleanup finishes.")
                    : otherEngine
                    ? DoctorFinding.Info($"The service '{name}' is installed and stopped, because another BruceEDR engine is monitoring. Only one can run at a time; the watchdog starts the service again when that engine stops.")
                    : DoctorFinding.Warning($"The service '{name}' is installed but stopped, so nothing is monitoring unless the desktop app is.",
                        $"sc start {name}   (if it stops again, the reason is in Event Viewer > Windows Logs > Application, source BruceEDR)");
                break;
            case DoctorServiceState.Changing:
                yield return DoctorFinding.Info($"The service '{name}' is starting or stopping right now. Run the doctor again in a moment.");
                break;
            default:
                yield return DoctorFinding.Info($"The state of the service '{name}' could not be read{noAdmin}.");
                break;
        }

        bool installed = state is DoctorServiceState.Running or DoctorServiceState.Stopped or DoctorServiceState.Changing;
        bool taskThere = task is DoctorTaskState.Ready or DoctorTaskState.Running or DoctorTaskState.Disabled;
        if (installed)
        {
            yield return task switch
            {
                DoctorTaskState.Running => DoctorFinding.Ok($"The watchdog task '{WatchdogTask}' is running: it restarts the service if it stops monitoring."),
                DoctorTaskState.Ready => DoctorFinding.Warning(
                    $"The watchdog task '{WatchdogTask}' exists but is not running, so nothing restarts the service until the next boot.",
                    $"schtasks /Run /TN {WatchdogTask}"),
                DoctorTaskState.Disabled => DoctorFinding.Warning($"The watchdog task '{WatchdogTask}' is disabled, so nothing restarts the service if it stops.",
                    $"schtasks /Change /TN {WatchdogTask} /ENABLE   then   schtasks /Run /TN {WatchdogTask}"),
                DoctorTaskState.NotFound when sys.IsElevated => DoctorFinding.Warning(
                    $"The service is installed but its watchdog task '{WatchdogTask}' is not there, so nothing restarts the service if it stops.",
                    "BruceEDR.exe --install, as administrator, creates it again."),
                _ => DoctorFinding.Info($"The watchdog task '{WatchdogTask}' could not be read{noAdmin}.")
            };
        }
        else if (state == DoctorServiceState.NotInstalled && taskThere)
        {
            yield return DoctorFinding.Warning(
                $"The watchdog task '{WatchdogTask}' exists but the service does not: a leftover from an earlier install.",
                "BruceEDR.exe --uninstall, as administrator, removes it (or --install to put the service back).");
        }
    }
}

/// <summary>Room for BruceEDR's event tracing sessions. It does not start one, so it cannot prove one will start.</summary>
internal sealed class EtwCheck : IDoctorCheck
{
    /// <summary>The sessions the monitors open (see Monitoring\*.cs). The first is the core one.</summary>
    internal static readonly string[] Sessions =
    {
        "BruceEDR-Kernel", "BruceEDR-Dns", "BruceEDR-Registry", "BruceEDR-ProcAccess", "BruceEDR-Amsi"
    };

    /// <summary>What is not watched without each of <see cref="Sessions"/>, in the same order.</summary>
    private static readonly string[] Sees =
        { "file, image-load and network activity", "DNS lookups", "registry changes", "one process opening another", "script content (AMSI)" };

    public string Title => "Event tracing (ETW)";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var sys = c.System;
        if (!sys.IsElevated)
        {
            yield return DoctorFinding.Info("Not checked: listing and starting event tracing sessions needs administrator rights.");
            yield break;
        }
        var running = sys.EtwSessions();
        if (running is null)
        {
            yield return DoctorFinding.Warning("The running event tracing sessions could not be listed, so room for BruceEDR's own was not checked.",
                "Run 'logman query -ets' as administrator to see them.");
            yield break;
        }

        var ours = Sessions.Where(s => running.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();
        int needed = (c.Config.Detection.EnableExtendedMonitors ? Sessions.Length : 1) - ours.Count;
        int free = sys.EtwSessionLimit - running.Count;

        // An engine goes on without a session that would not start, so a running one is only fine with every session it wants.
        var missing = Sessions.Take(c.Config.Detection.EnableExtendedMonitors ? Sessions.Length : 1).Except(ours).ToList();
        if (sys.EngineRunning && missing.Count > 0)
            yield return DoctorFinding.Warning(
                $"BruceEDR is monitoring with {ours.Count} of its {Sessions.Length} event tracing sessions running. Not seen: " +
                string.Join("; ", missing.Select(m => $"{Sees[Array.IndexOf(Sessions, m)]} ({m})")) + ".",
                "Read the 'limited monitoring' lines in the log, then restart monitoring. If monitoring started a moment ago, run this again.");
        else if (ours.Count > 0)
            yield return sys.EngineRunning
                ? DoctorFinding.Ok($"BruceEDR is monitoring with {ours.Count} of its {Sessions.Length} event tracing sessions running ({string.Join(", ", ours)}).")
                : DoctorFinding.Info($"{ours.Count} BruceEDR event tracing session(s) are left over from an earlier run ({string.Join(", ", ours)}). The next start replaces them.");

        if (needed > 0 && free < needed)
            yield return DoctorFinding.Warning(
                $"Windows allows {sys.EtwSessionLimit} event tracing sessions on this PC and {running.Count} are running. BruceEDR needs {needed} more, so some of its event sources would not start.",
                "List them with 'logman query -ets' and stop one you do not need ('logman stop <name> -ets').");
        else if (!sys.EngineRunning)
            yield return DoctorFinding.Ok(
                $"{running.Count} of {sys.EtwSessionLimit} event tracing sessions are in use, which leaves room for BruceEDR's {Sessions.Length}. " +
                "This check starts no session, so it cannot prove one will start: when monitoring starts, the first lines of the log name every source that came up.");
    }
}

/// <summary>The optional kernel minifilter.</summary>
internal sealed class DriverCheck : IDoctorCheck
{
    internal const string DriverService = "BruceFilter";

    public string Title => "Kernel driver (optional)";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        bool wanted = c.Config.Detection.KernelBlocking;
        switch (c.System.Service(DriverService))
        {
            case DoctorServiceState.Running:
                // Loaded is all this check can see. A driver starts empty and with blocking off until the service has set it up.
                yield return DoctorFinding.Ok("The BruceFilter driver is loaded." +
                    (wanted ? (c.Config.Response.IsEnforcing ? " Kernel blocking is on and the response mode is enforce. The driver blocks once the service has connected to it " +
                                                               "(it looks every few minutes): the log line 'kernel enforcement ENABLED' shows that it has."
                                                             : " detection.kernelBlocking is on, but the driver only blocks in enforce mode; in monitor mode it reports.")
                            : " detection.kernelBlocking is off, so it only reports."));
                // The driver's port admits SYSTEM only (kernel/BruceFilter/BruceFilter.c), so only the service talks to it.
                if (c.System.Service(c.Config.Service.ServiceName) != DoctorServiceState.Running)
                    yield return DoctorFinding.Warning(
                        "The driver accepts connections from SYSTEM only, so only the BruceEDR service can use it. The desktop app and --console run as your account and cannot.",
                        "Install and start the service (BruceEDR.exe --install) to use the driver.");
                break;
            case DoctorServiceState.NotInstalled:
                yield return wanted
                    ? DoctorFinding.Warning("detection.kernelBlocking is on, but the BruceFilter driver is not installed, so nothing is blocked in the kernel.",
                        @"Install the driver in a test virtual machine (kernel\BruceFilter\README.md in the source), or set detection.kernelBlocking to false.")
                    : DoctorFinding.Info("The BruceFilter driver is not installed. BruceEDR works fully in user mode without it; the driver is lab-signed and meant for a test virtual machine.");
                break;
            case DoctorServiceState.Stopped:
            case DoctorServiceState.Changing:
                yield return wanted
                    ? DoctorFinding.Warning("detection.kernelBlocking is on, but the BruceFilter driver is installed and not loaded, so nothing is blocked in the kernel.",
                        "From an administrator prompt: fltmc load BruceFilter")
                    : DoctorFinding.Info("The BruceFilter driver is installed and not loaded. BruceEDR works without it.");
                break;
            default:
                yield return DoctorFinding.Info($"The state of the BruceFilter driver could not be read{(c.System.IsElevated ? "" : " without administrator rights")}.");
                break;
        }
    }
}

/// <summary>Where events go: the local log, syslog, the webhook.</summary>
internal sealed class OutputsCheck : IDoctorCheck
{
    public string Title => "Outputs (where events go)";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var t = c.Config.Telemetry;
        string log = c.Resolve(t.JsonlPath);
        string? folder = Path.GetDirectoryName(log);
        yield return string.IsNullOrWhiteSpace(t.JsonlPath) || c.System.DirectoryExists(log)
            ? DoctorFinding.Problem("telemetry.jsonlPath names no file, so no incident is written and the app cannot show what the service finds.",
                "Set telemetry.jsonlPath back to incidents.jsonl.")
            : !string.IsNullOrEmpty(folder) && !c.System.DirectoryExists(folder)
            ? DoctorFinding.Warning($"The incident log {log} is in a folder that does not exist.", "Create the folder, or correct telemetry.jsonlPath.")
            : DoctorFinding.Ok($"Incidents are written to {log} (format: {t.Format}).");

        bool any = false;
        if (t.Syslog.Enabled)
        {
            any = true;
            yield return string.IsNullOrWhiteSpace(t.Syslog.Host)
                ? DoctorFinding.Problem("Syslog is on but telemetry.syslog.host is empty, so nothing is sent.", "Set telemetry.syslog.host to your collector, or turn syslog off.")
                : DoctorFinding.Ok($"Syslog is on: {t.Syslog.Host}:{t.Syslog.Port} over {t.Syslog.Protocol}. The doctor sends nothing, so it does not know whether the collector answers.");
        }
        if (t.Webhook.Enabled)
        {
            any = true;
            if (string.IsNullOrWhiteSpace(t.Webhook.Url))
                yield return DoctorFinding.Problem("The webhook is on but telemetry.webhook.url is empty, so nothing is sent.", "Set telemetry.webhook.url, or turn the webhook off.");
            else if (!Uri.TryCreate(t.Webhook.Url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
                yield return DoctorFinding.Problem("The webhook is on but telemetry.webhook.url is not a web address.", "Use a full https:// address.");
            else if (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback)
                yield return DoctorFinding.Warning($"The webhook sends to {uri.Host} over plain http: anyone on the path can read the events.", "Use an https:// address.");
            else
                yield return DoctorFinding.Ok($"The webhook is on and sends to {uri.Host}. The doctor sends nothing, so it does not know whether it answers.");
        }
        // Since 3.9 the core sends nothing to a SIEM itself: the Forwarder companion does (BruceEDR.Forwarder.exe --doctor checks its side).
        if (any)
            foreach (var finding in ForwarderFindings(c.System.CompanionStatus(CompanionNames.Forwarder), c.System.EngineRunning))
                yield return finding;
        // Verdicts never reach the Windows event log: only a start or a clean-up that failed is written there (U16).
        if (!any)
            yield return DoctorFinding.Info($"No SIEM output is on (syslog and webhook are off): events stay on this PC, in the incident log ({Path.GetFileName(log)}) " +
                                            $"and the audit log ({Path.GetFileName(c.Resolve(t.AuditPath))}).",
                "To send them to a SIEM, see telemetry.syslog and telemetry.webhook in bruce.config.json.");
    }

    /// <param name="engineRunning">Whether an engine monitors now: until one does, a companion waiting for the core is what it should do.</param>
    internal static IEnumerable<DoctorFinding> ForwarderFindings(CompanionStatusReading forwarder, bool engineRunning)
    {
        if (forwarder.Running && forwarder.Status is { } s)
        {
            if (s.State == CompanionStates.Degraded)
                yield return DoctorFinding.Warning($"The Forwarder is running but reports a problem: {s.LastProblem}",
                    "BruceEDR.Forwarder.exe --doctor says what to fix; BruceEDR.exe --test-outputs sends a test event.");
            else if (s.Hub != "connected" && !engineRunning)
                yield return DoctorFinding.Ok($"The Forwarder (version {s.Version}) is running and waits for the core: it connects by itself within 30 seconds after monitoring starts.");
            else if (s.Hub != "connected")
                yield return DoctorFinding.Warning("The Forwarder is running but is not connected to the core, so it receives no events to send" +
                                                   (string.IsNullOrWhiteSpace(s.LastProblem) ? "." : $" ({s.LastProblem})."),
                    "BruceEDR.Forwarder.exe --doctor says why. It connects by itself within 30 seconds of the core answering.");
            else if (!string.IsNullOrWhiteSpace(s.LastProblem))
                yield return DoctorFinding.Warning($"The Forwarder is running but reports a problem: {s.LastProblem}",
                    "BruceEDR.Forwarder.exe --doctor says what to fix; BruceEDR.exe --test-outputs sends a test event.");
            else
                yield return DoctorFinding.Ok($"The Forwarder (version {s.Version}) is running and connected to the core: it sends the events to the outputs above.");
            yield break;
        }
        string state = forwarder.Freshness switch
        {
            CompanionFreshness.Missing => "is not installed, or it has never run",
            CompanionFreshness.Stale => "is not running now",
            CompanionFreshness.Unreadable => "has a status file this account cannot read (run the doctor as administrator to see it)",
            _ => "has a damaged status file",
        };
        yield return forwarder.Freshness == CompanionFreshness.Unreadable
            ? DoctorFinding.Info($"The Forwarder {state}.", "Run BruceEDR.exe --doctor from an administrator prompt.")
            : DoctorFinding.Warning($"A SIEM output is on, but the Forwarder companion {state}. Since 3.9 the core does not send to syslog or a webhook itself, so nothing is being sent.",
                "Add the Forwarder feature with the BruceEDR installer, or run BruceEDR.Forwarder.exe --install from an administrator prompt (docs/COMPANIONS.md).");
    }
}

/// <summary>
/// The size of the incident log and the audit log (U21). They roll over at telemetry.maxFileMegabytes into numbered files; with that
/// off they grow without limit in the install folder. Reads two file lengths.
/// </summary>
internal sealed class LogFilesCheck : IDoctorCheck
{
    /// <summary>With rolling over off, a log larger than this is a warning.</summary>
    internal const long LargeWithoutRotation = 512L << 20;

    public string Title => "Incident and audit logs";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var t = c.Config.Telemetry;
        var rotation = LogRotation.From(t);
        bool said = false;
        foreach (var (what, path) in new[] { ("incident log", c.Resolve(t.JsonlPath)), ("audit log", c.Resolve(t.AuditPath)) })
        {
            if (c.System.FileSize(path) is not { } size) continue;
            if (!rotation.Enabled)
            {
                if (size <= LargeWithoutRotation) continue;
                said = true;
                yield return DoctorFinding.Warning(
                    $"The {what} {path} is {Doctor.Size(size)} and never rolls over (telemetry.maxFileMegabytes is 0), so it keeps growing in the install folder.",
                    "Set telemetry.maxFileMegabytes in bruce.config.json (64 is the default) and restart BruceEDR: the file then rolls over and telemetry.keepFiles older ones are kept.");
            }
            else if (size > 2 * rotation.MaxBytes)
            {
                said = true;
                yield return DoctorFinding.Warning(
                    $"The {what} {path} is {Doctor.Size(size)}, more than twice the {t.MaxFileMegabytes} MB it rolls over at: another program holds it open without letting it be renamed, so it could not roll over.",
                    $"Find that program (Resource Monitor, CPU tab, Associated Handles, search for {Path.GetFileName(path)}) and close it. BruceEDR tries again every minute.");
            }
            else if (size > rotation.MaxBytes / 2)
            {
                said = true;
                yield return DoctorFinding.Info(
                    $"The {what} {path} is {Doctor.Size(size)}. At {t.MaxFileMegabytes} MB (telemetry.maxFileMegabytes) it rolls over into {Path.GetFileName(LogRotation.Numbered(path, 1))}, and {rotation.Keep} older file(s) are kept.");
            }
        }
        if (said) yield break;
        yield return rotation.Enabled
            ? DoctorFinding.Ok($"The incident log and the audit log roll over at {t.MaxFileMegabytes} MB, keeping {rotation.Keep} older file(s) of each.")
            : DoctorFinding.Info("Rolling over is off (telemetry.maxFileMegabytes is 0): the incident log and the audit log grow without limit.",
                "Set telemetry.maxFileMegabytes in bruce.config.json (64 is the default) to cap them.");
    }
}

/// <summary>The local control API: off by default, loopback only.</summary>
internal sealed class ControlApiCheck : IDoctorCheck
{
    public string Title => "Control API";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var api = c.Config.Api.Control;
        if (!api.Enabled)
        {
            yield return DoctorFinding.Ok("The control API is off (the default). Nothing listens for commands.");
            yield break;
        }
        string address = (api.Address ?? "").Trim();
        string prefix = $"http://{(address.Contains(':') && !address.StartsWith('[') ? "[" + address + "]" : address)}:{api.Port}/";
        if (!ControlServer.IsLoopbackPrefix(prefix, out string reason))
        {
            yield return DoctorFinding.Problem(
                $"The control API is on with address '{api.Address}', which is not this PC's loopback address ({reason}). BruceEDR refuses to listen there, so the API will not start.",
                "Set api.control.address to 127.0.0.1. To reach it from another machine, use an SSH tunnel or a reverse proxy you control.");
            yield break;
        }
        if (ControlServer.InlineTokenProblem(api.Token) is not null)
        {
            yield return DoctorFinding.Problem(
                "api.control.token is set in bruce.config.json, which every user of this PC can read, so BruceEDR refuses to start the control API.",
                "Remove api.control.token (leave it empty). A new token is then written at each start to C:\\ProgramData\\BruceEDR\\control.token, readable by SYSTEM and Administrators only.");
            yield break;
        }
        yield return DoctorFinding.Ok($"The control API is on at {prefix}, reachable from this PC only, and every request needs the bearer token.");
        yield return api.AllowActions
            ? DoctorFinding.Warning("The control API may also suspend, resume and end processes (api.control.allowActions is on). Anyone who holds the token can do that.",
                "Turn api.control.allowActions off unless your automation needs it, and keep the token secret.")
            : DoctorFinding.Ok("The control API is read-only (api.control.allowActions is off).");
    }
}

/// <summary>Scout: off, dry run or armed, and whether a lockdown is in place.</summary>
internal sealed class ScoutCheck : IDoctorCheck
{
    public string Title => "Scout (exact-name tripwires)";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var scout = BruceEDR.Scout.ScoutShared.WithStarterRules(c.Config.Scout, BruceEDR.Scout.ScoutShared.InstallDirectory());
        string mode = (scout.Mode ?? "").Trim();
        int armed = scout.Rules.Count(r => string.Equals(r.Mode?.Trim(), ScoutModes.Armed, StringComparison.OrdinalIgnoreCase));

        if (string.Equals(mode, ScoutModes.Armed, StringComparison.OrdinalIgnoreCase))
            yield return DoctorFinding.Info(armed == 0
                ? "Scout is armed, and no rule is armed, so it acts on nothing yet."
                : $"Scout is armed with {armed} armed rule(s). An armed rule acts even while the response mode is monitor.");
        else if (string.Equals(mode, ScoutModes.DryRun, StringComparison.OrdinalIgnoreCase))
            yield return DoctorFinding.Ok($"Scout is in dry run: {scout.Rules.Length} rule(s) report what they would do and change nothing.");
        else
            yield return DoctorFinding.Ok("Scout is off (the default).");

        // Scout's engine is the companion program, not the core: rules that are on do nothing while it is not running.
        bool configured = (string.Equals(mode, ScoutModes.Armed, StringComparison.OrdinalIgnoreCase) || string.Equals(mode, ScoutModes.DryRun, StringComparison.OrdinalIgnoreCase)) &&
                          scout.Rules.Any(r => !string.Equals(r.Mode?.Trim(), ScoutModes.Off, StringComparison.OrdinalIgnoreCase));
        if (configured)
        {
            var companion = c.System.ScoutCompanion();
            if (BruceEDR.Scout.ScoutShared.CompanionProblem(companion) is { } said)
                yield return DoctorFinding.Warning("The Scout companion (BruceEDR.Scout.exe) is running, but no rule can fire. It says: " + said,
                    "Put right what it names; BruceEDR.Scout.exe --doctor checks its config and what it needs.");
            else if (companion.Running)
                yield return DoctorFinding.Ok("The Scout companion (BruceEDR.Scout.exe) is running, so the rules above are being watched.");
            else if (companion.Freshness == BruceEDR.Companions.CompanionFreshness.Missing)
                yield return DoctorFinding.Warning("Scout is configured but the Scout companion is not installed or has never run, so no rule can fire.",
                    "Run the BruceEDR installer again and add the feature 'Scout' under Companions, or run BruceEDR.Scout.exe --install as administrator.");
            else
                yield return DoctorFinding.Warning("Scout is configured but the Scout companion is not running, so no rule can fire.",
                    "Start it with 'sc start BruceEDRScout' (BruceEDR.Scout.exe --doctor says what it needs), or run BruceEDR.Scout.exe --console.");
        }

        if (scout.AllowCustomCommands)
            yield return DoctorFinding.Warning("Scout custom commands are allowed. A RunCommand step runs with BruceEDR's own rights (SYSTEM under the Scout service).",
                "Turn scout.allowCustomCommands off unless you use RunCommand steps you wrote yourself.");

        var (active, since, problem) = c.System.ScoutLockdown();
        if (problem is not null)
            yield return DoctorFinding.Warning("Whether a Scout lockdown is in place could not be read: " + problem,
                "Run the doctor again from an administrator prompt.");
        else if (active)
            yield return DoctorFinding.Warning(
                $"A Scout lockdown is in place{(since is { } s ? $" since {s.ToLocalTime():yyyy-MM-dd HH:mm}" : "")}: a rule cut something off (network, USB storage or a program) and it stays that way until it is lifted.",
                "BruceEDR.exe --scout-unlock (it runs BruceEDR.Scout.exe), as administrator, with the unlock password (or the Scout tab in the app).");
    }
}

/// <summary>Room on the drives BruceEDR writes to.</summary>
internal sealed class DiskSpaceCheck : IDoctorCheck
{
    internal const long ProblemBelow = 200L << 20;   // 200 MB
    internal const long WarningBelow = 2L << 30;     // 2 GB

    public string Title => "Disk space";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var places = new[] { (What: "the install folder", Path: c.InstallDirectory), (What: "BruceEDR's data folder", Path: FoldersCheck.DataFolder) }
            .GroupBy(p => (Path.GetPathRoot(Path.GetFullPath(p.Path)) ?? p.Path).ToUpperInvariant())
            .Select(g => (Root: g.Key, What: string.Join(" and ", g.Select(p => p.What)), Path: g.First().Path));
        foreach (var (root, what, path) in places)
        {
            if (c.System.FreeBytes(path) is not { } free)
            {
                yield return DoctorFinding.Info($"Free space on {root} ({what}) could not be read.");
                continue;
            }
            if (free < ProblemBelow)
                yield return DoctorFinding.Problem($"Only {Doctor.Size(free)} free on {root} ({what}). Logs, saved sessions, triage packages and the quarantine vault need room; writes will start to fail.",
                    $"Free at least 2 GB on {root}.");
            else if (free < WarningBelow)
                yield return DoctorFinding.Warning($"{Doctor.Size(free)} free on {root} ({what}). That is enough to run, and little for triage packages, memory dumps and the vault.",
                    $"Free at least 2 GB on {root}.");
            else
                yield return DoctorFinding.Ok($"{Doctor.Size(free)} free on {root} ({what}).");
        }
    }
}

// ====================================================================== the checks for other security products

/// <summary>
/// The antivirus on this PC, as Windows reports it. BruceEDR watches behaviour and is not an antivirus, so a PC
/// where none is protecting gets a warning. It is a warning and not a problem: BruceEDR itself runs the same.
/// The check reads; nothing about any product is ever changed by BruceEDR, here or anywhere else.
/// </summary>
internal sealed class SecurityProductsCheck : IDoctorCheck
{
    internal const string CoexistenceDoc = "docs/AV_COEXISTENCE.md";

    public string Title => "Security products (antivirus)";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        if (!c.Config.Integrations.SecurityProducts.Detect)
        {
            yield return DoctorFinding.Info(
                "Not checked: integrations.securityProducts.detect is false, so BruceEDR does not ask Windows which antivirus is installed.",
                "BruceEDR.exe --security-products lists them on request.");
            yield break;
        }

        var report = c.System.SecurityProducts();
        foreach (var p in report.Products)
        {
            if (p.Enabled == true && p.UpToDate == false)
                yield return DoctorFinding.Warning($"{p.Summary}. It is on, but its definitions are out of date, so it does not know recent malware.",
                    $"Update {p.Name} (for Microsoft Defender: Windows Security > Virus & threat protection > Protection updates). BruceEDR never updates or changes another product.");
            else if (p.Enabled == true && p.RealTimeProtection == false)
                yield return DoctorFinding.Warning($"{p.Summary}. It is on, but its real-time protection is off, so files are only checked when a scan is asked for.",
                    "Turn real-time protection on in Windows Security > Virus & threat protection, unless it is off on purpose in a lab. BruceEDR never changes that setting.");
            else if (p.Enabled == true)
                yield return DoctorFinding.Ok(p.Summary + ".");
            else if (p.State == SecurityProductStates.Passive)
                yield return DoctorFinding.Info(p.Summary + ". Passive mode is what Microsoft Defender does beside another antivirus: it reports and does not block.");
            else
                yield return DoctorFinding.Info(p.Summary + ".");
        }

        if (!report.AnyEnabled)
            yield return DoctorFinding.Warning(
                (report.Products.Count == 0 ? "No antivirus product was found on this PC." : "None of the antivirus products above says it is protecting this PC.") +
                " BruceEDR runs the same without one, but it watches behaviour and is not an antivirus: it does not scan files for known malware.",
                "Turn Microsoft Defender Antivirus on in Windows Security, or install an antivirus product. In a lab virtual machine where it is off on purpose, this warning can be ignored.");

        // "no antivirus product was found" is already said above, in a full sentence.
        string note = string.Join("; ", report.Note.Split("; ", StringSplitOptions.RemoveEmptyEntries)
            .Where(n => !n.StartsWith("no antivirus product was found", StringComparison.OrdinalIgnoreCase)));
        if (note.Length > 0)
            yield return DoctorFinding.Info("About this answer: " + note + ".");

        yield return DoctorFinding.Info(
            "BruceEDR never changes another security product: it adds no exclusion, turns no protection off and does not contain their processes.",
            $"How the two sit side by side, and the exclusions you may want to add yourself: {CoexistenceDoc}");
    }
}

/// <summary>
/// The list of security vendors whose signed programs containment leaves alone (integrations/security-vendors.json
/// and the administrator's own files beside it): how many publishers loaded, and what was left out and why.
/// </summary>
internal sealed class SecurityVendorsCheck : IDoctorCheck
{
    public string Title => "Security vendor list (programs containment leaves alone)";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var cfg = c.Config.Integrations.SecurityProducts;
        if (!cfg.ProtectFromContainment)
        {
            yield return DoctorFinding.Info(
                "integrations.securityProducts.protectFromContainment is false, so the vendor list is not used. Protected processes (which most antivirus engines are) are still never contained.",
                "Set it to true unless you have a reason: in enforce mode a signed helper of another security product could otherwise be suspended.");
            yield break;
        }
        if (string.IsNullOrWhiteSpace(cfg.VendorsPath))
        {
            // The config check above already counts this as a warning; one count is enough.
            yield return DoctorFinding.Info("No vendor list is configured (integrations.securityProducts.vendorsPath is empty), so only protected processes and the safe-process lists keep containment off other security products.",
                "Set it back to integrations/security-vendors.json.");
            yield break;
        }

        string file = c.Resolve(cfg.VendorsPath);
        var list = c.System.SecurityVendors(file);
        const string fix = "Restore integrations/security-vendors.json from the release. A file that is 'not loaded' because a standard user can change it " +
                           @"must sit where only administrators can write: copy the whole BruceEDR folder to C:\Program Files\BruceEDR, or use the MSI. Your own additions go in a file named security-vendors.<name>.json beside it (docs/AV_COEXISTENCE.md).";

        if (list.Publishers > 0)
            yield return DoctorFinding.Ok(
                $"{list.Publishers} security vendor publisher(s) loaded from {file}. A program with a valid signature from one of them, installed where only administrators can write, is never suspended, killed, firewall-blocked or quarantined; its verdicts are still recorded.");
        else
        {
            // One warning that carries the reasons: the same fix under every line would bury them.
            string why = list.Problems.Count > 0 ? " (" + string.Join("; ", list.Problems.Take(3)) + (list.Problems.Count > 3 ? "; and more" : "") + ")" : "";
            yield return DoctorFinding.Warning(
                $"No security vendor was loaded from {file}{why}. In enforce mode a program of another security product could then be contained, unless it is a protected process or on a safe-process list.",
                fix);
            yield break;
        }
        foreach (string problem in list.Problems.Take(10))
            yield return DoctorFinding.Warning("Vendor list: " + problem + ".", fix);
        if (list.Problems.Count > 10)
            yield return DoctorFinding.Warning($"Vendor list: {list.Problems.Count - 10} more problem(s).", "BruceEDR.exe --security-products prints every one.");
    }
}

/// <summary>
/// Since 3.9 the antivirus second opinion, Microsoft Defender's detections and VirusTotal are the antivirus bridge companion's, not the
/// core's. This check reads the bridge's status file (and the config) and says whether what is switched on is being done. Not having
/// the bridge is a normal install of the core alone, so it is a note, not a warning, unless the bridge ran before and stopped, or
/// VirusTotal was switched on by hand. <c>BruceEDR.AvBridge.exe --doctor</c> checks the scanners, the Defender log and the keys.
/// </summary>
internal sealed class AvBridgeCheck : IDoctorCheck
{
    public string Title => "Antivirus bridge (second opinion, Microsoft Defender detections, VirusTotal)";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var i = c.Config.Integrations;
        var wanted = AvBridgeNotice.Wanted(i);
        bool virusTotal = i.Samples.VirusTotal.Enabled;
        var bridge = c.System.CompanionStatus(CompanionNames.AvBridge);

        if (bridge.Running && bridge.Status is { } s)
        {
            // The installer selects the bridge (D6) and it starts with Windows, so until monitoring starts it waits for the core:
            // that is fine while nothing monitors, and a fault once something does.
            if (s.State == CompanionStates.Degraded)
                yield return DoctorFinding.Warning($"The antivirus bridge is running but reports a problem: {s.LastProblem}",
                    "BruceEDR.AvBridge.exe --doctor says what to fix.");
            else if (s.Hub != "connected" && !c.System.EngineRunning)
                yield return DoctorFinding.Ok($"The antivirus bridge (version {s.Version}) is running and waits for the core: it connects by itself within 30 seconds after monitoring starts.");
            else if (s.Hub != "connected")
                yield return DoctorFinding.Warning("The antivirus bridge is running but is not connected to the core, so it receives no verdicts to ask about" +
                                                   (string.IsNullOrWhiteSpace(s.LastProblem) ? "." : $" ({s.LastProblem})."),
                    "BruceEDR.AvBridge.exe --doctor says why. It connects by itself within 30 seconds of the core answering.");
            else if (!string.IsNullOrWhiteSpace(s.LastProblem))
                yield return DoctorFinding.Warning($"The antivirus bridge is running but reports a problem: {s.LastProblem}",
                    "BruceEDR.AvBridge.exe --doctor says what to fix.");
            // "Running" is about the bridge itself; what it says of each part tells whether what is switched on can be done.
            else if ((virusTotal && PartSays(s, AvBridgeNotice.SamplesPart, "no usable key")) ||
                     (i.Scan.ScansOnVerdict && PartSays(s, AvBridgeNotice.ScanPart, ", 0 scanner(s) can answer")))
                yield return DoctorFinding.Warning($"The antivirus bridge is running, but something that is switched on cannot be done. {Describe(s)}",
                    "BruceEDR.AvBridge.exe --doctor says why.");
            else
                yield return DoctorFinding.Ok($"The antivirus bridge (version {s.Version}) is running and connected to the core. {Describe(s)}" +
                    (virusTotal ? $". VirusTotal: {AvBridgeNotice.VirusTotalRequests(bridge, i.Samples.VirusTotal.DailyLimit, DateTime.UtcNow).Text}." : ""));
            yield break;
        }

        if (wanted.Count == 0 && !virusTotal)
        {
            yield return DoctorFinding.Info("The antivirus second opinion, Microsoft Defender's detections and VirusTotal are all switched off, so nothing needs the antivirus bridge.");
            yield break;
        }
        string what = string.Join(", ", wanted.Concat(virusTotal && !wanted.Any(w => w.Contains("VirusTotal")) ? new[] { "VirusTotal" } : Array.Empty<string>()));
        string state = bridge.Freshness switch
        {
            CompanionFreshness.Missing => "is not installed, or it has never run",
            CompanionFreshness.Stale => "is not running now",
            CompanionFreshness.Unreadable => "has a status file this account cannot read (run the doctor as administrator to see it)",
            _ => "has a damaged status file",
        };
        string text = $"The config asks for {what}, but the antivirus bridge companion {state}. Since 3.9 the core does none of it itself." +
                      (virusTotal ? " Today's number of VirusTotal requests is therefore not known." : "");
        if (bridge.Freshness == CompanionFreshness.Unreadable)
            yield return DoctorFinding.Info(text, "Run BruceEDR.exe --doctor from an administrator prompt.");
        else if (bridge.Freshness == CompanionFreshness.Missing && !virusTotal)
            yield return DoctorFinding.Info(text, AvBridgeNotice.Fix);
        else
            // Installed and stopped is started, not installed again.
            yield return DoctorFinding.Warning(text, bridge.Freshness == CompanionFreshness.Stale ? AvBridgeNotice.StartFix : AvBridgeNotice.Fix);
    }

    private static bool PartSays(CompanionStatus s, string part, string words)
        => AvBridgeNotice.Part(s.Detail, part)?.Contains(words, StringComparison.Ordinal) == true;

    private static string Describe(CompanionStatus s)
    {
        var parts = new[] { ("second opinion", AvBridgeNotice.Part(s.Detail, AvBridgeNotice.ScanPart)), ("Microsoft Defender", AvBridgeNotice.Part(s.Detail, AvBridgeNotice.DefenderPart)),
            ("VirusTotal", AvBridgeNotice.Part(s.Detail, AvBridgeNotice.SamplesPart)) };
        return string.Join("; ", parts.Where(p => p.Item2 is not null).Select(p => $"{p.Item1}: {p.Item2}"));
    }
}

/// <summary>
/// The secret the webhook sends in a header (a Splunk HEC token, an API key): whether it can be read from where the
/// config says it is. A secret that cannot be read stops the webhook from sending at all. The value is never shown.
/// </summary>
internal sealed class WebhookSecretCheck : IDoctorCheck
{
    public string Title => "Webhook secret";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var w = c.Config.Telemetry.Webhook;
        // Nothing to say while the webhook is off: the outputs check above already says so.
        if (!w.Enabled) yield break;

        string header = (w.SecretHeader ?? "").Trim();
        if (header.Length == 0)
        {
            yield return DoctorFinding.Info("The webhook sends no secret header, so there is no secret file to check.",
                "If the receiver wants a token (Splunk HEC, an API key): set telemetry.webhook.secretHeader, then BruceEDR.exe --set-webhook-secret as administrator. See docs/SIEM.md.");
            yield break;
        }

        bool fromFile = !string.IsNullOrWhiteSpace(w.SecretFile);
        string where = fromFile ? $"the file {w.SecretFile.Trim()} (telemetry.webhook.secretFile)"
            : !string.IsNullOrWhiteSpace(w.SecretEnv) ? $"the environment variable {w.SecretEnv.Trim()} (telemetry.webhook.secretEnv)"
            : "nowhere: neither telemetry.webhook.secretFile nor telemetry.webhook.secretEnv is set";

        string? problem = c.System.WebhookSecretProblem(w);
        if (problem is null)
            yield return DoctorFinding.Ok($"The webhook's secret for the '{header}' header can be read from {where}. Its value is not shown.");
        else if (fromFile && !c.System.IsElevated)
            // A secret file that is private, as it must be, cannot be opened from here. That is not a fault.
            yield return DoctorFinding.Info(
                $"Not checked: the webhook's secret is in {where}, which only SYSTEM and administrators may read, and this window is not an administrator's ({problem}).",
                "Run BruceEDR.exe --doctor from an administrator prompt to check it.");
        else
            yield return DoctorFinding.Problem(
                $"The webhook is on and is to send a secret in the '{header}' header, but the secret cannot be used: {problem}. BruceEDR sends nothing to the webhook until it can.",
                fromFile || string.IsNullOrWhiteSpace(w.SecretEnv)
                    ? "From an administrator prompt: BruceEDR.exe --set-webhook-secret (it stores the secret where only SYSTEM and administrators can read it and prints the path to put in telemetry.webhook.secretFile), restart BruceEDR, then BruceEDR.exe --test-outputs."
                    : $"Set the variable {w.SecretEnv.Trim()} for the machine and restart BruceEDR, or use a secret file instead: BruceEDR.exe --set-webhook-secret. Then BruceEDR.exe --test-outputs.");

        if (Uri.TryCreate(w.Url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback)
            yield return w.AllowSecretOverHttp
                ? DoctorFinding.Warning($"The '{header}' secret is sent to {uri.Host} over plain http (telemetry.webhook.allowSecretOverHttp is true): anyone on the path can read it and reuse it.",
                    "Use an https:// address and set telemetry.webhook.allowSecretOverHttp back to false.")
                : DoctorFinding.Problem($"The webhook address is plain http, so BruceEDR refuses to send the '{header}' secret to {uri.Host} and sends nothing to the webhook.",
                    "Use an https:// address. Only on a lab network where that is acceptable: set telemetry.webhook.allowSecretOverHttp to true.");
    }
}
