using System.Collections.Concurrent;
using BruceEDR.Driver;
using static BruceEDR.Native.NativeMethods;

namespace BruceEDR.Security;

/// <summary>
/// The parts of the registry the registry rules judge and that a verified Windows component writes as part of its ordinary
/// work (<see cref="PlatformImages.Writes"/>). Not the same for every component: the service control manager writes service
/// keys and nothing else, servicing writes all three, Defender writes its own state.
/// </summary>
[Flags]
public enum RegistryAreas
{
    None = 0,
    /// <summary>A service's own key: its ImagePath and ServiceDll.</summary>
    Services = 1,
    /// <summary>A Run, RunOnce or RunServices value.</summary>
    Autostart = 2,
    /// <summary>
    /// Defender's own keys and the policy keys Windows applies (Group Policy, device management). Never the exclusions: a
    /// path added to them is scored whoever wrote it, because Defender writes it for whoever asked it to.
    /// </summary>
    Settings = 4,
}

/// <summary>
/// Tells a genuine Windows component from a process that only carries its name. A process
/// is one when its image sits at the exact location Windows puts that component AND no
/// account other than SYSTEM, Administrators or TrustedInstaller could have planted the file
/// there (<see cref="KernelPolicy.WriteRisk"/>). The name alone proves nothing: a standard
/// user can copy any program to any name.
///
/// This is not trust in the Authenticode sense, and it is deliberately not a discount. It
/// answers one question for a handful of detections that Windows itself trips constantly
/// (csrss opening every new process with full rights, WMI reading process details through
/// LSASS, the Defender engine reading LSASS, svchost duplicating handles): is this the
/// operating system doing what it always does. The table is an allowlist of components that
/// are services of the system. Anything that can run attacker-chosen code on request
/// (powershell, cmd, rundll32, mshta, regsvr32, wscript, msbuild and the rest of the
/// LOLBins) is absent from it on purpose, so it never gains an exemption from its path.
///
/// The registry rules ask a second question of the same table (<see cref="Writes"/>, #132): does this verified component
/// write that part of the registry as part of its ordinary work. Registry value writes reach the engine live since that
/// fix, and a clean PC makes some of them itself: servicing (TrustedInstaller and its worker, TiWorker) registers services
/// and autostart entries when it installs an update, the services host applies Group Policy, Defender keeps its own state
/// and its signature-update client (MpCmdRun) writes it. The answer is for the verified instance only, never for a name, and
/// never for the Windows Installer, which is a host.
///
/// Residual risk, stated plainly: a standard user cannot place a file in these folders and
/// cannot open LSASS at all. A standard user can start one of these files and hollow it out, so
/// the instance counts too (<see cref="IsWindowsInstance"/>): a service component only under a
/// service account, svchost only when services.exe started it. The user's own shell programs
/// (conhost, explorer, sihost and the like) run as the user, so a hollowed copy of one still
/// passes for the rules that consult this table. Task Manager is one of those: an administrator who starts it and
/// hollows it out can read LSASS without the read rules scoring it. An administrator who can run code inside one of these processes
/// (a WMI provider DLL loaded into WmiPrvSE, an injected svchost) inherits its exemption for
/// the rules that consult this table; injecting into it is still scored against the injector.
/// </summary>
public static class PlatformImages
{
    internal sealed record Roots(string Windows, string ProgramFiles, string ProgramFilesX86, string ProgramData)
    {
        public static Roots Current() => new(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
    }

    /// <summary>
    /// A component: the image name, the folders it may live in ("%win%", "%pf%", "%pf86%" and
    /// "%pd%" stand for the Windows, Program Files, Program Files (x86) and ProgramData
    /// folders; a segment ending in * matches any single segment with that prefix, which is
    /// how a version folder is written), whether it legitimately reads LSASS memory, and the parts of the
    /// registry it writes as part of its ordinary work (<see cref="RegistryAreas"/>).
    /// </summary>
    private sealed record Component(string Name, string[] Dirs, bool ReadsLsass = false, RegistryAreas Writes = RegistryAreas.None);

    private static readonly string[] System32 = { @"%win%\System32" };
    private static readonly string[] DefenderDirs = { @"%pd%\Microsoft\Windows Defender\Platform\*", @"%pf%\Windows Defender" };

    private static readonly Component[] Table =
    {
        new("csrss.exe", System32), new("smss.exe", System32), new("wininit.exe", System32),
        new("winlogon.exe", System32), new("lsass.exe", System32),
        // The service control manager writes a service's keys for whoever creates or changes the service; the services host
        // applies Group Policy and device-management settings.
        new("services.exe", System32, Writes: RegistryAreas.Services),
        new("svchost.exe", System32, Writes: RegistryAreas.Settings),
        new("conhost.exe", System32), new("sihost.exe", System32),
        new("dwm.exe", System32), new("fontdrvhost.exe", System32), new("ctfmon.exe", System32),
        new("searchindexer.exe", System32), new("lsaiso.exe", System32), new("logonui.exe", System32),
        new("runtimebroker.exe", System32), new("securityhealthservice.exe", System32), new("sgrmbroker.exe", System32),
        new("explorer.exe", new[] { "%win%" }),
        // The Windows 11 shell hosts, installed as system apps.
        new("searchhost.exe", new[] { @"%win%\SystemApps\MicrosoftWindows.Client.CBS_*" }),
        new("startmenuexperiencehost.exe", new[] { @"%win%\SystemApps\Microsoft.Windows.StartMenuExperienceHost_*" }),
        new("mssense.exe", new[] { @"%pf%\Windows Defender Advanced Threat Protection" }),
        // WMI provider host. Win32_Process and friends read process details through it.
        new("wmiprvse.exe", new[] { @"%win%\System32\wbem", @"%win%\SysWOW64\wbem" }, ReadsLsass: true),
        // Microsoft Defender: the engine and the network inspection service.
        new("msmpeng.exe", DefenderDirs, ReadsLsass: true, Writes: RegistryAreas.Settings),
        new("nissrv.exe", DefenderDirs, ReadsLsass: true, Writes: RegistryAreas.Settings),
        // The command-line client of Defender, which its scheduled tasks and its service run as SYSTEM to update the signatures.
        // Only that instance: an administrator's own run of it is the user's, and it can fetch a file when asked to.
        new("mpcmdrun.exe", DefenderDirs, Writes: RegistryAreas.Settings),
        // Windows servicing installs updates and optional components: it registers services, autostart entries and handlers for
        // the components it carries, and sets Defender's and the system's defaults. The service itself lives in the servicing
        // folder; its worker, which does the installing, in the servicing stack of the component store (WinSxS), one folder
        // for each version, named for the architecture (amd64, or x86 on 32-bit Windows, as Microsoft Learn writes them; an ARM64
        // PC is not identified, which fails closed). The other servicing-stack folders (onecore, inetsrv) hold no worker.
        new("trustedinstaller.exe", new[] { @"%win%\servicing" }, Writes: RegistryAreas.Services | RegistryAreas.Autostart | RegistryAreas.Settings),
        new("tiworker.exe", new[]
        {
            @"%win%\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_*",
            @"%win%\WinSxS\x86_microsoft-windows-servicingstack_31bf3856ad364e35_*",
        }, Writes: RegistryAreas.Services | RegistryAreas.Autostart | RegistryAreas.Settings),
        // Task Manager reads every process's details, LSASS's included (0x1410), and the Malicious Software Removal
        // Tool, which Windows Update runs as SYSTEM, scans LSASS's memory. Neither may open it with rights that change it.
        new("taskmgr.exe", new[] { @"%win%\System32", @"%win%\SysWOW64" }, ReadsLsass: true),
        new("mrt.exe", System32, ReadsLsass: true),
        // Windows Error Reporting: WerFault opens the process that failed to write its crash dump, wermgr queues the reports.
        // The LSASS rule packs used to skip both by name, so a program copied to either name was never seen by them; they ask
        // for the verified image now, and these two are what that check has to know. Not a reading exemption for the built-in
        // LSASS check (no ReadsLsass): a dump taken through error reporting is still scored there.
        new("werfault.exe", new[] { @"%win%\System32", @"%win%\SysWOW64" }),
        new("wermgr.exe", new[] { @"%win%\System32", @"%win%\SysWOW64" }),
        // The WebView2 runtime that Widgets, Search and the Start menu host their pages in.
        new("msedgewebview2.exe", new[] { @"%pf86%\Microsoft\EdgeWebView\Application\*", @"%pf%\Microsoft\EdgeWebView\Application\*" }),
        new("widgets.exe", new[] { @"%pf%\WindowsApps\MicrosoftWindows.Client.WebExperience_*\Dashboard" }),
    };

    /// <summary>Canonical names (lower case) of every component in the table.</summary>
    public static IReadOnlyList<string> Names { get; } = Table.Select(c => c.Name).Append("system").ToArray();

    // ------------------------------------------------------------------ the Windows Installer's service instance

    /// <summary>
    /// The one exception to "a program that runs whatever it is given is not in the table": msiexec.exe, the Windows Installer,
    /// is on the shared host list and stays there (it gets no relief from its path or its signature). Its service instance is
    /// a different thing from the client a user starts: Windows runs it as SYSTEM, started by services.exe, as
    /// <c>msiexec.exe /V</c>, and during an install or an upgrade it opens every process, LSASS included, with full rights
    /// to see which files are in use (#96). That instance, and nothing else called msiexec, is let off the LSASS checks, so
    /// its file is kept in a table of its own that <see cref="Identify(string, Roots, Func{string, string?})"/> never reads.
    /// </summary>
    private static readonly Component[] InstallerTable =
    {
        new("msiexec.exe", new[] { @"%win%\System32", @"%win%\SysWOW64" }),
    };

    /// <summary>The name the Windows Installer's own service instance goes by in the <c>platform</c> rule field.</summary>
    public const string InstallerServiceName = "msiexec.exe";

    /// <summary>
    /// True when the process running as <paramref name="pid"/> now is the Windows Installer's service instance
    /// (<see cref="IsInstallerService(Response.LiveProcess, Roots, Func{string, string?})"/>). The command line is not asked
    /// here: Windows does not hand it to a process lookup, and the engine has it from the process's own start
    /// (<see cref="IsInstallerServiceCommandLine"/>).
    /// </summary>
    public static bool IsInstallerService(int pid)
    {
        if (pid <= 4) return false;
        try
        {
            var live = Response.ContainmentGuard.Describe(pid);
            return live is not null && IsInstallerService(live, Roots.Current(), Response.ContainmentGuard.RiskInTime);
        }
        catch { return false; }
    }

    /// <summary>
    /// The genuine msiexec.exe at its own place (System32 or SysWOW64, in a folder only administrators can write), running
    /// under a service account, with the real, protected services.exe as its parent. A copy in any other folder, the client
    /// a user starts, and msiexec run as SYSTEM by anything but the service control manager are none of these.
    /// </summary>
    internal static bool IsInstallerService(Response.LiveProcess live, Roots roots, Func<string, string?> writeRisk)
        => live.ServiceAccount == true && live.StartedByServices && !string.IsNullOrEmpty(live.ImagePath) &&
           IdentifyIn(InstallerTable, live.ImagePath, roots, writeRisk) is not null;

    /// <summary>
    /// True for exactly <c>msiexec.exe /V</c>: the program (msiexec or msiexec.exe, with or without a folder and quotes), one
    /// space or more, the switch <c>/V</c> in either case, and nothing after it. Windows stores the service as that command
    /// line, and nothing but the service control manager starts it so.
    /// </summary>
    internal static bool IsInstallerServiceCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return false;
        string text = commandLine.Trim();
        string program, rest;
        if (text[0] == '"')
        {
            int close = text.IndexOf('"', 1);
            if (close < 0) return false;
            program = text[1..close];
            rest = text[(close + 1)..];
        }
        else
        {
            int space = text.IndexOfAny(new[] { ' ', '\t' });
            if (space < 0) return false;
            program = text[..space];
            rest = text[space..];
        }
        string leaf = program[(program.LastIndexOfAny(new[] { '\\', '/' }) + 1)..];
        if (!leaf.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase) && !leaf.Equals("msiexec", StringComparison.OrdinalIgnoreCase))
            return false;
        return rest.Trim().Equals("/V", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>True for a component that legitimately reads LSASS memory (WMI, the Defender engine).</summary>
    public static bool ReadsLsass(string? name)
        => !string.IsNullOrEmpty(name) && Table.Any(c => c.ReadsLsass && c.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// True when the component <paramref name="name"/> (what <see cref="Identify(int)"/> answered: a verified instance, not a
    /// name somebody gave a file) writes that part of the registry as part of its ordinary work. Registry writes arrive live
    /// since #132, and on a clean PC Windows makes some of them itself: servicing registers services and autostart entries when
    /// it installs an update, the services host applies Group Policy, Defender keeps its own state. Asked of the verified
    /// component only; a program that runs whatever it is handed (a shell, a registry editor, the Windows Installer) is never in
    /// the table and gets no answer here.
    /// </summary>
    public static bool Writes(string? name, RegistryAreas area)
        => !string.IsNullOrEmpty(name) && area != RegistryAreas.None &&
           Table.Any(c => (c.Writes & area) != 0 && c.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>The names of the components <see cref="Writes"/> answers yes for, for the rule packs that list them and the tests that keep the two alike.</summary>
    public static IReadOnlyList<string> WritersOf(RegistryAreas area)
        => Table.Where(c => (c.Writes & area) != 0).Select(c => c.Name).ToArray();

    /// <summary>
    /// The canonical name of the Windows component running as <paramref name="pid"/>, or null. Throws <see cref="TimeoutException"/> when
    /// the file could not be read in time (<see cref="BoundedRead"/>), here and in <see cref="IdentifyUserSessionImage"/>: ask again.
    /// </summary>
    public static string? Identify(int pid)
    {
        // The System process is always pid 4 and has no image file to check.
        if (pid == 4) return "system";
        if (pid <= 4) return null;
        try
        {
            var live = Response.ContainmentGuard.Describe(pid);
            string? name = live?.ImagePath is null ? null : IdentifyCached(live.ImagePath);
            return name is not null && IsWindowsInstance(name, live!) ? name : null;
        }
        catch (Exception ex) when (ex is not TimeoutException) { return null; }
    }

    /// <summary>
    /// The component an image path is, for a process that can no longer be looked at: one of the user's
    /// own shell programs (conhost and the like) at its own location, whose instance check passes for any
    /// copy anyway. A console host lives for one command, and its events reach detection after its stop,
    /// so by then its pid says nothing; its path from its own start still does. Service components need
    /// their instance checked and are never named from a path.
    /// </summary>
    public static string? IdentifyUserSessionImage(string? imagePath)
    {
        if (string.IsNullOrEmpty(imagePath)) return null;
        try
        {
            string? name = IdentifyCached(imagePath);
            return name is not null && UserSession.Contains(name) ? name : null;
        }
        catch (Exception ex) when (ex is not TimeoutException) { return null; }
    }

    /// <summary>
    /// The user's own shell programs, which run as the signed-in user: the account tells a real
    /// one from a copy no better than the path does.
    /// </summary>
    private static readonly HashSet<string> UserSession = new(StringComparer.OrdinalIgnoreCase)
    {
        "conhost.exe", "sihost.exe", "ctfmon.exe", "runtimebroker.exe", "explorer.exe", "searchhost.exe",
        "startmenuexperiencehost.exe", "msedgewebview2.exe", "widgets.exe",
        // Runs as whoever opened it; reading LSASS at all already takes an administrator's token.
        "taskmgr.exe",
    };

    /// <summary>
    /// The file is the component's own, but any user can start it and hollow it out, which only
    /// the instance gives away: svchost counts when the protected services.exe started it, the
    /// other services under a service account or protected, the user's own shell programs as they
    /// are (the residual the type summary states).
    /// </summary>
    internal static bool IsWindowsInstance(string name, Response.LiveProcess live) => name switch
    {
        "svchost.exe" => live.StartedByServices,
        _ when UserSession.Contains(name) => true,
        _ => live.Protected || live.ServiceAccount == true,
    };

    private static readonly ConcurrentDictionary<string, (string? Name, long Tick)> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly long CacheTtlMs = (long)TimeSpan.FromMinutes(10).TotalMilliseconds;
    private const int CacheLimit = 512;

    private static string? IdentifyCached(string path)
    {
        long now = Environment.TickCount64;
        if (Cache.TryGetValue(path, out var hit) && now - hit.Tick < CacheTtlMs) return hit.Name;
        string? name = Identify(path, Roots.Current(), file =>
            BoundedRead.Try("risk|" + file, () => KernelPolicy.WriteRisk(file), out string? risk)
                ? risk : throw new TimeoutException($"{file} could not be read in time"));
        if (Cache.Count >= CacheLimit) Cache.Clear();
        Cache[path] = (name, now);
        return name;
    }

    /// <summary>The canonical name when <paramref name="imagePath"/> is a component's own file in its own folder, or null.</summary>
    internal static string? Identify(string imagePath, Roots roots, Func<string, string?> writeRisk)
        => IdentifyIn(Table, imagePath, roots, writeRisk);

    private static string? IdentifyIn(Component[] table, string imagePath, Roots roots, Func<string, string?> writeRisk)
    {
        if (string.IsNullOrWhiteSpace(imagePath) || !Path.IsPathFullyQualified(imagePath)) return null;
        if (imagePath.StartsWith(@"\\", StringComparison.Ordinal) || imagePath.Contains(@"\..", StringComparison.Ordinal)) return null;

        string file = Path.GetFileName(imagePath);
        string dir = Path.GetDirectoryName(imagePath) ?? "";
        foreach (var c in table)
        {
            if (!c.Name.Equals(file, StringComparison.OrdinalIgnoreCase)) continue;
            foreach (var template in c.Dirs)
            {
                if (!DirectoryMatches(dir, Expand(template, roots))) continue;
                return writeRisk(imagePath) is null ? c.Name : null;
            }
        }
        return null;
    }

    private static string Expand(string template, Roots r) => template
        .Replace("%win%", r.Windows, StringComparison.Ordinal)
        .Replace("%pf86%", r.ProgramFilesX86, StringComparison.Ordinal)
        .Replace("%pf%", r.ProgramFiles, StringComparison.Ordinal)
        .Replace("%pd%", r.ProgramData, StringComparison.Ordinal);

    private static bool DirectoryMatches(string dir, string template)
    {
        var have = dir.TrimEnd('\\').Split('\\');
        var want = template.TrimEnd('\\').Split('\\');
        if (have.Length != want.Length) return false;
        for (int i = 0; i < want.Length; i++)
        {
            string w = want[i];
            if (w.Length > 0 && w[^1] == '*')
            {
                string prefix = w[..^1];
                if (have[i].Length <= prefix.Length || !have[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
            }
            else if (!string.Equals(have[i], w, StringComparison.OrdinalIgnoreCase)) return false;
        }
        return true;
    }

}
