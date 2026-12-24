namespace BruceEDR.Security;

/// <summary>
/// Programs that run whatever they are given inside their own process (shells, script engines, interpreters, and the
/// Windows programs that load or run other code for whoever starts them), and the Windows administration tools that change
/// the system however they are told (the registry, scheduled tasks, services, the firewall, recovery, event logs, accounts).
/// A valid signature and a folder only administrators can write say who made the program, not what it is doing now, so
/// such a program never gets the relief a signed, installed program gets, is never on a safe-process list, and cannot be
/// allowed or excepted as a whole: one entry for powershell.exe would cover every script on the PC, and one for vssadmin.exe
/// every deletion of the shadow copies.
/// </summary>
public static class ProgramHosts
{
    private static readonly HashSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase)
    {
        // shells and the Windows script engines
        "powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "bash.exe", "wsl.exe",
        // Windows programs that load or run code they are handed
        "rundll32.exe", "regsvr32.exe", "dllhost.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
        "wmic.exe", "msiexec.exe", "cmstp.exe", "odbcconf.exe", "hh.exe", "msxsl.exe", "forfiles.exe", "pcalua.exe",
        "scriptrunner.exe", "presentationhost.exe", "ieexec.exe", "control.exe", "mmc.exe",
        // download and decode tools that fetch or unpack whatever they are pointed at
        "certutil.exe", "bitsadmin.exe", "curl.exe",
        // administration tools that change the system however they are told
        "reg.exe", "regedit.exe", "regini.exe", "schtasks.exe", "at.exe", "sc.exe", "netsh.exe", "vssadmin.exe",
        "wbadmin.exe", "bcdedit.exe", "wevtutil.exe", "net.exe", "net1.exe",
        // interpreters
        "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "java.exe", "javaw.exe", "perl.exe", "ruby.exe",
        "php.exe", "autohotkey.exe", "autohotkey64.exe", "autoit3.exe", "autoit3_x64.exe",
    };

    /// <summary>Every name on the list, for documentation and tests.</summary>
    public static IReadOnlyCollection<string> Names => Hosts;

    /// <summary>
    /// True when <paramref name="nameOrPath"/> (a bare file name, or a path whose last part is one) names a program on
    /// the list. The name a process was started under is what is judged: a renamed copy of a host is caught by the
    /// rules that look at behaviour, not here.
    /// </summary>
    public static bool IsHost(string? nameOrPath)
    {
        if (string.IsNullOrWhiteSpace(nameOrPath)) return false;
        string name = nameOrPath.Trim().Trim('"');
        int cut = name.LastIndexOfAny(new[] { '\\', '/' });
        if (cut >= 0) name = name[(cut + 1)..];
        return name.Length > 0 && Hosts.Contains(name);
    }

    // Chromium's --gpu-launcher, --renderer-cmd-prefix, --utility-cmd-prefix and their like. As a switch of its own only: the same words
    // inside a clicked link are part of the link.
    private static readonly System.Text.RegularExpressions.Regex Wrapper = new(@"(?:^|[\s""'])(?:--?|/)[\w-]*-(?:launcher|cmd-prefix)=",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant |
        System.Text.RegularExpressions.RegexOptions.NonBacktracking);

    /// <summary>
    /// True when a browser's command line has a switch that makes it start the program named behind it. What is on such a line is a
    /// command, not a link somebody clicked, so the browser's name and signature excuse none of it.
    /// </summary>
    public static bool StartsAnother(string? commandLine) => !string.IsNullOrEmpty(commandLine) && Wrapper.IsMatch(commandLine);
}
