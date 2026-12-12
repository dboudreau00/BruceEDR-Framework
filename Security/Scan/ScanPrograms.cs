using System.Text;
using BruceEDR.Scout;

namespace BruceEDR.Security.Scan;

/// <summary>
/// Starts a scanner program the way Scout's RunCommand starts a program, with the same checks and the same launcher:
/// the .exe must exist on a local fixed drive with no link on its path, and nobody but SYSTEM, Administrators or
/// TrustedInstaller may be able to change it or the folders above it; it is held open against writers while it
/// runs; it gets a fresh environment and no handle of the agent's, runs with no window inside a kill-on-close job,
/// and it and everything it started are ended at the timeout. The arguments are passed one by one, quoted for
/// CreateProcess, never through a shell. Fails closed: any check that cannot be made is a refusal.
/// </summary>
public sealed class ScanPrograms
{
    private readonly IScoutProcessLauncher _launcher;
    private readonly Func<string, string?> _fileProblem;
    private readonly IScoutCommandFiles _files;

    public ScanPrograms(IScoutProcessLauncher launcher, Func<string, string?> fileProblem, IScoutCommandFiles files)
    {
        _launcher = launcher;
        _fileProblem = fileProblem;
        _files = files;
    }

    /// <summary>The real thing: CreateProcessW in a job, and the machine's own file permissions.</summary>
    public static ScanPrograms Windows() => new(new WindowsProcessLauncher(), ScoutCommandPath.MachineProblem, new WindowsCommandFiles());

    /// <summary>Null when the program may be started, otherwise why not. Reads only.</summary>
    public string? Problem(string exePath)
    {
        try { return _fileProblem(exePath); }
        catch (Exception ex) { return $"it could not be checked ({ex.GetType().Name})"; }
    }

    /// <summary>
    /// Runs <paramref name="exePath"/> with <paramref name="arguments"/>. Null with <paramref name="refusal"/> when a
    /// check refused it and nothing was started.
    /// </summary>
    public ScoutLaunchResult? Run(string exePath, IReadOnlyList<string> arguments, int timeoutSeconds, CancellationToken cancel, out string refusal)
    {
        refusal = "";
        if (Problem(exePath) is { } problem) { refusal = problem; return null; }
        ScoutCommandLease? lease;
        string? openProblem;
        try { lease = _files.Open(exePath, out openProblem); }
        catch (Exception ex) { lease = null; openProblem = $"it could not be opened ({ex.GetType().Name})"; }
        if (lease is null) { refusal = openProblem ?? "it could not be opened safely"; return null; }
        using (lease)
        {
            try { return _launcher.Run(Plan(exePath, arguments, timeoutSeconds), cancel); }
            catch (Exception ex) { return new ScoutLaunchResult { Error = $"the program could not be started ({ex.GetType().Name})" }; }
        }
    }

    /// <summary>The launch plan: the program by full path, each argument quoted on its own, a fresh environment, its own folder to work in.</summary>
    public static ScoutLaunchPlan Plan(string exePath, IReadOnlyList<string> arguments, int timeoutSeconds)
    {
        var line = new StringBuilder(ScoutCommands.Quote(exePath));
        foreach (var a in arguments) line.Append(' ').Append(ScoutCommands.Quote(a));
        string sys = Environment.SystemDirectory;
        string win = Path.GetDirectoryName(sys) ?? @"C:\Windows";
        return new ScoutLaunchPlan
        {
            ApplicationName = exePath,
            CommandLine = line.ToString(),
            Script = exePath,
            Environment = BuildEnvironment(sys, win),
            WorkingDirectory = Path.GetDirectoryName(exePath) ?? sys,
            TimeoutSeconds = timeoutSeconds
        };
    }

    /// <summary>The Windows basics and the machine-wide folders a scanner looks its data up in. Nothing of the agent's own environment.</summary>
    internal static IReadOnlyList<KeyValuePair<string, string>> BuildEnvironment(string sys, string win)
    {
        string drive = (Path.GetPathRoot(win) ?? "C:\\").TrimEnd('\\');
        string temp = Path.Combine(win, "Temp");
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["SystemRoot"] = win,
            ["windir"] = win,
            ["SystemDrive"] = drive,
            ["ComSpec"] = Path.Combine(sys, "cmd.exe"),
            ["PATHEXT"] = ".COM;.EXE;.BAT;.CMD",
            ["PATH"] = string.Join(";", sys, win, Path.Combine(sys, "Wbem")),
            ["TEMP"] = temp,
            ["TMP"] = temp
        };
        void Folder(string name, Environment.SpecialFolder folder)
        {
            string value = Environment.GetFolderPath(folder);
            if (value.Length > 0) env[name] = value;
        }
        Folder("ProgramData", Environment.SpecialFolder.CommonApplicationData);
        Folder("ALLUSERSPROFILE", Environment.SpecialFolder.CommonApplicationData);
        Folder("ProgramFiles", Environment.SpecialFolder.ProgramFiles);
        Folder("ProgramFiles(x86)", Environment.SpecialFolder.ProgramFilesX86);
        Folder("CommonProgramFiles", Environment.SpecialFolder.CommonProgramFiles);
        return env.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).ToArray();
    }
}
