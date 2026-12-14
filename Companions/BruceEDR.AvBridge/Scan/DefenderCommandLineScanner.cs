using System.Diagnostics;
using System.Text.RegularExpressions;
using BruceEDR.Scout;

namespace BruceEDR.Security.Scan;

/// <summary>
/// Asks Microsoft Defender Antivirus about one file through its own command line tool:
/// <c>MpCmdRun.exe -Scan -ScanType 3 -File &lt;file&gt; -DisableRemediation</c>. A custom scan with
/// <c>-DisableRemediation</c> applies no action to the file, writes no Defender event and shows nothing in the Windows
/// Security app; the detection is only in the tool's output, which is read here. MpCmdRun.exe is taken from Defender's
/// platform folder under ProgramData (the newest version) or from Program Files\Windows Defender, never from PATH.
/// Exit code 0 is "nothing found"; 2 is "found and not remediated" or a scan error, so a detection is only reported
/// when the output names the threat.
/// </summary>
public sealed class DefenderCommandLineScanner : IFileScanner
{
    public const string ProviderName = "Microsoft Defender";

    private readonly ScanPrograms _programs;
    private readonly Func<bool> _enabled;
    private readonly Func<long> _maxBytes;
    private readonly Func<int> _timeoutSeconds;
    private readonly Func<string?> _locate;
    private readonly Func<bool?> _serviceRunning;

    public DefenderCommandLineScanner(ScanPrograms programs, Func<bool> enabled, Func<long> maxBytes, Func<int> timeoutSeconds,
        Func<string?>? locate = null, Func<bool?>? serviceRunning = null)
    {
        _serviceRunning = serviceRunning ?? DefenderServiceRunning;
        _programs = programs;
        _enabled = enabled;
        _maxBytes = maxBytes;
        _timeoutSeconds = timeoutSeconds;
        _locate = locate ?? (() => Locate(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)));
    }

    public string Name => ProviderName;

    /// <summary>
    /// Whether the Microsoft Defender Antivirus service (WinDefend) runs: true, false, or null when it cannot be told.
    /// Beside another antivirus the service is stopped and MpCmdRun can only answer 0x800106BA, so the scanner is
    /// not offered then and no MpCmdRun is started for every verdict.
    /// </summary>
    internal static bool? DefenderServiceRunning()
    {
        try
        {
            using var sc = new System.ServiceProcess.ServiceController("WinDefend");
            return sc.Status == System.ServiceProcess.ServiceControllerStatus.Running;
        }
        catch (InvalidOperationException) { return false; }   // the service does not exist
        catch { return null; }
    }

    /// <summary>The arguments for a scan of one file that changes nothing.</summary>
    public static IReadOnlyList<string> Arguments(string filePath)
        => new[] { "-Scan", "-ScanType", "3", "-File", filePath, "-DisableRemediation" };

    /// <summary>
    /// MpCmdRun.exe by full path, or null when Defender is not installed: the newest version folder under
    /// <c>&lt;ProgramData&gt;\Microsoft\Windows Defender\Platform</c> that holds it, else
    /// <c>&lt;Program Files&gt;\Windows Defender</c>. The folders come from Windows, not from environment variables or PATH.
    /// </summary>
    public static string? Locate(string programData, string programFiles)
    {
        try
        {
            if (programData.Length > 0)
            {
                string platform = Path.Combine(programData, "Microsoft", "Windows Defender", "Platform");
                if (Directory.Exists(platform))
                {
                    foreach (string dir in Directory.GetDirectories(platform).OrderByDescending(d => PlatformVersion(Path.GetFileName(d))))
                    {
                        string exe = Path.Combine(dir, "MpCmdRun.exe");
                        if (File.Exists(exe)) return exe;
                    }
                }
            }
            if (programFiles.Length > 0)
            {
                string inbox = Path.Combine(programFiles, "Windows Defender", "MpCmdRun.exe");
                if (File.Exists(inbox)) return inbox;
            }
        }
        catch { /* a folder that cannot be listed is a Defender that cannot be used */ }
        return null;
    }

    /// <summary>A platform folder name such as 4.18.24090.11-0 as something that sorts: the version, then the number after the dash.</summary>
    internal static (Version Version, int Build) PlatformVersion(string folderName)
    {
        int dash = folderName.IndexOf('-');
        string version = dash < 0 ? folderName : folderName[..dash];
        int build = dash >= 0 && int.TryParse(folderName[(dash + 1)..], out int b) ? b : 0;
        return (Version.TryParse(version, out var v) ? v : new Version(0, 0), build);
    }

    public ScannerInfo Describe()
    {
        bool on = _enabled();
        string? exe = null;
        string? problem = null;
        if (on)
        {
            try { exe = _locate(); } catch { exe = null; }
            if (exe is not null) problem = _programs.Problem(exe);
        }
        bool stopped = on && exe is not null && problem is null && SafeRunning() == false;
        return new ScannerInfo
        {
            Name = Name, Kind = ScannerKinds.Defender, Enabled = on, Available = on && exe is not null && problem is null && !stopped,
            Detail = !on ? "Switched off (integrations.scan.useDefender)."
                : exe is null ? "MpCmdRun.exe was not found, so Microsoft Defender Antivirus does not seem to be installed."
                : problem is not null ? $"{exe} is refused: {problem}."
                : stopped ? "The Microsoft Defender Antivirus service is not running (another antivirus is probably the active one), so it cannot answer."
                : $"Uses {exe}. It answers only while the Microsoft Defender Antivirus service is running."
        };
    }

    public ScanResult Scan(string filePath, CancellationToken cancel)
    {
        var sw = Stopwatch.StartNew();
        ScanResult r;
        try { r = ScanCore(filePath, cancel); }
        catch (Exception ex) { r = ScanResult.Error(Name, $"the scan failed ({ex.GetType().Name})"); }
        return r with { Duration = sw.Elapsed };
    }

    private bool? SafeRunning()
    {
        try { return _serviceRunning(); } catch { return null; }
    }

    private ScanResult ScanCore(string filePath, CancellationToken cancel)
    {
        if (!_enabled()) return ScanResult.NotScanned(Name, "switched off in the config");
        if (ScanFiles.Problem(filePath, _maxBytes(), out _) is { } fileProblem) return ScanResult.NotScanned(Name, fileProblem);
        string? exe = _locate();
        if (exe is null) return ScanResult.NotScanned(Name, "MpCmdRun.exe was not found; Microsoft Defender Antivirus is not installed");
        if (SafeRunning() == false)
            return ScanResult.NotScanned(Name, "the Microsoft Defender Antivirus service is not running; another antivirus is probably the active one");
        int timeout = _timeoutSeconds();
        var run = _programs.Run(exe, Arguments(filePath), timeout, cancel, out string refusal);
        if (run is null) return ScanResult.NotScanned(Name, $"{exe} was not started: {refusal}");
        return Interpret(run, timeout);
    }

    private static readonly Regex ThreatLine = new(@"^\s*Threat\s*:\s*(\S.*?)\s*$", RegexOptions.Multiline | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex FoundCount = new(@"found\s+(\d+)\s+threats?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>What MpCmdRun's exit code and output mean. Pure.</summary>
    internal static ScanResult Interpret(ScoutLaunchResult run, int timeoutSeconds)
    {
        if (!run.Started) return ScanResult.Error(ProviderName, "MpCmdRun.exe did not start: " + run.Error);
        if (run.TimedOut) return ScanResult.NotScanned(ProviderName, $"MpCmdRun.exe did not finish within {timeoutSeconds} s and was ended");
        if (run.Cancelled) return ScanResult.NotScanned(ProviderName, "cancelled");
        string output = run.Output ?? "";
        // 0x800106BA is what the tool reports when the Defender service is disabled, which is the normal state
        // beside another antivirus.
        if (output.Contains("800106ba", StringComparison.OrdinalIgnoreCase))
            return ScanResult.NotScanned(ProviderName, "the Microsoft Defender Antivirus service is not running (0x800106BA); another antivirus is probably the active one");
        if (run.ExitCode == 0) return ScanResult.Clean(ProviderName);
        if (run.ExitCode == 2)
        {
            string? name = null;
            int count = 0;
            try
            {
                var threat = ThreatLine.Match(output);
                if (threat.Success) name = threat.Groups[1].Value;
                var found = FoundCount.Match(output);
                if (found.Success) int.TryParse(found.Groups[1].Value, out count);
            }
            catch (RegexMatchTimeoutException) { }
            if (name is not null) return ScanResult.Detected(ProviderName, name);
            if (count > 0) return ScanResult.Detected(ProviderName, "a threat MpCmdRun did not name");
            return ScanResult.Error(ProviderName, "MpCmdRun.exe ended with exit code 2 and named no threat, which is a scan error: " + Tail(output));
        }
        return ScanResult.Error(ProviderName, $"MpCmdRun.exe ended with exit code {run.ExitCode?.ToString() ?? "unknown"}: " + Tail(output));
    }

    private static string Tail(string output) => output.Length == 0 ? "no output" : output.Length > 240 ? output[^240..] : output;
}
