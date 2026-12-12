namespace BruceEDR.Configuration;

/// <summary>Ranges for the <c>integrations.scan</c> settings.</summary>
public static class ScanLimits
{
    /// <summary><c>integrations.scan.maxFileBytes</c>: 4 KiB to 256 MiB. A file is read into memory once for AMSI.</summary>
    public static readonly (long Min, long Max) MaxFileBytes = (4096, 256L * 1024 * 1024);
    /// <summary><c>integrations.scan.timeoutSeconds</c> and a scanner's own <c>timeoutSeconds</c>.</summary>
    public static readonly (int Min, int Max) TimeoutSeconds = (1, 600);
    public const int MaxScanners = 8;
    public const int MaxArguments = 32;
    public const int MaxArgumentLength = 512;
    public const int MaxNameLength = 40;
    /// <summary>The placeholder an external scanner's arguments must hold: it becomes the full path of the file to scan.</summary>
    public const string FilePlaceholder = "{file}";
}

/// <summary>The words <c>integrations.scan.secondOpinion</c> takes.</summary>
public static class SecondOpinionModes
{
    public const string Off = "off";
    public const string OnVerdict = "onVerdict";
    public static readonly IReadOnlyList<string> All = new[] { Off, OnVerdict };
}

/// <summary>
/// The <c>integrations</c> section. Each part lives in its own file so that the parts can be built apart; this file
/// holds <c>integrations.scan</c>: asking the antivirus that is already installed about one file.
/// </summary>
public sealed partial class IntegrationsConfig
{
    public ScanConfig Scan { get; set; } = new();

    /// <summary>
    /// Makes <c>integrations.scan</c> safe to use and says what it changed. A scanner entry that cannot be used is
    /// switched off, never guessed at: an external program is only started from a complete, valid entry.
    /// </summary>
    internal void SettleScan(ICollection<ConfigIssue>? issues)
    {
        void Warn(string m) => issues?.Add(new ConfigIssue(ConfigSeverity.Warning, m));
        void Error(string m) => issues?.Add(new ConfigIssue(ConfigSeverity.Error, m));

        if (Scan is null)
        {
            Warn("'integrations.scan' is null in the config; using the defaults for the whole section");
            Scan = new ScanConfig();
        }

        string typed = (Scan.SecondOpinion ?? "").Trim();
        string? mode = SecondOpinionModes.All.FirstOrDefault(m => string.Equals(m, typed, StringComparison.OrdinalIgnoreCase));
        if (mode is null)
        {
            // Off is the safe word here: a typo must not start scans nobody asked for.
            if (typed.Length == 0) Warn($"'integrations.scan.secondOpinion' is empty; using '{SecondOpinionModes.Off}', so no file is scanned on a verdict");
            else
            {
                string? near = ConfigKeyCheck.Nearest(typed, SecondOpinionModes.All);
                Error($"'integrations.scan.secondOpinion' is '{typed}', which is not '{SecondOpinionModes.Off}' or '{SecondOpinionModes.OnVerdict}'" +
                      (near is null ? "" : $" (did you mean '{near}'?)") + $"; using '{SecondOpinionModes.Off}', so no file is scanned on a verdict");
            }
            mode = SecondOpinionModes.Off;
        }
        Scan.SecondOpinion = mode;

        if (Scan.MaxFileBytes < ScanLimits.MaxFileBytes.Min || Scan.MaxFileBytes > ScanLimits.MaxFileBytes.Max)
        {
            long used = Math.Clamp(Scan.MaxFileBytes, ScanLimits.MaxFileBytes.Min, ScanLimits.MaxFileBytes.Max);
            Error($"'integrations.scan.maxFileBytes' is {Scan.MaxFileBytes}, outside the supported range " +
                  $"{ScanLimits.MaxFileBytes.Min} to {ScanLimits.MaxFileBytes.Max}; using {used}");
            Scan.MaxFileBytes = used;
        }
        Scan.TimeoutSeconds = Within(Scan.TimeoutSeconds, ScanLimits.TimeoutSeconds, "integrations.scan.timeoutSeconds");
        Scan.DetectedScore = Within(Scan.DetectedScore, ConfigLimits.Score, "integrations.scan.detectedScore");

        if (Scan.Scanners is null)
        {
            Warn("'integrations.scan.scanners' is null in the config; no external scanner is used");
            Scan.Scanners = Array.Empty<ExternalScannerConfig>();
        }
        Scan.Scanners = Scan.Scanners.Where(s => s is not null).ToArray();
        if (Scan.Scanners.Length > ScanLimits.MaxScanners)
        {
            Error($"'integrations.scan.scanners' has {Scan.Scanners.Length} entries; only the first {ScanLimits.MaxScanners} are used");
            Scan.Scanners = Scan.Scanners.Take(ScanLimits.MaxScanners).ToArray();
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < Scan.Scanners.Length; i++)
        {
            var s = Scan.Scanners[i];
            s.Name = (s.Name ?? "").Trim();
            s.Path = (s.Path ?? "").Trim();
            s.Arguments ??= Array.Empty<string>();
            s.DetectedExitCodes ??= Array.Empty<int>();
            s.CleanExitCodes ??= Array.Empty<int>();
            string where = $"integrations.scan.scanners[{i}]" + (s.Name.Length > 0 ? $" ('{Shown(s.Name)}')" : "");

            if (s.TimeoutSeconds is { } t && (t < ScanLimits.TimeoutSeconds.Min || t > ScanLimits.TimeoutSeconds.Max))
            {
                int used = Math.Clamp(t, ScanLimits.TimeoutSeconds.Min, ScanLimits.TimeoutSeconds.Max);
                Error($"{where}: 'timeoutSeconds' is {t}, outside the supported range {ScanLimits.TimeoutSeconds.Min} to " +
                      $"{ScanLimits.TimeoutSeconds.Max}; using {used}");
                s.TimeoutSeconds = used;
            }

            string? problem = ExternalScannerConfig.Problem(s);
            if (problem is null && !names.Add(s.Name)) problem = "another scanner already has this name";
            if (problem is null) continue;
            // A disabled entry is a draft: say what is wrong with it, but it changes nothing that runs.
            if (s.Enabled) Error($"{where}: {problem}; this scanner is switched off until the entry is fixed");
            else Warn($"{where}: {problem}");
            s.Enabled = false;
        }

        int Within(int value, (int Min, int Max) range, string setting)
        {
            if (value >= range.Min && value <= range.Max) return value;
            int used = Math.Clamp(value, range.Min, range.Max);
            Error($"'{setting}' is {value}, outside the supported range {range.Min} to {range.Max}; using {used}");
            return used;
        }
    }

    private static string Shown(string s)
    {
        string clean = new(s.Select(c => char.IsControl(c) ? '?' : c).ToArray());
        return clean.Length > 60 ? clean[..60] + "..." : clean;
    }
}

/// <summary>
/// <c>integrations.scan</c>: BruceEDR asks the antivirus on this machine about a file. Nothing is uploaded by BruceEDR,
/// no file is changed, and an answer only ever adds to a score.
/// </summary>
public sealed class ScanConfig
{
    /// <summary>
    /// <c>onVerdict</c> (the default): when a process reaches the warn score, its program file is scanned once per file
    /// content and the answer is recorded on the incident. <c>off</c>: nothing is scanned on a verdict; the
    /// <c>ScanWithAntivirus</c> playbook action and <c>BruceEDR.exe --scan</c> still work.
    /// </summary>
    public string SecondOpinion { get; set; } = SecondOpinionModes.OnVerdict;

    /// <summary>Ask the antivirus registered with the Windows Antimalware Scan Interface (AMSI), whichever product that is.</summary>
    public bool UseAmsi { get; set; } = true;

    /// <summary>
    /// Ask Microsoft Defender Antivirus through its own command line tool (a custom scan of the one file, with
    /// remediation disabled). Not in the first draft of the section; it has no effect where Defender is not installed or not running.
    /// </summary>
    public bool UseDefender { get; set; } = true;

    /// <summary>A larger file is not scanned. 4 KiB to 256 MiB, default 32 MiB.</summary>
    public long MaxFileBytes { get; set; } = 32L * 1024 * 1024;

    /// <summary>Seconds one scanner may take for one file before it is given up on (and, for a program, ended). 1 to 600.</summary>
    public int TimeoutSeconds { get; set; } = 20;

    /// <summary>Points added to the process once when a scanner detects its program file. 0 records the answer and adds nothing.</summary>
    public int DetectedScore { get; set; } = 50;

    /// <summary>Command line scanners of other products (ClamAV and the like). Empty by default.</summary>
    public ExternalScannerConfig[] Scanners { get; set; } = Array.Empty<ExternalScannerConfig>();

    /// <summary>True when a verdict starts a scan.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool ScansOnVerdict => string.Equals(SecondOpinion, SecondOpinionModes.OnVerdict, StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// One external command line scanner. The program is started directly (never through a shell) with the arguments one
/// by one, and only when nobody but SYSTEM, Administrators or TrustedInstaller can change it or the folders above it.
/// </summary>
public sealed class ExternalScannerConfig
{
    /// <summary>What the answer is filed under, for example <c>ClamAV</c>. Letters, digits, space, dot, dash and underscore.</summary>
    public string Name { get; set; } = "";

    /// <summary>The scanner's .exe by full local path, for example <c>C:\Program Files\ClamAV\clamscan.exe</c>. Never looked up in PATH.</summary>
    public string Path { get; set; } = "";

    /// <summary>The arguments, one per entry. <c>{file}</c> becomes the full path of the file to scan and must appear at least once.</summary>
    public string[] Arguments { get; set; } = Array.Empty<string>();

    /// <summary>Exit codes that mean "this file is malicious". At least one.</summary>
    public int[] DetectedExitCodes { get; set; } = Array.Empty<int>();

    /// <summary>Exit codes that mean "nothing found". At least one. Any exit code in neither list is an error.</summary>
    public int[] CleanExitCodes { get; set; } = Array.Empty<int>();

    /// <summary>Seconds before the scanner and everything it started are ended. Null uses <c>integrations.scan.timeoutSeconds</c>.</summary>
    public int? TimeoutSeconds { get; set; }

    public bool Enabled { get; set; }

    /// <summary>Names the built-in providers use, which a configured scanner may not take.</summary>
    public static readonly IReadOnlyList<string> ReservedNames = new[] { "AMSI", "Microsoft Defender" };

    /// <summary>
    /// Null when the entry is complete and well formed, otherwise the first thing wrong with it. Pure: the file's
    /// existence and who can change it are checked on the machine, before every start.
    /// </summary>
    public static string? Problem(ExternalScannerConfig s)
    {
        string name = s.Name ?? "";
        if (name.Length == 0) return "'name' is empty";
        if (name.Length > ScanLimits.MaxNameLength || name.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is ' ' or '.' or '-' or '_')))
            return $"'name' may hold only letters, digits, space, dot, dash and underscore, at most {ScanLimits.MaxNameLength} characters";
        if (ReservedNames.Contains(name, StringComparer.OrdinalIgnoreCase)) return $"'name' is '{name}', which a built-in provider uses";

        if (PathProblem(s.Path ?? "") is { } path) return path;

        var args = s.Arguments ?? Array.Empty<string>();
        if (args.Length > ScanLimits.MaxArguments || args.Any(a => a is null || a.Length > ScanLimits.MaxArgumentLength || a.Any(char.IsControl)))
            return $"'arguments' breaks the limits (at most {ScanLimits.MaxArguments} entries of {ScanLimits.MaxArgumentLength} characters, no control characters)";
        if (!args.Any(a => a.Contains(ScanLimits.FilePlaceholder, StringComparison.Ordinal)))
            return $"'arguments' never names {ScanLimits.FilePlaceholder}, so the scanner would not be told which file to scan";

        var detected = s.DetectedExitCodes ?? Array.Empty<int>();
        var clean = s.CleanExitCodes ?? Array.Empty<int>();
        if (detected.Length == 0) return "'detectedExitCodes' is empty, so no answer could ever mean a detection";
        if (clean.Length == 0) return "'cleanExitCodes' is empty, so no answer could ever mean a clean file";
        if (detected.Intersect(clean).Any())
            return $"exit code {detected.Intersect(clean).First()} is in both 'detectedExitCodes' and 'cleanExitCodes'";
        return null;
    }

    /// <summary>Null when <paramref name="path"/> is a full local path to an .exe, written out in full; otherwise why not. Pure.</summary>
    public static string? PathProblem(string path)
    {
        if (path.Length == 0) return "'path' is empty";
        if (path.Any(char.IsControl)) return "'path' holds a control character";
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
            return "'path' is a network or device path; only a program on a local fixed drive can be a scanner";
        if (path.IndexOfAny(new[] { '*', '?', '"', '<', '>', '|' }) >= 0) return "'path' holds a character a file name cannot have";
        if (path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\')
            return @"'path' is not a full path such as C:\Program Files\ClamAV\clamscan.exe; a scanner is never looked up in PATH";
        if (path.IndexOf(':', 2) >= 0) return "'path' names an alternate data stream (a ':' after the drive)";
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return "'path' is not an .exe; scripts and batch files are not started as scanners";
        string full;
        try { full = System.IO.Path.GetFullPath(path); }
        catch (Exception ex) { return $"'path' is not a valid path ({ex.GetType().Name})"; }
        if (!string.Equals(full, path, StringComparison.OrdinalIgnoreCase))
            return $"'path' holds '.' or '..' parts or doubled separators; write it in full ({full})";
        return null;
    }
}
