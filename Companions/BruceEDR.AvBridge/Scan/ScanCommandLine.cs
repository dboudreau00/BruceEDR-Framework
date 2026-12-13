using BruceEDR.Configuration;

namespace BruceEDR.Security.Scan;

/// <summary>
/// <c>BruceEDR.exe --scan &lt;file&gt;</c>: asks every scanner of <c>integrations.scan</c> about one file and prints each
/// answer. Starts no engine and no monitor and changes nothing. Exit code 0: at least one scanner looked and none
/// detected anything. 3: a scanner detected the file. 2: no scanner could answer, or one failed.
/// </summary>
public static class ScanCommandLine
{
    public const int ExitClean = 0;
    public const int ExitError = 2;
    public const int ExitDetected = 3;

    /// <summary>The command as BruceEDR.exe runs it: the machine's scanners, set up from the config at <paramref name="configPath"/>.</summary>
    public static int Run(string configPath, string file, TextWriter output, bool json = false, bool describe = false)
    {
        // Not strict: a config that does not parse still leaves AMSI and Defender to ask, and the reason is printed.
        var cfg = ConfigLoader.Load(configPath, strict: false);
        if (!json) foreach (var issue in cfg.Issues.Where(i => i.IsError || i.Message.Contains("integrations.scan", StringComparison.OrdinalIgnoreCase)))
            output.WriteLine("config: " + issue.Message);

        // The config names programs and their arguments. One a standard user can change must not get a program started
        // by whoever runs this command, so its external scanners are left out. The built-in scanners do not depend on it.
        string? trust = ConfigLoader.TrustProblem(configPath);
        string? refusal = trust is null ? null
            : $"the config that names this scanner is not protected ({trust}), so no program it names is started";
        var service = FileScanService.ForMachine(() => cfg.Integrations.Scan, () => refusal);

        string full = file;
        try { full = Path.GetFullPath(file); } catch { /* reported by the scan as a bad path */ }
        if (json)
        {
            if (describe) { output.WriteLine(System.Text.Json.JsonSerializer.Serialize(service.Describe())); return 0; }
            var report = service.Scan(full);
            output.WriteLine(System.Text.Json.JsonSerializer.Serialize(report));
            return report.Overall switch { ScanOutcome.Clean => ExitClean, ScanOutcome.Detected => ExitDetected, _ => ExitError };
        }
        return Run(full, service, output);
    }

    /// <summary>Scans with <paramref name="service"/> and prints. Tests call this with a service made of fakes.</summary>
    public static int Run(string fullPath, FileScanService service, TextWriter output)
    {
        output.WriteLine($"BruceEDR antivirus scan of {fullPath}");
        var states = service.Describe();
        var report = service.Scan(fullPath);
        if (report.Sha256.Length > 0) output.WriteLine($"  SHA-256 {report.Sha256}, {report.FileBytes} bytes");

        int width = Math.Max(8, states.Select(s => s.Name.Length).DefaultIfEmpty(0).Max());
        foreach (var state in states)
        {
            var answer = report.Results.FirstOrDefault(r => string.Equals(r.Provider, state.Name, StringComparison.OrdinalIgnoreCase));
            string text = answer is null ? "off (" + state.Detail.TrimEnd('.') + ")"
                : answer.Describe() + (answer.Outcome is ScanOutcome.Clean or ScanOutcome.Detected && answer.Reason.Length > 0 ? "  [" + answer.Reason + "]" : "");
            output.WriteLine($"  {state.Name.PadRight(width)}  {text}");
        }

        var overall = report.Overall;
        switch (overall)
        {
            case ScanOutcome.Detected:
                output.WriteLine("Result: DETECTED by " + string.Join(" and ", report.Detections.Select(d => d.Provider)) +
                                 ". BruceEDR changed nothing: the file is where it was.");
                return ExitDetected;
            case ScanOutcome.Clean:
                output.WriteLine("Result: nothing detected. A clean scan is not proof that a file is harmless: it says the " +
                                 "scanners asked do not know it as malicious today.");
                return ExitClean;
            case ScanOutcome.Error:
                output.WriteLine("Result: a scanner failed, so this is not a clean answer. The line above says what went wrong.");
                return ExitError;
            default:
                output.WriteLine(report.Results.Count == 0
                    ? "Result: not scanned. Every scanner is switched off in integrations.scan."
                    : "Result: not scanned. No scanner could answer; each line above says why. docs/AV_SCANNING.md lists what each scanner needs.");
                return ExitError;
        }
    }
}
