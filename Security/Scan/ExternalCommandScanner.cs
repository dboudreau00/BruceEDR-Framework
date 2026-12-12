using System.Diagnostics;
using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Security.Scan;

/// <summary>
/// A command line scanner of another product, from <c>integrations.scan.scanners</c> (ClamAV's clamscan.exe, a
/// vendor's on-demand scanner). BruceEDR starts the program with the configured arguments, <c>{file}</c> replaced by
/// the file's full path, and reads the answer from the exit code: one of <c>detectedExitCodes</c> is a detection, one
/// of <c>cleanExitCodes</c> is clean, anything else is an error. See <see cref="ScanPrograms"/> for what is checked
/// before the program starts.
/// </summary>
public sealed class ExternalCommandScanner : IFileScanner
{
    private readonly ExternalScannerConfig _config;
    private readonly ScanPrograms _programs;
    private readonly long _maxBytes;
    private readonly int _timeoutSeconds;

    public ExternalCommandScanner(ExternalScannerConfig config, ScanPrograms programs, long maxBytes, int defaultTimeoutSeconds)
    {
        _config = config;
        _programs = programs;
        _maxBytes = maxBytes;
        _timeoutSeconds = Math.Clamp(config.TimeoutSeconds ?? defaultTimeoutSeconds, ScanLimits.TimeoutSeconds.Min, ScanLimits.TimeoutSeconds.Max);
    }

    public string Name => _config.Name;

    public ScannerInfo Describe()
    {
        string? shape = ExternalScannerConfig.Problem(_config);
        string? machine = _config.Enabled && shape is null ? _programs.Problem(_config.Path) : null;
        return new ScannerInfo
        {
            Name = Name, Kind = ScannerKinds.External, Enabled = _config.Enabled, Available = _config.Enabled && shape is null && machine is null,
            Detail = shape is not null ? $"The config entry cannot be used: {shape}."
                : !_config.Enabled ? $"Switched off ('enabled' is false). Program: {_config.Path}."
                : machine is not null ? $"{_config.Path} is refused: {machine}."
                : $"Uses {_config.Path}, timeout {_timeoutSeconds} s."
        };
    }

    /// <summary>The configured arguments with <c>{file}</c> replaced. The path stays inside the one argument it was written in.</summary>
    public static IReadOnlyList<string> Arguments(ExternalScannerConfig config, string filePath)
        => (config.Arguments ?? Array.Empty<string>()).Select(a => a.Replace(ScanLimits.FilePlaceholder, filePath, StringComparison.Ordinal)).ToArray();

    public ScanResult Scan(string filePath, CancellationToken cancel)
    {
        var sw = Stopwatch.StartNew();
        ScanResult r;
        try { r = ScanCore(filePath, cancel); }
        catch (Exception ex) { r = ScanResult.Error(Name, $"the scan failed ({ex.GetType().Name})"); }
        return r with { Duration = sw.Elapsed };
    }

    private ScanResult ScanCore(string filePath, CancellationToken cancel)
    {
        if (!_config.Enabled) return ScanResult.NotScanned(Name, "switched off in the config");
        // Checked again here, not only when the config was loaded: a scanner built from a config made in code gets the same refusal.
        if (ExternalScannerConfig.Problem(_config) is { } shape) return ScanResult.NotScanned(Name, "the config entry cannot be used: " + shape);
        if (ScanFiles.Problem(filePath, _maxBytes, out _) is { } fileProblem) return ScanResult.NotScanned(Name, fileProblem);
        var run = _programs.Run(_config.Path, Arguments(_config, filePath), _timeoutSeconds, cancel, out string refusal);
        if (run is null) return ScanResult.NotScanned(Name, $"{_config.Path} was not started: {refusal}");
        return Interpret(Name, _config, run, _timeoutSeconds);
    }

    /// <summary>What the scanner's exit code means under the configured lists. Pure.</summary>
    internal static ScanResult Interpret(string name, ExternalScannerConfig config, ScoutLaunchResult run, int timeoutSeconds)
    {
        if (!run.Started) return ScanResult.Error(name, "the scanner did not start: " + run.Error);
        if (run.TimedOut) return ScanResult.NotScanned(name, $"the scanner did not finish within {timeoutSeconds} s and was ended");
        if (run.Cancelled) return ScanResult.NotScanned(name, "cancelled");
        if (run.ExitCode is not { } code) return ScanResult.Error(name, "the scanner's exit code could not be read");
        string output = run.Output ?? "";
        if (config.DetectedExitCodes.Contains(code)) return ScanResult.Detected(name, ThreatName(output) ?? $"reported by exit code {code}", Head(output));
        if (config.CleanExitCodes.Contains(code)) return ScanResult.Clean(name);
        return ScanResult.Error(name, $"exit code {code} is in neither 'detectedExitCodes' nor 'cleanExitCodes': " + Head(output));
    }

    /// <summary>
    /// The threat's name when the output has the line many scanners print, "path: Name FOUND" (ClamAV's form); null
    /// otherwise. No pattern from the config is run against the output.
    /// </summary>
    internal static string? ThreatName(string output)
    {
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.Trim();
            if (!line.EndsWith(" FOUND", StringComparison.Ordinal)) continue;
            string rest = line[..^" FOUND".Length];
            int colon = rest.LastIndexOf(": ", StringComparison.Ordinal);
            string name = (colon >= 0 ? rest[(colon + 2)..] : rest).Trim();
            if (name.Length > 0) return name;
        }
        return null;
    }

    private static string Head(string output) => output.Length == 0 ? "no output" : output.Length > 240 ? output[..240] : output;
}
