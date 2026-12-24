using BruceEDR.Configuration;

namespace BruceEDR.Security.Scan;

/// <summary>
/// The scanners <c>integrations.scan</c> switches on, in the order they are asked: AMSI, Microsoft Defender's command
/// line, then the configured external scanners. One place builds the list, so the second opinion, the playbook
/// action, <c>BruceEDR.exe --scan</c> and a settings page all see the same scanners in the same state.
/// </summary>
public sealed class FileScanService
{
    private readonly Func<ScanConfig> _config;
    private readonly ScanPrograms _programs;
    private readonly AmsiFileScanner _amsi;
    private readonly DefenderCommandLineScanner _defender;
    private readonly Func<bool> _externalAllowed;

    /// <param name="config">The current <c>integrations.scan</c>; read on every call, so a config reload is picked up.</param>
    /// <param name="programs">How scanner programs are checked and started.</param>
    /// <param name="amsi">The AMSI calls.</param>
    /// <param name="externalRefusal">
    /// Why configured external scanners must not be started at all, or null when they may be. Used when the config
    /// file itself cannot be trusted: its scanner entries name programs and arguments.
    /// </param>
    /// <param name="locateDefender">Test seam for finding MpCmdRun.exe.</param>
    /// <param name="defenderRunning">Test seam for whether the Defender service runs (null: cannot be told).</param>
    public FileScanService(Func<ScanConfig> config, ScanPrograms programs, IAmsiApi amsi, Func<string?>? externalRefusal = null,
        Func<string?>? locateDefender = null, Func<bool?>? defenderRunning = null)
    {
        _config = config;
        _programs = programs;
        ExternalRefusal = externalRefusal ?? (() => null);
        _externalAllowed = () => ExternalRefusal() is null;
        _amsi = new AmsiFileScanner(amsi, () => _config().UseAmsi, () => _config().MaxFileBytes, () => TimeSpan.FromSeconds(_config().TimeoutSeconds));
        _defender = new DefenderCommandLineScanner(programs, () => _config().UseDefender, () => _config().MaxFileBytes, () => _config().TimeoutSeconds, locateDefender, defenderRunning);
    }

    /// <summary>The scanners for this machine: real AMSI, real process launches.</summary>
    public static FileScanService ForMachine(Func<ScanConfig> config, Func<string?>? externalRefusal = null)
        => new(config, ScanPrograms.Windows(), new WindowsAmsiApi(), externalRefusal);

    /// <summary>Why the configured external scanners are not used, or null.</summary>
    public Func<string?> ExternalRefusal { get; }

    /// <summary>Every scanner the config names, switched on or not, in the order they are asked.</summary>
    public IReadOnlyList<IFileScanner> Scanners()
    {
        var cfg = _config();
        var list = new List<IFileScanner> { _amsi, _defender };
        foreach (var s in cfg.Scanners ?? Array.Empty<ExternalScannerConfig>())
        {
            if (s is null) continue;
            var scanner = new ExternalCommandScanner(s, _programs, cfg.MaxFileBytes, cfg.TimeoutSeconds);
            list.Add(_externalAllowed() ? scanner : new RefusedScanner(scanner, ExternalRefusal() ?? "refused"));
        }
        return list;
    }

    /// <summary>Each scanner's state now, for a status line or a settings page. Reads only; starts nothing.</summary>
    public IReadOnlyList<ScannerInfo> Describe() => Scanners().Select(Safe).ToArray();

    private static ScannerInfo Safe(IFileScanner s)
    {
        try { return s.Describe(); }
        catch (Exception ex) { return new ScannerInfo { Name = s.Name, Detail = $"Its state could not be read ({ex.GetType().Name})." }; }
    }

    /// <summary>
    /// Asks every scanner that is switched on about <paramref name="filePath"/>, one after the other. Scanners that
    /// are switched off are left out of the report. Never throws.
    /// </summary>
    public FileScanReport Scan(string filePath, CancellationToken cancel = default)
    {
        var cfg = _config();
        string full = filePath;
        // A name that ends in a dot is left as it is, for Problem to refuse: made full, it would name another file.
        try { if (!string.IsNullOrWhiteSpace(filePath) && Path.IsPathFullyQualified(filePath) && !SafePaths.OpensAnotherFile(filePath)) full = Path.GetFullPath(filePath); } catch { }
        string? problem = ScanFiles.Problem(full, cfg.MaxFileBytes, out long length);
        // Hashed before anyone is asked, so the report names the file as it was when the scan began.
        string sha = problem is null ? ScanFiles.Sha256(full, cfg.MaxFileBytes) ?? "" : "";
        var results = new List<ScanResult>();
        foreach (var scanner in Scanners())
        {
            ScannerInfo info = Safe(scanner);
            if (!info.Enabled) continue;
            if (problem is not null) { results.Add(ScanResult.NotScanned(scanner.Name, problem)); continue; }
            if (cancel.IsCancellationRequested) { results.Add(ScanResult.NotScanned(scanner.Name, "cancelled")); continue; }
            try { results.Add(scanner.Scan(full, cancel)); }
            catch (Exception ex) { results.Add(ScanResult.Error(scanner.Name, $"the scanner failed ({ex.GetType().Name})")); }
        }
        return new FileScanReport
        {
            FilePath = full,
            FileBytes = length,
            Sha256 = sha,
            Results = results
        };
    }

    /// <summary>A configured scanner that is not started because the config that names it is not trusted.</summary>
    private sealed class RefusedScanner : IFileScanner
    {
        private readonly IFileScanner _inner;
        private readonly string _why;
        public RefusedScanner(IFileScanner inner, string why) { _inner = inner; _why = why; }
        public string Name => _inner.Name;
        public ScannerInfo Describe()
        {
            var d = _inner.Describe();
            return d with { Available = false, Detail = d.Enabled ? $"Not used: {_why}." : d.Detail };
        }
        public ScanResult Scan(string filePath, CancellationToken cancel) => ScanResult.NotScanned(Name, _why);
    }
}
