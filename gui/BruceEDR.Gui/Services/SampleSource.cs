using BruceEDR.Configuration;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Hosting;
using BruceEDR.Security.Samples;
using BruceEDR.Security.Scan;

namespace BruceEDR.Gui.Services;

/// <summary>
/// The dashboard's sample actions (see <see cref="SampleActionsViewModel"/>), sent through the sample service of the
/// engine running in this app, so a result is recorded on the incident, reaches every sink and can add points. With no
/// engine there is nothing to act for and every call refuses.
/// </summary>
internal sealed class SampleSource : ISampleSource
{
    private readonly Func<Composition?> _engine;

    public SampleSource(Func<Composition?> engine) => _engine = engine;

    public SamplesConfig? Config() => _engine() is { Samples: not null } engine ? engine.Config.Integrations.Samples : null;

    public (string Sha256, long Bytes)? Inspect(string path, long maxBytes)
    {
        if (ScanFiles.Problem(path, maxBytes, out long length) is not null) return null;
        string? sha = ScanFiles.Sha256(path, maxBytes);
        return sha is null ? null : (sha, length);
    }

    public Task<SampleReport> LookupAsync(SampleSubject subject, Action<string> say)
    {
        var samples = _engine()?.Samples ?? throw new InvalidOperationException("no engine runs in this app");
        AppLog.Info($"sample lookup: VirusTotal, SHA-256 {subject.Sha256}, pid {subject.Pid}");
        return Task.Run(() => samples.LookupAsync(SampleService.VirusTotal, subject, SampleActionsViewModel.StartedBy + $" ({Account()})", say));
    }

    public Task<SampleReport> SubmitAsync(SampleService service, SampleSubject subject, Action<string> say)
    {
        var samples = _engine()?.Samples ?? throw new InvalidOperationException("no engine runs in this app");
        AppLog.Info($"sample upload: {SampleServices.Name(service)}, {subject.FilePath}, SHA-256 {subject.Sha256}, confirmed in the dialog");
        return Task.Run(() => samples.SubmitAsync(service, subject, SampleActionsViewModel.StartedBy + $" ({Account()}), confirmed in the dialog", say));
    }

    private static string Account()
    {
        try { return Environment.UserDomainName + "\\" + Environment.UserName; } catch { return "unknown account"; }
    }
}
