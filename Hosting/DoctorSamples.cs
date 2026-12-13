using BruceEDR.Configuration;
using BruceEDR.Security.Samples;

namespace BruceEDR.Hosting;

/// <summary>
/// Sample lookup and submission (integrations.samples), one line per service: off (fine), on with no key that can be
/// read (a problem: nothing is sent), on and ready, and a warning when uploads are allowed, because files can then leave
/// the PC. The key is read to see that it can be, and dropped at once: it is never shown.
/// </summary>
internal sealed class SamplesCheck : IDoctorCheck
{
    private readonly Func<SampleService, SamplesConfig, (string? Key, string? Problem)>? _key;

    /// <param name="key">Test seam: reads a service's key. Null reads it as the agent does.</param>
    public SamplesCheck(Func<SampleService, SamplesConfig, (string? Key, string? Problem)>? key = null) => _key = key;

    public string Title => "Sample lookup and submission (VirusTotal, UnpacMe)";

    public IEnumerable<DoctorFinding> Run(DoctorContext c)
    {
        var samples = c.Config.Integrations.Samples;
        foreach (var service in SampleServices.All)
        {
            string name = SampleServices.Name(service);
            string section = SampleServices.Section(service);
            var (state, problem) = SampleSubmission.StateOf(service, samples, _key);
            switch (state)
            {
                case SampleServiceState.Off:
                    yield return DoctorFinding.Ok($"{name} is off ({section}.enabled is false): nothing is sent to it.");
                    continue;
                case SampleServiceState.NotAvailable:
                    yield return DoctorFinding.Info($"{name} is switched on, but this version does not reach it: {problem}",
                        $"Set {section}.enabled back to false to clear the configuration warning. Nothing was sent.");
                    continue;
                case SampleServiceState.NoKey when (problem ?? "").Contains("cannot be read by this account", StringComparison.Ordinal) && !c.System.IsElevated:
                    // A key file that is private, as it must be, cannot be opened from here. That is not a fault.
                    yield return DoctorFinding.Info(
                        $"Not checked: {name} is on and its key file is one only SYSTEM and administrators may read, and this window is not an administrator's.",
                        "Run BruceEDR.exe --doctor from an administrator prompt to check it.");
                    break;
                case SampleServiceState.NoKey:
                    yield return DoctorFinding.Problem($"{name} is on, but its API key cannot be used: {problem}. Nothing is sent to {name} until it can.",
                        $"From an administrator prompt: BruceEDR.exe {SampleServices.SetKeyCommand(service)}, then run the doctor again. " +
                        "docs/SAMPLE_SUBMISSION.md says where to get a key.");
                    break;
                default:
                    var vt = samples.VirusTotal;
                    yield return DoctorFinding.Ok($"{name} is on and its API key can be read (the key is not shown). " +
                        (vt.LookupOnVerdict ? "Each verdict looks the program's SHA-256 up" : "Lookups run when an analyst asks") +
                        $", at most {vt.MinutelyLimit} a minute and {vt.DailyLimit} a day.");
                    break;
            }
            if (SampleServices.AllowUpload(samples, service))
                yield return DoctorFinding.Warning(
                    $"Uploads to {name} are allowed ({section}.allowUpload is true): a file can leave this PC when someone confirms it, and " +
                    "under the service's terms an uploaded file is shared and cannot be taken back.",
                    $"Keep it only on a lab or analysis PC, never upload documents or anything with personal or company data, or set {section}.allowUpload to false.");
        }
    }
}
