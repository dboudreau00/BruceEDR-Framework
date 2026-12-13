using BruceEDR.Security.Samples;

namespace BruceEDR.Hosting;

/// <summary>Sample lookup and submission (integrations.samples), wired to the engine. Its own file so the wiring stays small.</summary>
public sealed partial class Composition
{
    /// <summary>
    /// Lookups and uploads at VirusTotal for this engine: the dashboard's "Look up hash" and "Submit sample..." go
    /// through it, so their results land on the incident and in every sink. Null in a composition built without
    /// monitors (tests, replay).
    /// </summary>
    public SampleSubmission? Samples { get; private set; }

    /// <summary>
    /// Builds the sample service and, beside the antivirus second opinion, hands it every verdict: with
    /// <c>lookupOnVerdict</c> on, it queues a hash lookup on its own thread. Nothing is sent while VirusTotal is off.
    /// A detection comes back through the antivirus path as points, once per process. Tests pass a service made of fakes.
    /// </summary>
    internal void StartSampleLookups(SampleSubmission? samples = null)
    {
        samples ??= new SampleSubmission(new SampleSubmissionOptions
        {
            Config = () => Config.Integrations.Samples,
            Emit = Log.Action,
            ReportDetection = (pid, generation, source, label, points) => Host.ReportAntivirusDetection(pid, generation, source, label, points),
        });
        Samples = samples;
        var before = Host.VerdictObserver;
        Host.VerdictObserver = s =>
        {
            // One observer failing must not keep the other from being told.
            try { before?.Invoke(s); }
            finally { samples.OnVerdict(s); }
        };
        try
        {
            var vt = Config.Integrations.Samples.VirusTotal;
            var (state, problem) = samples.State(SampleService.VirusTotal);
            Log.Info("sample lookup (integrations.samples): VirusTotal " + state switch
            {
                SampleServiceState.Off => "is off; nothing is sent",
                SampleServiceState.NoKey => "is on but has no usable key, so nothing is sent: " + problem,
                _ => vt.LookupOnVerdict
                    ? $"is ready; a process that reaches a verdict has its program file's SHA-256 looked up (at most {vt.MinutelyLimit} a minute, {vt.DailyLimit} a day)"
                    : "is ready for lookups started by an analyst; none on a verdict (lookupOnVerdict is off)",
            } + (vt.Enabled && vt.AllowUpload ? "; uploads are allowed, one confirmed file at a time" : ""));
        }
        catch (Exception ex) { Log.Error("sample lookup: its state could not be read", ex); }
    }
}
