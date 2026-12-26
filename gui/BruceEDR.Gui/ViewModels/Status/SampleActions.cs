using System.IO;
using BruceEDR.Configuration;
using BruceEDR.Security.Samples;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project and run there against a fake ISampleSource. Nothing in this
// file sends anything: the source does, and only from LookUpAsync and SubmitAsync, which the dashboard's two menu items
// call. SubmitAsync is only reached with a prompt the person confirmed in the dialog.

/// <summary>One sample service on the Integrations page: its state, its limits and who counts them, and the upload switch.</summary>
public sealed class SampleServiceRow
{
    /// <summary>What a screen reader says for a row of this kind: its content, not the type name.</summary>
    public override string ToString() => $"{Name}: {State}";

    public SampleServiceRow(SampleServiceFacts f, SamplesConfig c)
    {
        Service = f.Service;
        Name = SampleServices.Name(f.Service);
        (State, Level) = f.State switch
        {
            SampleServiceState.Ready => ("Ready", "safe"),
            SampleServiceState.NoKey => ("On, no usable key", "watch"),
            SampleServiceState.NotAvailable => ("Not available in this version", "info"),
            _ => ("Off", "info"),
        };
        Detail = f.State switch
        {
            SampleServiceState.Off => $"Nothing is sent. Turn it on in bruce.config.json under {SampleServices.Section(f.Service)} (enabled: true).",
            SampleServiceState.NoKey => "Nothing is sent until the key can be read: " + IntegrationsViewModel.Sentence(f.Problem),
            SampleServiceState.NotAvailable => SampleServices.NotAvailableText(f.Service),
            _ => f.Service == SampleService.VirusTotal && c.VirusTotal.LookupOnVerdict
                ? "Each verdict looks up the program file's SHA-256. Look up hash on a dashboard row asks for one."
                : "Look up hash on a dashboard row sends that file's SHA-256. Nothing is looked up on a verdict (lookupOnVerdict is off).",
        };
        if (f.Service == SampleService.VirusTotal)
        {
            var vt = c.VirusTotal;
            Usage = f.UsedToday is { } used
                ? $"{used} of {vt.DailyLimit} requests used today (UTC), at most {vt.MinutelyLimit} a minute. Counted by the AvBridge companion."
                : $"At most {vt.DailyLimit} requests a day and {vt.MinutelyLimit} a minute. " + (f.UsageUnknown.Length > 0
                    ? $"Today's number of requests is not known: {f.UsageUnknown}."
                    : "The AvBridge companion counts them and refuses a request over the limit.");
        }
        Uploads = SampleServices.AllowUpload(c, f.Service)
            ? "Uploads are ALLOWED: Submit sample... sends a file you confirm. It is shared and cannot be taken back."
            : "Uploads are off (allowUpload is false): only hashes are sent.";
        UploadsLevel = SampleServices.AllowUpload(c, f.Service) ? "watch" : "info";
        KeyCommand = SampleServices.SetKeyCommand(f.Service);
    }

    public SampleService Service { get; }
    public string Name { get; }
    public string State { get; }
    public string Level { get; }
    public string Detail { get; }
    /// <summary>The limits, and today's use when it is known; "" for a service without limits here.</summary>
    public string Usage { get; } = "";
    public bool HasUsage => Usage.Length > 0;
    public string Uploads { get; }
    public string UploadsLevel { get; }
    /// <summary>The command line way to set the key, for the caption.</summary>
    public string KeyCommand { get; }
}

/// <summary>The dashboard row a lookup or an upload is about.</summary>
public sealed record SampleTarget(int Pid, long Generation, string Name, string ImagePath, string IncidentId, int Score);

/// <summary>What the dialog shows before a file leaves the PC, and what is sent when the person presses Submit.</summary>
public sealed record SubmitPrompt(SampleService Service, SampleTarget Target, SampleSubject Subject, string Title, string Text);

/// <summary>
/// Everything the dashboard's sample actions need from the engine running in this app. The real one is
/// Services/SampleSource.cs; tests pass a fake, so no test reaches a service.
/// </summary>
public interface ISampleSource
{
    /// <summary>The engine's <c>integrations.samples</c>, or null when no engine runs in this app or the bridge is not installed (the actions are then off).</summary>
    SamplesConfig? Config();
    /// <summary>Why <see cref="Config"/> is null, for the tooltip: no engine here, or no antivirus bridge to ask.</summary>
    string WhyNoConfig => NoEngine;
    public const string NoEngine = "Sample lookup works while monitoring runs in this app.";
    /// <summary>SHA-256 and size of a file, read now; null when it cannot be read or is larger than <paramref name="maxBytes"/>.</summary>
    (string Sha256, long Bytes)? Inspect(string path, long maxBytes);
    Task<SampleReport> LookupAsync(SampleSubject subject, Action<string> say);
    Task<SampleReport> SubmitAsync(SampleService service, SampleSubject subject, Action<string> say);
}

/// <summary>
/// "Look up hash" and "Submit sample..." on a dashboard row. A lookup sends the SHA-256 of the row's program file; an
/// upload sends the file, only after <see cref="PrepareSubmitAsync"/> has produced the confirmation and the person has
/// pressed Submit in the dialog. The answer is shown for the row it is about; the engine records it on the incident.
/// </summary>
public sealed class SampleActionsViewModel : ScoutObservable
{
    /// <summary>Who started a request from here, as the event says it.</summary>
    public const string StartedBy = "an analyst in the desktop app";

    private readonly ISampleSource _source;
    private readonly Dictionary<(int Pid, long Generation), (string Text, string Level)> _results = new();
    private SampleTarget? _selected;

    public SampleActionsViewModel(ISampleSource source) => _source = source;

    private bool _isBusy;
    /// <summary>A lookup or an upload is running; the other actions wait.</summary>
    public bool IsBusy { get => _isBusy; private set { if (Set(ref _isBusy, value)) Raise(); } }

    private string _progress = "";
    /// <summary>What is happening now ("Waiting 15 s for a free slot...", "Uploading..."); "" when nothing is.</summary>
    public string Progress { get => _progress; private set => Set(ref _progress, value); }

    /// <summary>The row the dashboard has selected. Its answer, if any, is <see cref="SelectedResult"/>.</summary>
    public void Select(SampleTarget? target)
    {
        _selected = target;
        Raise();
    }

    /// <summary>The last answer for the selected row; "" when it has none.</summary>
    public string SelectedResult => _selected is { } t && _results.TryGetValue((t.Pid, t.Generation), out var r) ? r.Text : "";
    public string SelectedResultLevel => _selected is { } t && _results.TryGetValue((t.Pid, t.Generation), out var r) ? r.Level : "info";
    public bool HasSelectedResult => SelectedResult.Length > 0;

    private static bool HasFile(SampleTarget? t) => t is not null && t.ImagePath.Length > 0 && Path.IsPathFullyQualified(t.ImagePath);

    /// <summary>VirusTotal is on in the running engine and the row has a program file.</summary>
    public bool CanLookUp(SampleTarget? t) => !_isBusy && HasFile(t) && _source.Config()?.VirusTotal.Enabled == true;

    /// <summary>Uploads are allowed in the running engine and the row has a program file.</summary>
    public bool CanSubmit(SampleTarget? t) => !_isBusy && HasFile(t) && _source.Config()?.VirusTotal is { Enabled: true, AllowUpload: true };

    /// <summary>Why the two items are greyed out, or what they do. Shown as their tooltip.</summary>
    public string Hint
    {
        get
        {
            var c = _source.Config();
            if (c is null) return _source.WhyNoConfig;
            if (!c.VirusTotal.Enabled) return "VirusTotal is off. Turn it on in bruce.config.json under integrations.samples.virusTotal (docs/SAMPLE_SUBMISSION.md).";
            if (!HasFile(_selected)) return "This row has no full path to a program file yet, so there is nothing to look up.";
            return c.VirusTotal.AllowUpload
                ? "Look up hash sends only the SHA-256. Submit sample sends the file itself, after you confirm."
                : "Look up hash sends only the SHA-256. Uploads are off (allowUpload is false).";
        }
    }

    /// <summary>Looks the row's program file up by its SHA-256, off the calling thread, and keeps the answer for the row.</summary>
    public async Task LookUpAsync(SampleTarget target)
    {
        if (!CanLookUp(target)) return;
        IsBusy = true;
        Progress = "Reading the file's SHA-256...";
        try
        {
            var facts = await Task.Run(() => _source.Inspect(target.ImagePath, 1L << 30));
            if (facts is null)
            {
                Keep(target, "Not looked up: the program file could not be read (it may be gone, or over 1 GiB).", "watch");
                return;
            }
            Progress = "Asking VirusTotal about the SHA-256...";
            var report = await _source.LookupAsync(Subject(target, facts.Value.Sha256), s => Progress = s);
            Keep(target, Describe(report), Level(report));
        }
        catch (Exception ex)
        {
            Keep(target, "The lookup could not be run: " + ex.Message, "watch");
        }
        finally
        {
            Progress = "";
            IsBusy = false;
        }
    }

    /// <summary>
    /// Reads the row's file and builds the confirmation: the file, its size and SHA-256, the service, and what will be
    /// shared. Null when it cannot be uploaded; the row then says why. Nothing is sent by this.
    /// </summary>
    public async Task<SubmitPrompt?> PrepareSubmitAsync(SampleTarget target)
    {
        if (!CanSubmit(target)) return null;
        var cfg = _source.Config()!;
        long max = cfg.VirusTotal.MaxUploadBytes;
        IsBusy = true;
        Progress = "Reading the file...";
        try
        {
            var facts = await Task.Run(() => _source.Inspect(target.ImagePath, max));
            if (facts is null)
            {
                Keep(target, $"Not submitted: the program file could not be read, or it is larger than maxUploadBytes ({max:N0} bytes).", "watch");
                return null;
            }
            var (sha, bytes) = facts.Value;
            return new SubmitPrompt(SampleService.VirusTotal, target, Subject(target, sha) with { FilePath = target.ImagePath },
                "Submit sample to VirusTotal", SampleConfirmation.Text(SampleService.VirusTotal, target.ImagePath, bytes, sha));
        }
        finally
        {
            Progress = "";
            IsBusy = false;
        }
    }

    /// <summary>The person pressed Cancel. Nothing was sent, and the row says so.</summary>
    public void Cancelled(SubmitPrompt prompt) => Keep(prompt.Target, "Submit cancelled. Nothing was sent.", "info");

    /// <summary>Uploads the confirmed file. Only call this after the person pressed Submit on <paramref name="prompt"/>.</summary>
    public async Task SubmitAsync(SubmitPrompt prompt)
    {
        if (_isBusy) return;
        IsBusy = true;
        Progress = "Uploading to VirusTotal...";
        try
        {
            var report = await _source.SubmitAsync(prompt.Service, prompt.Subject, s => Progress = s);
            Keep(prompt.Target, Describe(report), Level(report));
        }
        catch (Exception ex)
        {
            Keep(prompt.Target, "The upload could not be run: " + ex.Message, "watch");
        }
        finally
        {
            Progress = "";
            IsBusy = false;
        }
    }

    private static SampleSubject Subject(SampleTarget t, string sha) => new()
    {
        Sha256 = sha, FilePath = t.ImagePath, Pid = t.Pid, Generation = t.Generation, ProcessName = t.Name,
        IncidentId = t.IncidentId, Score = t.Score,
    };

    /// <summary>The answer as the row shows it: the summary, the points, and where the full report is.</summary>
    public static string Describe(SampleReport r)
    {
        string text = r.Summary();
        if (r.PointsAdded > 0) text += $" {r.PointsAdded} points were added to this process.";
        if (r.Link.Length > 0 && r.Outcome != SampleOutcome.Refused) text += " Report: " + r.Link;
        return text;
    }

    public static string Level(SampleReport r) => r.Outcome switch
    {
        SampleOutcome.Detected => "threat",
        SampleOutcome.NotFlagged => "safe",
        SampleOutcome.Unknown or SampleOutcome.Pending => "info",
        _ => "watch",
    };

    private void Keep(SampleTarget target, string text, string level)
    {
        if (_results.Count > 512) _results.Clear();
        _results[(target.Pid, target.Generation)] = (text, level);
        Raise();
    }

    private void Raise()
    {
        OnPropertyChanged(nameof(SelectedResult));
        OnPropertyChanged(nameof(SelectedResultLevel));
        OnPropertyChanged(nameof(HasSelectedResult));
        OnPropertyChanged(nameof(Hint));
        Changed?.Invoke();
    }

    /// <summary>Raised when what the two menu items may do could have changed, so the window re-asks its commands.</summary>
    public event Action? Changed;
}
