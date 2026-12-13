using System.Collections.Concurrent;
using System.Security.Cryptography;
using BruceEDR.Api;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;

namespace BruceEDR.Security.Samples;

/// <summary>What a lookup or an upload is about: a hash, and where known the file and the process it belongs to.</summary>
public sealed record SampleSubject
{
    /// <summary>Upper-case hex. Required for a lookup; for an upload, the hash the person confirmed.</summary>
    public string Sha256 { get; init; } = "";
    /// <summary>The file, for an upload and for the record; "" for a bare hash.</summary>
    public string FilePath { get; init; } = "";
    public int Pid { get; init; }
    public long Generation { get; init; }
    public string ProcessName { get; init; } = "";
    public string IncidentId { get; init; } = "";
    public int Score { get; init; }
    public int ParentPid { get; init; }
    public DateTime? ProcessStartUtc { get; init; }

    public static SampleSubject From(ProfileSnapshot s, string sha256) => new()
    {
        Sha256 = sha256, FilePath = s.ImagePath, Pid = s.Pid, Generation = s.Generation, ProcessName = s.ProcessName,
        IncidentId = s.IncidentId, Score = s.Score, ParentPid = s.ParentPid, ProcessStartUtc = s.StartSeen ? s.StartedUtc : null,
    };
}

/// <summary>A service's state as the Integrations page and the doctor show it.</summary>
public enum SampleServiceState
{
    /// <summary>Switched off in the config: nothing is sent.</summary>
    Off,
    /// <summary>Switched on, and the key cannot be read (the problem says why): nothing is sent.</summary>
    NoKey,
    /// <summary>Switched on with a readable, private key.</summary>
    Ready,
    /// <summary>This version cannot reach the service at all (UnpacMe).</summary>
    NotAvailable,
}

/// <summary>What <see cref="SampleSubmission"/> needs from its host. Tests fill it with fakes.</summary>
public sealed class SampleSubmissionOptions
{
    /// <summary>The current <c>integrations.samples</c>.</summary>
    public required Func<SamplesConfig> Config { get; init; }
    /// <summary>Sends one event to every sink.</summary>
    public required Action<BruceEvent> Emit { get; init; }
    /// <summary>
    /// Adds points to a process: pid, profile generation, source, label, points. The host's antivirus path
    /// (<see cref="BruceHost.ReportAntivirusDetection"/>), which scores a process once. Null where there is no engine.
    /// </summary>
    public Action<int, long, string, string, int>? ReportDetection { get; init; }
    /// <summary>The transport. Null builds the one <see cref="ApiClient"/> with <see cref="VirusTotalApi.Policy"/>; tests pass a fake.</summary>
    public IApiClient? Api { get; init; }
    /// <summary>The key of a service, or null with the reason. Null reads it with <see cref="SampleKeys.Read(SampleService, SamplesConfig, out string?, Func{string, string?}?, Func{string, string?}?)"/>.</summary>
    public Func<SampleService, SamplesConfig, (string? Key, string? Problem)>? Key { get; init; }
    public Func<DateTime> Now { get; init; } = () => DateTime.UtcNow;
    public Func<TimeSpan, CancellationToken, Task> Delay { get; init; } = (t, ct) => Task.Delay(t, ct);
    /// <summary>False in tests: verdict lookups run only when <see cref="SampleSubmission.RunPending"/> is called.</summary>
    public bool Background { get; init; } = true;
    /// <summary>How long an upload's analysis is polled for before it is reported as not finished.</summary>
    public TimeSpan PollFor { get; init; } = TimeSpan.FromMinutes(5);
    /// <summary>The least time between two polls of one analysis.</summary>
    public TimeSpan PollEvery { get; init; } = TimeSpan.FromSeconds(20);
    /// <summary>How long a lookup started by a person may wait for a free slot in the minute.</summary>
    public TimeSpan MaxWait { get; init; } = TimeSpan.FromMinutes(2);
}

/// <summary>
/// Sample lookup and submission (integrations.samples). Two levels, kept apart: a lookup sends only a SHA-256; an upload
/// sends the file and only ever happens for one file a person picked and confirmed. Every lookup and upload is one event
/// in every sink (service, hash, result, who started it), and never carries the key. A result may add points to the
/// process once, only at or above the threshold, through the antivirus path; nothing here ever takes points away.
/// <para>
/// Verdict lookups (lookupOnVerdict) run on this class's own thread from a bounded queue, so containment never waits for
/// them and a full queue drops the lookup, not the verdict.
/// </para>
/// </summary>
public sealed class SampleSubmission : IDisposable
{
    public const string LookupTrigger = "Sample lookup";
    public const string UploadTrigger = "Sample upload";
    /// <summary>Who started a verdict lookup, as the event says it.</summary>
    public const string ByVerdict = "BruceEDR, automatically on a verdict (integrations.samples.virusTotal.lookupOnVerdict)";

    private const int MaxQueued = 64;
    private const int MaxCached = 2048;
    private const int MaxRemembered = 8192;
    /// <summary>A verdict lookup that said "not flagged" or "unknown" is asked again after this long; a detection is kept.</summary>
    internal static readonly TimeSpan QuietAnswerLife = TimeSpan.FromHours(6);

    private readonly SampleSubmissionOptions _o;
    private readonly IApiClient _api;
    private readonly bool _ownsApi;
    private readonly SampleRateLimiter _limiter;
    private readonly BlockingCollection<ProfileSnapshot> _queue = new(MaxQueued);
    private readonly CancellationTokenSource _stop = new();
    private readonly object _gate = new();
    private readonly HashSet<(int Pid, long Generation)> _asked = new();
    private readonly Dictionary<string, (SampleReport Report, DateTime At)> _cache = new(StringComparer.OrdinalIgnoreCase);
    private Thread? _worker;
    private long _dropped;

    public SampleSubmission(SampleSubmissionOptions options)
    {
        _o = options;
        _ownsApi = options.Api is null;
        _api = options.Api ?? new ApiClient(VirusTotalApi.Policy);
        _limiter = new SampleRateLimiter(options.Now, options.Delay);
        if (!options.Background) return;
        _worker = new Thread(WorkLoop) { IsBackground = true, Name = "Bruce-SampleLookup" };
        _worker.Start();
    }

    /// <summary>Verdict lookups waiting.</summary>
    public int Pending => _queue.Count;
    /// <summary>Verdict lookups thrown away because the queue was full.</summary>
    public long Dropped => Interlocked.Read(ref _dropped);

    /// <summary>Requests counted today (UTC) against VirusTotal's daily limit, in this process.</summary>
    public int UsedToday(SampleService service) => service == SampleService.VirusTotal ? _limiter.UsedToday : 0;

    /// <summary>The service's state now: off, on without a usable key (and why), ready, or not available in this version.</summary>
    public (SampleServiceState State, string Problem) State(SampleService service) => StateOf(service, _o.Config(), KeyOf);

    /// <summary>The state of <paramref name="service"/> under <paramref name="config"/>, reading the key with <paramref name="key"/>. The key never leaves.</summary>
    public static (SampleServiceState State, string Problem) StateOf(SampleService service, SamplesConfig config,
        Func<SampleService, SamplesConfig, (string? Key, string? Problem)>? key = null)
    {
        if (!SampleServices.Enabled(config, service)) return (SampleServiceState.Off, "");
        if (!SampleServices.Available(service)) return (SampleServiceState.NotAvailable, SampleServices.NotAvailableText(service));
        var (k, problem) = (key ?? DefaultKey)(service, config);
        return k is null ? (SampleServiceState.NoKey, problem ?? "the key could not be read") : (SampleServiceState.Ready, "");
    }

    private static (string? Key, string? Problem) DefaultKey(SampleService s, SamplesConfig c)
    {
        string? k = SampleKeys.Read(s, c, out string? problem);
        return (k, problem);
    }

    private (string? Key, string? Problem) KeyOf(SampleService s, SamplesConfig c) => (_o.Key ?? DefaultKey)(s, c);

    // ------------------------------------------------------------------ lookup

    /// <summary>
    /// Looks the hash of <paramref name="subject"/> up at <paramref name="service"/>. Sends only the SHA-256. Refuses,
    /// sending nothing, when the service is off, has no key or a limit is reached. Never throws for a service failure.
    /// </summary>
    public async Task<SampleReport> LookupAsync(SampleService service, SampleSubject subject, string startedBy,
        Action<string>? say = null, CancellationToken ct = default)
    {
        var report = await LookupCoreAsync(service, subject, say, _o.MaxWait, ct).ConfigureAwait(false);
        return Record(report, subject, startedBy, upload: false);
    }

    private async Task<SampleReport> LookupCoreAsync(SampleService service, SampleSubject subject, Action<string>? say, TimeSpan maxWait,
        CancellationToken ct)
    {
        string sha = (subject.Sha256 ?? "").Trim().ToUpperInvariant();
        if (!VirusTotalApi.IsSha256(sha))
            return Refused(service, sha, "there is no SHA-256 to look up (the file could not be read, or the text is not 64 hexadecimal characters)");
        var cfg = _o.Config();
        if (Gate(service, cfg, out string? key) is { } refusal) return Refused(service, sha, refusal);

        if (await _limiter.AcquireAsync(SampleServices.Name(service), cfg.VirusTotal.MinutelyLimit, cfg.VirusTotal.DailyLimit, maxWait, say, ct)
                .ConfigureAwait(false) is { } limit)
            return Refused(service, sha, limit);

        var r = await _api.SendAsync(VirusTotalApi.FileReport(sha, key!), NoVariables, ct).ConfigureAwait(false);
        return FromFileResponse(r, sha, key!, cfg);
    }

    private SampleReport FromFileResponse(ApiResponse r, string sha, string key, SamplesConfig cfg)
    {
        if (r.Completed && r.StatusCode == 404)
            return new SampleReport
            {
                Service = SampleService.VirusTotal, Sha256 = sha, Outcome = SampleOutcome.Unknown, Link = VirusTotalApi.Link(sha),
                Detail = "VirusTotal answered 404: it has no report for this SHA-256. That is unknown, not clean.",
            };
        if (!r.IsSuccess)
            return Failed(sha, VirusTotalApi.Problem(r, key));
        if (r.BodyTruncated || VirusTotalApi.ParseFile(r.BodyText) is not { } facts)
            return Failed(sha, "VirusTotal's answer was not a file report BruceEDR can read");

        bool detected = facts.Malicious >= cfg.VirusTotal.DetectedMinEngines;
        return new SampleReport
        {
            Service = SampleService.VirusTotal, Sha256 = sha,
            Outcome = detected ? SampleOutcome.Detected : SampleOutcome.NotFlagged,
            Malicious = facts.Malicious, Suspicious = facts.Suspicious, Answered = facts.Answered,
            Label = SampleKeys.Scrub(facts.Label, key), Families = facts.Families.Select(f => SampleKeys.Scrub(f, key)).ToArray(),
            FirstSeenUtc = facts.FirstSeenUtc, Link = VirusTotalApi.Link(sha),
            Detail = detected
                ? $"At least {cfg.VirusTotal.DetectedMinEngines} engines (detectedMinEngines) call it malicious."
                : $"Fewer than {cfg.VirusTotal.DetectedMinEngines} engines (detectedMinEngines) call it malicious, so it does not count.",
        };
    }

    /// <summary>Null when <paramref name="service"/> may be asked now, with its key; otherwise why not. Never quotes the key.</summary>
    private string? Gate(SampleService service, SamplesConfig cfg, out string? key)
    {
        key = null;
        string name = SampleServices.Name(service);
        if (!SampleServices.Enabled(cfg, service))
            return $"{name} is switched off ({SampleServices.Section(service)}.enabled is false), so nothing was sent";
        if (!SampleServices.Available(service)) return SampleServices.NotAvailableText(service);
        var (k, problem) = KeyOf(service, cfg);
        if (k is null) return (problem ?? "the key could not be read") + ". Nothing was sent";
        key = k;
        return null;
    }

    // ------------------------------------------------------------------ upload

    /// <summary>
    /// Uploads the file of <paramref name="subject"/> to <paramref name="service"/>, then polls its analysis. The caller
    /// has shown the confirmation and the person said yes: this is the only way a file leaves the PC. Refuses when
    /// uploads are not allowed, the file is too large, or its content is no longer the SHA-256 that was confirmed.
    /// </summary>
    public async Task<SampleReport> SubmitAsync(SampleService service, SampleSubject subject, string startedBy,
        Action<string>? say = null, CancellationToken ct = default)
    {
        var report = await SubmitCoreAsync(service, subject, say, ct).ConfigureAwait(false);
        return Record(report, subject, startedBy, upload: true);
    }

    private async Task<SampleReport> SubmitCoreAsync(SampleService service, SampleSubject subject, Action<string>? say, CancellationToken ct)
    {
        string confirmed = (subject.Sha256 ?? "").Trim().ToUpperInvariant();
        var cfg = _o.Config();
        string name = SampleServices.Name(service);
        if (!SampleServices.AllowUpload(cfg, service))
            return Refused(service, confirmed, $"uploads to {name} are not allowed ({SampleServices.Section(service)}.allowUpload is false), so the file was not sent");
        if (Gate(service, cfg, out string? key) is { } refusal) return Refused(service, confirmed, refusal);
        if (!VirusTotalApi.IsSha256(confirmed))
            return Refused(service, confirmed, "no confirmed SHA-256 came with the request, so the file was not sent");

        long max = SampleServices.MaxUploadBytes(cfg, service);
        if (ReadFile(subject.FilePath, max, out byte[] content, out string problem) is false)
            return Refused(service, confirmed, problem + ", so the file was not sent");
        string sha = Convert.ToHexString(SHA256.HashData(content));
        if (!string.Equals(sha, confirmed, StringComparison.OrdinalIgnoreCase))
            return Refused(service, confirmed, "the file changed after it was confirmed (its SHA-256 is no longer the one shown), so it was not sent. Check it and submit again");

        if (await _limiter.AcquireAsync(name, cfg.VirusTotal.MinutelyLimit, cfg.VirusTotal.DailyLimit, _o.MaxWait, say, ct).ConfigureAwait(false) is { } limit)
            return Refused(service, sha, limit);

        say?.Invoke($"Uploading {content.Length:N0} bytes to {name}...");
        var up = await _api.SendAsync(VirusTotalApi.Upload(Path.GetFileName(subject.FilePath), content, key!), NoVariables, ct).ConfigureAwait(false);
        if (!up.IsSuccess) return Failed(sha, "The upload failed. " + VirusTotalApi.Problem(up, key!));
        string? id = VirusTotalApi.ParseUploadId(up.BodyText);
        if (id is null) return Failed(sha, "VirusTotal took the upload but its answer held no analysis id") with { Uploaded = true };

        // Poll the analysis within the limits until it is completed or the time is up.
        var deadline = _o.Now() + _o.PollFor;
        (string Status, int Malicious, int Suspicious, int Answered)? last = null;
        while (true)
        {
            if (_o.Now() + _o.PollEvery > deadline) break;
            say?.Invoke($"Waiting for {name}'s analysis...");
            await _o.Delay(_o.PollEvery, ct).ConfigureAwait(false);
            var remaining = deadline - _o.Now();
            if (remaining <= TimeSpan.Zero) break;
            if (await _limiter.AcquireAsync(name, cfg.VirusTotal.MinutelyLimit, cfg.VirusTotal.DailyLimit, remaining, say, ct).ConfigureAwait(false) is { } pollLimit)
                return PendingReport(sha, "Polling stopped: " + pollLimit + ".");
            var poll = await _api.SendAsync(VirusTotalApi.Analysis(id, key!), NoVariables, ct).ConfigureAwait(false);
            if (!poll.IsSuccess)
            {
                // A failed poll does not undo the upload: the file is there and the report link will show it.
                return PendingReport(sha, "Polling the analysis failed: " + VirusTotalApi.Problem(poll, key!) + ".");
            }
            last = VirusTotalApi.ParseAnalysis(poll.BodyText);
            if (last is { Status: "completed" }) break;
        }
        if (last is not { Status: "completed" } done)
            return PendingReport(sha, $"It was still {(last?.Status is { Length: > 0 } s ? s : "queued")} after {(int)_o.PollFor.TotalMinutes} minutes. " +
                                "Open the link later, or look the hash up again.");

        // The analysis carries counts only. The file report adds the label, families and first-seen date when the limit allows.
        var counts = new SampleReport
        {
            Service = service, Sha256 = sha, Uploaded = true, Link = VirusTotalApi.Link(sha),
            Malicious = done.Malicious, Suspicious = done.Suspicious, Answered = done.Answered,
            Outcome = done.Malicious >= cfg.VirusTotal.DetectedMinEngines ? SampleOutcome.Detected : SampleOutcome.NotFlagged,
            Detail = "The analysis of the uploaded file is complete.",
        };
        if (await _limiter.AcquireAsync(name, cfg.VirusTotal.MinutelyLimit, cfg.VirusTotal.DailyLimit, _o.MaxWait, say, ct).ConfigureAwait(false) is not null)
            return counts;
        var report = await _api.SendAsync(VirusTotalApi.FileReport(sha, key!), NoVariables, ct).ConfigureAwait(false);
        var full = FromFileResponse(report, sha, key!, cfg);
        return full.Outcome is SampleOutcome.Detected or SampleOutcome.NotFlagged
            ? full with { Uploaded = true, Detail = "The analysis of the uploaded file is complete. " + full.Detail }
            : counts;
    }

    private static SampleReport PendingReport(string sha, string detail) => new()
    {
        Service = SampleService.VirusTotal, Sha256 = sha, Outcome = SampleOutcome.Pending, Uploaded = true,
        Link = VirusTotalApi.Link(sha), Detail = detail,
    };

    /// <summary>Reads the whole file, at most <paramref name="max"/> bytes. False with the reason otherwise.</summary>
    internal static bool ReadFile(string path, long max, out byte[] content, out string problem)
    {
        content = Array.Empty<byte>();
        if (ScanFiles.Problem(path, long.MaxValue, out long length) is { } p) { problem = "the file cannot be read: " + p; return false; }
        if (length > max)
        {
            problem = $"the file is {length:N0} bytes, larger than maxUploadBytes ({max:N0}). Files over VirusTotal's 32 MB direct upload " +
                      "limit are not sent by BruceEDR";
            return false;
        }
        if (!ScanFiles.Read(path, max, out content, out string readProblem))
        {
            problem = readProblem.Contains("maxFileBytes", StringComparison.Ordinal) ? $"the file grew past maxUploadBytes ({max:N0}) while it was read" : "the file cannot be read: " + readProblem;
            return false;
        }
        problem = "";
        return true;
    }

    // ------------------------------------------------------------------ verdicts

    /// <summary>
    /// A verdict was raised for this process. Queues a lookup of its program file's hash when VirusTotal is on and
    /// lookupOnVerdict is true and this process was not asked about yet. Called on the detection thread: it only looks
    /// at the snapshot and queues.
    /// </summary>
    public bool OnVerdict(ProfileSnapshot snapshot)
    {
        SamplesConfig cfg;
        try { cfg = _o.Config(); } catch { return false; }
        if (!cfg.VirusTotal.Enabled || !cfg.VirusTotal.LookupOnVerdict) return false;
        var s = snapshot;
        if (s is null || s.Pid <= 0 || _queue.IsAddingCompleted) return false;
        if (string.IsNullOrEmpty(s.ImagePath) || !Path.IsPathFullyQualified(s.ImagePath)) return false;
        var key = (s.Pid, s.Generation);
        lock (_gate)
        {
            if (_asked.Count >= MaxRemembered) _asked.Clear();
            if (!_asked.Add(key)) return false;
        }
        bool queued;
        try { queued = _queue.TryAdd(s); }
        catch (InvalidOperationException) { queued = false; }
        if (!queued)
        {
            Interlocked.Increment(ref _dropped);
            lock (_gate) _asked.Remove(key);
            SafeEmit(new BruceEvent
            {
                Level = "ACTION", Category = "response", Trigger = LookupTrigger, Pid = s.Pid, Process = s.ProcessName, Image = s.ImagePath,
                IncidentId = s.IncidentId, Score = s.Score,
                Message = $"pid {s.Pid}: VirusTotal lookup dropped: {MaxQueued} lookups are already waiting for the rate limit. The score is unchanged.",
            });
        }
        return queued;
    }

    private void WorkLoop()
    {
        try
        {
            foreach (var s in _queue.GetConsumingEnumerable(_stop.Token)) HandleVerdict(s);
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
    }

    /// <summary>Runs every queued verdict lookup on the calling thread. For tests built with <see cref="SampleSubmissionOptions.Background"/> false.</summary>
    internal void RunPending()
    {
        while (_queue.TryTake(out var s)) HandleVerdict(s);
    }

    private void HandleVerdict(ProfileSnapshot s)
    {
        try
        {
            string sha = ScanFiles.Sha256(s.ImagePath, 1L << 30) ?? "";
            if (sha.Length > 0 && !string.IsNullOrEmpty(s.Sha256) && !string.Equals(sha, s.Sha256, StringComparison.OrdinalIgnoreCase))
                sha = "";   // the file on disk is no longer the image of the verdict; nothing to ask about
            var subject = SampleSubject.From(s, sha);
            SampleReport? cached = null;
            var now = _o.Now();
            lock (_gate)
            {
                if (sha.Length > 0 && _cache.TryGetValue(sha, out var hit) &&
                    (hit.Report.Outcome == SampleOutcome.Detected || now - hit.At < QuietAnswerLife))
                    cached = hit.Report;
            }
            // A verdict lookup waits at most until the minute frees up: it is background work, and the queue keeps the rest.
            var report = cached ?? LookupCoreAsync(SampleService.VirusTotal, subject, null, TimeSpan.FromMinutes(1), _stop.Token)
                .GetAwaiter().GetResult();
            if (cached is null && report.Outcome is SampleOutcome.Detected or SampleOutcome.NotFlagged or SampleOutcome.Unknown)
            {
                lock (_gate)
                {
                    if (_cache.Count >= MaxCached) _cache.Clear();
                    _cache[report.Sha256] = (report, now);
                }
            }
            if (report.Outcome is SampleOutcome.Refused or SampleOutcome.Failed)
                lock (_gate) _asked.Remove((s.Pid, s.Generation));   // the next verdict for this process may ask again
            Record(report, subject, ByVerdict, upload: false,
                note: cached is null ? "" : " This is the answer from an earlier lookup of the same file content; it was not asked again.");
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            SafeEmit(new BruceEvent
            {
                Level = "ERROR", Category = "system",
                Message = $"VirusTotal lookup for pid {s.Pid} failed: {ex.GetType().Name}",
            });
        }
    }

    // ------------------------------------------------------------------ record

    /// <summary>
    /// The one event per lookup or upload, and the points. Points only for a detection at or above the threshold, about
    /// a process the engine follows, and never negative: a clean or unknown answer changes no score.
    /// </summary>
    private SampleReport Record(SampleReport report, SampleSubject subject, string startedBy, bool upload, string note = "")
    {
        var cfg = SafeConfig();
        int points = 0;
        if (report.Outcome == SampleOutcome.Detected && subject.Pid > 0 && cfg is not null && cfg.VirusTotal.DetectedScore > 0 &&
            report.Malicious >= cfg.VirusTotal.DetectedMinEngines && _o.ReportDetection is { } add)
        {
            points = cfg.VirusTotal.DetectedScore;
            string label = report.Label.Length > 0 ? report.Label : report.Families.FirstOrDefault() ?? "malicious";
            try { add(subject.Pid, subject.Generation, $"VirusTotal ({report.Malicious} of {report.Answered} engines)", label, points); }
            catch { points = 0; }
        }
        report = report with { PointsAdded = points };

        string who = subject.Pid > 0 ? (subject.ProcessName.Length > 0 ? $"pid {subject.Pid} ({subject.ProcessName})" : $"pid {subject.Pid}") : "";
        string what = upload ? $"{SampleServices.Name(report.Service)} upload" : $"{SampleServices.Name(report.Service)} hash lookup";
        string about = subject.FilePath.Length > 0 ? $" of {subject.FilePath}" : "";
        string hash = report.Sha256.Length > 0 ? $" (SHA-256 {report.Sha256})" : "";
        string scoreText = points > 0 ? $" {points} points are added to this process once."
            : report.Outcome == SampleOutcome.Detected && subject.Pid > 0 && cfg?.VirusTotal.DetectedScore == 0 ? " detectedScore is 0, so the score is unchanged."
            : subject.Pid > 0 ? " The score is unchanged." : "";
        string link = report.Link.Length > 0 && report.Outcome != SampleOutcome.Refused ? $" Report: {report.Link}" : "";
        string message = (who.Length > 0 ? who + ": " : "") + what + about + hash + ": " + report.Summary() + note + scoreText + link +
                         $" Started by: {startedBy}.";

        SafeEmit(new BruceEvent
        {
            Level = "ACTION", Category = "response",
            Trigger = upload ? UploadTrigger : LookupTrigger,
            Pid = subject.Pid, Process = subject.ProcessName, Image = subject.FilePath, Score = subject.Score,
            IncidentId = subject.IncidentId, ParentPid = subject.ParentPid, ProcessStartUtc = subject.ProcessStartUtc,
            Sha256 = report.Sha256,
            Reasons = points > 0 ? new[] { $"[+{points}] VirusTotal: {report.EngineLine()}" } : Array.Empty<string>(),
            Message = message,
        });
        return report;
    }

    private SamplesConfig? SafeConfig()
    {
        try { return _o.Config(); } catch { return null; }
    }

    private void SafeEmit(BruceEvent e)
    {
        try { _o.Emit(e); } catch { /* a sink must not break a lookup */ }
    }

    private static SampleReport Refused(SampleService service, string sha, string why)
        => new() { Service = service, Sha256 = VirusTotalApi.IsSha256(sha) ? sha : "", Outcome = SampleOutcome.Refused, Detail = Sentence(why) };

    private static SampleReport Failed(string sha, string why)
        => new() { Service = SampleService.VirusTotal, Sha256 = sha, Outcome = SampleOutcome.Failed, Link = VirusTotalApi.Link(sha), Detail = Sentence(why) };

    private static string Sentence(string s) => s.EndsWith('.') ? s : s + ".";

    private static readonly IReadOnlyDictionary<string, string> NoVariables = new Dictionary<string, string>();

    public void Dispose()
    {
        try { _queue.CompleteAdding(); } catch { }
        try { _stop.Cancel(); } catch { }
        try { _worker?.Join(TimeSpan.FromSeconds(3)); } catch { }
        _worker = null;
        if (_ownsApi) _api.Dispose();
    }
}
