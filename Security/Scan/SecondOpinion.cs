using System.Collections.Concurrent;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Telemetry;

namespace BruceEDR.Security.Scan;

/// <summary>What <see cref="SecondOpinion"/> needs from its host. Tests fill it with fakes.</summary>
public sealed class SecondOpinionOptions
{
    /// <summary>The current <c>integrations.scan</c>.</summary>
    public required Func<ScanConfig> Config { get; init; }
    /// <summary>Scans one file with every scanner that is switched on.</summary>
    public required Func<string, CancellationToken, FileScanReport> Scan { get; init; }
    /// <summary>Sends one event to every sink.</summary>
    public required Action<BruceEvent> Emit { get; init; }
    /// <summary>
    /// Hands a detection to the engine: pid, profile generation, scanner name, threat name, points. Called on the scan
    /// thread; the host posts it to the detection thread and returns at once.
    /// </summary>
    public required Action<int, long, string, string, int> ReportDetection { get; init; }
    public Func<DateTime> Now { get; init; } = () => DateTime.UtcNow;
    /// <summary>False in tests: nothing runs until <see cref="SecondOpinion.RunPending"/> is called.</summary>
    public bool Background { get; init; } = true;
}

/// <summary>
/// The antivirus second opinion. When a process reaches a verdict, its program file is scanned by the antivirus that
/// is installed, once per file content, and the answer is recorded on the incident as one event. A detection adds
/// <c>integrations.scan.detectedScore</c> to the process once. A clean answer subtracts nothing: a clean scan is not
/// proof. The scan runs on this class's own thread, so it never waits on the detection thread or the response
/// worker and containment never waits for it; a full queue drops the scan, not the verdict.
/// </summary>
public sealed class SecondOpinion : IDisposable
{
    public const string DetectedTrigger = "Antivirus detection";
    public const string ScannedTrigger = "Antivirus scan";
    public const string NotScannedTrigger = "Antivirus scan not done";

    private const int MaxQueued = 256;
    private const int MaxCached = 1024;
    private const int MaxRemembered = 8192;
    /// <summary>A clean answer is asked again after this long: definitions change. A detection is kept.</summary>
    internal static readonly TimeSpan CleanAnswerLife = TimeSpan.FromHours(1);

    private sealed record Request(ProfileSnapshot Snapshot, string Why);

    private readonly SecondOpinionOptions _o;
    private readonly BlockingCollection<Request> _queue = new(MaxQueued);
    private readonly CancellationTokenSource _stop = new();
    private readonly object _gate = new();
    /// <summary>Profiles (pid and generation) a scan was already queued for, so one incident gets one answer.</summary>
    private readonly HashSet<(int Pid, long Generation)> _asked = new();
    private readonly Dictionary<string, (FileScanReport Report, DateTime At)> _cache = new(StringComparer.OrdinalIgnoreCase);
    private Thread? _worker;
    private long _dropped;

    public SecondOpinion(SecondOpinionOptions options)
    {
        _o = options;
        if (!options.Background) return;
        _worker = new Thread(WorkLoop) { IsBackground = true, Name = "Bruce-AvScan" };
        _worker.Start();
    }

    /// <summary>Scans queued and not yet run.</summary>
    public int Pending => _queue.Count;
    /// <summary>Scans thrown away because the queue was full.</summary>
    public long Dropped => Interlocked.Read(ref _dropped);

    /// <summary>
    /// A verdict was raised for this process. Queues a scan of its program file when the second opinion is on and this
    /// process has not been asked about yet. Called on the detection thread: it only looks at the snapshot and queues.
    /// </summary>
    public bool OnVerdict(ProfileSnapshot snapshot)
    {
        ScanConfig cfg;
        try { cfg = _o.Config(); } catch { return false; }
        return cfg.ScansOnVerdict && Queue(snapshot, "second opinion");
    }

    /// <summary>The playbook's ScanWithAntivirus action: the same scan, asked for whatever <c>secondOpinion</c> says.</summary>
    public bool OnPlaybookAction(ProfileSnapshot snapshot) => Queue(snapshot, "playbook action ScanWithAntivirus");

    private bool Queue(ProfileSnapshot s, string why)
    {
        if (s is null || s.Pid <= 0 || _queue.IsAddingCompleted) return false;
        // A bare file name is not a file to scan; the full path arrives with a later event, and a later verdict asks again.
        if (string.IsNullOrEmpty(s.ImagePath) || !Path.IsPathFullyQualified(s.ImagePath)) return false;
        var key = (s.Pid, s.Generation);
        lock (_gate)
        {
            if (_asked.Count >= MaxRemembered) _asked.Clear();
            if (!_asked.Add(key)) return false;
        }
        bool queued;
        try { queued = _queue.TryAdd(new Request(s, why)); }
        catch (InvalidOperationException) { queued = false; }
        if (!queued)
        {
            Interlocked.Increment(ref _dropped);
            lock (_gate) _asked.Remove(key);   // so the next verdict for this process asks again
        }
        return queued;
    }

    private void WorkLoop()
    {
        try
        {
            foreach (var request in _queue.GetConsumingEnumerable(_stop.Token)) Handle(request);
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
    }

    /// <summary>Runs every queued scan on the calling thread. For tests built with <see cref="SecondOpinionOptions.Background"/> false.</summary>
    internal void RunPending()
    {
        while (_queue.TryTake(out var request)) Handle(request);
    }

    private void Handle(Request request)
    {
        try { HandleCore(request); }
        catch (Exception ex)
        {
            try
            {
                _o.Emit(new BruceEvent
                {
                    Level = "ERROR", Category = "system",
                    Message = $"antivirus scan of pid {request.Snapshot.Pid} failed: {ex.GetType().Name}: {ex.Message}"
                });
            }
            catch { }
        }
    }

    private void HandleCore(Request request)
    {
        var s = request.Snapshot;
        var cfg = _o.Config();
        var now = _o.Now();

        // The file is hashed here, on this thread, as it is now: the answer is filed under what was scanned.
        string sha = ScanFiles.Sha256(s.ImagePath, cfg.MaxFileBytes) ?? "";
        if (sha.Length > 0 && !string.IsNullOrEmpty(s.Sha256) && !string.Equals(s.Sha256, sha, StringComparison.OrdinalIgnoreCase))
        {
            Unverified(request, "The file differs from the process image recorded at the verdict.");
            return;
        }
        FileScanReport? report = null;
        bool fromCache = false;
        if (sha.Length > 0)
        {
            lock (_gate)
            {
                if (_cache.TryGetValue(sha, out var hit) &&
                    (hit.Report.Overall == ScanOutcome.Detected || now - hit.At < CleanAnswerLife))
                {
                    report = hit.Report;
                    fromCache = true;
                }
            }
        }
        if (report is null)
        {
            report = _o.Scan(s.ImagePath, _stop.Token);
            // Only a real answer is kept. "Not scanned" and errors are asked again for the next process.
            if (report.Overall is ScanOutcome.Clean or ScanOutcome.Detected)
            {
                // The queue, scanner and cache refer to a path. Verify that they observed the same bytes.
                // A file the antivirus removed after detecting it cannot be read again. The scanner already said which
                // bytes it judged (report.Sha256), so that detection stands; dropping it would let the removal hide it.
                string? after = ScanFiles.Sha256(s.ImagePath, cfg.MaxFileBytes);
                bool removedAfterDetection = after is null && report.Overall == ScanOutcome.Detected;
                if (sha.Length == 0 || !string.Equals(sha, report.Sha256, StringComparison.OrdinalIgnoreCase)
                    || (!removedAfterDetection && !string.Equals(sha, after, StringComparison.OrdinalIgnoreCase)))
                {
                    Unverified(request, "The file changed or could not be verified during scanning. " + report.Summary());
                    return;
                }
                lock (_gate)
                {
                    if (_cache.Count >= MaxCached) _cache.Clear();
                    _cache[sha] = (report, now);
                }
            }
        }

        var detections = report.Detections;
        int points = detections.Count > 0 ? cfg.DetectedScore : 0;
        string who = s.ProcessName.Length > 0 ? $"pid {s.Pid} ({s.ProcessName})" : $"pid {s.Pid}";
        string head = $"{who}: antivirus {request.Why} on {s.ImagePath}" + (sha.Length > 0 ? $" (SHA-256 {sha})" : "") + ": ";
        string cached = fromCache ? " This is the answer from an earlier scan of the same file content." : "";
        string trigger, message;
        if (detections.Count > 0)
        {
            trigger = DetectedTrigger;
            message = head + "DETECTED. " + report.Summary() + "." +
                      (points > 0 ? $" {points} points are added to this process once." : " integrations.scan.detectedScore is 0, so the score is unchanged.") + cached;
        }
        else if (report.Overall == ScanOutcome.Clean)
        {
            trigger = ScannedTrigger;
            message = head + "nothing detected. " + report.Summary() + ". A clean scan is not proof, so the score is unchanged." + cached;
        }
        else
        {
            trigger = NotScannedTrigger;
            message = head + "no scanner gave an answer. " + report.Summary() + ". The score is unchanged.";
        }

        _o.Emit(new BruceEvent
        {
            Level = "ACTION", Category = "response",
            Pid = s.Pid, Process = s.ProcessName, Image = s.ImagePath, Score = s.Score, IncidentId = s.IncidentId,
            ParentPid = s.ParentPid, Sha256 = sha.Length > 0 ? sha : s.Sha256,
            ProcessStartUtc = s.StartSeen ? s.StartedUtc : null,
            Trigger = trigger, Message = message
        });

        if (points > 0)
        {
            var first = detections[0];
            string by = string.Join(" and ", detections.Select(d => d.Provider));
            _o.ReportDetection(s.Pid, s.Generation, by, first.ThreatName, points);
        }
    }

    private void Unverified(Request request, string reason)
    {
        var s = request.Snapshot;
        lock (_gate) _asked.Remove((s.Pid, s.Generation));
        _o.Emit(new BruceEvent
        {
            Level = "ACTION", Category = "response", Trigger = NotScannedTrigger,
            Reasons = new[] { "[+0] Antivirus result unverified. File identity could not be confirmed" },
            Pid = s.Pid, Process = s.ProcessName, Image = s.ImagePath, IncidentId = s.IncidentId,
            Score = s.Score, ParentPid = s.ParentPid, Sha256 = s.Sha256,
            ProcessStartUtc = s.StartSeen ? s.StartedUtc : null,
            Message = $"pid {s.Pid}: {reason} No antivirus result was applied. The score is unchanged."
        });
    }

    public void Dispose()
    {
        try { _queue.CompleteAdding(); } catch { }
        try { _stop.Cancel(); } catch { }
        try { _worker?.Join(TimeSpan.FromSeconds(3)); } catch { }
        _worker = null;
    }
}
