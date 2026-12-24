using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Telemetry;

namespace BruceEDR.Monitoring;

/// <summary>What a Microsoft Defender event says happened.</summary>
public enum DefenderEventKind
{
    /// <summary>Defender found malware or unwanted software (events 1006, 1116), or suspicious behaviour (1015).</summary>
    Detected,
    /// <summary>Defender acted on a detection: cleaned, quarantined, removed, blocked or allowed it (1007, 1117).</summary>
    ActionTaken,
    /// <summary>Defender tried to act and could not (1008, 1118, 1119). The threat may still be there.</summary>
    ActionFailed
}

/// <summary>One Microsoft Defender detection or action event, parsed.</summary>
public sealed record DefenderDetection
{
    public required int EventId { get; init; }
    public required DefenderEventKind Kind { get; init; }
    public DateTime TimeUtc { get; init; }
    public string ThreatName { get; init; } = "";
    public string ThreatId { get; init; } = "";
    /// <summary>Low, Moderate, High or Severe, in Defender's own word.</summary>
    public string Severity { get; init; } = "";
    public string Category { get; init; } = "";
    /// <summary>Defender's id for the detection; the detection event and its action events share it.</summary>
    public string DetectionId { get; init; } = "";
    /// <summary>The Path field as Defender wrote it: one or more resources such as <c>file:_C:\x\a.exe</c>.</summary>
    public string RawPath { get; init; } = "";
    /// <summary>The files among those resources, as full paths.</summary>
    public IReadOnlyList<string> Files { get; init; } = Array.Empty<string>();
    /// <summary>The processes among those resources, with the start time Defender gave.</summary>
    public IReadOnlyList<(int Pid, DateTime? StartedUtc)> Processes { get; init; } = Array.Empty<(int, DateTime?)>();
    /// <summary>The pids among <see cref="Processes"/> that are named only for having fetched a file (a browser's download).</summary>
    public IReadOnlyCollection<int> Openers { get; init; } = Array.Empty<int>();
    /// <summary>The program that was handling the file, as a full path; empty when Defender wrote "Unknown".</summary>
    public string ProcessPath { get; init; } = "";
    public string User { get; init; } = "";
    /// <summary>What Defender did, for an action event: Quarantine, Remove, Clean, Block, Allow, No action.</summary>
    public string Action { get; init; } = "";
    /// <summary>Which part of Defender saw it: Real-Time Protection, AMSI, IOAV, a scan.</summary>
    public string DetectionSource { get; init; } = "";
    /// <summary>The error text of a failed action.</summary>
    public string Error { get; init; } = "";
}

/// <summary>An event as it came from the log: its id, its time and its named data fields.</summary>
public sealed record DefenderRawEvent(int EventId, DateTime TimeUtc, IReadOnlyDictionary<string, string> Data);

/// <summary>
/// Reads the Microsoft Defender events BruceEDR uses. The ids and their meaning are Microsoft's
/// ("Review event logs and error codes to troubleshoot issues with Microsoft Defender Antivirus" on Microsoft Learn):
/// 1006 and 1116 malware detected, 1015 suspicious behaviour detected, 1007 and 1117 action taken, 1008 and 1118
/// action failed, 1119 action failed critically. Everything here is plain parsing, so it is tested without a log.
/// </summary>
public static class DefenderEventParser
{
    public const string LogName = "Microsoft-Windows-Windows Defender/Operational";

    public static readonly IReadOnlyList<int> EventIds = new[] { 1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119 };

    /// <summary>The XPath filter that selects exactly <see cref="EventIds"/> from the log.</summary>
    public static string Query => "*[System[(" + string.Join(" or ", EventIds.Select(id => "EventID=" + id)) + ")]]";

    public static DefenderEventKind? KindOf(int eventId) => eventId switch
    {
        1006 or 1015 or 1116 => DefenderEventKind.Detected,
        1007 or 1117 => DefenderEventKind.ActionTaken,
        1008 or 1118 or 1119 => DefenderEventKind.ActionFailed,
        _ => null
    };

    /// <summary>The detection an event describes, or null for an event that is not one of <see cref="EventIds"/>.</summary>
    public static DefenderDetection? Parse(DefenderRawEvent e)
    {
        if (KindOf(e.EventId) is not { } kind) return null;
        string Field(params string[] names)
        {
            foreach (var name in names)
                if (e.Data.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value)) return Clean(value);
            return "";
        }

        string rawPath = Field("Path", "Target File Name");
        var (files, processes) = ParseResources(rawPath, out var openers);
        string process = Field("Process Name");
        return new DefenderDetection
        {
            EventId = e.EventId,
            Kind = kind,
            TimeUtc = e.TimeUtc,
            ThreatName = Field("Threat Name", "Name"),
            ThreatId = Field("Threat ID", "ID"),
            Severity = Field("Severity Name", "Severity"),
            Category = Field("Category Name", "Category"),
            DetectionId = Field("Detection ID"),
            RawPath = rawPath,
            Files = files,
            Processes = processes,
            Openers = openers,
            ProcessPath = Path.IsPathFullyQualified(process) ? process : "",
            User = Field("Detection User", "Remediation User", "User"),
            Action = Field("Action Name", "Action"),
            DetectionSource = Field("Source Name", "Detection Source"),
            Error = kind == DefenderEventKind.ActionFailed ? Field("Error Description") : ""
        };
    }

    // pid:1234 with, in a process resource, ProcessStart:<Windows file time>.
    private static readonly Regex PidPattern = new(@"\bpid:(\d{1,10})(?:,ProcessStart:(\d{1,20}))?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// The files and processes in Defender's Path field. It lists resources separated by semicolons, each a kind, the
    /// two characters <c>:_</c>, and a value: <c>file:_C:\x\a.exe</c>, <c>containerfile:_C:\x\a.zip</c>,
    /// <c>file:_C:\x\a.zip->inner.exe</c>, <c>process:_pid:1234,ProcessStart:133...</c>, <c>behavior:_pid:1234:...</c>,
    /// <c>webfile:_C:\x\a.exe|http://...|pid:1234,ProcessStart:...</c>. Kinds this does not know are left in the raw text.
    /// </summary>
    public static (IReadOnlyList<string> Files, IReadOnlyList<(int Pid, DateTime? StartedUtc)> Processes) ParseResources(string? path)
        => ParseResources(path, out _);

    /// <param name="path">Defender's Path field.</param>
    /// <param name="openers">The pids named only by a <c>webfile</c>: the program that fetched the file, not what was detected.</param>
    internal static (IReadOnlyList<string> Files, IReadOnlyList<(int Pid, DateTime? StartedUtc)> Processes) ParseResources(string? path, out IReadOnlyCollection<int> openers)
    {
        var fetched = new HashSet<int>();
        var detected = new HashSet<int>();
        openers = fetched;
        var files = new List<string>();
        var processes = new List<(int, DateTime?)>();
        foreach (var part in (path ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int mark = part.IndexOf(":_", StringComparison.Ordinal);
            if (mark <= 0) continue;
            string kind = part[..mark].Trim().ToLowerInvariant();
            string value = part[(mark + 2)..].Trim();
            if (kind is "file" or "containerfile" or "webfile")
            {
                // An archive member is written container->member, a web file as path|url|process: the file on disk is first.
                string file = value.Split(new[] { "->", "|" }, 2, StringSplitOptions.None)[0].Trim();
                if (Path.IsPathFullyQualified(file) && !files.Contains(file, StringComparer.OrdinalIgnoreCase) && files.Count < MaxResources)
                    files.Add(file);
            }
            if (kind is "process" or "behavior" or "webfile")
            {
                var m = PidPattern.Match(value);
                if (!m.Success || !int.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int pid) || pid <= 4) continue;
                if (kind != "webfile") { detected.Add(pid); fetched.Remove(pid); }
                else if (!detected.Contains(pid)) fetched.Add(pid);
                DateTime? started = null;
                if (m.Groups[2].Success && long.TryParse(m.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out long fileTime))
                {
                    try { started = DateTime.FromFileTimeUtc(fileTime); }
                    catch (ArgumentOutOfRangeException) { started = null; }
                }
                if (!processes.Any(p => p.Item1 == pid) && processes.Count < MaxResources) processes.Add((pid, started));
            }
        }
        return (files, processes);
    }

    /// <summary>Most files or processes taken from one event; a scan of a large archive can list hundreds.</summary>
    internal const int MaxResources = 16;

    /// <summary>
    /// The named data fields of an event's XML (<c>&lt;EventData&gt;&lt;Data Name="Threat Name"&gt;...&lt;/Data&gt;</c>).
    /// Empty when the text is not an event.
    /// </summary>
    public static IReadOnlyDictionary<string, string> ReadEventData(string? eventXml)
    {
        var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(eventXml)) return data;
        try
        {
            var doc = new XmlDocument { XmlResolver = null };
            using (var reader = XmlReader.Create(new StringReader(eventXml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
                doc.Load(reader);
            foreach (XmlNode node in doc.GetElementsByTagName("Data"))
            {
                string? name = node.Attributes?["Name"]?.Value;
                if (!string.IsNullOrEmpty(name)) data[name] = node.InnerText ?? "";
            }
        }
        catch (XmlException) { /* not an event: no fields */ }
        return data;
    }

    /// <summary>Text from the log, made safe to put on one log line: control characters out, length capped.</summary>
    internal static string Clean(string value)
    {
        var chars = value.Trim().Select(c => char.IsControl(c) ? ' ' : c).ToArray();
        string text = new string(chars);
        return text.Length <= MaxFieldChars ? text : text[..MaxFieldChars] + "...";
    }

    internal const int MaxFieldChars = 1024;

    /// <summary>One sentence for the log and the event's message.</summary>
    public static string Describe(DefenderDetection d)
    {
        string threat = d.ThreatName.Length > 0 ? d.ThreatName : "a threat";
        string severity = d.Severity.Length > 0 ? $" ({d.Severity})" : "";
        string where = d.Files.Count > 0 ? " in " + d.Files[0] + (d.Files.Count > 1 ? $" and {d.Files.Count - 1} more" : "")
            : d.RawPath.Length > 0 ? " in " + d.RawPath : "";
        string by = d.ProcessPath.Length > 0 ? $"; the program handling it was {d.ProcessPath}" : "";
        return d.Kind switch
        {
            DefenderEventKind.Detected => $"Microsoft Defender detected {threat}{severity}{where}{by}",
            DefenderEventKind.ActionTaken => $"Microsoft Defender acted on {threat}{severity}{where}: {(d.Action.Length > 0 ? d.Action : "action not named")}",
            _ => $"Microsoft Defender could NOT act on {threat}{severity}{where}" +
                 (d.Action.Length > 0 ? $" (tried: {d.Action})" : "") + (d.Error.Length > 0 ? $": {d.Error}" : "") +
                 "; the threat may still be on this PC"
        };
    }
}

/// <summary>The Defender log is not there to read: Defender was removed, or another antivirus replaced it.</summary>
public sealed class DefenderLogUnavailableException : Exception
{
    public DefenderLogUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>
/// Where Defender's events come from. Windows' event log on a live PC; a test hands in its own, so no test depends
/// on Defender being installed where it runs.
/// </summary>
public interface IDefenderEventSource
{
    /// <summary>
    /// Starts delivering events written from now on. Throws <see cref="DefenderLogUnavailableException"/> when the
    /// log does not exist or may not be read. <paramref name="onFault"/> is called when delivery stops by itself.
    /// Dispose the result to stop.
    /// </summary>
    IDisposable Subscribe(Action<DefenderRawEvent> onEvent, Action<Exception> onFault);
}

/// <summary>A live subscription to <see cref="DefenderEventParser.LogName"/>. It only reads.</summary>
internal sealed class WindowsDefenderEventSource : IDefenderEventSource
{
    public IDisposable Subscribe(Action<DefenderRawEvent> onEvent, Action<Exception> onFault)
    {
        EventLogWatcher? watcher = null;
        try
        {
            watcher = new EventLogWatcher(new EventLogQuery(DefenderEventParser.LogName, PathType.LogName, DefenderEventParser.Query));
            watcher.EventRecordWritten += (_, args) =>
            {
                if (args.EventException is { } fault) { onFault(fault); return; }
                using var record = args.EventRecord;
                if (record is null) return;
                onEvent(new DefenderRawEvent(record.Id, (record.TimeCreated ?? DateTime.Now).ToUniversalTime(),
                    DefenderEventParser.ReadEventData(record.ToXml())));
            };
            watcher.Enabled = true;
            return watcher;
        }
        catch (EventLogNotFoundException ex)
        {
            watcher?.Dispose();
            throw new DefenderLogUnavailableException("this PC has no Microsoft Defender event log (Defender is not installed, or was removed)", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            watcher?.Dispose();
            throw new DefenderLogUnavailableException("the Microsoft Defender event log may not be read by this account", ex);
        }
        catch (EventLogException ex)
        {
            watcher?.Dispose();
            throw new DefenderLogUnavailableException("the Microsoft Defender event log could not be opened: " + ex.Message, ex);
        }
    }
}

/// <summary>
/// Turns Microsoft Defender's own detections into BruceEDR events. Defender writes each detection, and what it did
/// about it, to its Operational log; this reads those as they are written and
/// hands every one to the core as a detection event (which the core logs through every sink, so a SIEM that already receives
/// BruceEDR gets Defender's verdicts in the same stream, with the same host and time base);
/// and hands every detection on as an <see cref="ExternalDetection"/>, which the antivirus bridge turns into points for the
/// processes it is about, with <c>integrations.defenderEvents.score</c>, through the core's ingest-detection.
///
/// It reads and nothing else: no Defender setting, exclusion or quarantine item is touched. Where the log does not
/// exist (Defender removed, a third-party antivirus in its place) the monitor says so once, quietly, and is not
/// counted as a monitor that failed.
/// </summary>
public sealed class DefenderEventMonitor : IDisposable, IMonitorHealth
{
    public const string HealthName = "Microsoft Defender event log";
    /// <summary>The Trigger of every event this monitor sends, for a SIEM rule or a filter to match.</summary>
    public const string Trigger = "Microsoft Defender detection";
    public const string RuleId = "integration-defender-detection";
    internal const int MaxResubscribes = 3;

    private readonly Action<ExternalDetection> _report;
    private readonly DefenderEventOutput _log;
    private readonly IDefenderEventSource _source;
    private readonly Func<int> _score;
    private readonly SignalDeduplicator _dedupe;
    private readonly object _gate = new();
    private IDisposable? _subscription;
    private int _resubscribes;
    private bool _disposed;
    private volatile MonitorHealth _health = new(HealthName, MonitorState.Running, "", null, false);
    private long _seen;

    /// <param name="report">Hands a detection on, to be scored for the processes it is about.</param>
    /// <param name="log">Where the monitor's events and its own log lines go.</param>
    /// <param name="score">Points per process, read per event so a config reload applies.</param>
    /// <param name="source">Null reads the live event log.</param>
    public DefenderEventMonitor(Action<ExternalDetection> report, DefenderEventOutput log, Func<int> score,
        IDefenderEventSource? source = null, IClock? clock = null)
    {
        _report = report;
        _log = log;
        _score = score;
        _source = source ?? new WindowsDefenderEventSource();
        // Defender can write the same event again each time the file is touched before it is removed.
        _dedupe = new SignalDeduplicator(clock ?? SystemClock.Instance, TimeSpan.FromMinutes(1));
    }

    public MonitorHealth Health => _health;

    /// <summary>Defender events handled since start.</summary>
    public long EventsSeen => Interlocked.Read(ref _seen);

    /// <summary>
    /// Starts reading. Throws <see cref="DefenderLogUnavailableException"/> when there is no log to read, which the
    /// host reports as "not available", not as a failure.
    /// </summary>
    public void Start()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _subscription = _source.Subscribe(OnEvent, OnFault);
        }
    }

    private void OnEvent(DefenderRawEvent raw)
    {
        try { Handle(raw); }
        catch (Exception ex) { _log.Error("Microsoft Defender event handler", ex); }
    }

    internal void Handle(DefenderRawEvent raw)
    {
        if (DefenderEventParser.Parse(raw) is not { } d) return;
        Interlocked.Increment(ref _seen);
        string key = d.EventId + "|" + (d.DetectionId.Length > 0 ? d.DetectionId : d.ThreatName + "|" + d.RawPath) + "|" + d.Action;
        lock (_gate)
            if (!_dedupe.ShouldEmit(key)) return;

        _log.Finding(ToEvent(d), d.Kind != DefenderEventKind.ActionTaken);

        // Only the detection itself scores. Its action events describe the same detection.
        if (d.Kind != DefenderEventKind.Detected) return;
        // A detection Defender raised while BruceEDR itself handed it the file (the antivirus second opinion, through
        // AMSI) is the same finding the second opinion already scored. The event above still reaches every sink.
        if (IsOwnProgram(d.ProcessPath)) return;
        int points;
        try { points = _score(); } catch { points = 0; }
        if (points <= 0) return;
        _report(new ExternalDetection
        {
            Source = "Microsoft Defender",
            Threat = d.ThreatName,
            Id = d.DetectionId,
            Points = points,
            RuleId = RuleId,
            Files = d.Files,
            Processes = d.Processes,
            Openers = d.Openers,
            ActingImage = d.ProcessPath,
            TimeUtc = d.TimeUtc
        });
    }

    /// <summary>Path of this program, so a detection raised by its own scan is not scored twice. Tests set it.</summary>
    internal string OwnProgramPath { get; set; } = Environment.ProcessPath ?? "";

    private bool IsOwnProgram(string path)
        => path.Length > 0 && OwnProgramPath.Length > 0 && string.Equals(path, OwnProgramPath, StringComparison.OrdinalIgnoreCase);

    /// <summary>The event every sink receives for one Defender event.</summary>
    internal static BruceEvent ToEvent(DefenderDetection d)
    {
        var facts = new List<string>();
        void Fact(string name, string value) { if (value.Length > 0) facts.Add(name + ": " + value); }
        Fact("threat", d.ThreatName);
        Fact("severity", d.Severity);
        Fact("category", d.Category);
        Fact("path", d.RawPath);
        Fact("program", d.ProcessPath);
        Fact("action", d.Action);
        Fact("error", d.Error);
        Fact("seen by", d.DetectionSource);
        Fact("defender threat id", d.ThreatId);
        Fact("defender detection id", d.DetectionId);
        facts.Add("defender event id: " + d.EventId.ToString(CultureInfo.InvariantCulture));
        return new BruceEvent
        {
            TimeUtc = d.TimeUtc,
            Pid = d.Processes.Count > 0 ? d.Processes[0].Pid : 0,
            Process = d.ProcessPath.Length > 0 ? Path.GetFileName(d.ProcessPath) : "",
            Image = d.Files.Count > 0 ? d.Files[0] : d.ProcessPath,
            Trigger = Trigger,
            Message = DefenderEventParser.Describe(d),
            Reasons = facts,
            RuleIds = new[] { RuleId },
            User = d.User
        };
    }

    // The subscription ended by itself (the event log service restarted, the channel was cleared or disabled).
    private void OnFault(Exception fault)
    {
        lock (_gate)
        {
            if (_disposed || _health.State == MonitorState.Down) return;
            try { _subscription?.Dispose(); } catch { }
            _subscription = null;
            string why = $"{fault.GetType().Name}: {fault.Message}";
            if (++_resubscribes > MaxResubscribes)
            {
                Down($"{HealthName} stopped and was not reopened after {MaxResubscribes} attempts ({why})");
                return;
            }
            try
            {
                _subscription = _source.Subscribe(OnEvent, OnFault);
                _log.Warn($"{HealthName} stopped ({why}) and was reopened (attempt {_resubscribes} of {MaxResubscribes}); " +
                          "a Defender detection written in between was not read");
            }
            catch (Exception ex)
            {
                Down($"{HealthName} stopped ({why}) and could not be reopened ({ex.Message})");
            }
        }
    }

    private void Down(string problem)
    {
        _health = new MonitorHealth(HealthName, MonitorState.Down, problem, DateTime.UtcNow, false);
        _log.Error(problem + ". Microsoft Defender's detections are not read until the antivirus bridge opens the log again.");
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            try { _subscription?.Dispose(); } catch { }
            _subscription = null;
        }
    }
}

/// <summary>
/// What <see cref="DefenderEventMonitor"/> says and where: a finding is an event for the core to log through every sink, the rest are
/// lines of the bridge's own log. Plain delegates, so a test collects them and the bridge sends them over the hub.
/// </summary>
public sealed class DefenderEventOutput
{
    /// <summary>A detection event; <c>warning</c> is false for a follow-up that needs no one's attention (Defender removed the threat).</summary>
    public required Action<BruceEvent, bool> Finding { get; init; }
    public Action<string> Info { get; init; } = _ => { };
    public Action<string> Warn { get; init; } = _ => { };
    public Action<string> ErrorLine { get; init; } = _ => { };

    public void Error(string message) => ErrorLine(message);
    public void Error(string context, Exception ex) => ErrorLine($"{context}: {ex.GetType().Name}: {ex.Message}");
}
