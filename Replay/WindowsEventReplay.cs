using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using BruceEDR.Core;
using BruceEDR.Monitoring;

namespace BruceEDR.Replay;

/// <summary>
/// What reading a Windows event recording gave: the scenario to replay, and an account of every event that did not
/// become a signal. Nothing is dropped without being counted here.
/// </summary>
public sealed record WindowsEventImport
{
    /// <summary>The recording as a replay scenario: the same shape a <c>.jsonl</c> scenario loads into, with no expectations.</summary>
    public required TraceScenario Scenario { get; init; }

    /// <summary>Windows events read from the file, whatever became of them.</summary>
    public int EventsRead { get; init; }

    /// <summary>Events that became no signal, by reason: BruceEDR has no signal for them, or the live monitors leave them out too.</summary>
    public IReadOnlyDictionary<string, int> Skipped { get; init; } = new Dictionary<string, int>();

    public int SkippedCount => Skipped.Values.Sum();

    /// <summary>
    /// Problems with the file: an event that could not be read, or one that lacks a field it needs. Unlike a skip, each one
    /// is something the recording says that the replay does not, so the self-test counts them as failures.
    /// </summary>
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Process stops added because a pid passed to a process with another Sysmon ProcessGuid while the recording held no
    /// stop (event 5) for the first one. Without them the engine would take the two processes for one.
    /// </summary>
    public int InferredStops { get; init; }

    /// <summary>
    /// Processes that ran before the recording began (or whose start it left out) and are known only because a process start names
    /// them as its parent. Each is replayed as the live agent is told of a process that was already running: who it is, never scored.
    /// </summary>
    public int RunningParents { get; init; }

    /// <summary>
    /// How far the export's own event times (TimeCreated, <c>@timestamp</c>) were found off Sysmon's UtcTime and taken off
    /// the events timed only by them; zero when they agree. See <see cref="WindowsEventReplay"/>.
    /// </summary>
    public TimeSpan ClockCorrection { get; init; }

    internal bool UsedWindows1252 { get; init; }

    private static string Hours(TimeSpan t)
        => (t < TimeSpan.Zero ? "-" : "+") + t.Duration().ToString(@"h\:mm\:ss", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Plain lines for a person: how many events were read, what became of them and why.</summary>
    public IReadOnlyList<string> Notes()
    {
        var lines = new List<string>
        {
            $"{EventsRead} Windows event(s) read, {Scenario.Events.Count} signal(s) to replay, {SkippedCount} skipped"
        };
        foreach (var kv in Skipped.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key, StringComparer.Ordinal))
            lines.Add($"skipped {kv.Value}: {kv.Key}");
        if (InferredStops > 0)
            lines.Add($"{InferredStops} process stop(s) inferred: a pid passed to another process (a new Sysmon ProcessGuid) " +
                      "and the recording has no stop for the first one");
        if (RunningParents > 0)
            lines.Add($"{RunningParents} parent process(es) that ran before the recording began, or whose start it left out, named by the process " +
                      "starts they made: replayed as already running, never scored");
        if (ClockCorrection != TimeSpan.Zero)
            lines.Add($"the export's event times are {Hours(ClockCorrection)} off Sysmon's UtcTime; events timed only by them " +
                      "(such as Security events) were moved back by that much");
        if (UsedWindows1252)
            lines.Add("Undeclared event XML contained invalid UTF-8 and was read as Windows-1252. Check names and paths against the source or use the original .evtx.");
        return lines;
    }
}

/// <summary>
/// Reads Windows event recordings into replay scenarios: <c>.evtx</c> files (through Windows' own event log API),
/// Sysmon and Security events exported as XML (<c>wevtutil qe ... /f:xml</c>, or Get-WinEvent's ToXml), and the JSON
/// lines the OTRF Security-Datasets (Mordor) ship, plain or inside a <c>.zip</c>. Every source goes through one mapper, so
/// the event mapping and the process identity rules are the same whichever file a recording came in.
/// </summary>
/// <remarks>
/// <para>What becomes a signal, and with which fields, is described on <see cref="Mapper"/>. The field names come from
/// the Sysmon schema (<c>sysmon -s</c>) and the Security 4688 page on Microsoft Learn.</para>
/// <para>The clock is the recording's own: each event plays at the time it says it happened (Sysmon's <c>UtcTime</c>,
/// otherwise the event's <c>TimeCreated</c>, or <c>@timestamp</c> in a JSON export), truncated to the millisecond.
/// Events are put in time order, ties broken by channel, record id and position in the file, so the same file always
/// replays in the same order and gives the same verdicts. Offset 0 is the first event.</para>
/// <para>One replay is one computer and at most 30 days (<see cref="OneComputer"/>, <see cref="OneStretch"/>). What that leaves
/// out is counted with the other skipped events.</para>
/// </remarks>
public static class WindowsEventReplay
{
    public const string SysmonProvider = "Microsoft-Windows-Sysmon";
    public const string SysmonChannel = "Microsoft-Windows-Sysmon/Operational";
    public const string SecurityProvider = "Microsoft-Windows-Security-Auditing";

    /// <summary>Most events read from one file. A larger recording is read up to here, with a warning.</summary>
    public const int MaxEvents = 1_000_000;

    /// <summary>
    /// Most bytes unpacked from one <c>.zip</c>, all its files together: what was read is kept in memory, and a small archive can
    /// hold any number of files that unpack to gigabytes. A file that does not fit in what is left is refused, not read in part.
    /// </summary>
    public const long MaxZipBytes = 512L * 1024 * 1024;

    /// <summary>Longest JSON line read, in characters. A Windows event is 64 KB at most, so a longer line is not one.</summary>
    private const int MaxJsonLine = 16 * 1024 * 1024;

    /// <summary>The detail of a stop that was inferred rather than recorded.</summary>
    public const string InferredStopDetail = "inferred: the pid passed to another process and the recording has no stop for this one";

    private const int MaxWarnings = 50;

    /// <summary>How deep the elements inside one event may nest. Windows' own events use a handful of levels.</summary>
    private const int MaxEventDepth = 32;

    private static readonly XmlReaderSettings XmlSettings = new()
    {
        // A recording is a file someone handed you: no DTD, no external entity, nothing fetched.
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        ConformanceLevel = ConformanceLevel.Fragment,   // wevtutil without /e: writes <Event> after <Event> with no root
        IgnoreComments = true,
        IgnoreProcessingInstructions = true,
        IgnoreWhitespace = true
    };

    /// <summary>True for the file kinds this class reads: .evtx, .xml, .json and .zip.</summary>
    public static bool IsEventFile(string? path)
        => Path.GetExtension(path ?? "").ToLowerInvariant() is ".evtx" or ".xml" or ".json" or ".zip";

    /// <summary>
    /// True when a <c>.jsonl</c> file holds Windows events (a Security-Datasets export) rather than a BruceEDR scenario.
    /// Decided by its first JSON line: an event id and none of a scenario's <c>kind</c>, <c>meta</c> or <c>#</c>.
    /// </summary>
    public static bool LooksLikeEventJsonLines(string path)
    {
        foreach (var raw in File.ReadLines(path).Take(200))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line[0] == '#' || line.StartsWith("//", StringComparison.Ordinal)) continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
                var o = doc.RootElement;
                if (Has(o, "kind") || Has(o, "meta") || Has(o, "#")) return false;
                return EventIdOf(o) is not null;
            }
            catch (Exception ex) when (IsBadJson(ex)) { return false; }
        }
        return false;
    }

    /// <summary>Reads a recording by its extension. Throws for a missing file, like <see cref="TraceFormat.Load(string)"/>.</summary>
    public static WindowsEventImport Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        return Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".evtx" => LoadEvtx(path),
            ".xml" => LoadXml(path),
            ".zip" => LoadZip(path),
            _ => LoadJson(path)
        };
    }

    // ------------------------------------------------------------------ .evtx

    /// <summary>
    /// Reads a saved event log with <see cref="EventLogReader"/> and <see cref="PathType.FilePath"/>. A thin adapter: each
    /// record's XML goes through the same parser and mapper as an XML export.
    /// </summary>
    public static WindowsEventImport LoadEvtx(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string full = Path.GetFullPath(path);
        if (!File.Exists(full)) throw new FileNotFoundException("no such event log file", full);

        var c = new Collector();
        using (var reader = new EventLogReader(new EventLogQuery(full, PathType.FilePath)))
        {
            int failures = 0;
            while (c.Room())
            {
                EventRecord? record;
                try { record = reader.ReadEvent(); }
                catch (EventLogException ex)
                {
                    c.Warn($"an event in the log could not be read ({ex.Message.Trim()})");
                    if (++failures >= 20) { c.Warn("stopped reading after 20 events that could not be read"); break; }
                    continue;
                }
                if (record is null) break;
                using (record)
                {
                    string xml;
                    try { xml = record.ToXml(); }
                    catch (EventLogException ex) { c.Warn($"event record {record.RecordId} could not be turned into XML ({ex.Message.Trim()})"); continue; }
                    c.AddXml(xml);
                }
            }
        }
        return Build(c, Path.GetFileNameWithoutExtension(path), "a Windows event log (.evtx)");
    }

    // ------------------------------------------------------------------ XML

    public static WindowsEventImport LoadXml(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        using var stream = File.OpenRead(path);
        return ReadXml(stream, Path.GetFileNameWithoutExtension(path));
    }

    /// <summary>Reads every <c>&lt;Event&gt;</c> element, at any depth, with or without an <c>&lt;Events&gt;</c> root. Never throws for content.</summary>
    public static WindowsEventImport ReadXml(Stream xml, string name)
    {
        ArgumentNullException.ThrowIfNull(xml);
        var c = new Collector();
        bool legacy = false;
        if (xml.CanSeek)
        {
            long start = xml.Position;
            try { legacy = IsLegacyEventXml(xml); }
            finally { xml.Position = start; }
        }
        ReadXmlInto(xml, c, legacy);
        return Build(c, name, "a Windows event XML export");
    }

    // Redirected wevtutil output on Western Windows can be ANSI. Only probe bare Event(s)
    // exports. Leave BOMs, XML declarations and other XML to XmlReader's own detection.
    // Validate across buffer boundaries: the first non-ASCII field can be many events in.
    private static bool IsLegacyEventXml(Stream xml)
    {
        Span<byte> prefix = stackalloc byte[6];
        if (xml.ReadAtLeast(prefix, prefix.Length, throwOnEndOfStream: false) != prefix.Length ||
            !prefix.SequenceEqual("<Event"u8)) return false;
        using var text = new StreamReader(xml, new UTF8Encoding(false, true),
            detectEncodingFromByteOrderMarks: false, bufferSize: 8192, leaveOpen: true);
        Span<char> buffer = stackalloc char[2048];
        try
        {
            while (text.Read(buffer) != 0) { }
            return false;
        }
        catch (DecoderFallbackException) { return true; }
    }

    private static void ReadXmlInto(Stream xml, Collector c, bool legacy)
    {
        try
        {
            c.UsedWindows1252 |= legacy;
            using var text = legacy ? new StreamReader(xml, CodePagesEncodingProvider.Instance.GetEncoding(1252)!,
                detectEncodingFromByteOrderMarks: false, leaveOpen: true) : null;
            using var reader = text is null ? XmlReader.Create(xml, XmlSettings) : XmlReader.Create(text, XmlSettings);
            reader.MoveToContent();
            while (!reader.EOF && c.Room())
            {
                if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Event")
                    c.Add(ReadEvent(reader));
                else
                    reader.Read();
            }
        }
        catch (XmlException ex)
        {
            c.Warn($"the XML could not be read past line {ex.LineNumber} ({ex.Message.Trim()}); the {c.Count} event(s) before it were read");
        }
    }

    /// <summary>
    /// The event the reader stands on, as a tree, with the reader moved past it. Not XNode.ReadFrom, which keeps any depth: the
    /// text of a deep tree (XElement.Value) is gathered by a method that calls itself once per level, and a stack overflow ends the
    /// whole process, the engine that monitors this PC included, with nothing to catch. A .zip of 1 KB was enough. This walks the
    /// event with a loop and refuses it past <see cref="MaxEventDepth"/> levels, as any other XML that cannot be read.
    /// </summary>
    private static XElement ReadEvent(XmlReader reader)
    {
        int top = reader.Depth;
        XElement? root = null, open = null;
        while (true)
        {
            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                {
                    if (reader.Depth - top > MaxEventDepth)
                    {
                        var at = reader as IXmlLineInfo;
                        throw new XmlException($"the elements of an event nest more than {MaxEventDepth} levels deep", null, at?.LineNumber ?? 0, at?.LinePosition ?? 0);
                    }
                    bool empty = reader.IsEmptyElement;
                    // Names without their namespace: every lookup in an event is by local name.
                    var element = new XElement(reader.LocalName);
                    while (reader.MoveToNextAttribute())
                        if (reader.Prefix.Length == 0 && reader.LocalName != "xmlns") element.Add(new XAttribute(reader.LocalName, reader.Value));
                    root ??= element;
                    open?.Add(element);
                    if (!empty) open = element;
                    break;
                }
                case XmlNodeType.EndElement:
                    open = open?.Parent;
                    break;
                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                case XmlNodeType.SignificantWhitespace:
                    open?.Add(new XText(reader.Value));   // a node each: joining them to one string again and again is quadratic
                    break;
            }
            if (!reader.Read() && open is not null) throw new XmlException("the event ends before its last element is closed");
            if (open is null) return root!;
        }
    }

    // ------------------------------------------------------------------ JSON (Security-Datasets)

    /// <summary>Reads JSON lines (or one JSON array) of Windows events, as the OTRF Security-Datasets ship them.</summary>
    public static WindowsEventImport LoadJson(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        using var stream = File.OpenRead(path);
        return ReadJson(stream, Path.GetFileNameWithoutExtension(path));
    }

    public static WindowsEventImport ReadJson(Stream json, string name)
    {
        ArgumentNullException.ThrowIfNull(json);
        var c = new Collector();
        ReadJsonInto(json, c, "");
        return Build(c, name, "a JSON export of Windows events");
    }

    private static void ReadJsonInto(Stream json, Collector c, string where)
    {
        using var reader = new StreamReader(json, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        int first = reader.Peek();
        while (first >= 0 && char.IsWhiteSpace((char)first)) { reader.Read(); first = reader.Peek(); }
        if (first == '[')
        {
            // One JSON array of events instead of one event per line.
            try
            {
                using var doc = JsonDocument.Parse(reader.ReadToEnd());
                int n = 0;
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    if (!c.Room()) break;
                    n++;
                    try { c.AddJson(item, where); }
                    catch (Exception ex) when (IsBadJson(ex)) { c.Warn($"{where}event {n} of the JSON array could not be read ({ex.Message.Trim()}); skipped"); }
                }
            }
            catch (JsonException ex) { c.Warn($"{where}the JSON array could not be read ({ex.Message.Trim()})"); }
            return;
        }

        int lineNo = 0;
        string? line;
        var text = new StringBuilder();
        while (c.Room() && (line = ReadLine(reader, text)) is not null)
        {
            lineNo++;
            if (line.Length > MaxJsonLine) { c.Warn($"{where}line {lineNo} is longer than {MaxJsonLine / (1024 * 1024)} MB, which no event is; skipped"); continue; }
            line = line.Trim();
            if (line.Length == 0) continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                c.AddJson(doc.RootElement, where);
            }
            catch (Exception ex) when (IsBadJson(ex)) { c.Warn($"{where}line {lineNo} is not valid JSON ({ex.Message.Trim()}); skipped"); }
        }
    }

    /// <summary>
    /// What reading one event's JSON can throw for its content. A text cut in the middle of an emoji holds half a surrogate pair:
    /// the parser accepts it, and reading the value throws InvalidOperationException. It costs that event, not the recording.
    /// </summary>
    private static bool IsBadJson(Exception ex) => ex is JsonException or InvalidOperationException;

    /// <summary>
    /// The next line, or null at the end. Of a line longer than <see cref="MaxJsonLine"/> one character more than that is kept, which
    /// tells the caller, and the rest is read past: TextReader.ReadLine would hold all of it, a gigabyte from a 500 KB archive.
    /// </summary>
    private static string? ReadLine(StreamReader reader, StringBuilder line)
    {
        line.Clear();
        int ch = reader.Read();
        if (ch < 0) return null;
        for (; ch >= 0 && ch != '\n'; ch = reader.Read())
        {
            if (ch == '\r' && reader.Peek() != '\n') break;   // a lone carriage return ends a line too
            if (line.Length <= MaxJsonLine) line.Append((char)ch);
        }
        return line.ToString();
    }

    /// <summary>
    /// Reads the JSON (and XML) files inside a <c>.zip</c> in memory, in name order, as one recording. Nothing is written
    /// to disk. Files that together unpack to more than <see cref="MaxZipBytes"/> are refused; an <c>.evtx</c> inside is reported,
    /// not read, because Windows' reader needs a file on disk.
    /// </summary>
    public static WindowsEventImport LoadZip(string path) => LoadZip(path, MaxZipBytes);

    /// <param name="limit">Bytes to unpack at most; tests pass a small one.</param>
    internal static WindowsEventImport LoadZip(string path, long limit)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var c = new Collector();
        using (var stream = File.OpenRead(path))
        {
            ZipArchive zip;
            try { zip = new ZipArchive(stream, ZipArchiveMode.Read); }
            catch (InvalidDataException ex)
            {
                c.Warn($"the file is not a readable .zip ({ex.Message.Trim()})");
                return Build(c, Path.GetFileNameWithoutExtension(path), "a .zip");
            }
            using (zip)
            {
                bool any = false;
                var budget = new Budget(limit);
                foreach (var entry in zip.Entries.OrderBy(e => e.FullName, StringComparer.Ordinal))
                {
                    if (entry.FullName.EndsWith('/')) continue;   // a folder
                    string ext = Path.GetExtension(entry.Name).ToLowerInvariant();
                    if (ext is not (".json" or ".jsonl" or ".xml"))
                    {
                        c.Warn(ext == ".evtx"
                            ? $"'{entry.FullName}' in the .zip is an .evtx file, which Windows reads only from disk: unzip it yourself and open the .evtx"
                            : $"'{entry.FullName}' in the .zip is not a JSON or XML recording; not read");
                        continue;
                    }
                    if (entry.Length > budget.Left)
                    {
                        c.Warn($"'{entry.FullName}' in the .zip is {entry.Length / (1024 * 1024)} MB unpacked, more than is left of the {limit / (1024 * 1024)} MB BruceEDR reads from one archive; not read");
                        continue;
                    }
                    any = true;
                    try
                    {
                        // ZIP streams cannot rewind, so an XML file is unpacked twice, under the same limit; the first look keeps
                        // nothing, so what it used is given back.
                        bool legacy = false;
                        if (ext == ".xml")
                        {
                            using var probe = new BoundedStream(entry.Open(), budget);
                            legacy = IsLegacyEventXml(probe);
                            budget.Left += probe.Position;
                        }
                        using var inner = new BoundedStream(entry.Open(), budget);
                        if (ext == ".xml") ReadXmlInto(inner, c, legacy);
                        else ReadJsonInto(inner, c, entry.FullName + ": ");
                    }
                    catch (InvalidDataException ex) { c.Warn($"'{entry.FullName}' in the .zip could not be read ({ex.Message.Trim()})"); }
                    if (!c.Room()) break;
                }
                if (!any) c.Warn("the .zip holds no .json, .jsonl or .xml recording");
            }
        }
        return Build(c, Path.GetFileNameWithoutExtension(path), "a .zip of Windows events");
    }

    /// <summary>The bytes one archive may still unpack.</summary>
    private sealed class Budget
    {
        public Budget(long limit) => Limit = Left = limit;
        public readonly long Limit;
        public long Left;
    }

    /// <summary>Stops a decompression stream that grows past what is left of the archive's budget, whatever size its header promised.</summary>
    private sealed class BoundedStream : Stream
    {
        private readonly Stream _inner;
        private readonly Budget _budget;
        private long _read;
        public BoundedStream(Stream inner, Budget budget) { _inner = inner; _budget = budget; }
        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = _inner.Read(buffer, offset, count);
            _read += n;
            _budget.Left -= n;
            if (_budget.Left < 0) throw new InvalidDataException($"the archive unpacks to more than {_budget.Limit / (1024 * 1024)} MB");
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _read; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) _inner.Dispose(); base.Dispose(disposing); }
    }

    // ------------------------------------------------------------------ one event, whatever the source

    /// <summary>
    /// One Windows event, as read from XML or JSON. <see cref="Data"/> holds its EventData by name, exactly as spelled;
    /// <see cref="Get"/> falls back to a case-insensitive match (Sysmon spells event 10's GUID fields <c>...GUID</c>).
    /// </summary>
    internal sealed record WinEvent(string Provider, string Channel, int Id, long RecordId, DateTime? CreatedUtc,
        string Computer, IReadOnlyDictionary<string, string> Data, int Index)
    {
        public string Get(string name)
        {
            if (Data.TryGetValue(name, out var v)) return v.Trim();
            foreach (var kv in Data)
                if (string.Equals(kv.Key, name, StringComparison.OrdinalIgnoreCase)) return kv.Value.Trim();
            return "";
        }

        public bool IsSysmon => string.Equals(Provider, SysmonProvider, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(Channel, SysmonChannel, StringComparison.OrdinalIgnoreCase);

        public bool IsSecurity => string.Equals(Provider, SecurityProvider, StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(Channel, "Security", StringComparison.OrdinalIgnoreCase);

        public string Where => $"{(IsSysmon ? "Sysmon" : IsSecurity ? "Security" : Provider.Length > 0 ? Provider : "an")} event {Id}" +
                               (RecordId > 0 ? $" (record {RecordId})" : "");
    }

    private sealed class Collector
    {
        public readonly List<WinEvent> Events = new();
        public readonly Dictionary<string, int> Skipped = new(StringComparer.Ordinal);
        public readonly List<string> Warnings = new();
        public bool UsedWindows1252;
        private int _moreWarnings;
        private bool _full;

        public int Count => Events.Count + Skipped.Values.Sum();

        public bool Room()
        {
            if (Count < MaxEvents) return true;
            if (!_full) { _full = true; Warn($"the recording holds more than {MaxEvents:N0} events; only the first {MaxEvents:N0} were read"); }
            return false;
        }

        public void Warn(string message)
        {
            if (Warnings.Count < MaxWarnings) Warnings.Add(message);
            else _moreWarnings++;
        }

        public void Skip(string reason) => Skip(reason, 1);

        public void Skip(string reason, int events) => Skipped[reason] = Skipped.GetValueOrDefault(reason) + events;

        public IReadOnlyList<string> AllWarnings()
            => _moreWarnings == 0 ? Warnings : Warnings.Append($"... and {_moreWarnings} more warning(s)").ToList();

        public void AddXml(string xml)
        {
            try
            {
                using var reader = XmlReader.Create(new StringReader(xml), XmlSettings);
                if (reader.MoveToContent() == XmlNodeType.Element) Add(ReadEvent(reader));
            }
            catch (XmlException ex) { Warn($"an event's XML could not be read ({ex.Message.Trim()})"); }
        }

        public void Add(XElement ev)
        {
            var sys = Child(ev, "System");
            string idText = Child(sys, "EventID")?.Value.Trim() ?? "";
            if (!int.TryParse(idText, NumberStyles.Integer, CultureInfo.InvariantCulture, out int id))
            {
                Warn("an <Event> without a readable EventID; skipped");
                return;
            }
            long.TryParse(Child(sys, "EventRecordID")?.Value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long record);
            var data = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var d in Child(ev, "EventData")?.Elements() ?? Enumerable.Empty<XElement>())
            {
                if (d.Name.LocalName != "Data") continue;
                string? n = d.Attribute("Name")?.Value;
                if (!string.IsNullOrEmpty(n) && !data.ContainsKey(n)) data[n] = d.Value;
            }
            Events.Add(new WinEvent(
                Child(sys, "Provider")?.Attribute("Name")?.Value ?? "",
                Child(sys, "Channel")?.Value.Trim() ?? "",
                id, record,
                ParseIsoUtc(Child(sys, "TimeCreated")?.Attribute("SystemTime")?.Value),
                Child(sys, "Computer")?.Value.Trim() ?? "",
                data, Count));
        }

        /// <summary>
        /// One event exported as JSON. Three shapes are known: the flat one (EventID, Channel, SourceName, Hostname and the
        /// EventData fields side by side, as NXLog writes it), Winlogbeat 6 (event_id, log_name, source_name, computer_name
        /// and an event_data object) and Winlogbeat 7 (all of that under a winlog object). Anything else is skipped and counted.
        /// </summary>
        public void AddJson(JsonElement o, string where)
        {
            if (o.ValueKind != JsonValueKind.Object) { Skip("a JSON value that is not an object, so not an event"); return; }
            string? idText = EventIdOf(o);
            if (!int.TryParse(idText, NumberStyles.Integer, CultureInfo.InvariantCulture, out int id))
            {
                Skip("a JSON object in a shape BruceEDR does not know (it has no EventID, event_id or winlog.event_id)");
                return;
            }
            JsonElement? winlog = Prop(o, "winlog") is { ValueKind: JsonValueKind.Object } w ? w : null;
            string provider = Str(o, "SourceName") ?? Str(o, "source_name") ?? Str(o, "ProviderName") ?? Str(winlog, "provider_name") ?? "";
            string channel = Str(o, "Channel") ?? Str(o, "log_name") ?? Str(winlog, "channel") ?? "";
            string computer = Str(o, "Hostname") ?? Str(o, "computer_name") ?? Str(winlog, "computer_name") ?? Str(o, "Computer") ?? "";
            long.TryParse(Str(o, "RecordNumber") ?? Str(o, "record_number") ?? Str(winlog, "record_id") ?? Str(o, "EventRecordID"),
                NumberStyles.Integer, CultureInfo.InvariantCulture, out long record);
            DateTime? created = ParseIsoUtc(Str(o, "@timestamp") ?? Str(o, "TimeCreated"));

            var data = new Dictionary<string, string>(StringComparer.Ordinal);
            JsonElement? eventData = Prop(winlog, "event_data") is { ValueKind: JsonValueKind.Object } a ? a
                                   : Prop(o, "event_data") is { ValueKind: JsonValueKind.Object } b ? b : null;
            if (eventData is { } ed)
            {
                foreach (var p in ed.EnumerateObject())
                    if (Scalar(p.Value) is { } v && !data.ContainsKey(p.Name)) data[p.Name] = v;
            }
            else
            {
                // The flat shape: the event's own fields beside the exporter's. ProcessID and ThreadID there are the
                // writing service's (the System element's Execution), not the event's ProcessId, so they are left out.
                foreach (var p in o.EnumerateObject())
                    if (!FlatSystemFields.Contains(p.Name) && Scalar(p.Value) is { } v && !data.ContainsKey(p.Name)) data[p.Name] = v;
            }
            Events.Add(new WinEvent(provider, channel, id, record, created, computer, data, Count));
        }
    }

    /// <summary>The exporter's own fields in the flat JSON shape, which are not the event's data.</summary>
    private static readonly HashSet<string> FlatSystemFields = new(StringComparer.Ordinal)
    {
        "ProcessID", "ThreadID", "EventID", "EventId", "RecordNumber", "Hostname", "SourceName", "Channel", "EventTime",
        "EventReceivedTime", "@timestamp", "@version", "Message", "Keywords", "Severity", "SeverityValue",
        "Task", "Opcode", "OpcodeValue", "Category", "Version", "ProviderGuid", "SourceModuleName", "SourceModuleType"
    };

    private static string? EventIdOf(JsonElement o)
        => Str(o, "EventID") ?? Str(o, "EventId") ?? Str(o, "event_id") ??
           Str(Prop(o, "winlog"), "event_id") ?? Str(Prop(o, "event"), "code");

    private static bool Has(JsonElement o, string name) => Prop(o, name) is not null;

    private static JsonElement? Prop(JsonElement? o, string name)
    {
        if (o is not { ValueKind: JsonValueKind.Object } obj) return null;
        return obj.TryGetProperty(name, out var v) ? v : null;
    }

    private static string? Str(JsonElement? o, string name) => Prop(o, name) is { } v ? Scalar(v) : null;

    private static string? Scalar(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.String => v.GetString(),
        JsonValueKind.Number => v.GetRawText(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        _ => null
    };

    private static XElement? Child(XElement? parent, string localName)
        => parent?.Elements().FirstOrDefault(e => e.Name.LocalName == localName);

    // ------------------------------------------------------------------ building the scenario

    private static WindowsEventImport Build(Collector c, string name, string sourceLabel)
    {
        int eventsRead = c.Count;   // before the steps below add their own skips to the same count
        var events = OneComputer(c);

        TimeSpan skew = ExporterSkew(events);
        var timed = new List<(DateTime At, WinEvent E)>(events.Count);
        foreach (var e in events)
        {
            DateTime? sysmonTime = e.IsSysmon ? ParseSysmonTime(e.Get("UtcTime")) : null;
            DateTime? t = sysmonTime ?? (e.CreatedUtc is { } created ? created - skew : null);
            if (t is null) { c.Warn($"{e.Where} has no usable time; skipped"); continue; }
            timed.Add((Millisecond(t.Value), e));
        }
        timed.Sort((a, b) =>
        {
            int x = a.At.CompareTo(b.At);
            if (x == 0) x = string.CompareOrdinal(a.E.Channel, b.E.Channel);
            if (x == 0) x = a.E.RecordId.CompareTo(b.E.RecordId);
            return x != 0 ? x : a.E.Index.CompareTo(b.E.Index);
        });
        OneStretch(timed, c);
        bool sysmonStarts = timed.Any(t => t.E.IsSysmon && t.E.Id == 1);

        // Every recorded start, looked up by Sysmon 10 in both directions of time: Sysmon can stamp the handles Windows hands
        // out while it creates a process a few milliseconds before the process creation event itself.
        var starts = new Dictionary<int, List<(DateTime At, int Parent)>>();
        foreach (var (at, e) in timed)
        {
            bool sysmonStart = e.IsSysmon && e.Id == 1, securityStart = e.IsSecurity && e.Id == 4688;
            if ((!sysmonStart && !securityStart) ||
                !TryPid(e.Get(sysmonStart ? "ProcessId" : "NewProcessId"), out int child)) continue;
            TryPid(e.Get(sysmonStart ? "ParentProcessId" : "ProcessId"), out int parent);
            if (!starts.TryGetValue(child, out var list)) starts[child] = list = new List<(DateTime, int)>(1);
            list.Add((at, parent));
        }

        var mapper = new Mapper(sysmonStarts, starts, c.Skip, c.Warn);
        var signals = new List<Signal>(timed.Count);
        foreach (var (at, e) in timed) mapper.Map(e, at, signals);

        DateTime start = signals.Count == 0 ? TraceFormat.DefaultStartUtc : signals[0].TimestampUtc;
        var steps = new List<TraceStep>(signals.Count);
        long prev = 0;
        foreach (var s in signals)
        {
            long ms = (s.TimestampUtc - start).Ticks / TimeSpan.TicksPerMillisecond;
            if (ms < prev) ms = prev;
            prev = ms;
            var at = TimeSpan.FromMilliseconds(ms);
            steps.Add(new TraceStep(at, s with { TimestampUtc = start + at }));
        }
        if (steps.Count == 0)
            c.Warn(eventsRead == 0
                ? "the file holds no Windows event BruceEDR could read"
                : "no event in this file became a signal BruceEDR replays (the skipped counts say why)");

        int skipped = c.Skipped.Values.Sum();
        var scenario = new TraceScenario
        {
            Name = (name ?? "").Trim(),
            Description = $"Imported from {sourceLabel}: {eventsRead} Windows event(s), {steps.Count} signal(s) to replay, {skipped} skipped. " +
                          "It asserts nothing until expectations are added by hand (see docs/DETECTION_LAB.md).",
            StartUtc = start,
            Events = steps
        };
        return new WindowsEventImport
        {
            Scenario = scenario,
            EventsRead = eventsRead,
            Skipped = new SortedDictionary<string, int>(c.Skipped, StringComparer.Ordinal),
            Warnings = c.AllWarnings(),
            InferredStops = mapper.InferredStops,
            RunningParents = mapper.RunningParents,
            ClockCorrection = skew,
            UsedWindows1252 = c.UsedWindows1252
        };
    }

    /// <summary>True for an event the mapper can turn into a signal, by its kind alone.</summary>
    private static bool Replayable(WinEvent e)
        => e.IsSysmon ? e.Id is 1 or 3 or 5 or 7 or (>= 10 and <= 14) or 22 or 23 or 26 : e.IsSecurity && e.Id == 4688;

    /// <summary>
    /// The events of one computer. A pid names a process only on the PC it ran on: a collected log or a dataset that holds several PCs
    /// was replayed as one, and PowerShell on one PC was charged to the Word that had its parent's pid on another. The computer with
    /// the most events BruceEDR replays is kept, a tie by name so the same file always gives the same replay; the others are counted.
    /// </summary>
    private static List<WinEvent> OneComputer(Collector c)
    {
        // LAB-PC and LAB-PC.example.test are one computer; 10.0.0.5 and 10.0.0.6 are two.
        static string NameOf(WinEvent e) => IPAddress.TryParse(e.Computer, out _) ? e.Computer : e.Computer.Split('.')[0];

        var computers = c.Events.Where(e => e.Computer.Length > 0).GroupBy(NameOf, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count(Replayable)).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase).ToList();
        if (computers.Count < 2) return c.Events;

        string kept = computers[0].Key;
        var others = computers.Skip(1).Select(g => g.Key).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
        string names = string.Join(", ", others.Take(5)) + (others.Count > 5 ? $" and {others.Count - 5} more" : "");
        c.Skip($"an event of another computer ({names}): a replay plays one computer, here {kept}, because a pid names a process only there",
               computers.Skip(1).Sum(g => g.Count()));
        // An event that names no computer is not known to be another's.
        return c.Events.Where(e => e.Computer.Length == 0 || string.Equals(NameOf(e), kept, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    /// <summary>With fewer events than this, a stretch of a long log is taken for events with a wrong date rather than a recording.</summary>
    private const int FewEvents = 10;

    /// <summary>
    /// Leaves the events of one stretch of at most 30 days, the most a scenario holds. A whole Sysmon log can go back further (to the
    /// snapshot a VM was put back to), and everything more than 30 days after its first event was put at the same instant: beacons
    /// lost their rhythm, and all of it fell inside every time window. The newest stretch is kept, because the log is exported right
    /// after what was recorded; one that holds only a few events (a clock that was wrong for a moment) is passed over for the next.
    /// </summary>
    private static void OneStretch(List<(DateTime At, WinEvent E)> timed, Collector c)
    {
        var at = timed.Where(t => Replayable(t.E)).Select(t => t.At).ToList();
        if (at.Count == 0 || at[^1] - at[0] <= TraceFormat.MaxOffset) return;

        int from = 0, to = 0, most = 0;
        for (int last = at.Count - 1, first = last; last >= 0 && most < FewEvents; last--)
        {
            first = Math.Min(first, last);
            while (first > 0 && at[last] - at[first - 1] <= TraceFormat.MaxOffset) first--;
            if (last - first + 1 > most) (from, to, most) = (first, last, last - first + 1);
        }
        DateTime start = at[from], end = at[to];
        int left = timed.RemoveAll(t => t.At < start || t.At > end);
        c.Skip($"an event outside the part that is replayed ({start:yyyy-MM-dd} to {end:yyyy-MM-dd}): the recording covers more than {TraceFormat.MaxOffset.TotalDays:0} days, the most one replay does", left);
    }

    /// <summary>
    /// How far the export's own event times sit from Sysmon's <c>UtcTime</c>, when they disagree by a whole time zone or
    /// more. A Sysmon event carries both clocks: <c>UtcTime</c>, written by Sysmon in UTC, and the event's TimeCreated (or a
    /// pipeline's <c>@timestamp</c>). In a Security-Datasets export the second one was found eight hours off, so Security
    /// events, which have only that one, would play hours away from the Sysmon events they go with. When every Sysmon event
    /// agrees on one offset of a minute or more, that offset is taken off the other events' times; otherwise none is.
    /// </summary>
    private static TimeSpan ExporterSkew(IReadOnlyList<WinEvent> events)
    {
        var diffs = new List<long>();
        foreach (var e in events)
            if (e.IsSysmon && e.CreatedUtc is { } created && ParseSysmonTime(e.Get("UtcTime")) is { } utc)
                diffs.Add((created - utc).Ticks);
        if (diffs.Count == 0) return TimeSpan.Zero;
        diffs.Sort();
        var median = TimeSpan.FromTicks(diffs[diffs.Count / 2]);
        if (median.Duration() < TimeSpan.FromMinutes(1)) return TimeSpan.Zero;
        // Sysmon writes the event a moment after UtcTime; seconds of spread are delivery, not a different clock.
        bool agree = diffs.All(d => (TimeSpan.FromTicks(d) - median).Duration() <= TimeSpan.FromSeconds(30));
        return agree ? median : TimeSpan.Zero;
    }

    private static DateTime Millisecond(DateTime t)
    {
        var utc = t.Kind == DateTimeKind.Local ? t.ToUniversalTime() : DateTime.SpecifyKind(t, DateTimeKind.Utc);
        return new DateTime(utc.Ticks - utc.Ticks % TimeSpan.TicksPerMillisecond, DateTimeKind.Utc);
    }

    /// <summary>Sysmon's <c>UtcTime</c>: <c>2026-03-04 14:02:11.123</c>, in UTC.</summary>
    internal static DateTime? ParseSysmonTime(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        if (DateTime.TryParseExact(s.Trim(), new[] { "yyyy-MM-dd HH:mm:ss.fff", "yyyy-MM-dd HH:mm:ss" }, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t))
            return Possible(t);
        return ParseIsoUtc(s);
    }

    private static DateTime? Possible(DateTime t) => t.Year is >= 1990 and <= 2100 ? DateTime.SpecifyKind(t, DateTimeKind.Utc) : null;

    /// <summary>
    /// An ISO 8601 time such as TimeCreated's SystemTime, which carries up to nine fraction digits; UTC when no zone is given. Null
    /// for a date no recording has (an empty date is written as the year 1 or 1601): it says nothing about when the event happened,
    /// and one at the end of the calendar overflowed where the two clocks are compared.
    /// </summary>
    internal static DateTime? ParseIsoUtc(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        s = s.Trim();
        int dot = s.IndexOf('.');
        if (dot > 0)
        {
            int end = dot + 1;
            while (end < s.Length && char.IsDigit(s[end])) end++;
            if (end - dot - 1 > 7) s = s[..(dot + 8)] + s[end..];   // DateTime keeps seven
        }
        return DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t)
            ? Possible(t)
            : null;
    }

    // ------------------------------------------------------------------ the mapper

    /// <summary>
    /// Turns Windows events into the signals the live monitors produce, in the order they are given.
    /// <list type="bullet">
    ///   <item><description>Sysmon 1 (process create): ProcessStart. ProcessId, ParentProcessId, Image, CommandLine, User. A parent
    ///   the recording has not shown starting is named first, from ParentImage and ParentCommandLine, as a process that was already
    ///   running (<see cref="ProcessRundown"/>).</description></item>
    ///   <item><description>Sysmon 3 (network connection), when Initiated is true: NetworkConnect to DestinationIp:DestinationPort.
    ///   An inbound connection is skipped: BruceEDR's network signal is a connection this machine opened.</description></item>
    ///   <item><description>Sysmon 5 (process terminated): ProcessStop.</description></item>
    ///   <item><description>Sysmon 7 (image loaded): ImageLoad of ImageLoaded.</description></item>
    ///   <item><description>Sysmon 10 (process access): ProcessAccess from SourceProcessId to TargetProcessId with GrantedAccess,
    ///   detail <c>open-process:&lt;target&gt;:&lt;rights&gt;</c> as the engine writes it for the live monitor. Rights the
    ///   live monitor leaves out, and a process opening itself, are skipped as the live monitor skips them.</description></item>
    ///   <item><description>Sysmon 11 (file create): FileCreate of TargetFilename, detail <c>create</c>.</description></item>
    ///   <item><description>Sysmon 12, 13, 14 (registry): RegistryWrite of TargetObject, detail <c>create-key</c>,
    ///   <c>delete-key</c>, <c>delete-value</c>, <c>set-value</c> or <c>rename-key</c>/<c>rename-value</c>.</description></item>
    ///   <item><description>Sysmon 22 (DNS query): DnsQuery of QueryName, <c>dns-query</c> or <c>dns-failed:&lt;QueryStatus&gt;</c>.
    ///   A local or background name the live monitor ignores is skipped too.</description></item>
    ///   <item><description>Sysmon 23 and 26 (file delete): FileDelete of TargetFilename, detail <c>delete</c>.</description></item>
    ///   <item><description>Security 4688 (process creation): ProcessStart. NewProcessId and ProcessId are hexadecimal;
    ///   NewProcessName, CommandLine (empty unless the policy that adds it is on), and the parent from ParentProcessName as for
    ///   Sysmon 1. Skipped when the recording also has Sysmon process creation, which describes the same start.</description></item>
    /// </list>
    /// Pid identity: Sysmon names each process by ProcessGuid as well as pid. When an event's ProcessGuid differs from the
    /// one that last held its pid, and that one neither stopped nor was replaced by a recorded start, a ProcessStop is
    /// inserted for it first, so the engine's (pid, start time) model sees two processes rather than one.
    /// </summary>
    private sealed class Mapper
    {
        private readonly bool _sysmonStarts;
        private readonly Action<string> _skip;
        private readonly Action<string> _warn;
        private readonly Dictionary<string, Proc> _procs = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<int, string> _owner = new();
        // Every recorded start by pid: when, and its parent. For Sysmon 10's creation handles.
        private readonly IReadOnlyDictionary<int, List<(DateTime At, int Parent)>> _starts;
        // The process the engine has been told of under each pid, by a recorded start or by a child that named it: its ProcessGuid,
        // or "" when the event carried none.
        private readonly Dictionary<int, string> _told = new();
        public int InferredStops;
        public int RunningParents;

        private sealed class Proc
        {
            public required string Name;
            public bool Stopped;
        }

        public Mapper(bool sysmonStarts, IReadOnlyDictionary<int, List<(DateTime At, int Parent)>> starts, Action<string> skip, Action<string> warn)
        {
            _sysmonStarts = sysmonStarts;
            _starts = starts;
            _skip = skip;
            _warn = warn;
        }

        public void Map(WinEvent e, DateTime at, List<Signal> output)
        {
            if (e.IsSysmon) MapSysmon(e, at, output);
            else if (e.IsSecurity) MapSecurity(e, at, output);
            else _skip($"{(e.Provider.Length > 0 ? e.Provider : e.Channel.Length > 0 ? e.Channel : "unnamed source")} event {e.Id}: " +
                       "not Sysmon or Security 4688, so BruceEDR has no signal for it");
        }

        private void MapSecurity(WinEvent e, DateTime at, List<Signal> output)
        {
            if (e.Id != 4688) { _skip($"Security event {e.Id}: BruceEDR has no signal for it"); return; }
            if (_sysmonStarts)
            {
                _skip("Security event 4688: the recording also has Sysmon process creation (event 1) for the same starts, so it is not replayed twice");
                return;
            }
            if (!TryPid(e.Get("NewProcessId"), out int pid)) { Missing(e, "NewProcessId"); return; }
            TryPid(e.Get("ProcessId"), out int parent);
            string image = e.Get("NewProcessName");
            // A new process holds the pid; Security events carry no ProcessGuid, so whatever held it before is over.
            if (_owner.Remove(pid, out var held) && _procs.TryGetValue(held, out var old)) old.Stopped = true;
            Running(parent, "", e.Get("ParentProcessName"), "", at, output);
            _told[pid] = "";
            Emit(output, at, new Signal
            {
                Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = parent, ProcessName = FileName(image), ImagePath = image,
                CommandLine = e.Get("CommandLine"), User = SecurityUser(e)
            });
        }

        private void MapSysmon(WinEvent e, DateTime at, List<Signal> output)
        {
            string image = e.Get("Image");
            string user = Nullable(e.Get("User")) ?? "";
            switch (e.Id)
            {
                case 1:
                {
                    if (!TryPid(e.Get("ProcessId"), out int pid)) { Missing(e, "ProcessId"); return; }
                    TryPid(e.Get("ParentProcessId"), out int parent);
                    Running(parent, GuidOf(e, "ParentProcessGuid"), e.Get("ParentImage"), e.Get("ParentCommandLine"), at, output);
                    Started(GuidOf(e, "ProcessGuid"), pid, image);
                    Emit(output, at, new Signal
                    {
                        Kind = SignalKind.ProcessStart, Pid = pid, ParentPid = parent, ProcessName = FileName(image), ImagePath = image,
                        CommandLine = e.Get("CommandLine"), User = Nullable(user)
                    });
                    return;
                }
                case 5:
                {
                    if (!Actor(e, at, output, out int pid)) return;
                    if (_procs.TryGetValue(GuidOf(e, "ProcessGuid"), out var me)) me.Stopped = true;
                    Emit(output, at, new Signal { Kind = SignalKind.ProcessStop, Pid = pid, ProcessName = FileName(image), ImagePath = image });
                    return;
                }
                case 3:
                {
                    string initiated = e.Get("Initiated");
                    if (!bool.TryParse(initiated, out bool outbound))
                    {
                        _skip("Sysmon event 3: no Initiated field, so whether the connection was opened by this machine is unknown");
                        return;
                    }
                    if (!outbound)
                    {
                        _skip("Sysmon event 3: an inbound connection (BruceEDR's network signal is a connection this machine opened)");
                        return;
                    }
                    string ip = e.Get("DestinationIp");
                    if (ip.Length == 0) { Missing(e, "DestinationIp"); return; }
                    int.TryParse(e.Get("DestinationPort"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int port);
                    if (!Actor(e, at, output, out int pid)) return;
                    Emit(output, at, new Signal
                    {
                        Kind = SignalKind.NetworkConnect, Pid = pid, ProcessName = FileName(image), ImagePath = image,
                        RemoteAddress = ip, RemotePort = port, User = Nullable(user)
                    });
                    return;
                }
                case 7:
                {
                    string loaded = e.Get("ImageLoaded");
                    if (loaded.Length == 0) { Missing(e, "ImageLoaded"); return; }
                    if (!Actor(e, at, output, out int pid)) return;
                    Emit(output, at, new Signal
                    {
                        Kind = SignalKind.ImageLoad, Pid = pid, ProcessName = FileName(image), ImagePath = image,
                        FilePath = loaded, Detail = loaded, User = Nullable(user)
                    });
                    return;
                }
                case 10:
                {
                    if (!TryPid(e.Get("SourceProcessId"), out int source)) { Missing(e, "SourceProcessId"); return; }
                    if (!TryPid(e.Get("TargetProcessId"), out int target)) { Missing(e, "TargetProcessId"); return; }
                    if (!TryUInt(e.Get("GrantedAccess"), out uint access)) { Missing(e, "GrantedAccess"); return; }
                    if (source == target) { _skip("Sysmon event 10: a process opening itself (the live monitor leaves these out too)"); return; }
                    if (IsCreationHandle(source, e.Get("SourceImage"), target, access, at))
                    {
                        _skip("Sysmon event 10: the full-rights handle Windows gives the parent, csrss or conhost as it creates a process " +
                              "(not an open the live monitor sees)");
                        return;
                    }
                    if (!MonitorSupport.IsSensitiveProcessAccess(access))
                    {
                        _skip("Sysmon event 10: access rights BruceEDR does not score (the live monitor leaves these out too)");
                        return;
                    }
                    string sourceImage = e.Get("SourceImage");
                    Track(GuidOf(e, "SourceProcessGuid"), source, sourceImage, at, output);
                    string targetName = FileName(e.Get("TargetImage")).ToLowerInvariant();
                    string rights = MonitorSupport.DescribeAccessMask(access);
                    Emit(output, at, new Signal
                    {
                        Kind = SignalKind.ProcessAccess, Pid = source, ProcessName = FileName(sourceImage), ImagePath = sourceImage,
                        TargetPid = target, DesiredAccess = access,
                        Detail = targetName.Length > 0 ? $"open-process:{targetName}:{rights}" : "open-process:" + rights,
                        User = Nullable(e.Get("SourceUser"))
                    });
                    return;
                }
                case 11:
                case 23:
                case 26:
                {
                    string file = e.Get("TargetFilename");
                    if (file.Length == 0) { Missing(e, "TargetFilename"); return; }
                    if (!Actor(e, at, output, out int pid)) return;
                    bool create = e.Id == 11;
                    Emit(output, at, new Signal
                    {
                        Kind = create ? SignalKind.FileCreate : SignalKind.FileDelete, Pid = pid, ProcessName = FileName(image),
                        ImagePath = image, FilePath = file, Detail = create ? "create" : "delete", User = Nullable(user)
                    });
                    return;
                }
                case 12:
                case 13:
                case 14:
                {
                    string targetObject = e.Get("TargetObject");
                    if (targetObject.Length == 0) { Missing(e, "TargetObject"); return; }
                    string type = e.Get("EventType");
                    string? action = (e.Id, type.ToLowerInvariant()) switch
                    {
                        (12, "createkey") => "create-key",
                        (12, "deletekey") => "delete-key",
                        (12, "deletevalue") => "delete-value",
                        (13, "setvalue" or "") => "set-value",
                        (14, "renamekey") => "rename-key",
                        (14, "renamevalue") => "rename-value",
                        _ => null
                    };
                    if (action is null)
                    {
                        _skip($"Sysmon event {e.Id}: EventType '{type}' is not one BruceEDR knows, so it is not guessed at");
                        return;
                    }
                    if (!Actor(e, at, output, out int pid)) return;
                    string key = MonitorSupport.NormalizeRegistryKey(targetObject, null);
                    bool valueEvent = action is "set-value" or "delete-value" or "rename-value";
                    int cut = key.LastIndexOf('\\');
                    Emit(output, at, new Signal
                    {
                        Kind = SignalKind.RegistryWrite, Pid = pid, ProcessName = FileName(image), ImagePath = image,
                        RegistryKey = key, RegistryValue = valueEvent && cut >= 0 ? key[(cut + 1)..] : null,
                        Detail = action, User = Nullable(user)
                    });
                    return;
                }
                case 22:
                {
                    string domain = MonitorSupport.NormalizeDomain(e.Get("QueryName"));
                    if (domain.Length == 0) { Missing(e, "QueryName"); return; }
                    string machine = e.Computer.Split('.')[0];
                    if (MonitorSupport.IsIgnorableDomain(domain, machine))
                    {
                        _skip("Sysmon event 22: a local or background name the live monitor leaves out too");
                        return;
                    }
                    if (!Actor(e, at, output, out int pid)) return;
                    uint.TryParse(e.Get("QueryStatus"), NumberStyles.Integer, CultureInfo.InvariantCulture, out uint status);
                    Emit(output, at, new Signal
                    {
                        Kind = SignalKind.DnsQuery, Pid = pid, ProcessName = FileName(image), ImagePath = image,
                        Domain = domain, Detail = status == 0 ? "dns-query" : $"dns-failed:{status}", User = Nullable(user)
                    });
                    return;
                }
                default:
                    _skip($"Sysmon event {e.Id}{(SysmonNames.TryGetValue(e.Id, out var n) ? " (" + n + ")" : "")}: BruceEDR has no signal for it");
                    return;
            }
        }

        private const uint ProcessAllAccess = 0x1FFFFF;
        private static readonly TimeSpan CreationWindow = TimeSpan.FromSeconds(1);

        /// <summary>
        /// Sysmon logs every handle to a process, including the ones Windows hands out while it creates the process: the
        /// parent's own (from CreateProcess, not an OpenProcess), and those of the Client/Server Runtime (csrss) and the
        /// console host. A Security-Datasets recording showed all three, with full rights, a few milliseconds before or after
        /// each process creation event.
        /// The live monitor does not report the parent's, and lets the verified Windows components off, which replay cannot
        /// verify; so these are skipped. Only full rights, only within a second of a start in the recording, and only from
        /// the recorded parent or from csrss.exe or conhost.exe in System32.
        /// </summary>
        private bool IsCreationHandle(int source, string sourceImage, int target, uint access, DateTime at)
        {
            if (access != ProcessAllAccess || !_starts.TryGetValue(target, out var list)) return false;
            bool plumbing = string.Equals(sourceImage, @"C:\Windows\System32\csrss.exe", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(sourceImage, @"C:\Windows\System32\conhost.exe", StringComparison.OrdinalIgnoreCase);
            foreach (var (startAt, parent) in list)
                if ((at - startAt).Duration() <= CreationWindow && (source == parent || plumbing)) return true;
            return false;
        }

        /// <summary>The acting process of a Sysmon event: its pid, after the identity bookkeeping.</summary>
        private bool Actor(WinEvent e, DateTime at, List<Signal> output, out int pid)
        {
            if (!TryPid(e.Get("ProcessId"), out pid)) { Missing(e, "ProcessId"); return false; }
            Track(GuidOf(e, "ProcessGuid"), pid, e.Get("Image"), at, output);
            return true;
        }

        /// <summary>A ProcessGuid, or "" when the event has none: Sysmon writes zeros for a process it could not look up, which names nobody.</summary>
        private static string GuidOf(WinEvent e, string field)
        {
            string guid = e.Get(field);
            return guid.Any(c => c is not ('0' or '-' or '{' or '}')) ? guid : "";
        }

        /// <summary>
        /// The parent a start event names, told to the engine before the child when the recording does not hold that process's own
        /// start: it ran before the recording began, or the config that recorded it left it out. The rules that read a parent saw
        /// nothing there, so "Word starts PowerShell" was silent in every recording made while Word was open. The live agent is told of
        /// a running process the same way (<see cref="ProcessRundown"/>): who it is, never scored.
        /// </summary>
        private void Running(int pid, string guid, string image, string commandLine, DateTime at, List<Signal> output)
        {
            if (pid <= 0 || Nullable(image) is null) return;
            Track(guid, pid, image, at, output);   // the event says who holds the parent's pid now
            if (_told.TryGetValue(pid, out var known) &&
                (known.Length == 0 || guid.Length == 0 || string.Equals(known, guid, StringComparison.OrdinalIgnoreCase))) return;
            _told[pid] = guid;
            RunningParents++;
            Emit(output, at, new Signal
            {
                Kind = SignalKind.ProcessStart, Detail = ProcessRundown.Detail, Pid = pid, ProcessName = FileName(image), ImagePath = image,
                CommandLine = Nullable(commandLine) ?? ""
            });
        }

        private void Started(string guid, int pid, string image)
        {
            _told[pid] = guid;
            // The start tells the engine the pid has a new process; whatever held it before is over.
            if (_owner.TryGetValue(pid, out var held) && _procs.TryGetValue(held, out var old)) old.Stopped = true;
            if (guid.Length == 0) { _owner.Remove(pid); return; }
            _procs[guid] = new Proc { Name = FileName(image) };
            _owner[pid] = guid;
        }

        private void Track(string guid, int pid, string image, DateTime at, List<Signal> output)
        {
            if (guid.Length == 0 || pid <= 0) return;
            bool holds = _owner.TryGetValue(pid, out var current);
            if (_procs.TryGetValue(guid, out var me))
            {
                // A late event of a process that has ended, after its pid passed on: the pid stays with whoever has it now.
                if (me.Stopped && !(holds && string.Equals(current, guid, StringComparison.OrdinalIgnoreCase))) return;
            }
            else _procs[guid] = new Proc { Name = FileName(image) };

            if (holds && !string.Equals(current, guid, StringComparison.OrdinalIgnoreCase) &&
                _procs.TryGetValue(current!, out var old) && !old.Stopped)
            {
                old.Stopped = true;
                InferredStops++;
                // Stamped no later than the event before this one, so the stop lands before the new process's first event.
                output.Add(new Signal
                {
                    Kind = SignalKind.ProcessStop, Pid = pid, ProcessName = old.Name, Detail = InferredStopDetail,
                    TimestampUtc = output.Count > 0 ? output[^1].TimestampUtc : at
                });
            }
            _owner[pid] = guid;
        }

        private static void Emit(List<Signal> output, DateTime at, Signal s) => output.Add(s with { TimestampUtc = at });

        private void Missing(WinEvent e, string field) => _warn($"{e.Where} has no usable {field}; skipped");
    }

    private static readonly Dictionary<int, string> SysmonNames = new()
    {
        [2] = "file creation time changed", [4] = "Sysmon service state changed", [6] = "driver loaded",
        [8] = "CreateRemoteThread", [9] = "RawAccessRead", [15] = "FileCreateStreamHash",
        [16] = "Sysmon configuration changed", [17] = "pipe created", [18] = "pipe connected",
        [19] = "WMI event filter", [20] = "WMI event consumer", [21] = "WMI consumer bound to a filter",
        [24] = "clipboard changed", [25] = "process tampering", [27] = "executable file blocked",
        [28] = "file shredding blocked", [29] = "executable file detected", [255] = "Sysmon error"
    };

    /// <summary>A pid as Sysmon writes it (decimal) or as the Security log does (<c>0x2bc</c>).</summary>
    internal static bool TryPid(string? s, out int pid)
    {
        pid = 0;
        if (!TryUInt(s, out uint v) || v > int.MaxValue) return false;
        pid = (int)v;
        return true;
    }

    internal static bool TryUInt(string? s, out uint value)
    {
        value = 0;
        if (string.IsNullOrWhiteSpace(s)) return false;
        s = s.Trim();
        return s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? uint.TryParse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value)
            : uint.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    private static string FileName(string image)
    {
        if (string.IsNullOrEmpty(image)) return "";
        int cut = image.LastIndexOfAny(new[] { '\\', '/' });
        return cut < 0 ? image : image[(cut + 1)..];
    }

    private static string? Nullable(string s) => s.Length == 0 || s == "-" ? null : s;

    /// <summary>The account the new process runs as: the Target subject when 4688 names one, else the creator.</summary>
    private static string? SecurityUser(WinEvent e)
    {
        string user = e.Get("TargetUserName"), domain = e.Get("TargetDomainName");
        if (Nullable(user) is null) { user = e.Get("SubjectUserName"); domain = e.Get("SubjectDomainName"); }
        if (Nullable(user) is null) return null;
        return Nullable(domain) is null ? user : domain + "\\" + user;
    }
}
