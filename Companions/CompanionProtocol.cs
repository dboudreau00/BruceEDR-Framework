using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BruceEDR.Telemetry;

namespace BruceEDR.Companions;

/// <summary>
/// Version 1 of the conversation between the core and a companion program, over the local pipe described in
/// docs/COMPANIONS.md. Every message is one JSON object with a <c>"t"</c> (type) member, framed as a 4-byte little-endian
/// length and then UTF-8 JSON, at most <see cref="MaxFrameBytes"/>. A reader ignores members it does not know and
/// message types it does not know, so a later version can add both without breaking this one.
/// </summary>
public static class CompanionProtocol
{
    public const int Version = 1;

    /// <summary>The largest frame either side sends or accepts. A longer length is a protocol violation and ends the connection.</summary>
    public const int MaxFrameBytes = 4 * 1024 * 1024;

    /// <summary>The pipe's name, without the <c>\\.\pipe\</c> prefix.</summary>
    public const string PipeName = "BruceEDR.Companions";

    /// <summary>The longest one ingested event may be (its JSON), so one companion cannot fill every sink with a single record.</summary>
    public const int MaxIngestEventBytes = 64 * 1024;

    /// <summary>
    /// The product version of <paramref name="assembly"/> (this program's entry assembly by default): the same number on every
    /// BruceEDR exe, with the build metadata after a plus sign cut off.
    /// </summary>
    public static string ProductVersion(System.Reflection.Assembly? assembly = null)
    {
        var asm = assembly ?? System.Reflection.Assembly.GetEntryAssembly() ?? typeof(CompanionProtocol).Assembly;
        string? v = System.Reflection.CustomAttributeExtensions
            .GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(asm)?.InformationalVersion;
        if (string.IsNullOrWhiteSpace(v)) v = asm.GetName().Version?.ToString(3);
        int plus = (v ?? "").IndexOf('+');
        return plus > 0 ? v![..plus] : v ?? "0.0.0";
    }
}

/// <summary>The companions the hub knows by name.</summary>
public static class CompanionNames
{
    public const string Scout = "scout";
    public const string Forwarder = "forwarder";
    public const string AvBridge = "avbridge";

    public static readonly IReadOnlyList<string> All = new[] { Scout, Forwarder, AvBridge };

    public static bool IsKnown(string? name) => All.Contains(name ?? "", StringComparer.Ordinal);
}

/// <summary>The value of <c>"t"</c> in each message.</summary>
public static class CompanionMessageTypes
{
    // client to server
    public const string Hello = "hello";
    public const string Subscribe = "subscribe";
    public const string IngestEvent = "ingest-event";
    public const string IngestDetection = "ingest-detection";
    public const string Act = "act";
    public const string Ping = "ping";

    // server to client
    public const string Welcome = "welcome";
    public const string Event = "event";
    public const string Gap = "gap";
    public const string ActResult = "act-result";
    public const string Request = "request";
    public const string Pong = "pong";
    public const string Bye = "bye";
    /// <summary>Added in this version of the hub: says why an ingest-event or ingest-detection was not taken. A client may ignore it.</summary>
    public const string Refused = "refused";
}

/// <summary>What Scout may ask the core to do, by name (the <c>action</c> of an <c>act</c> message).</summary>
public static class CompanionActions
{
    public const string Suspend = "suspend";
    public const string Kill = "kill";
    public const string Resume = "resume";
    public const string Triage = "triage";
    public const string QuarantineImage = "quarantine-image";
    public const string MemoryDump = "memory-dump";
    public const string Isolate = "isolate";
    public const string ReleaseIsolation = "release-isolation";
    public const string FirewallBlock = "firewall-block";

    public static readonly IReadOnlyList<string> All = new[]
    {
        Suspend, Kill, Resume, Triage, QuarantineImage, MemoryDump, Isolate, ReleaseIsolation, FirewallBlock
    };

    /// <summary>True for the actions that are about one process (they need its pid and start time); false for the two about the whole PC.</summary>
    public static bool IsAboutProcess(string action) => action is not (Isolate or ReleaseIsolation);
}

/// <summary>Where a detection an antivirus companion reports came from (<c>source</c> of an <c>ingest-detection</c>).</summary>
public static class CompanionDetectionSources
{
    public const string Antivirus = "antivirus";
    public const string VirusTotal = "virustotal";
    public const string Defender = "defender";

    public static readonly IReadOnlyList<string> All = new[] { Antivirus, VirusTotal, Defender };
}

/// <summary>The kinds of <c>request</c> the core sends a companion.</summary>
public static class CompanionRequestKinds
{
    /// <summary>The playbook action ScanWithAntivirus: ask the antivirus about the program file of one process.</summary>
    public const string Scan = "scan";
}

// ------------------------------------------------------------------------------------------ client to server

/// <summary>The first message on every connection.</summary>
public sealed record HelloMessage
{
    public string T { get; init; } = CompanionMessageTypes.Hello;
    public int Proto { get; init; } = CompanionProtocol.Version;
    /// <summary>"scout", "forwarder" or "avbridge".</summary>
    public string Name { get; init; } = "";
    public string Version { get; init; } = "";
    public int Pid { get; init; }
    /// <summary>
    /// True for a command typed beside the companion's service (<c>--lookup</c>, <c>--submit</c>, <c>--doctor</c>): it connects for a
    /// moment under the same name and must not take the service's place. Left out means the companion itself.
    /// </summary>
    public bool Command { get; init; }
}

/// <summary>Asks for the event stream. <see cref="SinceSeq"/> resumes after the last event the companion handled; left out means from now.</summary>
public sealed record SubscribeMessage
{
    public string T { get; init; } = CompanionMessageTypes.Subscribe;
    public bool Events { get; init; } = true;
    public long? SinceSeq { get; init; }
}

/// <summary>An event the companion made. The core logs it through every sink and stamps its <c>Source</c>.</summary>
public sealed record IngestEventMessage
{
    public string T { get; init; } = CompanionMessageTypes.IngestEvent;
    /// <summary>A BruceEvent in its native JSON form.</summary>
    public JsonElement Event { get; init; }
}

/// <summary>Points for one process, from an antivirus companion. The core applies them once, and only when pid and start time match.</summary>
public sealed record IngestDetectionMessage
{
    public string T { get; init; } = CompanionMessageTypes.IngestDetection;
    public int Pid { get; init; }
    public DateTime? ProcessStartUtc { get; init; }
    public int Points { get; init; }
    /// <summary>One of <see cref="CompanionDetectionSources"/>.</summary>
    public string Source { get; init; } = "";
    /// <summary>Names this detection, so two reports of it score once.</summary>
    public string ReasonId { get; init; } = "";
    public string Summary { get; init; } = "";
}

/// <summary>A process or host action Scout asks the core to run, checked the way an analyst action is.</summary>
public sealed record ActMessage
{
    public string T { get; init; } = CompanionMessageTypes.Act;
    public string Id { get; init; } = "";
    /// <summary>One of <see cref="CompanionActions"/>.</summary>
    public string Action { get; init; } = "";
    public int Pid { get; init; }
    public DateTime? ProcessStartUtc { get; init; }
    public string RunId { get; init; } = "";
    /// <summary>Extra values the action reads: <c>processName</c> and <c>imagePath</c> (all of the process-level actions), <c>ruleId</c>, <c>configuredName</c>, <c>maxMegabytes</c>.</summary>
    public Dictionary<string, string>? Args { get; init; }
}

public sealed record PingMessage
{
    public string T { get; init; } = CompanionMessageTypes.Ping;
}

// ------------------------------------------------------------------------------------------ server to client

public sealed record WelcomeMessage
{
    public string T { get; init; } = CompanionMessageTypes.Welcome;
    public int Proto { get; init; } = CompanionProtocol.Version;
    public string ServerVersion { get; init; } = "";
    /// <summary>The number of the last event the hub made so far (0 numbers are never used: sequence numbers only go up, across restarts too).</summary>
    public long Seq { get; init; }
    /// <summary>How many events the replay ring holds at most.</summary>
    public int Ring { get; init; }
    /// <summary>The oldest event still in the ring; 0 when it is empty.</summary>
    public long First { get; init; }
    /// <summary>
    /// Names this run of the core. The numbers start from the clock, so after a clock that was wrong they cannot tell two runs apart; this
    /// can. Null from a core before 3.11.4.
    /// </summary>
    public string? Run { get; init; }
    /// <summary>The number before the run's first event: where a companion that was not there from the start begins. Null from a core before 3.11.4.</summary>
    public long? RunStart { get; init; }
    /// <summary>The run before this one on this PC, so a companion learns of a run it never met; null when the core does not know.</summary>
    public string? PreviousRun { get; init; }
}

/// <summary>An event of the core, numbered. <see cref="Event"/> is the BruceEvent in its native JSON form.</summary>
public sealed record EventMessage
{
    public string T { get; init; } = CompanionMessageTypes.Event;
    public long Seq { get; init; }
    public JsonElement Event { get; init; }
}

/// <summary>Events <see cref="From"/> to <see cref="To"/> (both included) were not delivered: the ring no longer held them, or this client was too slow.</summary>
public sealed record GapMessage
{
    public string T { get; init; } = CompanionMessageTypes.Gap;
    public long From { get; init; }
    public long To { get; init; }
}

public sealed record ActResultMessage
{
    public string T { get; init; } = CompanionMessageTypes.ActResult;
    public string Id { get; init; } = "";
    public bool Ok { get; init; }
    public string Message { get; init; } = "";
    /// <summary>Set by the client, never sent: the request went out and no answer came back, so the core may still do it.</summary>
    [System.Text.Json.Serialization.JsonIgnore] public bool Unanswered { get; init; }
}

/// <summary>Work the core hands a companion: today, scan the program file of one process with the antivirus.</summary>
public sealed record RequestMessage
{
    public string T { get; init; } = CompanionMessageTypes.Request;
    public string Id { get; init; } = "";
    /// <summary>One of <see cref="CompanionRequestKinds"/>.</summary>
    public string Kind { get; init; } = CompanionRequestKinds.Scan;
    public int Pid { get; init; }
    public DateTime? ProcessStartUtc { get; init; }
    public string ProcessName { get; init; } = "";
    public string ImagePath { get; init; } = "";
    public string IncidentId { get; init; } = "";
}

public sealed record PongMessage
{
    public string T { get; init; } = CompanionMessageTypes.Pong;
}

public sealed record ByeMessage
{
    public string T { get; init; } = CompanionMessageTypes.Bye;
    public string Reason { get; init; } = "";
    /// <summary>The number of the run's last event, when the core is stopping and this companion was handed every one of them; else 0.</summary>
    public long Last { get; init; }
    /// <summary>True when another running copy of this companion holds the place; that copy stays connected.</summary>
    public bool Taken { get; init; }
}

public sealed record RefusedMessage
{
    public string T { get; init; } = CompanionMessageTypes.Refused;
    /// <summary>The type of the message that was refused.</summary>
    public string For { get; init; } = "";
    public string Reason { get; init; } = "";
    /// <summary>
    /// The detection itself, when it was sound and only the engine's queue was full: nothing was scored, and it is taken when it is sent
    /// again. Null for every other refusal, which is final.
    /// </summary>
    public IngestDetectionMessage? Again { get; init; }
}

// ------------------------------------------------------------------------------------------ framing and JSON

/// <summary>A frame that cannot be a message: the length is out of range. The connection ends.</summary>
public sealed class CompanionProtocolException : Exception
{
    public CompanionProtocolException(string message) : base(message) { }
}

/// <summary>Reads and writes length-prefixed frames on a stream.</summary>
public static class CompanionFrames
{
    /// <summary>
    /// The payload of the next frame, or null when the other side closed the connection between two frames. A connection that
    /// closes in the middle of a frame throws <see cref="EndOfStreamException"/>; a length of 0 or above the limit throws
    /// <see cref="CompanionProtocolException"/>.
    /// </summary>
    public static async ValueTask<byte[]?> ReadAsync(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        int got = 0;
        while (got < header.Length)
        {
            int n = await stream.ReadAsync(header.AsMemory(got), ct).ConfigureAwait(false);
            if (n == 0)
            {
                if (got == 0) return null;
                throw new EndOfStreamException("the connection ended inside a frame header");
            }
            got += n;
        }
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (length == 0) throw new CompanionProtocolException("a frame of length 0");
        if (length > CompanionProtocol.MaxFrameBytes)
            throw new CompanionProtocolException($"a frame of {length} bytes is above the {CompanionProtocol.MaxFrameBytes} byte limit");
        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, ct).ConfigureAwait(false);
        return payload;
    }

    /// <summary>Writes one whole frame (made by <see cref="CompanionCodec.Frame"/>) and flushes it.</summary>
    public static async ValueTask WriteAsync(Stream stream, byte[] frame, CancellationToken ct)
    {
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }
}

/// <summary>Turns messages into frames and frames into messages. System.Text.Json, camelCase names, unknown members ignored.</summary>
public static class CompanionCodec
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };

    /// <summary>BruceEvent in its native JSON form is written with the telemetry options and read back without caring about case.</summary>
    private static readonly JsonSerializerOptions EventReadOptions = new() { PropertyNameCaseInsensitive = true };

    /// <summary>The JSON of a message (not yet framed).</summary>
    public static byte[] Encode<T>(T message) => JsonSerializer.SerializeToUtf8Bytes(message, Options);

    /// <summary>The 4-byte little-endian length followed by <paramref name="payload"/>.</summary>
    public static byte[] Frame(ReadOnlySpan<byte> payload)
    {
        var frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)payload.Length);
        payload.CopyTo(frame.AsSpan(4));
        return frame;
    }

    /// <summary>A message as one frame, ready to write.</summary>
    public static byte[] EncodeFrame<T>(T message) => Frame(Encode(message));

    /// <summary>
    /// The frame of an <c>event</c> message, written without building the event twice: the event's native JSON is
    /// placed inside <c>{"t":"event","seq":n,"event":...}</c> as it is.
    /// </summary>
    public static byte[] EncodeEventFrame(long seq, BruceEvent e)
    {
        byte[] native = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(e, Telemetry.Json.Compact);
        using var buffer = new MemoryStream(native.Length + 48);
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteString("t", CompanionMessageTypes.Event);
            w.WriteNumber("seq", seq);
            w.WritePropertyName("event");
            w.WriteRawValue(native, skipInputValidation: true);
            w.WriteEndObject();
        }
        return Frame(buffer.ToArray());
    }

    /// <summary>
    /// Reads one frame's payload as a JSON object with a <c>"t"</c> string. False, with the reason, when it is not JSON, not an
    /// object, or has no type: the sender is broken or hostile and its connection ends.
    /// </summary>
    public static bool TryParse(byte[] payload, out string type, out JsonElement root, out string? problem)
    {
        type = "";
        root = default;
        problem = null;
        try
        {
            using var doc = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 32 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object) { problem = "the message is not a JSON object"; return false; }
            if (!doc.RootElement.TryGetProperty("t", out var t) || t.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(t.GetString()))
            { problem = "the message has no \"t\" (type)"; return false; }
            type = t.GetString()!;
            root = doc.RootElement.Clone();
            return true;
        }
        catch (JsonException ex) { problem = "the message is not valid JSON: " + ex.Message; return false; }
    }

    /// <summary>The message as <typeparamref name="T"/>, or null with the reason when a member has the wrong kind of value.</summary>
    public static T? Read<T>(JsonElement root, out string? problem) where T : class
    {
        problem = null;
        try { return root.Deserialize<T>(Options); }
        catch (JsonException ex) { problem = ex.Message; return null; }
    }

    /// <summary>A BruceEvent from its native JSON, or null with the reason.</summary>
    public static BruceEvent? ReadEvent(JsonElement element, out string? problem)
    {
        problem = null;
        try
        {
            if (element.ValueKind != JsonValueKind.Object) { problem = "the event is not a JSON object"; return null; }
            return element.Deserialize<BruceEvent>(EventReadOptions);
        }
        catch (JsonException ex) { problem = ex.Message; return null; }
    }

    /// <summary>Bytes the event takes as JSON; the hub refuses one above <see cref="CompanionProtocol.MaxIngestEventBytes"/>.</summary>
    public static int EventSize(JsonElement element) => Encoding.UTF8.GetByteCount(element.GetRawText());
}
