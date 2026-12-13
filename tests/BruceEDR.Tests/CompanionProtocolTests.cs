using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using BruceEDR.Companions;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The wire format of the hub: frames, limits, and what a strict reader accepts. No pipe is opened here.</summary>
public sealed class CompanionProtocolTests
{
    private static MemoryStream Stream(params byte[][] parts) => new(parts.SelectMany(p => p).ToArray());

    private static byte[] Header(uint length)
    {
        var b = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, length);
        return b;
    }

    [Fact]
    public async Task A_frame_is_a_little_endian_length_then_the_json()
    {
        byte[] frame = CompanionCodec.EncodeFrame(new PingMessage());
        string json = "{\"t\":\"ping\"}";
        Assert.Equal((uint)json.Length, BinaryPrimitives.ReadUInt32LittleEndian(frame));
        Assert.Equal(json, Encoding.UTF8.GetString(frame, 4, frame.Length - 4));

        var payload = await CompanionFrames.ReadAsync(new MemoryStream(frame), CancellationToken.None);
        Assert.Equal(json, Encoding.UTF8.GetString(payload!));
    }

    [Fact]
    public async Task A_clean_end_between_frames_reads_as_null_and_an_end_inside_a_frame_throws()
    {
        Assert.Null(await CompanionFrames.ReadAsync(new MemoryStream(), CancellationToken.None));
        await Assert.ThrowsAsync<EndOfStreamException>(async () =>
            await CompanionFrames.ReadAsync(Stream(new byte[] { 1, 0 }), CancellationToken.None));
        await Assert.ThrowsAsync<EndOfStreamException>(async () =>
            await CompanionFrames.ReadAsync(Stream(Header(10), new byte[] { 1, 2, 3 }), CancellationToken.None));
    }

    [Fact]
    public async Task Frames_of_length_zero_or_above_four_mebibytes_are_a_protocol_violation()
    {
        await Assert.ThrowsAsync<CompanionProtocolException>(async () =>
            await CompanionFrames.ReadAsync(Stream(Header(0)), CancellationToken.None));
        await Assert.ThrowsAsync<CompanionProtocolException>(async () =>
            await CompanionFrames.ReadAsync(Stream(Header((uint)CompanionProtocol.MaxFrameBytes + 1)), CancellationToken.None));
        await Assert.ThrowsAsync<CompanionProtocolException>(async () =>
            await CompanionFrames.ReadAsync(Stream(Header(uint.MaxValue)), CancellationToken.None));
        Assert.Equal(4 * 1024 * 1024, CompanionProtocol.MaxFrameBytes);
    }

    [Fact]
    public async Task A_frame_of_exactly_the_limit_is_read()
    {
        var body = new byte[CompanionProtocol.MaxFrameBytes];
        Array.Fill(body, (byte)'x');
        var payload = await CompanionFrames.ReadAsync(Stream(Header((uint)body.Length), body), CancellationToken.None);
        Assert.Equal(CompanionProtocol.MaxFrameBytes, payload!.Length);
    }

    [Fact]
    public void Unknown_members_are_ignored_and_a_type_is_required()
    {
        Assert.True(CompanionCodec.TryParse(Encoding.UTF8.GetBytes("{\"t\":\"hello\",\"proto\":1,\"name\":\"scout\",\"later\":{\"x\":1}}"),
            out var type, out var root, out _));
        Assert.Equal("hello", type);
        var hello = CompanionCodec.Read<HelloMessage>(root, out var problem);
        Assert.Null(problem);
        Assert.Equal("scout", hello!.Name);

        Assert.False(CompanionCodec.TryParse(Encoding.UTF8.GetBytes("{\"proto\":1}"), out _, out _, out string? why));
        Assert.Contains("\"t\"", why);
        Assert.False(CompanionCodec.TryParse(Encoding.UTF8.GetBytes("[1,2]"), out _, out _, out why));
        Assert.Contains("not a JSON object", why);
        Assert.False(CompanionCodec.TryParse(Encoding.UTF8.GetBytes("{\"t\":"), out _, out _, out why));
        Assert.Contains("not valid JSON", why);
        Assert.False(CompanionCodec.TryParse(Encoding.UTF8.GetBytes("{\"t\":5}"), out _, out _, out _));
    }

    [Fact]
    public void A_member_of_the_wrong_kind_is_reported_and_not_thrown()
    {
        Assert.True(CompanionCodec.TryParse(Encoding.UTF8.GetBytes("{\"t\":\"hello\",\"proto\":\"one\"}"), out _, out var root, out _));
        Assert.Null(CompanionCodec.Read<HelloMessage>(root, out var problem));
        Assert.False(string.IsNullOrEmpty(problem));
    }

    [Fact]
    public void An_event_frame_carries_the_native_json_of_the_event_inside_it()
    {
        var e = new BruceEvent { Level = "WARN", Message = "hello", Pid = 42, Source = "scout" };
        byte[] frame = CompanionCodec.EncodeEventFrame(1234, e);
        Assert.True(CompanionCodec.TryParse(frame.AsSpan(4).ToArray(), out var type, out var root, out _));
        Assert.Equal("event", type);
        Assert.Equal(1234, root.GetProperty("seq").GetInt64());
        var back = CompanionCodec.ReadEvent(root.GetProperty("event"), out _);
        Assert.Equal("hello", back!.Message);
        Assert.Equal(42, back.Pid);
        Assert.Equal("scout", back.Source);
    }

    [Fact]
    public void The_source_of_an_event_is_left_out_of_the_json_when_there_is_none_so_the_audit_chain_is_unchanged()
    {
        string without = JsonSerializer.Serialize(new BruceEvent { Message = "a" }, Json.Compact);
        Assert.DoesNotContain("Source", without);
        string with = JsonSerializer.Serialize(new BruceEvent { Message = "a", Source = "forwarder" }, Json.Compact);
        Assert.Contains("\"Source\":\"forwarder\"", with);
    }

    [Fact]
    public void The_message_types_are_the_ones_the_architecture_names()
    {
        Assert.Equal(new[] { "hello", "subscribe", "ingest-event", "ingest-detection", "act", "ping" },
            new[] { CompanionMessageTypes.Hello, CompanionMessageTypes.Subscribe, CompanionMessageTypes.IngestEvent,
                    CompanionMessageTypes.IngestDetection, CompanionMessageTypes.Act, CompanionMessageTypes.Ping });
        Assert.Equal(new[] { "welcome", "event", "gap", "act-result", "request", "pong", "bye" },
            new[] { CompanionMessageTypes.Welcome, CompanionMessageTypes.Event, CompanionMessageTypes.Gap, CompanionMessageTypes.ActResult,
                    CompanionMessageTypes.Request, CompanionMessageTypes.Pong, CompanionMessageTypes.Bye });
        Assert.Equal(new[] { "suspend", "kill", "resume", "triage", "quarantine-image", "memory-dump", "isolate", "release-isolation", "firewall-block" },
            CompanionActions.All);
        Assert.Equal(new[] { "scout", "forwarder", "avbridge" }, CompanionNames.All);
        Assert.Equal(1, CompanionProtocol.Version);
    }

    [Fact]
    public void The_product_version_is_the_number_of_the_build_without_its_metadata()
    {
        string v = CompanionProtocol.ProductVersion(typeof(BruceEDR.Hosting.Composition).Assembly);
        Assert.Matches(@"^\d+\.\d+\.\d+", v);
        Assert.DoesNotContain("+", v);
        Assert.NotEqual("0.0.0", v);
    }

    [Fact]
    public void Only_isolation_is_an_action_about_the_whole_pc()
    {
        foreach (var a in CompanionActions.All)
            Assert.Equal(a is not ("isolate" or "release-isolation"), CompanionActions.IsAboutProcess(a));
    }
}
