using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using BruceEDR.Companions;
using BruceEDR.Security;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Shared pieces of the companion tests: a hub on a pipe with a random name, a bare client that speaks the protocol by hand, and a fake engine.</summary>
internal static class CompanionTestKit
{
    public static string RandomPipe() => "bruce-test-" + Guid.NewGuid().ToString("N");

    /// <summary>The folder rules a test can keep: a private folder, but one whose parent the test's own account owns.</summary>
    public static CompanionPaths TempPaths(string dir)
        => new(dir, p => SafePaths.EnsurePrivateDirectory(p, requireAdministrativeOwner: false));

    public static CompanionHub NewHub(ICompanionBackend? backend = null, string? pipe = null, Action<CompanionHubOptionsBuilder>? tune = null)
    {
        var b = new CompanionHubOptionsBuilder { PipeName = pipe ?? RandomPipe() };
        tune?.Invoke(b);
        var hub = new CompanionHub(b.Build(), backend);
        Assert.True(hub.Start(), "the hub did not start: " + hub.Problem);
        return hub;
    }

    public sealed class CompanionHubOptionsBuilder
    {
        public string PipeName { get; set; } = "";
        public int EventBuffer { get; set; } = 1000;
        public int MaxClients { get; set; } = 8;
        public int IngestEventsPerSecond { get; set; } = 200;
        public TimeSpan HelloTimeout { get; set; } = TimeSpan.FromSeconds(3);
        public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromSeconds(30);
        public TimeSpan WriteTimeout { get; set; } = TimeSpan.FromSeconds(5);
        public int MaxGapsPerClient { get; set; } = 5;
        public int SelfPid { get; set; } = Environment.ProcessId;
        public long? FirstSeq { get; set; } = 1000;
        public Func<long>? Millis { get; set; }
        public TimeSpan StopDrain { get; set; } = TimeSpan.FromMilliseconds(700);
        public List<string> Lines { get; } = new();

        public CompanionHubOptions Build() => new()
        {
            PipeName = PipeName, EventBuffer = EventBuffer, MaxClients = MaxClients, IngestEventsPerSecond = IngestEventsPerSecond,
            HelloTimeout = HelloTimeout, IdleTimeout = IdleTimeout, WriteTimeout = WriteTimeout, MaxGapsPerClient = MaxGapsPerClient,
            SelfPid = SelfPid, FirstSeq = FirstSeq, Millis = Millis, StopDrain = StopDrain, ServerVersion = "test",
            Log = m => { lock (Lines) Lines.Add(m); }, Warn = m => { lock (Lines) Lines.Add("WARN " + m); }
        };
    }

    /// <summary>A companion written by hand: it sends exactly the bytes a test wants, so a broken or hostile one can be played.</summary>
    public sealed class RawClient : IDisposable
    {
        private readonly NamedPipeClientStream _stream;
        public Stream Stream => _stream;

        private RawClient(NamedPipeClientStream s) => _stream = s;

        public static async Task<RawClient> ConnectAsync(string pipe)
        {
            var s = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.Asynchronous);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await s.ConnectAsync(cts.Token);
            return new RawClient(s);
        }

        public static async Task<RawClient> HelloAsync(string pipe, string name, int proto = 1, bool command = false)
        {
            var c = await ConnectAsync(pipe);
            await c.SendAsync(new HelloMessage { Name = name, Version = "9.9.9", Pid = Environment.ProcessId, Proto = proto, Command = command });
            return c;
        }

        public async Task SendAsync<T>(T message) => await CompanionFrames.WriteAsync(_stream, CompanionCodec.EncodeFrame(message), CancellationToken.None);

        public async Task SendJsonAsync(string json) => await CompanionFrames.WriteAsync(_stream, CompanionCodec.Frame(Encoding.UTF8.GetBytes(json)), CancellationToken.None);

        public async Task SendRawAsync(byte[] bytes)
        {
            await _stream.WriteAsync(bytes);
            await _stream.FlushAsync();
        }

        /// <summary>The next message, or null when the hub closed the connection (or nothing came in <paramref name="timeoutMs"/>, with <paramref name="nullOnTimeout"/>).</summary>
        public async Task<(string Type, JsonElement Root)?> ReadAsync(int timeoutMs = 5000, bool nullOnTimeout = false)
        {
            using var cts = new CancellationTokenSource(timeoutMs);
            try
            {
                var payload = await CompanionFrames.ReadAsync(_stream, cts.Token);
                if (payload is null) return null;
                Assert.True(CompanionCodec.TryParse(payload, out var type, out var root, out var problem), problem);
                return (type, root);
            }
            catch (OperationCanceledException) when (nullOnTimeout) { return null; }
            catch (IOException) { return null; }
            catch (ObjectDisposedException) { return null; }
        }

        /// <summary>Reads until a message of <paramref name="type"/> arrives (others are skipped), or null when the connection ends first.</summary>
        public async Task<JsonElement?> ReadUntilAsync(string type, int timeoutMs = 5000)
        {
            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (DateTime.UtcNow < deadline)
            {
                var m = await ReadAsync(Math.Max(100, (int)(deadline - DateTime.UtcNow).TotalMilliseconds));
                if (m is null) return null;
                if (m.Value.Type == type) return m.Value.Root;
            }
            return null;
        }

        /// <summary>The numbers of the next <paramref name="count"/> events, with gaps skipped (their span is returned by <paramref name="gaps"/>).</summary>
        public async Task<List<long>> ReadEventsAsync(int count, List<(long From, long To)>? gaps = null, int timeoutMs = 8000)
        {
            var seqs = new List<long>();
            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (seqs.Count < count && DateTime.UtcNow < deadline)
            {
                var m = await ReadAsync(Math.Max(100, (int)(deadline - DateTime.UtcNow).TotalMilliseconds));
                if (m is null) break;
                if (m.Value.Type == CompanionMessageTypes.Event) seqs.Add(m.Value.Root.GetProperty("seq").GetInt64());
                else if (m.Value.Type == CompanionMessageTypes.Gap)
                    gaps?.Add((m.Value.Root.GetProperty("from").GetInt64(), m.Value.Root.GetProperty("to").GetInt64()));
            }
            return seqs;
        }

        /// <summary>True when the hub closes this connection within <paramref name="timeoutMs"/> (anything it still sends is read and dropped).</summary>
        public async Task<bool> ClosedAsync(int timeoutMs = 5000)
        {
            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (DateTime.UtcNow < deadline)
            {
                using var cts = new CancellationTokenSource(Math.Max(50, (int)(deadline - DateTime.UtcNow).TotalMilliseconds));
                try
                {
                    var payload = await CompanionFrames.ReadAsync(_stream, cts.Token);
                    if (payload is null) return true;                 // the hub closed its end
                }
                catch (OperationCanceledException) { return false; }  // nothing came and nothing closed
                catch (Exception ex) when (ex is IOException or ObjectDisposedException or EndOfStreamException) { return true; }
            }
            return false;
        }

        public void Dispose() { try { _stream.Dispose(); } catch { } }
    }

    /// <summary>
    /// A list the hub's threads append to while a test polls it: every read takes a copy, so a wait such as
    /// <c>backend.Events.Any(...)</c> never meets "Collection was modified" (it failed a build once in a while).
    /// </summary>
    public sealed class SnapshotList<T> : System.Collections.Generic.IEnumerable<T>
    {
        private readonly List<T> _items = new();
        public void Add(T item) { lock (this) _items.Add(item); }
        public int Count { get { lock (this) return _items.Count; } }
        public T this[int index] { get { lock (this) return _items[index]; } }
        public T[] ToArray() { lock (this) return _items.ToArray(); }
        public System.Collections.Generic.IEnumerator<T> GetEnumerator() => ((System.Collections.Generic.IEnumerable<T>)ToArray()).GetEnumerator();
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    public sealed class FakeBackend : ICompanionBackend
    {
        public readonly SnapshotList<(string Companion, BruceEvent Event)> Events = new();
        public readonly SnapshotList<(string Companion, IngestDetectionMessage Detection)> Detections = new();
        public readonly SnapshotList<(string Companion, ActMessage Act)> Acts = new();
        public Func<string, BruceEvent, CompanionResult>? OnEvent { get; set; }
        public Func<string, IngestDetectionMessage, CompanionResult>? OnDetection { get; set; }
        public Func<string, ActMessage, CompanionResult>? OnAct { get; set; }

        public CompanionResult IngestEvent(string companion, BruceEvent e)
        {
            lock (Events) Events.Add((companion, e));
            return OnEvent?.Invoke(companion, e) ?? CompanionResult.Success("ok");
        }

        public CompanionResult IngestDetection(string companion, IngestDetectionMessage d)
        {
            lock (Detections) Detections.Add((companion, d));
            return OnDetection?.Invoke(companion, d) ?? CompanionResult.Success("ok");
        }

        public Task<CompanionResult> ActAsync(string companion, ActMessage act)
        {
            lock (Acts) Acts.Add((companion, act));
            return Task.FromResult(OnAct?.Invoke(companion, act) ?? CompanionResult.Success("did it"));
        }

        public int EventCount { get { lock (Events) return Events.Count; } }
    }

    public static async Task<bool> WaitAsync(Func<bool> condition, int timeoutMs = 5000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            if (condition()) return true;
            await Task.Delay(20);
        }
        return condition();
    }

    public static BruceEvent Event(string message, string level = "INFO") => new() { Level = level, Message = message };
}
