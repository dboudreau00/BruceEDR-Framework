using System.Collections.Concurrent;
using BruceEDR.Native;

namespace BruceEDR.Security;

/// <summary>
/// Reads a program's file for a thread that must not wait on it. Any program can hold a lock on its own file and never let go, and a
/// very large file takes seconds: the detection thread stood still for as long as that lasted, and so did all containment. A read here
/// runs on a thread of its own. The caller waits a few seconds at most and then goes on without the answer, which counts as "could not
/// be verified", never as "verified". The read itself goes on, so a big file that only needed longer has its answer at the next ask;
/// one that still hangs is cancelled.
/// </summary>
internal static class BoundedRead
{
    /// <summary>What one read may take. The largest genuine Windows program (the malware removal tool, 226 MB) needs about 2 s.</summary>
    private static readonly TimeSpan Full = TimeSpan.FromSeconds(3);
    /// <summary>What one read may take once the calling thread has waited a lot in the last minute. An ordinary file needs a few ms.</summary>
    private static readonly TimeSpan Short = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan GiveUp = TimeSpan.FromSeconds(20);
    // Many locked files must not hold a thread up one after the other: past the first limit its waits are short, past the second it does not wait.
    private const long WaitedALotMs = 5_000, WaitedTooMuchMs = 10_000, MinuteMs = 60_000;
    private const int MaxReaders = 32;

    [ThreadStatic] private static string? _subject;

    /// <summary>
    /// The process this thread is asking about ("pid@start"), or "". It belongs in the key of every read that decides whether a program
    /// is let off: an answer that came too late waits for the next ask with the same key, and with the path alone in it, a signature
    /// read slowly from a vendor's file was handed to the program that was put in that file's place a moment later.
    /// </summary>
    public static string Subject => _subject ?? "";

    /// <summary>The pid in <see cref="Subject"/>, or 0.</summary>
    public static int SubjectPid => _subject is { } s && int.TryParse(s.AsSpan(0, s.IndexOf('@')), out int pid) ? pid : 0;

    /// <summary>Names the process while <paramref name="ask"/> runs on this thread.</summary>
    public static T For<T>(int pid, DateTime startedUtc, Func<T> ask)
    {
        string? before = _subject;
        _subject = pid.ToString(System.Globalization.CultureInfo.InvariantCulture) + "@" + startedUtc.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture);
        try { return ask(); }
        finally { _subject = before; }
    }

    [ThreadStatic] private static bool _isReader;
    [ThreadStatic] private static long _minuteStarted;
    [ThreadStatic] private static long _waitedMs;

    private sealed class Reader
    {
        public readonly ManualResetEventSlim Done = new(false);
        public readonly long Started = Environment.TickCount64;
        public long Finished;
        public object? Answer;
        public bool Answered, Cancelled;
        public IntPtr Thread;
        public Timer? Canceller;
    }

    private static readonly ConcurrentDictionary<string, Reader> Readers = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// False for a path on another computer: opening it would sign this service in to a server the user picked and wait for it, and that
    /// server can show BruceEDR another file than the one Windows ran. Decided from the path and the drive letter; nothing is opened.
    /// </summary>
    public static bool IsLocal(string? path)
    {
        string p = path ?? "";
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal)) p = p[4..];
        if (p.StartsWith("Volume{", StringComparison.OrdinalIgnoreCase)) return true;
        if (p.Length < 3 || !char.IsAsciiLetter(p[0]) || p[1] != ':') return false;
        try { return new DriveInfo(p[..1]).DriveType != DriveType.Network; }
        catch { return false; }
    }

    /// <summary>
    /// Runs <paramref name="read"/>, or picks up what an earlier ask for the same <paramref name="key"/> has brought meanwhile. False when
    /// there is no answer in time, or the read failed. Must only be used for work that may finish after the caller has gone on.
    /// </summary>
    /// <param name="key">What is read, as "kind|path" or "kind|path|more": while one read of a file hangs, the others do not wait for theirs.</param>
    /// <param name="read">The work. It runs on another thread.</param>
    /// <param name="answer">What it brought.</param>
    /// <param name="atLeast">What the caller can always afford to wait, whatever it has waited lately. Such a caller (the containment
    /// guard, the vault, the evidence) gets a reader even when a program's locked files have taken them all.</param>
    /// <param name="giveUp">When a read that hangs is cancelled; 20 s if not said.</param>
    public static bool Try<T>(string key, Func<T> read, out T? answer, TimeSpan? atLeast = null, TimeSpan? giveUp = null)
    {
        answer = default;
        if (_isReader)
        {
            answer = read();
            return true;
        }

        if (Readers.TryGetValue(key, out var reader) && reader.Done.IsSet)
        {
            bool fresh = Environment.TickCount64 - Volatile.Read(ref reader.Finished) < MinuteMs;
            if (fresh && !reader.Answered) return false;   // it did not let go before; not again within the minute
            Readers.TryRemove(KeyValuePair.Create(key, reader));
            if (fresh) return Take(reader, out answer);
            reader = null;
        }
        if (reader is null)
        {
            if (Readers.Count >= MaxReaders && !DropFinished() && atLeast is null) return false;
            var mine = new Reader();
            reader = Readers.GetOrAdd(key, mine);
            if (ReferenceEquals(reader, mine))
                new Thread(() => Run(mine, read)) { IsBackground = true, Name = "Bruce-Read" }.Start();
        }

        // Asked for already and still not there: only what is left of its time.
        long waiting = Environment.TickCount64;
        double allowed = Math.Max(Hangs(key) ? 0 : Allowed(), (atLeast ?? TimeSpan.Zero).TotalMilliseconds) - (waiting - reader.Started);
        bool done = reader.Done.Wait(TimeSpan.FromMilliseconds(Math.Max(0, allowed)));
        long waited = Environment.TickCount64 - waiting;
        if (!done || waited >= 1_000) _waitedMs += waited;   // an ordinary read on a busy PC does not count
        if (!done)
        {
            CancelLater(reader, giveUp ?? GiveUp);
            return false;
        }
        Readers.TryRemove(KeyValuePair.Create(key, reader));
        return Take(reader, out answer);
    }

    private static bool Take<T>(Reader reader, out T? answer)
    {
        answer = reader.Answered ? (T?)reader.Answer : default;
        return reader.Answered;
    }

    /// <summary>How many ms this thread may wait for one read now.</summary>
    private static double Allowed()
    {
        long now = Environment.TickCount64;
        if (now - _minuteStarted >= MinuteMs) (_minuteStarted, _waitedMs) = (now, 0);
        return _waitedMs < WaitedALotMs ? Full.TotalMilliseconds : _waitedMs < WaitedTooMuchMs ? Short.TotalMilliseconds : 0;
    }

    /// <summary>True while a read of the same file has already taken longer than any read may.</summary>
    private static bool Hangs(string key)
    {
        var path = PathOf(key);
        long now = Environment.TickCount64;
        foreach (var (other, reader) in Readers)
            if (!reader.Done.IsSet && now - reader.Started >= Full.TotalMilliseconds && PathOf(other).Equals(path, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static ReadOnlySpan<char> PathOf(string key)
    {
        var rest = key.AsSpan(key.IndexOf('|') + 1);
        int end = rest.IndexOf('|');
        return end < 0 ? rest : rest[..end];
    }

    /// <summary>
    /// Makes room: an answer nobody came for within the minute goes, and so does every read that ended without one. Those only keep the
    /// same file from being tried again soon, and 32 locked files would otherwise keep every other file from being read for that minute.
    /// </summary>
    private static bool DropFinished()
    {
        long now = Environment.TickCount64;
        foreach (var (key, reader) in Readers)
            if (reader.Done.IsSet && (!reader.Answered || now - Volatile.Read(ref reader.Finished) >= MinuteMs)) Readers.TryRemove(KeyValuePair.Create(key, reader));
        return Readers.Count < MaxReaders;
    }

    private static void Run<T>(Reader reader, Func<T> read)
    {
        _isReader = true;
        lock (reader) reader.Thread = NativeMethods.OpenThread(NativeMethods.THREAD_TERMINATE, false, NativeMethods.GetCurrentThreadId());
        try
        {
            object? answer = read();
            lock (reader)
            {
                // A read that was cut off says whatever its error handling says. That is not an answer about the file.
                reader.Answer = reader.Cancelled ? null : answer;
                reader.Answered = !reader.Cancelled;
            }
        }
        catch { /* no answer */ }
        finally
        {
            lock (reader)
            {
                if (reader.Thread != IntPtr.Zero) NativeMethods.CloseHandle(reader.Thread);
                reader.Thread = IntPtr.Zero;
                reader.Canceller?.Dispose();
                Volatile.Write(ref reader.Finished, Environment.TickCount64);
                reader.Done.Set();
            }
        }
    }

    /// <summary>Asks Windows to end what the reader waits for, again and again: a read opens its file more than once.</summary>
    private static void CancelLater(Reader reader, TimeSpan giveUp)
    {
        lock (reader)
        {
            if (reader.Done.IsSet || reader.Canceller is not null) return;
            var due = TimeSpan.FromMilliseconds(Math.Max(0, giveUp.TotalMilliseconds - (Environment.TickCount64 - reader.Started)));
            reader.Canceller = new Timer(_ =>
            {
                lock (reader)
                    if (reader.Thread != IntPtr.Zero && NativeMethods.CancelSynchronousIo(reader.Thread)) reader.Cancelled = true;
            }, null, due, Short);
        }
    }
}
