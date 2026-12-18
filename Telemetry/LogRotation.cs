using BruceEDR.Configuration;

namespace BruceEDR.Telemetry;

/// <summary>
/// When a log file rolls over (<c>telemetry.maxFileMegabytes</c>, <c>telemetry.keepFiles</c>): <c>incidents.jsonl</c> becomes
/// <c>incidents.1.jsonl</c>, the older ones move up a number, the one past <see cref="Keep"/> is deleted, and a new file starts. The
/// same for <c>audit.log</c> (<c>audit.1.log</c>), whose chain the new file carries on (see <see cref="AuditLogSink"/>). Before this
/// both files grew without limit in the install folder (U21).
/// </summary>
public sealed record LogRotation(long MaxBytes, int Keep)
{
    /// <summary>The most rolled-over files a log keeps (<c>telemetry.keepFiles</c> at most).</summary>
    public const int MaxKeep = 100;

    /// <summary>Never rolls over.</summary>
    public static readonly LogRotation Off = new(0, 0);

    public bool Enabled => MaxBytes > 0 && Keep > 0;

    /// <summary>The rotation the config asks for; <c>telemetry.maxFileMegabytes</c> 0 turns it off.</summary>
    public static LogRotation From(TelemetryConfig t)
        => t.MaxFileMegabytes <= 0 ? Off : new(t.MaxFileMegabytes * 1024L * 1024L, Math.Clamp(t.KeepFiles, 1, MaxKeep));

    /// <summary>
    /// The name of rolled-over file <paramref name="number"/>: the number goes before the extension (incidents.1.jsonl, audit.1.log),
    /// or after the name when there is none.
    /// </summary>
    public static string Numbered(string path, int number)
    {
        string name = Path.GetFileNameWithoutExtension(path);
        string extension = Path.GetExtension(path);
        return Path.Combine(Path.GetDirectoryName(path) ?? "", $"{name}.{number}{extension}");
    }

    /// <summary>
    /// The rolled-over files of <paramref name="path"/> that exist, number 1 first, as long as the numbers run on without a hole.
    /// <paramref name="missing"/> names the first hole when a file with a higher number exists (one was deleted or moved), else null.
    /// </summary>
    public static IReadOnlyList<string> RolledFiles(string path, out string? missing)
    {
        missing = null;
        var found = new List<string>();
        for (int n = 1; n <= MaxKeep + 1; n++)
        {
            string file = Numbered(path, n);
            if (File.Exists(file)) { found.Add(file); continue; }
            for (int later = n + 1; later <= MaxKeep + 1; later++)
                if (File.Exists(Numbered(path, later))) { missing = file; break; }
            break;
        }
        return found;
    }

    /// <summary>True when writing <paramref name="adding"/> more bytes to a file of <paramref name="length"/> bytes would pass the limit. An empty file never rolls: a line bigger than the limit is written whole.</summary>
    public bool Due(long length, long adding) => Enabled && length > 0 && length + adding > MaxBytes;

    /// <summary>
    /// Rolls <paramref name="path"/> over: number <see cref="Keep"/> and any above it are deleted, each other one moves up by one, and
    /// the file itself becomes number 1. Null when it was done; otherwise why not, with every file it had moved put back where it was,
    /// so the caller keeps writing to the same file and nothing is lost. The caller holds the writer's lock.
    /// </summary>
    public string? Roll(string path)
    {
        var moved = new Stack<(string From, string To)>();
        try
        {
            for (int n = Keep; File.Exists(Numbered(path, n)) && n <= MaxKeep + 1; n++)
                File.Delete(Numbered(path, n));
            for (int n = Keep - 1; n >= 1; n--)
            {
                string from = Numbered(path, n);
                if (!File.Exists(from)) continue;
                File.Move(from, Numbered(path, n + 1));
                moved.Push((from, Numbered(path, n + 1)));
            }
            File.Move(path, Numbered(path, 1));
            return null;
        }
        catch (Exception ex)
        {
            while (moved.Count > 0)
            {
                var (from, to) = moved.Pop();
                try { File.Move(to, from); } catch { /* the next roll-over moves it on */ }
            }
            return $"{ex.GetType().Name}: {ex.Message}";
        }
    }
}

/// <summary>
/// A writer's side of <see cref="LogRotation"/>: rolls the file over when it is due and, when a roll-over could not be done (another
/// program holds the file open without letting it be renamed), keeps writing to the same file and tries again a minute later.
/// </summary>
public sealed class LogRoller
{
    private static readonly TimeSpan RetryAfter = TimeSpan.FromMinutes(1);
    private readonly Func<long> _millis;
    private long _retryAt;

    public LogRoller(LogRotation rotation, Func<long>? millis = null)
    {
        Rotation = rotation;
        _millis = millis ?? (() => Environment.TickCount64);
    }

    public LogRotation Rotation { get; }

    /// <summary>Why the last roll-over could not be done, or null once one was.</summary>
    public string? Problem { get; private set; }

    /// <summary>Rolls <paramref name="path"/> over when writing <paramref name="adding"/> bytes to its <paramref name="length"/> would pass the limit. True when it did. The caller holds the writer's lock.</summary>
    public bool RollIfDue(string path, long length, long adding)
    {
        if (!Rotation.Due(length, adding)) return false;
        long now = _millis();
        if (Problem is not null && now < _retryAt) return false;
        if (Rotation.Roll(path) is { } why)
        {
            Problem = why;
            _retryAt = now + (long)RetryAfter.TotalMilliseconds;
            return false;
        }
        Problem = null;
        return true;
    }

    /// <summary>The length of the file now, 0 when it is not there.</summary>
    public static long LengthOf(string path)
    {
        try { var f = new FileInfo(path); return f.Exists ? f.Length : 0; }
        catch { return 0; }
    }
}
