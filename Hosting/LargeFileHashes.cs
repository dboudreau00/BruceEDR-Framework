using System.Security.Cryptography;
using BruceEDR.Core;
using BruceEDR.Security;

namespace BruceEDR.Hosting;

/// <summary>
/// The hashes of program files over 64 MB. The detection thread waits a moment for a small file's hash; for a large one it never waits:
/// it is told that the hash is coming (<see cref="Detection.EngineDependencies.HashIsComing"/>), the file is read here in the background, once for each
/// version of it, and <see cref="Arrived"/> has the engine look at the process again. The smallest file that waits goes first and several
/// are read at a time, so a program cannot hold up the others by being large.
/// </summary>
internal sealed class LargeFileHashes
{
    private const int MaxKnown = 4096, MaxWaiting = 256, MaxReaders = 3;
    private const long AfterFailureMs = 60_000;
    /// <summary>A gigabyte from a slow disk takes this long; a file that a program holds locked does not get longer.</summary>
    private static readonly TimeSpan GiveUp = TimeSpan.FromMinutes(2);

    private readonly object _gate = new();
    private readonly Dictionary<string, (string Sha256, string Md5)> _known = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (string Path, long Length)> _waiting = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _reading = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _failed = new(StringComparer.OrdinalIgnoreCase);
    private int _readers;
    private long _reads;

    /// <summary>Called on a background thread when a file has been read, or could not be.</summary>
    public Action? Arrived { get; set; }

    /// <summary>Test seam: names the version of a file, or null where nothing may rest on it.</summary>
    internal Func<string, string?> VersionOf { get; init; } = FileVersion.Of;

    /// <summary>Files read so far, for tests.</summary>
    internal long Reads => Interlocked.Read(ref _reads);

    /// <summary>
    /// The hash of this version of the file, <see cref="Detection.EngineDependencies.HashIsComing"/> while it is being read, or null when it cannot be had now.
    /// </summary>
    /// <param name="exact">The answer lets a program off, so it must be this file's own: where Windows does not name file versions the
    /// file is read once for each process instead.</param>
    public string? Get(string path, FileInfo info, bool exact, bool md5)
    {
        string key = VersionOf(path) is { } version ? "version|" + version
            : "unversioned|" + ImageHashCache.KeyOf(info, path) + (exact ? "|" + BoundedRead.Subject : "");
        lock (_gate)
        {
            if (_known.TryGetValue(key, out var hashes)) return md5 ? hashes.Md5 : hashes.Sha256;
            if (_waiting.ContainsKey(key) || _reading.Contains(key)) return Detection.EngineDependencies.HashIsComing;
            if (_failed.TryGetValue(key, out long at) && Environment.TickCount64 - at < AfterFailureMs) return null;
            if (_waiting.Count >= MaxWaiting) return null;
            _failed.Remove(key);
            _waiting[key] = (path, info.Length);
            if (_readers < MaxReaders)
            {
                _readers++;
                new Thread(ReadAll) { IsBackground = true, Name = "Bruce-LargeHash" }.Start();
            }
        }
        return Detection.EngineDependencies.HashIsComing;
    }

    private void ReadAll()
    {
        while (true)
        {
            string key, path;
            lock (_gate)
            {
                if (_waiting.Count == 0)
                {
                    _readers--;
                    return;
                }
                (key, (path, _)) = _waiting.MinBy(w => w.Value.Length);
                _waiting.Remove(key);
                _reading.Add(key);
            }
            // The read runs under BoundedRead for its cancelling of a read that hangs. Its key does not begin with the path: a large file
            // that is still being read must not make the other questions about it (who signed it) count as hanging.
            bool read = BoundedRead.Try("large-hash|=" + key, () => Read(path, key), out (string Sha256, string Md5)? hashes, atLeast: GiveUp, giveUp: GiveUp);
            lock (_gate)
            {
                _reading.Remove(key);
                if (read && hashes is { } found)
                {
                    if (_known.Count >= MaxKnown) _known.Clear();
                    _known[key] = found;
                }
                else
                {
                    if (_failed.Count >= MaxKnown) _failed.Clear();
                    _failed[key] = Environment.TickCount64;
                }
            }
            try { Arrived?.Invoke(); } catch { }
        }
    }

    /// <summary>Both hashes in one pass, or null when the file could not be read or is not the version that was asked about any more.</summary>
    private (string, string)? Read(string path, string key)
    {
        try
        {
            Interlocked.Increment(ref _reads);
            using var file = new FileStream(SafePaths.Literal(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan);
            bool Same() => !key.StartsWith("version|", StringComparison.Ordinal) || "version|" + FileVersion.Of(file.SafeFileHandle) == key;
            if (!Same()) return null;
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            var buffer = new byte[1024 * 1024];
            long total = 0;
            for (int n; (n = file.Read(buffer, 0, buffer.Length)) > 0;)
            {
                if ((total += n) > Detection.DetectionExceptionList.MaxHashedBytes) return null;   // it grew
                sha.AppendData(buffer, 0, n);
                md5.AppendData(buffer, 0, n);
            }
            return Same() ? (Convert.ToHexString(sha.GetHashAndReset()), Convert.ToHexString(md5.GetHashAndReset())) : null;
        }
        catch { return null; }
    }
}
