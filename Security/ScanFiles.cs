namespace BruceEDR.Security.Scan;

/// <summary>Reading a file for a scan: once, bounded, without blocking the program that has it open, and without changing it.</summary>
public static class ScanFiles
{
    /// <summary>
    /// Null when <paramref name="filePath"/> is a full path to an existing local file of at most <paramref name="maxBytes"/>;
    /// otherwise why it will not be scanned. Reads only the file's attributes.
    /// </summary>
    public static string? Problem(string filePath, long maxBytes, out long length)
    {
        length = 0;
        if (string.IsNullOrWhiteSpace(filePath)) return "no file was named";
        if (filePath.Any(char.IsControl)) return "the path holds a control character";
        if (!Path.IsPathFullyQualified(filePath)) return "the path is not a full path";
        if (filePath.StartsWith(@"\\", StringComparison.Ordinal) || filePath.StartsWith("//", StringComparison.Ordinal))
            return "it is a network or device path; only local files are scanned";
        if (SafePaths.OpensAnotherFile(filePath)) return "a name in the path ends in a dot or a space, so Windows would open another file";
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists) return Directory.Exists(filePath) ? "it is a folder, not a file" : "the file does not exist";
            length = info.Length;
            if (length > maxBytes) return $"the file is {length} bytes, larger than integrations.scan.maxFileBytes ({maxBytes})";
            return null;
        }
        catch (Exception ex) { return $"the file could not be looked at ({ex.GetType().Name})"; }
    }

    /// <summary>
    /// Reads the whole file, refusing one that is (or grows) larger than <paramref name="maxBytes"/>. Opened for reading
    /// only, sharing read, write and delete, so the running program and the antivirus are not blocked.
    /// </summary>
    public static bool Read(string filePath, long maxBytes, out byte[] content, out string problem)
    {
        content = Array.Empty<byte>();
        if (Problem(filePath, maxBytes, out long length) is { } p) { problem = p; return false; }
        problem = "";
        try
        {
            using var fs = OpenInTime(filePath);
            if (fs is null) { problem = "the file could not be read in time; another program may hold a lock on it"; return false; }
            if (OperatingSystem.IsWindows() && !SafePaths.TryLocalFinalPath(fs.SafeFileHandle, out _))
            {
                problem = "it resolves to a network or non-local path; only local files are scanned";
                return false;
            }
            using var ms = new MemoryStream((int)Math.Min(length, int.MaxValue / 2));
            var buffer = new byte[64 * 1024];
            int n;
            while ((n = fs.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (ms.Length + n > maxBytes) { problem = $"the file grew past integrations.scan.maxFileBytes ({maxBytes}) while it was read"; return false; }
                ms.Write(buffer, 0, n);
            }
            content = ms.ToArray();
            return true;
        }
        catch (Exception ex)
        {
            problem = $"the file could not be read ({ex.GetType().Name})";
            return false;
        }
    }

    /// <summary>
    /// Opens the file for reading, or null when that takes too long. A program can hold a lock on its own file and never let go: opening it
    /// waits for the lock, reading it afterwards does not. One such file kept the only scan thread, and every other program went unscanned.
    /// Failures are thrown as usual.
    /// </summary>
    private static FileStream? OpenInTime(string filePath)
    {
        var gate = new object();
        bool gaveUp = false;
        Exception? failure = null;
        // A key of its own for every ask: a file opened too late is closed, never handed to a later scan, which may be about another file.
        bool there = BoundedRead.Try($"scan|{filePath}|{Guid.NewGuid():N}", () =>
        {
            try
            {
                var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
                lock (gate) if (!gaveUp) return fs;
                fs.Dispose();
            }
            catch (Exception ex) { failure = ex; }
            return null;
        }, out FileStream? opened, atLeast: OpeningMayTake);
        if (there && opened is not null) return opened;
        if (there && failure is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(failure);
        lock (gate) gaveUp = true;
        return null;
    }

    private static readonly TimeSpan OpeningMayTake = TimeSpan.FromSeconds(5);

    // A file can grow after the initial metadata check. Limit work even when a writer keeps appending.
    internal static string? BoundedHash(Stream input, long maxBytes)
    {
        using var hash = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
        byte[] buffer = new byte[64 * 1024];
        while (maxBytes > 0)
        {
            int read = input.Read(buffer, 0, (int)Math.Min(maxBytes, buffer.Length));
            if (read == 0) return Convert.ToHexString(hash.GetHashAndReset());
            hash.AppendData(buffer, 0, read);
            maxBytes -= read;
        }
        return input.ReadByte() == -1 ? Convert.ToHexString(hash.GetHashAndReset()) : null;
    }

    /// <summary>SHA-256 of the file, upper-case hex, or null when it cannot be read or is larger than <paramref name="maxBytes"/>.</summary>
    public static string? Sha256(string filePath, long maxBytes)
    {
        try
        {
            if (Problem(filePath, maxBytes, out _) is not null) return null;
            using var fs = OpenInTime(filePath);
            if (fs is null || (OperatingSystem.IsWindows() && !SafePaths.TryLocalFinalPath(fs.SafeFileHandle, out _)))
                return null;
            return BoundedHash(fs, maxBytes);
        }
        catch { return null; }
    }
}
