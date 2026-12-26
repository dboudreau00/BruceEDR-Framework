using System.Globalization;
using System.IO;
using System.Text.Json;
using BruceEDR.Companions;

namespace BruceEDR.Security.Samples;

/// <summary>
/// How many VirusTotal requests BruceEDR sent from this PC on one UTC day, kept in the companions' private folder. The bridge's
/// service and every command line run (the desktop app's lookups are command line runs) add to the same number, so the daily
/// limit holds across them and a restart does not start it again. It holds a date and a number, never a key or a hash.
/// A window that may not write there counts for itself, as before: the service's own quota is the one that finally decides.
/// </summary>
internal sealed class SampleDayCount
{
    private sealed record Entry(string Day, int Used);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly CompanionPaths _paths;
    private readonly string _file;

    public SampleDayCount(CompanionPaths paths)
    {
        _paths = paths;
        _file = Path.Combine(paths.Root, "avbridge.requests.json");
    }

    /// <summary>The number kept for <paramref name="day"/>: 0 when there is none yet, null when the file cannot be read.</summary>
    public int? Read(DateTime day)
    {
        try
        {
            var entry = JsonSerializer.Deserialize<Entry>(File.ReadAllBytes(_file), Json);
            return entry is not null && entry.Day == Text(day) ? Math.Max(0, entry.Used) : 0;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return 0; }
        catch (JsonException) { return 0; }        // a damaged file starts again from what the process itself counted
        catch (Exception) { return null; }
    }

    /// <summary>
    /// Replaces the number for <paramref name="day"/> with what <paramref name="change"/> makes of it, while no other process can
    /// do the same. Returns the new number, or null when the folder or the file cannot be used.
    /// </summary>
    public int? Change(DateTime day, Func<int, int> change)
    {
        try
        {
            if (_paths.FolderProblem() is not null) return null;
            using var held = Lock();
            if (held is null || Read(day) is not { } used) return null;
            int next = change(used);
            if (next != used) SafePaths.ReplacePrivateFile(_file, JsonSerializer.SerializeToUtf8Bytes(new Entry(Text(day), next), Json));
            return next;
        }
        catch (Exception) { return null; }
    }

    private FileStream? Lock()
    {
        for (int attempt = 0; attempt < 100; attempt++)
        {
            try { return new FileStream(_file + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException) { Thread.Sleep(20); }
        }
        return null;
    }

    private static string Text(DateTime day) => day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
}
