namespace BruceEDR.Tests;

/// <summary>
/// Files a running composition or companion works with at the same time as the test.
/// </summary>
internal static class LiveConfig
{
    /// <summary>
    /// Saves a config that is being watched, as an editor does: the watcher reads the file undisturbed, so a save that falls into that
    /// moment is refused by Windows and made again.
    /// </summary>
    public static void Save(string path, string text)
    {
        for (int attempt = 1; ; attempt++)
        {
            try { File.WriteAllText(path, text); return; }
            catch (IOException) when (attempt < 100) { Thread.Sleep(20); }
        }
    }

    /// <summary>What a log or status file holds now, read beside the program that is writing it or putting a new one in its place.</summary>
    public static string ReadLog(string path)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                return reader.ReadToEnd();
            }
            catch (IOException) when (attempt < 100) { Thread.Sleep(20); }
        }
    }
}
