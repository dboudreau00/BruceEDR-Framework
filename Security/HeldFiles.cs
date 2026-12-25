using BruceEDR.Telemetry;

namespace BruceEDR.Security;

/// <summary>
/// Reads the files that decide what the agent does (rule packs, safe lists, the vendor list, the playbook, the config) and keeps "another
/// program holds it open" apart from "it is not valid". Every account may read those files, so any program can open one without sharing it;
/// that made the whole set load as empty, and an empty set replaced the one that was running. A held file is tried again for a moment, and
/// what stayed held is listed, so the caller keeps what it has and asks again later.
/// </summary>
internal sealed class HeldFiles
{
    /// <summary>
    /// How long may be waited in all. A start shares one over everything it loads: Windows gives a service 30 seconds to start, and a
    /// program that holds every file must not be able to use them up.
    /// </summary>
    internal sealed class Patience
    {
        public Patience(TimeSpan left) => Left = left;
        public TimeSpan Left { get; set; }
    }

    private readonly List<string> _held = new();
    private readonly Patience _patience;

    /// <param name="patience">How long this load may wait in all, over every file.</param>
    public HeldFiles(TimeSpan patience) : this(new Patience(patience)) { }
    public HeldFiles(Patience patience) => _patience = patience;

    /// <summary>The files and folders that could not be read because another program held them the whole time.</summary>
    public IReadOnlyList<string> Held => _held;

    public string ReadAllText(string path) => Try(path, () => File.ReadAllText(path));
    public byte[] ReadAllBytes(string path) => Try(path, () => File.ReadAllBytes(path));
    public string[] ReadAllLines(string path) => Try(path, () => File.ReadAllLines(path));
    public string[] GetFiles(string directory, string pattern, SearchOption option = SearchOption.TopDirectoryOnly)
        => Try(directory, () => Directory.GetFiles(directory, pattern, option));

    private T Try<T>(string path, Func<T> read)
    {
        while (true)
        {
            try { return read(); }
            catch (IOException ex) when (PrivateLog.IsBusy(ex))
            {
                if (_patience.Left <= TimeSpan.Zero)
                {
                    if (!_held.Contains(path)) _held.Add(path);
                    throw;
                }
                var pause = TimeSpan.FromMilliseconds(100);
                Thread.Sleep(pause);
                _patience.Left -= pause;
            }
        }
    }

    /// <summary>True when every one of <paramref name="paths"/> can be read now, or is gone.</summary>
    public static bool AreFree(IEnumerable<string> paths)
    {
        foreach (string path in paths)
        {
            try
            {
                if (Directory.Exists(path)) _ = Directory.GetFiles(path);
                else if (File.Exists(path)) using (File.OpenRead(path)) { }
            }
            catch (IOException ex) when (PrivateLog.IsBusy(ex)) { return false; }
            catch { /* another reason: loading it says which */ }
        }
        return true;
    }
}
