using BruceEDR.Driver;

namespace BruceEDR.Hosting;

/// <summary>
/// Turns the kernel's device paths (<c>\Device\HarddiskVolume3\...</c>) into drive-letter paths for the kernel monitor
/// and the activity views. The drive map is read once and again every few minutes, since a USB drive or a mounted
/// image comes and goes, and at once (at most every two seconds) for a device that is not in it: that can be the drive that was
/// just plugged in, or the disc image just opened. A path already in drive-letter form is returned untouched without a lookup.
/// </summary>
internal sealed class DevicePaths
{
    private const long RefreshMs = 5 * 60 * 1000;
    private const long UnknownDeviceMs = 2000;
    private readonly object _gate = new();
    private readonly Func<DosDeviceMap> _read;
    private readonly Func<long> _nowMs;
    private DosDeviceMap _map;
    private long _loadedMs;

    public DevicePaths() : this(DosDeviceMap.Current, static () => Environment.TickCount64) { }

    internal DevicePaths(Func<DosDeviceMap> read, Func<long> nowMs)
    {
        _read = read;
        _nowMs = nowMs;
        _map = read();
        _loadedMs = nowMs();
    }

    public string ToDos(string path)
    {
        if (path.Length < 9 || path[0] != '\\' || !path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return path;
        lock (_gate)
        {
            long age = _nowMs() - _loadedMs;
            if (age > RefreshMs) Reload();
            string dos = _map.ToDos(path);
            if (dos[0] != '\\' || age <= UnknownDeviceMs) return dos;
            Reload();
            return _map.ToDos(path);
        }
    }

    private void Reload()
    {
        try { _map = _read(); } catch { /* keep the old map */ }
        _loadedMs = _nowMs();
    }
}
