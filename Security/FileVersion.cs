using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BruceEDR.Security;

/// <summary>
/// Names one version of one file by what a standard user cannot set: the file's number on its volume and the number NTFS gives its last
/// change (the update sequence number), which only ever grows. Size and write time are not enough for that, because any program can give
/// another file the same ones. With it, a large file that was read once does not have to be read again for every process that runs it.
/// </summary>
internal static class FileVersion
{
    /// <summary>
    /// The version of the file at <paramref name="path"/> now, or null when Windows does not say or the disk can be carried away: then
    /// nothing may rest on it. Reads no file content.
    /// </summary>
    public static string? Of(string path) => Of(path, BusOf);

    /// <summary>Test seam: which bus the disk under a volume hangs on.</summary>
    internal static string? Of(string path, Func<string, int?> busOf)
    {
        try
        {
            using var handle = CreateFileW(SafePaths.Literal(path), FILE_READ_ATTRIBUTES, 7, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (handle.IsInvalid || VolumeOf(handle) is not { } volume) return null;
            // A disk that is carried to another PC can be written there, numbers and all. Windows calls a USB hard disk "fixed", so the
            // bus decides, and a bus that is not known counts as one that can be pulled out.
            return IsInside(busOf(volume)) ? Of(handle) : null;
        }
        catch { return null; }
    }

    /// <summary>
    /// A bus for disks inside the PC: ATA, RAID, SAS, SATA, NVMe, storage class memory, UFS (STORAGE_BUS_TYPE). Not USB, FireWire, SD and
    /// MMC cards, network storage, virtual disks in a file, storage pools (which can hold USB disks), plain SCSI, or anything newer.
    /// </summary>
    internal static bool IsInside(int? bus) => bus is 3 or 8 or 10 or 11 or 17 or 18 or 19;

    private static readonly ConcurrentDictionary<string, int?> Buses = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Asked once per volume: a volume's name stays with its disk.</summary>
    internal static int? BusOf(string volume)
    {
        if (Buses.TryGetValue(volume, out int? known)) return known;
        int? bus = AskBus(volume);
        if (Buses.Count >= 256) Buses.Clear();
        return Buses[volume] = bus;
    }

    private static int? AskBus(string volume)
    {
        // No access is asked for: the query needs none, and so no administrator rights.
        using var device = CreateFileW(volume, 0, 3, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (device.IsInvalid) return null;
        var ask = new byte[12];            // STORAGE_PROPERTY_QUERY: StorageDeviceProperty, PropertyStandardQuery
        var descriptor = new byte[1024];   // STORAGE_DEVICE_DESCRIPTOR
        const int RemovableMedia = 10, BusType = 28;
        if (!DeviceIoControl(device, IOCTL_STORAGE_QUERY_PROPERTY, ask, ask.Length, descriptor, descriptor.Length, out int got, IntPtr.Zero) || got < BusType + 4) return null;
        return descriptor[RemovableMedia] != 0 ? null : BinaryPrimitives.ReadInt32LittleEndian(descriptor.AsSpan(BusType));
    }

    /// <summary>The volume a file is on (\\?\Volume{...}, no slash after it), also for a volume that is mounted in a folder; null for one that has no such name.</summary>
    private static string? VolumeOf(SafeFileHandle handle)
    {
        var text = new char[1024];
        uint n = GetFinalPathNameByHandleW(handle, text, (uint)text.Length, VOLUME_NAME_GUID);
        if (n == 0) return null;
        // The name comes first and has a fixed form, so a path too long for the buffer is asked for again whole.
        if (n > text.Length)
        {
            text = new char[n];
            n = GetFinalPathNameByHandleW(handle, text, (uint)text.Length, VOLUME_NAME_GUID);
            if (n == 0 || n > text.Length) return null;
        }
        string path = new(text, 0, (int)n);
        int end = path.IndexOf('}');
        return end > 0 && path.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase) ? path[..(end + 1)] : null;
    }

    /// <summary>The same for a file that is open.</summary>
    public static string? Of(SafeFileHandle handle)
    {
        if (!GetFileInformationByHandle(handle, out var info)) return null;
        // READ_FILE_USN_DATA: record versions 2 and 3 are understood below.
        var ask = new byte[] { 2, 0, 3, 0 };
        var record = new byte[1024];
        if (!DeviceIoControl(handle, FSCTL_READ_FILE_USN_DATA, ask, ask.Length, record, record.Length, out int got, IntPtr.Zero)) return null;
        var (number, usnAt) = BinaryPrimitives.ReadUInt16LittleEndian(record.AsSpan(4)) switch
        {
            2 => (Convert.ToHexString(record, 8, 8), 24),
            3 => (Convert.ToHexString(record, 8, 16), 40),
            _ => ("", 0)
        };
        if (usnAt == 0 || got < usnAt + 8) return null;
        long usn = BinaryPrimitives.ReadInt64LittleEndian(record.AsSpan(usnAt));
        // 0: the volume keeps no change journal, so a change would leave no trace here.
        if (usn <= 0) return null;
        return $"{info.VolumeSerialNumber:x8}/{number}/{usn}/{((long)info.FileSizeHigh << 32) + info.FileSizeLow}/{info.LastWriteTime}";
    }

    private const uint FILE_READ_ATTRIBUTES = 0x80, OPEN_EXISTING = 3, FSCTL_READ_FILE_USN_DATA = 0x000900EB;
    private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400, VOLUME_NAME_GUID = 1;

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public long CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, [Out] char[] path, uint length, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out BY_HANDLE_FILE_INFORMATION info);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[] input, int inputSize, byte[] output, int outputSize, out int returned, IntPtr overlapped);
}
