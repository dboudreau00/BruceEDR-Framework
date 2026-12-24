using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BruceEDR.Tests;

/// <summary>
/// A lock any program can take on its own file (a batch oplock, asked for with read access only): whoever opens the file waits until
/// the holder lets go. For files a test made in a temporary folder.
/// </summary>
internal sealed class HeldFile : IDisposable
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle file, uint code, IntPtr input, uint inputSize, IntPtr output, uint outputSize, out uint returned, IntPtr overlapped);

    private readonly SafeFileHandle _file;
    private readonly ManualResetEvent _asked = new(false);
    private readonly IntPtr _overlapped = Marshal.AllocHGlobal(Marshal.SizeOf<NativeOverlapped>());
    private readonly bool _granted;

    private HeldFile(string path)
    {
        _file = CreateFileW(path, 0x80000000 /* GENERIC_READ */, 7, IntPtr.Zero, 3, 0x40000000 /* FILE_FLAG_OVERLAPPED */, IntPtr.Zero);
        Marshal.StructureToPtr(new NativeOverlapped { EventHandle = _asked.SafeWaitHandle.DangerousGetHandle() }, _overlapped, false);
        bool finished = DeviceIoControl(_file, 0x00090008 /* FSCTL_REQUEST_BATCH_OPLOCK */, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, _overlapped);
        _granted = !finished && Marshal.GetLastWin32Error() == 997;
    }

    /// <summary>Granted only while nobody else has the file open, and an antivirus may still be looking at a new file, so it is asked for again.</summary>
    public static HeldFile Hold(string path)
    {
        for (int i = 0; i < 240; i++)
        {
            var held = new HeldFile(path);
            if (held._granted) return held;
            held.Dispose();
            Thread.Sleep(250);
        }
        throw new InvalidOperationException("no lock on " + path);
    }

    /// <summary>True once somebody waits for the file.</summary>
    public bool SomebodyWaits => _asked.WaitOne(0);

    public void Dispose()
    {
        if (_file.IsClosed) return;
        _file.Dispose();
        if (_granted) _asked.WaitOne(3000);
        Marshal.FreeHGlobal(_overlapped);
    }
}
