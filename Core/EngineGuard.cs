using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BruceEDR.Core;

/// <summary>The kind of BruceEDR process that runs the engine, so a second one can say who is in the way.</summary>
public enum EngineHolder { Service, Console, DesktopApp, Cleanup }

/// <summary>
/// One engine per machine. Every monitor uses a fixed ETW session name, and starting a monitor
/// stops any session of that name as "leaked", so a second engine (the desktop app beside the
/// service, two app windows, the console beside either) silently took the first one's sessions
/// and left it showing "Monitoring" while it saw nothing. Every mode that starts monitors takes
/// this guard first and keeps it until its engine is disposed; the loser refuses to start.
///
/// The guard is a named kernel object in the Global namespace, so the service (SYSTEM, session
/// 0) and an elevated app or console in a user session see the same object. Its DACL grants
/// SYSTEM and Administrators only, so either side can open what the other created and a standard
/// user can neither open it nor (lacking SeCreateGlobalPrivilege) create it first. What counts
/// is whether the object EXISTS, not mutex ownership: ownership belongs to a thread, and the
/// desktop app starts and stops its engine on pool threads. The kernel deletes the object when
/// the last handle closes, so a crashed holder never leaves the machine locked.
/// </summary>
public sealed class EngineGuard : IDisposable
{
    /// <summary>The machine-wide name every BruceEDR engine competes for.</summary>
    public const string MachineWideName = @"Global\BruceEDR-Engine";

    // SYSTEM and BUILTIN\Administrators, full access; protected so nothing is inherited.
    private const string Sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

    private const int ErrorFileNotFound = 2;
    private const int ErrorAccessDenied = 5;
    private const int ErrorAlreadyExists = 183;
    private const uint Synchronize = 0x00100000;

    private SafeWaitHandle? _engine;
    private SafeWaitHandle? _marker;

    /// <summary>Which kind of instance holds this guard.</summary>
    public EngineHolder Holder { get; }

    /// <summary>The object name this guard holds.</summary>
    public string Name { get; }

    private EngineGuard(SafeWaitHandle engine, SafeWaitHandle? marker, EngineHolder holder, string name)
    {
        _engine = engine;
        _marker = marker;
        Holder = holder;
        Name = name;
    }

    /// <summary>
    /// Takes the guard, or returns null with <paramref name="refusal"/> saying who holds it and
    /// what to do. Fails closed: if the guard cannot be taken for any reason, nothing may start.
    /// <paramref name="name"/> exists for tests, which use a Local name of their own.
    /// </summary>
    public static EngineGuard? TryAcquire(EngineHolder holder, out string refusal, string name = MachineWideName)
    {
        refusal = "";
        var engine = Create(name, out int error);
        if (engine is null)
        {
            refusal = error == ErrorAccessDenied && !Exists(name)
                ? "BruceEDR could not take its one-engine-per-PC lock because Windows denied access. " +
                  "Monitoring needs administrator rights: start BruceEDR as Administrator."
                : error == ErrorAccessDenied
                    ? HeldMessage(FindHolder(name))
                    : $"BruceEDR could not take its one-engine-per-PC lock (Win32 error {error}), so it did not start. " +
                      "Try again; if it keeps failing, restart the PC.";
            return null;
        }
        if (error == ErrorAlreadyExists)
        {
            engine.Dispose();
            refusal = HeldMessage(FindHolder(name));
            return null;
        }
        // Best effort: only used to name the holder in a loser's message.
        var marker = Create(MarkerName(name, holder), out _);
        return new EngineGuard(engine, marker, holder, name);
    }

    /// <summary>The plain message a loser shows, naming the holder when it could be told.</summary>
    internal static string HeldMessage(EngineHolder? holder)
    {
        if (holder == EngineHolder.Cleanup) return "BruceEDR cleanup is in progress. Wait for it to finish and try again.";
        string who = holder switch
        {
            EngineHolder.Service => "The BruceEDR service is already monitoring this PC.",
            EngineHolder.Console => "A BruceEDR console agent (BruceEDR.exe --console) is already monitoring this PC.",
            EngineHolder.DesktopApp => "Another BruceEDR desktop app window is already monitoring this PC.",
            _ => "Another BruceEDR engine is already monitoring this PC."
        };
        string next = holder switch
        {
            EngineHolder.Service => "To monitor from here instead, stop the watchdog and then the service, from an administrator " +
                                    "prompt: 'schtasks /End /TN BruceEDRWatchdog' then 'sc stop BruceEDR'. Stopping the service " +
                                    "alone is not enough: the watchdog starts it again within about 30 seconds.",
            EngineHolder.Console => "Type quit in that console first.",
            EngineHolder.DesktopApp => "Press Stop monitoring in that window first.",
            _ => "Stop it first."
        };
        return who + " Only one BruceEDR engine can run at a time: a second one would stop the first one's " +
               "event sessions and leave it watching nothing. " + next;
    }

    /// <summary>
    /// Who holds the engine lock right now, without taking it: null when nobody does, or when the holder left no
    /// marker to tell by. Read-only. The watchdog asks before it restarts the service, and --doctor reports it.
    /// </summary>
    public static EngineHolder? CurrentHolder(string name = MachineWideName) => Exists(name) ? FindHolder(name) : null;

    /// <summary>True when some BruceEDR engine holds the lock, whoever it is.</summary>
    public static bool IsHeld(string name = MachineWideName) => Exists(name);

    private static EngineHolder? FindHolder(string name)
    {
        foreach (var kind in new[] { EngineHolder.Service, EngineHolder.Console, EngineHolder.DesktopApp, EngineHolder.Cleanup })
            if (Exists(MarkerName(name, kind))) return kind;
        return null;
    }

    private static string MarkerName(string name, EngineHolder holder) => name + "." + holder;

    /// <summary>True when an object of that name exists, whether or not this process may open it.</summary>
    private static bool Exists(string name)
    {
        using var h = OpenMutexW(Synchronize, false, name);
        if (!h.IsInvalid) return true;
        int error = Marshal.GetLastWin32Error();
        return error != ErrorFileNotFound;
    }

    /// <summary>Creates (or opens) the named object. Null when neither worked; <paramref name="error"/> says why, or 183 when it already existed.</summary>
    private static SafeWaitHandle? Create(string name, out int error)
    {
        error = 0;
        IntPtr descriptor = IntPtr.Zero;
        try
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(Sddl, 1, out descriptor, IntPtr.Zero))
            {
                error = Marshal.GetLastWin32Error();
                return null;
            }
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = descriptor,
                InheritHandle = false
            };
            var handle = CreateMutexW(ref attributes, false, name);
            error = Marshal.GetLastWin32Error();
            if (handle.IsInvalid)
            {
                handle.Dispose();
                return null;
            }
            return handle;
        }
        finally
        {
            if (descriptor != IntPtr.Zero) LocalFree(descriptor);
        }
    }

    /// <summary>Releases the guard. Idempotent.</summary>
    public void Dispose()
    {
        try { _marker?.Dispose(); } catch { }
        _marker = null;
        try { _engine?.Dispose(); } catch { }
        _engine = null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool InheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeWaitHandle CreateMutexW(ref SecurityAttributes attributes,
        [MarshalAs(UnmanagedType.Bool)] bool initialOwner, string name);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeWaitHandle OpenMutexW(uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, string name);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision,
        out IntPtr descriptor, IntPtr size);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
