using System.Runtime.InteropServices;
using System.Security.Principal;
using BruceEDR.Security;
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
/// The guard is a named kernel object that the service (SYSTEM, session 0) and an elevated app or
/// console in a user session both see. A machine-wide one sits in a namespace of its own that only
/// SYSTEM and administrators can create or enter (<see cref="PrivateNames"/>). Up to 3.11.2 it was a
/// plain "Global\" name, which any program may create first (the privilege that guards that prefix
/// covers file mappings, not a mutex), and then no engine started. That name is still taken as well,
/// so an engine of an older version and this one see each other, but an object of that name counts
/// only when SYSTEM or an administrator owns it. What counts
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

    /// <summary>
    /// Where a machine-wide lock sits and whose object of its plain name counts. Tests, which do not run elevated, use a namespace
    /// for their own account and say themselves who is an engine.
    /// </summary>
    internal sealed record Scope(string Namespace, SecurityIdentifier? Group, Func<SecurityIdentifier?, bool> IsEngineOwner);

    private static readonly Scope Machine = new("BruceEDR-Locks", null, SafePaths.IsAdministrative);
    private const string GlobalPrefix = @"Global\";

    private const int ErrorFileNotFound = 2;
    private const int ErrorAccessDenied = 5;
    private const int ErrorAlreadyExists = 183;
    private const uint Synchronize = 0x00100000;
    private const uint ReadControl = 0x00020000;

    private SafeWaitHandle? _engine;
    private SafeWaitHandle? _marker;
    private SafeWaitHandle? _oldEngine;
    private SafeWaitHandle? _oldMarker;

    /// <summary>Which kind of instance holds this guard.</summary>
    public EngineHolder Holder { get; }

    /// <summary>The object name this guard holds.</summary>
    public string Name { get; }

    /// <summary>
    /// Null, or what to tell the owner: a program that is not BruceEDR holds the lock name older versions use. It does not stop this
    /// engine, but the only reason to take that name is to keep BruceEDR from starting.
    /// </summary>
    public string? Notice { get; private init; }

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
        => TryAcquire(holder, out refusal, name, Machine);

    internal static EngineGuard? TryAcquire(EngineHolder holder, out string refusal, string name, Scope scope)
    {
        refusal = "";
        const string needsAdministrator = "BruceEDR could not take its one-engine-per-PC lock because Windows denied access. " +
                                          "Monitoring needs administrator rights: start BruceEDR as Administrator.";
        if (!TryResolve(name, scope, create: true, out string own, out int error))
        {
            if (error == ErrorAccessDenied) { refusal = needsAdministrator; return null; }
            own = name;   // no namespace on this Windows: the plain name is what there is
        }
        var engine = Create(own, out error);
        if (engine is null)
        {
            refusal = error == ErrorAccessDenied && !Exists(own)
                ? needsAdministrator
                : error == ErrorAccessDenied
                    ? HeldMessage(FindHolder(own, scope))
                    : $"BruceEDR could not take its one-engine-per-PC lock (Win32 error {error}), so it did not start. " +
                      "Try again; if it keeps failing, restart the PC.";
            return null;
        }
        if (error == ErrorAlreadyExists)
        {
            engine.Dispose();
            refusal = HeldMessage(FindHolder(own, scope));
            return null;
        }
        if (own == name) return new EngineGuard(engine, Create(MarkerName(name, holder), out _), holder, name);

        // An engine up to 3.11.2 knows only the plain name: one that holds it is running now, and one that starts later must see it taken.
        if (HeldByAnEngine(name, scope))
        {
            engine.Dispose();
            refusal = HeldMessage(FindHolder(name, scope));
            return null;
        }
        var old = Create(name, out error);
        string? notice = null;
        if (old is null || error == ErrorAlreadyExists)
        {
            old?.Dispose();
            old = null;
            notice = $"the name {name}, which BruceEDR up to 3.11.2 locks when it monitors, is taken by {DescribeOwner(name)} and not by " +
                     "BruceEDR. It does not affect this engine. A program that does this may be trying to keep BruceEDR from starting";
        }
        // Best effort: only used to name the holder in a loser's message.
        return new EngineGuard(engine, Create(MarkerName(own, holder), out _), holder, name)
        {
            _oldEngine = old, _oldMarker = old is null ? null : Create(MarkerName(name, holder), out _), Notice = notice
        };
    }

    /// <summary>
    /// The name the lock really has: inside the administrators' namespace for a machine-wide name, and as given for any other (tests
    /// use a Local name). False when the namespace cannot be entered, with the Win32 error.
    /// </summary>
    private static bool TryResolve(string name, Scope scope, bool create, out string own, out int error)
    {
        own = name;
        error = 0;
        if (!name.StartsWith(GlobalPrefix, StringComparison.Ordinal)) return true;
        if (!PrivateNames.TryEnter(scope.Namespace, create, out error, scope.Group)) return false;
        own = scope.Namespace + "\\" + name[GlobalPrefix.Length..];
        return true;
    }

    /// <summary>The plain message a loser shows, naming the holder when it could be told.</summary>
    public static string HeldMessage(EngineHolder? holder)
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
    public static EngineHolder? CurrentHolder(string name = MachineWideName) => CurrentHolder(name, Machine);

    internal static EngineHolder? CurrentHolder(string name, Scope scope) => HeldAs(name, scope) is { } held ? FindHolder(held, scope) : null;

    /// <summary>True when some BruceEDR engine holds the lock, whoever it is.</summary>
    public static bool IsHeld(string name = MachineWideName) => IsHeld(name, Machine);

    internal static bool IsHeld(string name, Scope scope) => HeldAs(name, scope) is not null;

    /// <summary>The object name an engine holds the lock under now, or null when none does. Creates nothing.</summary>
    private static string? HeldAs(string name, Scope scope)
    {
        if (!name.StartsWith(GlobalPrefix, StringComparison.Ordinal)) return Exists(name) ? name : null;
        if (TryResolve(name, scope, create: false, out string own, out _) && Exists(own)) return own;
        return HeldByAnEngine(name, scope) ? name : null;   // an older engine, or this process may not look inside the namespace
    }

    private static EngineHolder? FindHolder(string name, Scope scope)
    {
        bool plain = name.StartsWith(GlobalPrefix, StringComparison.Ordinal);
        foreach (var kind in new[] { EngineHolder.Service, EngineHolder.Console, EngineHolder.DesktopApp, EngineHolder.Cleanup })
            if (plain ? HeldByAnEngine(MarkerName(name, kind), scope) : Exists(MarkerName(name, kind))) return kind;
        return null;
    }

    /// <summary>
    /// Whether an object with a name anyone could have created is an engine's: SYSTEM or an administrator owns it. A process without
    /// administrator rights is refused by an engine's object and cannot read its owner; it takes that refusal for a yes, which only
    /// changes what a status says.
    /// </summary>
    private static bool HeldByAnEngine(string name, Scope scope)
    {
        using var h = OpenMutexW(Synchronize | ReadControl, false, name);
        if (h.IsInvalid) return Marshal.GetLastWin32Error() == ErrorAccessDenied && !SafePaths.ProcessIsAdministrative;
        return scope.IsEngineOwner(OwnerOf(h));
    }

    private static SecurityIdentifier? OwnerOf(SafeWaitHandle handle)
    {
        uint rc = GetSecurityInfo(handle, SeKernelObject, OwnerSecurityInformation, out IntPtr owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out IntPtr sd);
        if (rc != 0) return null;
        try { return owner == IntPtr.Zero ? null : new SecurityIdentifier(owner); }
        finally { if (sd != IntPtr.Zero) LocalFree(sd); }
    }

    private static string DescribeOwner(string name)
    {
        using var h = OpenMutexW(Synchronize | ReadControl, false, name);
        if (h.IsInvalid || OwnerOf(h) is not { } sid) return "a program that hides whose it is";
        try { return "a program of " + sid.Translate(typeof(NTAccount)).Value; }
        catch { return "a program of " + sid.Value; }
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
        try { _oldMarker?.Dispose(); } catch { }
        _oldMarker = null;
        try { _oldEngine?.Dispose(); } catch { }
        _oldEngine = null;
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

    private const int SeKernelObject = 6;
    private const uint OwnerSecurityInformation = 1;

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeWaitHandle handle, int objectType, uint securityInfo, out IntPtr owner, IntPtr group,
        IntPtr dacl, IntPtr sacl, out IntPtr descriptor);
}
