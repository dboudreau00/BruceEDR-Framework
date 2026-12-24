using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using BruceEDR.Security;
using Microsoft.Win32.SafeHandles;

namespace BruceEDR.Scout;

/// <summary>
/// Where Scout keeps its machine state: <c>%ProgramData%\BruceEDR\scout</c>, the same folder whichever engine runs (the
/// service or the desktop app), because a lockdown is about the machine, not the account. The folder must be private
/// and owned by SYSTEM or Administrators; a standard user can create <c>%ProgramData%\BruceEDR</c> before BruceEDR does,
/// and such a folder is refused rather than trusted.
/// </summary>
public sealed class ScoutPaths
{
    public const string MachineMutexName = @"Global\BruceEDR-Scout-State";

    /// <param name="folderCheck">Test seam for the private folders. Null is <see cref="SafePaths.EnsurePrivateDirectory"/>.</param>
    /// <param name="publicFolderCheck">Test seam for <see cref="PublicFolder"/>. Null is the real check, with read access for every
    /// account; when a test supplies only <paramref name="folderCheck"/>, that one stands in for both.</param>
    public ScoutPaths(string root, string mutexName = MachineMutexName, Func<string, string?>? folderCheck = null, Func<string, string?>? publicFolderCheck = null)
    {
        Root = Path.GetFullPath(root);
        MutexName = mutexName;
        _folderCheck = folderCheck ?? (p => SafePaths.EnsurePrivateDirectory(p, requireAdministrativeOwner: true));
        _publicFolderCheck = publicFolderCheck ?? folderCheck ?? (p => SafePaths.EnsurePrivateDirectory(p, requireAdministrativeOwner: true, usersMayRead: true));
    }

    private readonly Func<string, string?> _folderCheck;
    private readonly Func<string, string?> _publicFolderCheck;

    /// <summary>The machine's folder.</summary>
    public static ScoutPaths Machine { get; } = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) is { Length: > 0 } pd ? pd : @"C:\ProgramData",
        "BruceEDR", "scout"));

    public string Root { get; }
    public string MutexName { get; }

    /// <summary>Test seam: which owners the state lock object may have. Null uses <see cref="ScoutStateLock.DefaultOwnerAllowed"/>.</summary>
    internal Func<SecurityIdentifier?, bool>? MutexOwnerAllowed { get; init; }

    /// <summary>Test seam: the namespace a machine-wide state lock sits in, and the group that may enter it (tests do not run elevated).</summary>
    internal ScoutStateLock.Scope? LockScope { get; init; }

    /// <summary>Null when the machine-wide state lock can be taken; otherwise why not (a squatted lock).</summary>
    public string? LockProblem() => ScoutStateLock.Problem(MutexName, MutexOwnerAllowed, LockScope);
    public string State => Path.Combine(Root, "state.json");
    public string Key => Path.Combine(Root, "unlock.key");
    public string Attempts => Path.Combine(Root, "unlock.attempts");
    public string Ack => Path.Combine(Root, "commands.ack");
    public string History => Path.Combine(Root, "history.jsonl");
    public string Status => Path.Combine(Root, "status.json");
    public string Dumps => Path.Combine(Root, "dumps");
    public string Runs => Path.Combine(Root, "runs");

    /// <summary>
    /// The one folder in here that every account may list and read, and only SYSTEM and Administrators change. It holds
    /// <see cref="LockdownMarker"/> and nothing else, so a standard user can learn that a lockdown is active (the installer's window is
    /// often not elevated) without being able to see the lockdown record, the unlock key or anything else in the private folder.
    /// A window that is not elevated cannot even list the private folder, so a note left in it would stay invisible: a folder of its own is needed.
    /// </summary>
    public string PublicFolder => Path.Combine(Root, "public");

    /// <summary>
    /// The note that says "a lockdown is in force" and since when, and nothing else: no secret, no list of what was changed. Present
    /// while the lockdown record (<see cref="State"/>) exists. The installer looks for it by name before it removes Scout.
    /// </summary>
    public string LockdownMarker => Path.Combine(PublicFolder, MarkerFileName);

    /// <summary>The file name the installer's search (installer/Package.wxs) looks for; a test keeps the two equal.</summary>
    public const string MarkerFileName = "scout-lockdown.flag";

    /// <summary>
    /// Creates <see cref="PublicFolder"/> if needed and checks it, after the private folder above it; null when it can be trusted,
    /// otherwise why not (a link, a folder a standard user owns, a DACL that could not be applied).
    /// </summary>
    public string? PublicFolderProblem()
    {
        if (FolderProblem() is { } parent) return parent;
        try { return _publicFolderCheck(PublicFolder); }
        catch (Exception ex) { return $"{PublicFolder}: {ex.GetType().Name}: {ex.Message}"; }
    }

    /// <summary>Creates the folder if needed and checks it; null when it can be trusted, otherwise why not.</summary>
    public string? FolderProblem()
    {
        try { return _folderCheck(Root); }
        catch (Exception ex) { return $"{Root}: {ex.GetType().Name}: {ex.Message}"; }
    }

    /// <summary>As <see cref="FolderProblem"/> for a folder that exists; null (nothing to check yet) while it does not, so a status read never creates it.</summary>
    public string? ExistingFolderProblem() => Directory.Exists(Root) ? FolderProblem() : null;

    /// <summary>A private sub-folder (dumps, a run's work folder), checked the same way.</summary>
    public string? SubFolderProblem(string path)
    {
        try { return _folderCheck(path); }
        catch (Exception ex) { return $"{path}: {ex.GetType().Name}: {ex.Message}"; }
    }
}

/// <summary>The JSON shape of every file Scout writes: camelCase, enums as words, nothing indented.</summary>
internal static class ScoutJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.Never
    };

    public static byte[] Bytes<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Options);
    public static T? Read<T>(byte[] bytes) => JsonSerializer.Deserialize<T>(bytes, Options);
}

/// <summary>
/// The Scout state lock is held by another account: a standard user created the object first (to block Scout's state
/// writes, and with them every reversible step), or this process cannot open it. The write is refused (fail closed).
/// </summary>
public sealed class ScoutLockSquattedException : IOException
{
    public ScoutLockSquattedException(string message) : base(message) { }
}

/// <summary>
/// The machine-wide lock held for every read-modify-write of Scout's state and for a whole unlock, so the engine, the
/// desktop app and <c>--scout-unlock</c> never interleave. Like <see cref="Core.EngineGuard"/> the machine-wide one sits in
/// a namespace that only SYSTEM and administrators can enter (<see cref="Core.PrivateNames"/>): any program may create a mutex
/// in "Global\", and one that took the name first stopped every lockdown step and the owner's unlock. It is also created with a
/// security descriptor that grants only SYSTEM and Administrators, so a standard user cannot open or hold it; one that
/// already exists with any other owner was planted (squatted) and is refused. One handle per name is kept for the life
/// of the process: every thread waits on it (re-entrant on the same thread). A mutex abandoned by a crashed holder is taken over: the state file is replaced atomically, so the
/// holder can only have left the old content or the new.
/// </summary>
internal sealed class ScoutStateLock : IDisposable
{
    // SYSTEM and BUILTIN\Administrators, full access; protected so nothing is inherited.
    private const string Sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    private const int ErrorAccessDenied = 5;
    private const int ErrorAlreadyExists = 183;

    private const string GlobalPrefix = @"Global\";

    /// <summary>Where a machine-wide lock sits. A null group is Administrators; tests name their own account.</summary>
    internal sealed record Scope(string Namespace, SecurityIdentifier? Group);

    // The namespace the engine lock uses too (EngineGuard).
    private static readonly Scope Machine = new("BruceEDR-Locks", null);

    private static readonly Dictionary<string, MutexHandle> Handles = new(StringComparer.OrdinalIgnoreCase);
    private readonly MutexHandle _handle;
    private bool _held;

    private sealed class MutexHandle : WaitHandle
    {
        public MutexHandle(SafeWaitHandle handle) => SafeWaitHandle = handle;
    }

    private ScoutStateLock(MutexHandle handle) { _handle = handle; _held = true; }

    /// <summary>
    /// Takes the lock. Throws <see cref="ScoutLockSquattedException"/> when the object belongs to another account, and
    /// <see cref="TimeoutException"/> when a holder keeps it longer than <paramref name="timeout"/>.
    /// </summary>
    public static ScoutStateLock Acquire(string name, TimeSpan timeout, Func<SecurityIdentifier?, bool>? ownerAllowed = null, Scope? scope = null)
    {
        if (name.StartsWith(GlobalPrefix, StringComparison.Ordinal))
        {
            scope ??= Machine;
            if (Core.PrivateNames.TryEnter(scope.Namespace, create: true, out int error, scope.Group)) name = Inside(scope, name);
            else if (error == ErrorAccessDenied)
                throw new UnauthorizedAccessException("the Scout state lock can only be taken by an administrator; run this as administrator");
            // Any other error: no namespace on this Windows, so the plain name is what there is.
        }
        var handle = Get(name, ownerAllowed);
        bool got;
        try { got = handle.WaitOne(timeout); }
        catch (AbandonedMutexException) { got = true; }
        if (!got) throw new TimeoutException($"another BruceEDR process has held the Scout state lock for over {timeout.TotalSeconds:0} s");
        return new ScoutStateLock(handle);
    }

    /// <summary>
    /// Null when the lock is this process's own, does not exist yet, or belongs to SYSTEM or Administrators; otherwise why
    /// not (for the status). It never creates the object, so reading the status leaves nothing behind.
    /// </summary>
    public static string? Problem(string name, Func<SecurityIdentifier?, bool>? ownerAllowed = null, Scope? scope = null)
    {
        if (name.StartsWith(GlobalPrefix, StringComparison.Ordinal))
        {
            // A namespace that does not exist yet, or that this process may not enter, holds nothing it could report. An object with the
            // plain name is of no interest: nothing waits on it any more.
            scope ??= Machine;
            if (!Core.PrivateNames.TryEnter(scope.Namespace, create: false, out _, scope.Group)) return null;
            name = Inside(scope, name);
        }
        lock (Handles) if (Handles.ContainsKey(name)) return null;
        using var handle = OpenMutexW(ReadControl | Synchronize, false, name);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            return error == ErrorAccessDenied && SafePaths.ProcessIsAdministrative
                ? $"the Scout state lock {name} exists and Windows denied this administrator process access to it: another account " +
                  "created it first (squatted: a standard user can do this to block Scout). Scout refuses every state write until it is gone"
                : null;
        }
        var owner = OwnerOf(handle);
        return (ownerAllowed ?? DefaultOwnerAllowed)(owner) ? null
            : $"the Scout state lock {name} was created by {Describe(owner)}, not SYSTEM or Administrators (squatted: a standard user " +
              "can do this to block Scout). Scout refuses every state write until it is gone";
    }

    /// <summary>
    /// The owners a lock object may have: SYSTEM, Administrators or TrustedInstaller. A process without administrator
    /// rights (a test run, a console) also accepts its own account, which is the owner of every object it creates.
    /// </summary>
    internal static bool DefaultOwnerAllowed(SecurityIdentifier? owner)
    {
        if (SafePaths.IsAdministrative(owner)) return true;
        if (SafePaths.ProcessIsAdministrative || owner is null) return false;
        try { using var id = WindowsIdentity.GetCurrent(); return id.User is { } me && owner.Equals(me); }
        catch { return false; }
    }

    private static string Inside(Scope scope, string name) => scope.Namespace + "\\" + name[GlobalPrefix.Length..];

    private static MutexHandle Get(string name, Func<SecurityIdentifier?, bool>? ownerAllowed)
    {
        lock (Handles)
        {
            if (Handles.TryGetValue(name, out var cached)) return cached;
            var created = Create(name, ownerAllowed ?? DefaultOwnerAllowed);
            Handles[name] = created;
            return created;
        }
    }

    private static MutexHandle Create(string name, Func<SecurityIdentifier?, bool> ownerAllowed)
    {
        IntPtr descriptor = IntPtr.Zero;
        try
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(Sddl, 1, out descriptor, IntPtr.Zero))
                throw new IOException($"the Scout state lock's security descriptor could not be built (Win32 error {Marshal.GetLastWin32Error()})");
            var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), SecurityDescriptor = descriptor };
            var handle = CreateMutexW(ref attributes, false, name);
            int error = Marshal.GetLastWin32Error();
            if (handle.IsInvalid)
            {
                handle.Dispose();
                throw error == ErrorAccessDenied
                    ? new ScoutLockSquattedException(
                        $"the Scout state lock {name} exists and Windows denied this process access to it: another account created it " +
                        "first (a standard user can do this to block Scout), or this process is not running as administrator. Scout " +
                        "refuses every state write until it is gone; restarting the PC removes it")
                    : new IOException($"the Scout state lock {name} could not be created (Win32 error {error})");
            }
            if (error == ErrorAlreadyExists)
            {
                var owner = OwnerOf(handle);
                if (!ownerAllowed(owner))
                {
                    handle.Dispose();
                    throw new ScoutLockSquattedException(
                        $"the Scout state lock {name} was created by {Describe(owner)}, not SYSTEM or Administrators (squatted: a standard " +
                        "user can do this to block Scout). Scout refuses every state write until it is gone; find and end the process " +
                        "that holds it, or restart the PC");
                }
            }
            return new MutexHandle(handle);
        }
        finally
        {
            if (descriptor != IntPtr.Zero) LocalFree(descriptor);
        }
    }

    private static SecurityIdentifier? OwnerOf(SafeWaitHandle handle)
    {
        uint rc = GetSecurityInfo(handle, SeKernelObject, OwnerSecurityInformation, out IntPtr owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out IntPtr sd);
        if (rc != 0) return null;
        try { return owner == IntPtr.Zero ? null : new SecurityIdentifier(owner); }
        finally { if (sd != IntPtr.Zero) LocalFree(sd); }
    }

    private static string Describe(SecurityIdentifier? sid)
    {
        if (sid is null) return "an account whose name could not be read";
        try { return sid.Translate(typeof(NTAccount)).Value; }
        catch { return sid.Value; }
    }

    public void Dispose()
    {
        if (!_held) return;
        _held = false;
        try { ReleaseMutex(_handle.SafeWaitHandle); } catch { /* released by a crash path */ }
    }

    private const uint ReadControl = 0x00020000;
    private const uint Synchronize = 0x00100000;
    private const int SeKernelObject = 6;
    private const uint OwnerSecurityInformation = 0x1;

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool InheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeWaitHandle CreateMutexW(ref SecurityAttributes attributes, [MarshalAs(UnmanagedType.Bool)] bool initialOwner, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ReleaseMutex(SafeWaitHandle handle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeWaitHandle OpenMutexW(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, string name);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, int revision, out IntPtr descriptor, IntPtr size);

    [DllImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetSecurityInfo(SafeWaitHandle handle, int objectType, uint securityInfo,
        out IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr LocalFree(IntPtr memory);
}
