using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using BruceEDR.Security;

namespace BruceEDR.Companions;

/// <summary>
/// The pipe itself: who may open it, and how an instance is made. Kept apart from the hub so the two security decisions
/// (the access list, and "this is the first instance of the name") each have one place and one test.
///
/// Why CreateNamedPipeW and not only <see cref="NamedPipeServerStream"/>: the first instance must be made with
/// FILE_FLAG_FIRST_PIPE_INSTANCE, so that a program which already owns the name makes the call fail instead of letting the
/// hub join a pipe a standard user made (a squatted pipe would receive every event the core sends). The managed class only
/// sets that flag when the pipe allows one instance. PIPE_REJECT_REMOTE_CLIENTS is set as well, and the access list denies the
/// NETWORK account, so a pipe that Windows shares over SMB cannot be reached from another PC in either way
/// (https://learn.microsoft.com/windows/win32/ipc/named-pipes says to deny NT AUTHORITY\NETWORK for a local-only pipe).
/// </summary>
public static class CompanionPipe
{
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier Network = new(WellKnownSidType.NetworkSid, null);

    /// <summary>
    /// The access list of the pipe: SYSTEM and Administrators full control, the NETWORK account denied, nobody else, and
    /// nothing inherited. <paramref name="includeCreator"/> adds the account that made the pipe; it is for a process that is
    /// neither SYSTEM nor an elevated administrator (the test run), whose Administrators membership is deny-only and which
    /// could otherwise not open its own pipe. The service and the elevated app never get it.
    /// </summary>
    public static PipeSecurity BuildSecurity(bool includeCreator)
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        // Said and not left to the token's default: a companion refuses a pipe with any other owner (CompanionServerCheck).
        if (!includeCreator) security.SetOwner(Administrators);
        // Deny first: Windows reads a DACL in order.
        security.AddAccessRule(new PipeAccessRule(Network, PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(LocalSystem, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(Administrators, PipeAccessRights.FullControl, AccessControlType.Allow));
        if (includeCreator)
        {
            try
            {
                if (WindowsIdentity.GetCurrent().User is { } me && !me.Equals(LocalSystem))
                    security.AddAccessRule(new PipeAccessRule(me, PipeAccessRights.FullControl, AccessControlType.Allow));
            }
            catch { /* no creator grant: only SYSTEM and Administrators */ }
        }
        return security;
    }

    /// <summary>The access list the hub uses on this process: the creator is added only when this process is not already administrative.</summary>
    public static PipeSecurity ForThisProcess() => BuildSecurity(includeCreator: !SafePaths.ProcessIsAdministrative);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetCurrentThread();

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool OpenThreadToken(IntPtr thread, uint access, bool openAsSelf, out SafeAccessTokenHandle token);

    private const uint TOKEN_QUERY_AND_DUPLICATE = 0x0008 | 0x0002;

    /// <summary>
    /// Why the program at the other end of <paramref name="server"/> may not talk to the hub, or null: only SYSTEM and an elevated
    /// administrator may. When this process is neither (a test run, a developer's console), its own account may as well, as in
    /// <see cref="ForThisProcess"/>. Anything that cannot be found out is a refusal.
    /// </summary>
    public static string? ClientProblem(NamedPipeServerStream server)
    {
        try
        {
            SafeAccessTokenHandle? token = null;
            int error = 0;
            // While it acts as the client this thread may not even load a file, so the calls are bound before.
            Marshal.Prelink(typeof(CompanionPipe).GetMethod(nameof(GetCurrentThread), BindingFlags.NonPublic | BindingFlags.Static)!);
            Marshal.Prelink(typeof(CompanionPipe).GetMethod(nameof(OpenThreadToken), BindingFlags.NonPublic | BindingFlags.Static)!);
            server.RunAsClient(() =>
            {
                if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_AND_DUPLICATE, true, out token)) error = Marshal.GetLastWin32Error();
            });
            using (token)
            {
                if (token is null || token.IsInvalid) return $"the account at the other end is unknown (Win32 error {error})";
                using var client = new WindowsIdentity(token.DangerousGetHandle());
                bool administrative = client.IsSystem || new WindowsPrincipal(client).IsInRole(WindowsBuiltInRole.Administrator);
                return AccountProblem(client.User, administrative, SafePaths.ProcessIsAdministrative ? null : CurrentUser());
            }
        }
        catch (Exception ex) { return $"the account at the other end could not be found out ({ex.GetType().Name}: {ex.Message})"; }
    }

    private static SecurityIdentifier? CurrentUser()
    {
        using var me = WindowsIdentity.GetCurrent();
        return me.User;
    }

    /// <summary>The judgement on the client's account, apart from the Windows calls that find it.</summary>
    internal static string? AccountProblem(SecurityIdentifier? account, bool administrative, SecurityIdentifier? alsoAllowed)
        => administrative || (account is not null && alsoAllowed is not null && account.Equals(alsoAllowed)) ? null
            : $"the program at the other end runs as {account?.Value ?? "an unknown account"}, which is neither SYSTEM nor an elevated administrator";

    private const uint PIPE_ACCESS_DUPLEX = 0x00000003;
    private const uint FILE_FLAG_OVERLAPPED = 0x40000000;
    private const uint FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
    private const uint PIPE_TYPE_BYTE = 0x00000000;
    private const uint PIPE_READMODE_BYTE = 0x00000000;
    private const uint PIPE_WAIT = 0x00000000;
    private const uint PIPE_REJECT_REMOTE_CLIENTS = 0x00000008;
    private const int ERROR_ACCESS_DENIED = 5;

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public int bInheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafePipeHandle CreateNamedPipeW(string name, uint openMode, uint pipeMode, uint maxInstances,
        uint outBufferSize, uint inBufferSize, uint defaultTimeOut, ref SECURITY_ATTRIBUTES attributes);

    /// <summary>The pipe's name is already used by a program that is not this hub.</summary>
    public sealed class NameTakenException : IOException
    {
        public NameTakenException(string name)
            : base($"the pipe name '{name}' is already in use by another program, so the hub did not open it") { }
    }

    /// <summary>
    /// Makes one server instance. The access list is part of the call that creates it, so there is no moment in which the pipe
    /// exists with another one. <paramref name="first"/> must be true for the first instance of the name and false after:
    /// when the name is already taken the first call throws <see cref="NameTakenException"/> (fail closed).
    /// </summary>
    public static NamedPipeServerStream CreateInstance(string pipeName, bool first, int maxInstances, PipeSecurity security)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("the companion hub needs Windows named pipes");
        byte[] descriptor = security.GetSecurityDescriptorBinaryForm();
        IntPtr memory = Marshal.AllocHGlobal(descriptor.Length);
        try
        {
            Marshal.Copy(descriptor, 0, memory, descriptor.Length);
            var attributes = new SECURITY_ATTRIBUTES
            {
                nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
                lpSecurityDescriptor = memory,
                bInheritHandle = 0
            };
            uint open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
            uint mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
            var handle = CreateNamedPipeW(@"\\.\pipe\" + pipeName, open, mode, (uint)Math.Clamp(maxInstances, 1, 255),
                64 * 1024, 64 * 1024, 0, ref attributes);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                if (error == ERROR_ACCESS_DENIED) throw new NameTakenException(pipeName);
                throw new IOException($"the pipe '{pipeName}' could not be created (Win32 error {error})");
            }
            return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
        }
        finally { Marshal.FreeHGlobal(memory); }
    }
}
