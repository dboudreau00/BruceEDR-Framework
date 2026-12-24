using System.Runtime.InteropServices;
using System.Security.Principal;

namespace BruceEDR.Core;

/// <summary>
/// A part of Windows's object names that only SYSTEM and administrators can create or enter (a private object namespace whose
/// boundary is the Administrators group). Every other name is first come, first served: any program may create a mutex called
/// "Global\BruceEDR-Engine", whoever runs it, and one that did kept the service, the app and the clean-up from starting.
///
/// A namespace lives as long as some process has it open. One that closed it while it still held a lock inside would leave the
/// next process to make a new, empty namespace and take the "same" lock, so an entered namespace stays open until this process ends.
/// </summary>
internal static class PrivateNames
{
    // SYSTEM and BUILTIN\Administrators, full access; protected so nothing is inherited.
    private const string Sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    internal const int ErrorPathNotFound = 3;
    private const int ErrorAlreadyExists = 183;

    private static readonly object Gate = new();
    private static readonly Dictionary<string, IntPtr> Entered = new(StringComparer.Ordinal);

    /// <summary>
    /// Opens the namespace <paramref name="alias"/> for this process, so that "alias\name" names an object inside it. With
    /// <paramref name="create"/> it is made when it does not exist yet. False with the Win32 error: 5 when this process is not an
    /// administrator, 3 when it does not exist and was not to be made. <paramref name="group"/> replaces the Administrators group for
    /// tests, which do not run elevated.
    /// </summary>
    public static bool TryEnter(string alias, bool create, out int error, SecurityIdentifier? group = null)
    {
        error = 0;
        lock (Gate)
        {
            if (Entered.ContainsKey(alias)) return true;
            IntPtr boundary = IntPtr.Zero, descriptor = IntPtr.Zero;
            try
            {
                boundary = CreateBoundaryDescriptorW(alias, 0);
                if (boundary == IntPtr.Zero) { error = Marshal.GetLastWin32Error(); return false; }
                group ??= new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var sid = new byte[group.BinaryLength];
                group.GetBinaryForm(sid, 0);
                if (!AddSIDToBoundaryDescriptor(ref boundary, sid)) { error = Marshal.GetLastWin32Error(); return false; }

                string sddl = group.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ? Sddl : Sddl + $"(A;;GA;;;{group.Value})";
                if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out descriptor, IntPtr.Zero)) { error = Marshal.GetLastWin32Error(); return false; }
                var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), SecurityDescriptor = descriptor };

                // The last process inside can leave between a refused create and the open, or another make it between a failed open and
                // the create: then the other call works.
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    if (create)
                    {
                        IntPtr made = CreatePrivateNamespaceW(ref attributes, boundary, alias);
                        error = Marshal.GetLastWin32Error();
                        if (made != IntPtr.Zero) { Entered[alias] = made; error = 0; return true; }
                        if (error != ErrorAlreadyExists) return false;
                    }
                    IntPtr opened = OpenPrivateNamespaceW(boundary, alias);
                    error = Marshal.GetLastWin32Error();
                    if (opened != IntPtr.Zero) { Entered[alias] = opened; error = 0; return true; }
                    if (!create || error != ErrorPathNotFound) return false;
                }
                return false;
            }
            finally
            {
                if (boundary != IntPtr.Zero) DeleteBoundaryDescriptor(boundary);
                if (descriptor != IntPtr.Zero) LocalFree(descriptor);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool InheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateBoundaryDescriptorW(string name, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AddSIDToBoundaryDescriptor(ref IntPtr boundary, byte[] sid);

    [DllImport("kernel32.dll")]
    private static extern void DeleteBoundaryDescriptor(IntPtr boundary);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreatePrivateNamespaceW(ref SecurityAttributes attributes, IntPtr boundary, string aliasPrefix);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenPrivateNamespaceW(IntPtr boundary, string aliasPrefix);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr descriptor, IntPtr size);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
