using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using BruceEDR.Gui.ViewModels;
using Microsoft.Win32.SafeHandles;

namespace BruceEDR.Gui.Services;

/// <summary>
/// Starts Windows' own explorer.exe with a copy of the token of the desktop's Explorer, so it and whatever it opens have the rights
/// of the person's ordinary programs and not this app's administrator rights. There is no second way: without a desktop to copy the
/// token from, nothing is started (<see cref="DesktopOpen"/> then offers the address for copying).
/// </summary>
internal sealed class DesktopStarter : IDesktopStarter
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenAssignPrimary = 0x0001, TokenDuplicate = 0x0002, TokenQuery = 0x0008, TokenAdjustDefault = 0x0080,
                       TokenAdjustSessionId = 0x0100;
    private const int SecurityImpersonation = 2, TokenPrimary = 1, TokenElevationType = 18;

    public string? Start(string explorerArguments)
    {
        try
        {
            IntPtr window = GetShellWindow();
            if (window == IntPtr.Zero || GetWindowThreadProcessId(window, out uint pid) == 0 || pid == 0)
                return "the Windows desktop (Explorer) is not running";

            using var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (process.IsInvalid) return Failed("the desktop's Explorer could not be read");
            if (!OpenProcessToken(process, TokenQuery | TokenDuplicate, out var shellToken))
            {
                string why = Failed("the rights of the desktop's Explorer could not be read");
                shellToken.Dispose();
                return why;
            }
            using (shellToken)
            {
                // The very token that is used below is the one that is checked, so a reused process id cannot slip another one in.
                if (!GetTokenInformation(shellToken, TokenElevationType, out int type, sizeof(int), out _))
                    return Failed("the rights of the desktop's Explorer could not be read");
                if (DesktopOpen.TokenProblem(type) is { } problem) return problem;

                if (!DuplicateTokenEx(shellToken, TokenAssignPrimary | TokenDuplicate | TokenQuery | TokenAdjustDefault | TokenAdjustSessionId,
                        IntPtr.Zero, SecurityImpersonation, TokenPrimary, out var token))
                {
                    string why = Failed("the rights of the desktop could not be copied");
                    token.Dispose();
                    return why;
                }
                using (token) return StartWith(token, explorerArguments);
            }
        }
        catch (Exception ex)
        {
            AppLog.Error("open on the desktop", ex);
            return "Windows reported: " + ex.Message.TrimEnd('.', ' ');
        }
    }

    private static string? StartWith(SafeAccessTokenHandle token, string arguments)
    {
        // The full path from Windows itself: a bare name, or %WINDIR% of the environment, could be made to mean another program.
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string explorer = Path.Combine(windows, "explorer.exe");
        if (windows.Length == 0 || !File.Exists(explorer)) return "explorer.exe was not found in the Windows folder";

        var command = new StringBuilder("\"" + explorer + "\" " + arguments);
        var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>() };
        // No environment is passed: Windows then builds the one of the token's own user.
        if (!CreateProcessWithTokenW(token, 0, explorer, command, 0, IntPtr.Zero, windows, ref startup, out var started))
            return Failed("Windows did not start Explorer with the desktop's rights");
        CloseHandle(started.Thread);
        CloseHandle(started.Process);
        return null;
    }

    private static string Failed(string what)
    {
        var error = new Win32Exception(Marshal.GetLastWin32Error());
        AppLog.Info($"open on the desktop: {what}: {error.Message} ({error.NativeErrorCode})");
        return $"{what} ({error.Message.TrimEnd('.', ' ')})";
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public string? Reserved, Desktop, Title;
        public int X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        public short ShowWindow, Reserved2Size;
        public IntPtr Reserved2, StdInput, StdOutput, StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetShellWindow();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass, out int value, int size, out int needed);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle token, uint access, IntPtr attributes, int impersonationLevel,
        int tokenType, out SafeAccessTokenHandle copy);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessWithTokenW(SafeAccessTokenHandle token, uint logonFlags, string application, StringBuilder commandLine,
        uint creationFlags, IntPtr environment, string currentDirectory, ref StartupInfo startup, out ProcessInformation started);
}
