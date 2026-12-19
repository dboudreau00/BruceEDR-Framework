using System.Runtime.InteropServices;

namespace BruceEDR.Native;

/// <summary>
/// The Antimalware Scan Interface calls an application makes to ask the registered antivirus about content
/// (amsi.h, amsi.dll, Windows 10 and Server 2016 or later). Signatures as documented on Microsoft Learn:
/// AmsiInitialize, AmsiOpenSession, AmsiScanBuffer, AmsiCloseSession, AmsiUninitialize. BruceEDR only ever asks;
/// it never registers a provider and never changes one.
/// </summary>
internal static class AmsiNative
{
    /// <summary>AMSI_RESULT_CLEAN: known good.</summary>
    public const uint AMSI_RESULT_CLEAN = 0;
    /// <summary>AMSI_RESULT_NOT_DETECTED: nothing found, which a later definition update may change.</summary>
    public const uint AMSI_RESULT_NOT_DETECTED = 1;
    /// <summary>Start of the range an administrator policy block is reported in.</summary>
    public const uint AMSI_RESULT_BLOCKED_BY_ADMIN_START = 0x4000;
    public const uint AMSI_RESULT_BLOCKED_BY_ADMIN_END = 0x4fff;
    /// <summary>AMSI_RESULT_DETECTED: this value or anything above it is malware (the AmsiResultIsMalware macro).</summary>
    public const uint AMSI_RESULT_DETECTED = 32768;

    public const int S_OK = 0;

    /// <summary>HKLM key under which every AMSI provider enrols its CLSID.</summary>
    public const string ProvidersKey = @"SOFTWARE\Microsoft\AMSI\Providers";

    [DllImport("amsi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int AmsiInitialize(string appName, out IntPtr amsiContext);

    [DllImport("amsi.dll", ExactSpelling = true, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern void AmsiUninitialize(IntPtr amsiContext);

    [DllImport("amsi.dll", ExactSpelling = true, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int AmsiOpenSession(IntPtr amsiContext, out IntPtr amsiSession);

    [DllImport("amsi.dll", ExactSpelling = true, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern void AmsiCloseSession(IntPtr amsiContext, IntPtr amsiSession);

    [DllImport("amsi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int AmsiScanBuffer(IntPtr amsiContext, byte[] buffer, uint length, string contentName,
        IntPtr amsiSession, out uint result);
}
