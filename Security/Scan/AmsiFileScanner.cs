using System.Diagnostics;
using BruceEDR.Native;
using Microsoft.Win32;

namespace BruceEDR.Security.Scan;

/// <summary>The two things the AMSI scanner needs from Windows. Tests give it a fake; nothing malicious is ever handed to the real one by a test.</summary>
public interface IAmsiApi
{
    /// <summary>The AMSI providers enrolled on this machine, by display name (or CLSID when a name cannot be read). Empty when there is none.</summary>
    IReadOnlyList<string> Providers();

    /// <summary>
    /// One whole scan: initialise, open a session, scan the buffer, close everything. Returns the HRESULT of the first
    /// call that failed (0 when all worked) with <paramref name="failedCall"/> naming it, and the AMSI_RESULT in
    /// <paramref name="result"/>. May throw when amsi.dll is missing.
    /// </summary>
    int Scan(byte[] buffer, int length, string contentName, out uint result, out string failedCall);
}

/// <summary>amsi.dll, as BruceEDR calls it.</summary>
public sealed class WindowsAmsiApi : IAmsiApi
{
    public IReadOnlyList<string> Providers()
    {
        var names = new List<string>();
        if (!OperatingSystem.IsWindows()) return names;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(AmsiNative.ProvidersKey, writable: false);
            if (key is null) return names;
            foreach (string clsid in key.GetSubKeyNames())
            {
                string name = clsid;
                try
                {
                    using var cls = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Classes\CLSID\" + clsid, writable: false);
                    if (cls?.GetValue(null) is string display && !string.IsNullOrWhiteSpace(display)) name = display.Trim();
                }
                catch { /* the CLSID is name enough */ }
                names.Add(ScanResult.Tidy(name, 80));
            }
        }
        catch { /* unreadable is the same as none for the caller, which says so */ }
        return names;
    }

    public int Scan(byte[] buffer, int length, string contentName, out uint result, out string failedCall)
    {
        result = 0;
        failedCall = "";
        int hr = AmsiNative.AmsiInitialize("BruceEDR", out IntPtr context);
        if (hr != AmsiNative.S_OK || context == IntPtr.Zero) { failedCall = "AmsiInitialize"; return hr != AmsiNative.S_OK ? hr : unchecked((int)0x80004005); }
        try
        {
            hr = AmsiNative.AmsiOpenSession(context, out IntPtr session);
            if (hr != AmsiNative.S_OK) { failedCall = "AmsiOpenSession"; return hr; }
            try
            {
                hr = AmsiNative.AmsiScanBuffer(context, buffer, (uint)length, contentName, session, out result);
                if (hr != AmsiNative.S_OK) failedCall = "AmsiScanBuffer";
                return hr;
            }
            finally { AmsiNative.AmsiCloseSession(context, session); }
        }
        finally { AmsiNative.AmsiUninitialize(context); }
    }
}

/// <summary>
/// Asks whichever antivirus is registered with the Windows Antimalware Scan Interface about a file's content. Vendor
/// neutral: BruceEDR does not know or care which product answers. The file is read once into memory (up to the size
/// cap) with sharing that blocks nobody, and is never changed. A machine with no AMSI provider, a provider that
/// fails, a missing amsi.dll and a scan that does not come back in time are all "not scanned" with the reason.
/// </summary>
public sealed class AmsiFileScanner : IFileScanner
{
    public const string ProviderName = "AMSI";

    private readonly IAmsiApi _api;
    private readonly Func<bool> _enabled;
    private readonly Func<long> _maxBytes;
    private readonly Func<TimeSpan> _timeout;
    /// <summary>1 while a scan that timed out has still not come back: AMSI has no cancel, so no second call is stacked on it.</summary>
    private int _stuck;

    public AmsiFileScanner(IAmsiApi api, Func<bool> enabled, Func<long> maxBytes, Func<TimeSpan> timeout)
    {
        _api = api;
        _enabled = enabled;
        _maxBytes = maxBytes;
        _timeout = timeout;
    }

    public string Name => ProviderName;

    public ScannerInfo Describe()
    {
        bool on = _enabled();
        IReadOnlyList<string> providers;
        try { providers = _api.Providers(); } catch { providers = Array.Empty<string>(); }
        return new ScannerInfo
        {
            Name = Name, Kind = ScannerKinds.Amsi, Enabled = on, Available = on && providers.Count > 0,
            Detail = !on ? "Switched off (integrations.scan.useAmsi)."
                : providers.Count == 0 ? "No antivirus on this machine is registered as an AMSI provider, so nothing answers. Most products register one when their real-time protection is on."
                : "Answered by: " + string.Join(", ", providers) + "."
        };
    }

    public ScanResult Scan(string filePath, CancellationToken cancel)
    {
        var sw = Stopwatch.StartNew();
        ScanResult r;
        try { r = ScanCore(filePath, cancel); }
        catch (Exception ex) { r = ScanResult.NotScanned(Name, $"the AMSI scan failed ({ex.GetType().Name})"); }
        return r with { Duration = sw.Elapsed };
    }

    private ScanResult ScanCore(string filePath, CancellationToken cancel)
    {
        if (!_enabled()) return ScanResult.NotScanned(Name, "switched off in the config");
        if (!OperatingSystem.IsWindows() && _api is WindowsAmsiApi) return ScanResult.NotScanned(Name, "AMSI exists on Windows only");

        IReadOnlyList<string> providers;
        try { providers = _api.Providers(); }
        catch (Exception ex) { return ScanResult.NotScanned(Name, $"the AMSI providers could not be listed ({ex.GetType().Name})"); }
        if (providers.Count == 0) return ScanResult.NotScanned(Name, "no AMSI provider is registered on this machine");

        if (ScanFiles.Read(filePath, _maxBytes(), out byte[] content, out string problem) is false)
            return ScanResult.NotScanned(Name, problem);
        if (content.Length == 0) return ScanResult.NotScanned(Name, "the file is empty");
        if (cancel.IsCancellationRequested) return ScanResult.NotScanned(Name, "cancelled");

        if (Interlocked.CompareExchange(ref _stuck, 1, 0) != 0)
            return ScanResult.NotScanned(Name, "an earlier AMSI scan has still not come back from the provider");

        // AmsiScanBuffer has no timeout and no cancel, so it runs on its own thread and is given up on, not waited for.
        uint result = 0;
        string failedCall = "";
        var call = Task.Run(() =>
        {
            try { return _api.Scan(content, content.Length, filePath, out result, out failedCall); }
            finally { Volatile.Write(ref _stuck, 0); }
        });
        var timeout = _timeout();
        bool finished;
        try { finished = call.Wait(timeout, cancel); }
        catch (OperationCanceledException) { return ScanResult.NotScanned(Name, "cancelled"); }
        catch (AggregateException ex)
        {
            var inner = ex.InnerException ?? ex;
            return ScanResult.NotScanned(Name, inner is DllNotFoundException or EntryPointNotFoundException
                ? "amsi.dll is not available on this version of Windows"
                : $"the AMSI call failed ({inner.GetType().Name})");
        }
        if (!finished) return ScanResult.NotScanned(Name, $"the provider did not answer within {timeout.TotalSeconds:0} s");

        int hr = call.Result;
        if (hr != AmsiNative.S_OK)
            return ScanResult.NotScanned(Name, $"{(failedCall.Length > 0 ? failedCall : "AMSI")} failed with 0x{hr:X8}; the provider ({string.Join(", ", providers)}) may be switched off or broken");

        string by = "answered by " + string.Join(", ", providers);
        if (result >= AmsiNative.AMSI_RESULT_DETECTED) return ScanResult.Detected(Name, $"malware (AMSI result {result})", by);
        if (result >= AmsiNative.AMSI_RESULT_BLOCKED_BY_ADMIN_START && result <= AmsiNative.AMSI_RESULT_BLOCKED_BY_ADMIN_END)
            return ScanResult.NotScanned(Name, $"an administrator policy blocks this content (AMSI result {result}); that is a policy, not a malware verdict");
        return ScanResult.Clean(Name, result <= AmsiNative.AMSI_RESULT_NOT_DETECTED ? by : $"{by}; provider risk level {result}, below a detection");
    }
}

/// <summary>Reading a file for a scan: once, bounded, without blocking the program that has it open, and without changing it.</summary>
public static class ScanFiles
{
    /// <summary>
    /// Null when <paramref name="filePath"/> is a full path to an existing local file of at most <paramref name="maxBytes"/>;
    /// otherwise why it will not be scanned. Reads only the file's attributes.
    /// </summary>
    public static string? Problem(string filePath, long maxBytes, out long length)
    {
        length = 0;
        if (string.IsNullOrWhiteSpace(filePath)) return "no file was named";
        if (filePath.Any(char.IsControl)) return "the path holds a control character";
        if (!Path.IsPathFullyQualified(filePath)) return "the path is not a full path";
        if (filePath.StartsWith(@"\\", StringComparison.Ordinal) || filePath.StartsWith("//", StringComparison.Ordinal))
            return "it is a network or device path; only local files are scanned";
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists) return Directory.Exists(filePath) ? "it is a folder, not a file" : "the file does not exist";
            length = info.Length;
            if (length > maxBytes) return $"the file is {length} bytes, larger than integrations.scan.maxFileBytes ({maxBytes})";
            return null;
        }
        catch (Exception ex) { return $"the file could not be looked at ({ex.GetType().Name})"; }
    }

    /// <summary>
    /// Reads the whole file, refusing one that is (or grows) larger than <paramref name="maxBytes"/>. Opened for reading
    /// only, sharing read, write and delete, so the running program and the antivirus are not blocked.
    /// </summary>
    public static bool Read(string filePath, long maxBytes, out byte[] content, out string problem)
    {
        content = Array.Empty<byte>();
        if (Problem(filePath, maxBytes, out long length) is { } p) { problem = p; return false; }
        problem = "";
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
            using var ms = new MemoryStream((int)Math.Min(length, int.MaxValue / 2));
            var buffer = new byte[64 * 1024];
            int n;
            while ((n = fs.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (ms.Length + n > maxBytes) { problem = $"the file grew past integrations.scan.maxFileBytes ({maxBytes}) while it was read"; return false; }
                ms.Write(buffer, 0, n);
            }
            content = ms.ToArray();
            return true;
        }
        catch (Exception ex)
        {
            problem = $"the file could not be read ({ex.GetType().Name})";
            return false;
        }
    }

    // A file can grow after the initial metadata check. Limit work even when a writer keeps appending.
    internal static string? BoundedHash(Stream input, long maxBytes)
    {
        using var hash = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
        byte[] buffer = new byte[64 * 1024];
        while (maxBytes > 0)
        {
            int read = input.Read(buffer, 0, (int)Math.Min(maxBytes, buffer.Length));
            if (read == 0) return Convert.ToHexString(hash.GetHashAndReset());
            hash.AppendData(buffer, 0, read);
            maxBytes -= read;
        }
        return input.ReadByte() == -1 ? Convert.ToHexString(hash.GetHashAndReset()) : null;
    }

    /// <summary>SHA-256 of the file, upper-case hex, or null when it cannot be read or is larger than <paramref name="maxBytes"/>.</summary>
    public static string? Sha256(string filePath, long maxBytes)
    {
        try
        {
            if (Problem(filePath, maxBytes, out _) is not null) return null;
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
            return BoundedHash(fs, maxBytes);
        }
        catch { return null; }
    }
}
