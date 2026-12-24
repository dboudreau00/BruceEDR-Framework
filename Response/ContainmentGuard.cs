using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using BruceEDR.Detection;
using BruceEDR.Driver;
using BruceEDR.Security;
using static BruceEDR.Native.NativeMethods;

namespace BruceEDR.Response;

/// <summary>
/// The live process behind a pid. <c>ServiceAccount</c> is true when its token belongs to an account
/// no user can sign in as or start a program under (SYSTEM, LOCAL SERVICE, NETWORK SERVICE, a service
/// SID, Window Manager, Font Driver Host), null when the token could not be read.
/// <c>StartedByServices</c> is true when its parent is the real, protected services.exe.
/// <c>CreatedUtc</c> is when Windows created it, read on the same handle, null when it could not be read: a pid
/// names a process only while it runs, so an answer from a process created after the one asked about is not its.
/// </summary>
internal sealed record LiveProcess(string Name, string? ImagePath, bool Protected = false,
    bool? ServiceAccount = null, bool StartedByServices = false, DateTime? CreatedUtc = null);

/// <summary>
/// The last check before BruceEDR suspends, firewalls or kills a process. Windows keeps running only
/// while a handful of its own processes do: in enforce mode the agent froze two lab VMs within
/// minutes by suspending csrss and svchost on behavioural verdicts it could not put a name to (and,
/// on a later run, the Defender engine, after which nothing could start). Those verdicts are still
/// reported; only the response is refused.
///
/// Refused: System and Idle, the agent itself, and any process Windows runs protected (PPL), which
/// only Windows and signed security software can be. A protected Windows name, or an image on the
/// safe-process list (<see cref="SafeProcesses"/>), is refused only for the real file (no account
/// other than SYSTEM, Administrators or TrustedInstaller could have planted it) AND an instance no
/// standard user can have started: any user can launch System32\svchost.exe and hollow it out. So
/// svchost counts only when the protected services.exe started it, and the rest only under a service
/// account. The user's own shell programs (explorer, sihost, ctfmon and the like) run as the user,
/// where the account tells a real one from a copy no better than the name does; they are refused by
/// name and path, which leaves a hollowed copy of one uncontained.
///
/// Also refused: a program another security product's vendor signed, see <see cref="VendorRefusal"/>.
/// </summary>
public static class ContainmentGuard
{
    /// <summary>Protected Windows programs that legitimately run as the signed-in user.</summary>
    private static readonly HashSet<string> ShellPrograms = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "sihost.exe", "ctfmon.exe", "runtimebroker.exe", "searchhost.exe", "startmenuexperiencehost.exe",
    };

    /// <summary>Why <paramref name="pid"/> must not be contained, or null when it may be.</summary>
    public static string? Refusal(int pid) => Refusal(pid, SafeProcesses.Empty);

    /// <summary>As <see cref="Refusal(int)"/>, with the operator's safe-process list.</summary>
    public static string? Refusal(int pid, SafeProcesses safe)
    {
        int self = Environment.ProcessId;
        try
        {
            return Refusal(pid, self, pid <= 4 || pid == self ? null : Describe(pid), RiskInTime, safe);
        }
        catch (Exception ex)
        {
            return $"pid {pid} could not be identified ({ex.GetType().Name})";
        }
    }

    /// <summary>
    /// As <see cref="Refusal(int, SafeProcesses)"/>, and also refusing a program another security product's vendor
    /// signed (<see cref="SecurityVendors"/>).
    /// </summary>
    public static string? Refusal(int pid, SafeProcesses safe, SecurityVendors vendors)
    {
        int self = Environment.ProcessId;
        try
        {
            return Refusal(pid, self, pid <= 4 || pid == self ? null : Describe(pid), RiskInTime, safe, vendors, SignatureInTime);
        }
        catch (Exception ex)
        {
            return $"pid {pid} could not be identified ({ex.GetType().Name})";
        }
    }

    // The guard is asked on the detection and the response thread, about a program that may hold a lock on its own file.
    private static readonly TimeSpan Moment = TimeSpan.FromMilliseconds(250), LongEnough = TimeSpan.FromSeconds(3);

    /// <summary>
    /// <see cref="KernelPolicy.WriteRisk"/>, for a file that may be locked. When it is, who can put a file into its folder still tells a
    /// Windows program from a look-alike, and nobody can lock a folder that way. So the folder is asked right here, without a reader of
    /// its own: the guard has to know a Windows program also while a program's locked files keep every reader busy.
    /// </summary>
    internal static string? RiskInTime(string path)
    {
        if (!BoundedRead.IsLocal(path)) return $"{path} is on another computer";
        if (BoundedRead.Try("risk|" + path, () => KernelPolicy.WriteRisk(path), out string? risk, atLeast: Moment)) return risk;
        return KernelPolicy.WriteRiskOfFolder(Path.GetDirectoryName(path) ?? path);
    }

    /// <summary>Asked only about a file administrators installed, so no standard user's lock is behind it when it takes long.</summary>
    private static (SignatureState State, string? Publisher) SignatureInTime(string path)
        => BoundedRead.Try("signature|" + path, () => AuthenticodeVerifier.Inspect(path), out var answer, atLeast: LongEnough)
            ? answer : (SignatureState.Unverified, null);

    internal static string? Refusal(int pid, int selfPid, LiveProcess? live, Func<string, string?> writeRisk,
        SafeProcesses? safe = null, SecurityVendors? vendors = null,
        Func<string, (SignatureState State, string? Publisher)>? inspect = null)
    {
        if (pid <= 4) return $"pid {pid} is the Windows System or Idle process";
        if (pid == selfPid) return "it is the BruceEDR agent itself";
        // Gone already: the action itself reports that the pid no longer exists.
        if (live is null) return null;
        if (live.Protected) return $"{live.Name} runs as a protected process, as only Windows and signed security software can";

        return ListedRefusal(live, writeRisk, safe) ?? VendorRefusal(live, writeRisk, vendors, inspect);
    }

    /// <summary>
    /// Another antivirus or EDR product: the program carries a valid signature from a publisher on the security vendor
    /// list and no standard user could have put the file there. Two agents suspending each other's processes leave a
    /// PC with neither. There is no check on who started it, because these products run parts of themselves as the
    /// signed-in user; so a vendor's signed program that was made to load someone else's code (side-loading) is
    /// reported and scored like any other process, and not contained. docs/AV_COEXISTENCE.md says so.
    /// </summary>
    private static string? VendorRefusal(LiveProcess live, Func<string, string?> writeRisk, SecurityVendors? vendors,
        Func<string, (SignatureState State, string? Publisher)>? inspect)
    {
        if (vendors is null || vendors.Count == 0 || string.IsNullOrEmpty(live.ImagePath)) return null;
        // A file a non-administrator could have put there proves nothing by its signature's name alone: a signed
        // vendor program copied into a user's folder loads whatever DLL sits beside it.
        if (writeRisk(live.ImagePath) is not null) return null;
        var (state, publisher) = (inspect ?? AuthenticodeVerifier.Inspect)(live.ImagePath);
        if (state != SignatureState.Signed) return null;
        var vendor = vendors.Match(publisher, live.ImagePath);
        if (vendor is null) return null;
        return $"{live.Name} ({live.ImagePath}) is signed by {vendor.Publisher}, on the security vendor list" +
               (vendor.Product.Length > 0 ? $" ({vendor.Product})" : "") +
               "; BruceEDR does not act against another security product";
    }

    private static string? ListedRefusal(LiveProcess live, Func<string, string?> writeRisk, SafeProcesses? safe)
    {
        bool listed = safe?.Contains(live.ImagePath) == true;
        bool named = Watchlist.IsProtected(live.Name);
        if (!listed && !named) return null;
        if (string.IsNullOrEmpty(live.ImagePath))
            return named ? $"{live.Name} is a protected Windows process and its image could not be read to rule out a look-alike" : null;
        // A file a non-administrator could have put there is a look-alike, whatever its name.
        if (writeRisk(live.ImagePath) is not null) return null;

        string refusal = $"{live.Name} ({live.ImagePath}) " + (listed
            ? "is on the safe-process list"
            : "is a protected Windows process; stopping it can hang or crash Windows");
        string file = Path.GetFileName(live.ImagePath);
        if (file.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)) return live.StartedByServices ? refusal : null;
        if (named && ShellPrograms.Contains(file)) return refusal;
        return live.ServiceAccount == true ? refusal : null;
    }

    internal static LiveProcess? Describe(int pid)
    {
        // Open the process handle FIRST so Windows cannot recycle the PID between reading its name
        // and reading its image path, protection, account, parent and creation time.
        // PROCESS_QUERY_LIMITED_INFORMATION is still granted by protected processes (csrss, smss,
        // services, a PPL lsass, the antivirus).
        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero)
        {
            try
            {
                using var process = Process.GetProcessById(pid);
                return new LiveProcess(process.ProcessName, null);
            }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
        }
        try
        {
            string? imagePath = ImagePath(handle);
            string name = !string.IsNullOrEmpty(imagePath) ? Path.GetFileNameWithoutExtension(imagePath) : "";
            if (name.Length == 0)
            {
                try
                {
                    using var process = Process.GetProcessById(pid);
                    name = process.ProcessName;
                }
                catch { name = ""; }
            }
            return new LiveProcess(name, imagePath, IsProtected(handle), IsServiceAccount(handle),
                IsStartedByServices(handle), Created(handle));
        }
        finally { CloseHandle(handle); }
    }

    /// <summary>
    /// The file the process running as <paramref name="pid"/> runs, as the kernel names it now, and when that process was created. Null
    /// when nothing runs under that pid any more or it cannot be opened; a null path when it runs and its file cannot be named. Never
    /// read from the process itself: Process.MainModule is, and a program can write another path over its own.
    /// </summary>
    internal static (string? ImagePath, DateTime CreatedUtc)? RunningImage(int pid)
    {
        if (pid <= 4) return null;
        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            // Ended, and still there only because something holds a handle to it: the exit time is set.
            if (!GetProcessTimes(handle, out long created, out long exited, out _, out _) || created <= 0 || exited != 0) return null;
            return (ImagePath(handle), DateTime.FromFileTimeUtc(created));
        }
        finally { CloseHandle(handle); }
    }

    /// <summary>When the process running as <paramref name="pid"/> now was created, or null when that cannot be read.</summary>
    internal static DateTime? CreatedUtc(int pid)
    {
        if (pid <= 4) return null;
        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return null;
        try { return Created(handle); }
        finally { CloseHandle(handle); }
    }

    private static DateTime? Created(IntPtr handle)
        => GetProcessTimes(handle, out long created, out _, out _, out _) && created > 0 ? DateTime.FromFileTimeUtc(created) : null;

    private static string? ImagePath(IntPtr handle)
    {
        var buffer = new char[32768];
        uint size = (uint)buffer.Length;
        return QueryFullProcessImageNameW(handle, 0, buffer, ref size) && size > 0 ? new string(buffer, 0, (int)size) : null;
    }

    private static bool IsProtected(IntPtr handle)
        => GetProcessInformation(handle, ProcessProtectionLevelInfo, out uint level, sizeof(uint)) && level != PROTECTION_LEVEL_NONE;

    private static bool? IsServiceAccount(IntPtr handle)
    {
        if (!OpenProcessToken(handle, TOKEN_QUERY, out IntPtr token)) return null;
        IntPtr buffer = IntPtr.Zero;
        try
        {
            GetTokenInformation(token, TokenUser, IntPtr.Zero, 0, out int length);
            if (length <= 0) return null;
            buffer = Marshal.AllocHGlobal(length);
            if (!GetTokenInformation(token, TokenUser, buffer, length, out _)) return null;
            return IsServiceSid(new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value);
        }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            CloseHandle(token);
        }
    }

    internal static bool IsServiceSid(string sid)
        => sid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20"
           || sid.StartsWith("S-1-5-80-", StringComparison.Ordinal)    // NT SERVICE\<service>
           || sid.StartsWith("S-1-5-90-", StringComparison.Ordinal)    // Window Manager\DWM-n
           || sid.StartsWith("S-1-5-96-", StringComparison.Ordinal);   // Font Driver Host\UMFD-n

    /// <summary>
    /// True when the parent is the real services.exe: its image in System32 and protected, which no
    /// copy a user starts can be. services.exe never exits, so its pid cannot have been reused.
    /// </summary>
    private static bool IsStartedByServices(IntPtr handle)
    {
        if (NtQueryInformationProcess(handle, 0, out PROCESS_BASIC_INFORMATION info,
                Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _) != 0) return false;
        long parent = info.InheritedFromUniqueProcessId.ToInt64();
        if (parent <= 4 || parent > int.MaxValue) return false;
        IntPtr parentHandle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (int)parent);
        if (parentHandle == IntPtr.Zero) return false;
        try
        {
            return string.Equals(ImagePath(parentHandle), Path.Combine(Environment.SystemDirectory, "services.exe"),
                       StringComparison.OrdinalIgnoreCase)
                   && IsProtected(parentHandle);
        }
        finally { CloseHandle(parentHandle); }
    }
}
