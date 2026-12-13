using System.ComponentModel;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Driver;
using BruceEDR.Monitoring;
using BruceEDR.Scout;
using BruceEDR.Security;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Win32;

namespace BruceEDR.Hosting;

/// <summary>
/// What <c>--doctor</c> reads from this PC. Every member only reads: it opens no ETW session (it lists the running
/// ones), starts and stops no service or task (it asks the service manager and the Task Scheduler for their state),
/// takes no lock (it asks whether the engine lock exists), and creates no file or folder (permissions are read, and
/// a folder that is missing is reported as missing). A read that fails is an "unknown", never an exception.
///
/// The same holds for the other security products on the PC: it asks Windows which antivirus is installed, asks
/// whether Microsoft Defender's event log exists, and asks each file scanner whether it could answer. It scans no
/// file, runs no scanner program, and changes no setting, exclusion or log of any product.
/// </summary>
public sealed class WindowsDoctorSystem : IDoctorSystem
{
    private const int ErrorServiceDoesNotExist = 1060;
    private const int DefaultEtwSessionLimit = 64;

    public bool IsElevated
    {
        get
        {
            try
            {
                using var id = WindowsIdentity.GetCurrent();
                return id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }
    }

    public Version OsVersion => Environment.OSVersion.Version;

    public bool Is64BitOs => Environment.Is64BitOperatingSystem;

    public bool FileExists(string path)
    {
        try { return File.Exists(path); } catch { return false; }
    }

    public bool DirectoryExists(string path)
    {
        try { return Directory.Exists(path); } catch { return false; }
    }

    /// <summary>
    /// Reads the ACLs with the check the agent itself uses for its config and its trusted images. For a folder the
    /// question is "who can create or replace files in it", which is what that check answers for a file that is not
    /// there: the name below is only asked about and never created.
    /// </summary>
    public string? WriteRisk(string path)
    {
        try
        {
            string full = Path.GetFullPath(path);
            return Directory.Exists(full)
                ? KernelPolicy.WriteRiskOfNearest(Path.Combine(full, "bruce-doctor-asks-only.tmp"))
                : KernelPolicy.WriteRiskOfNearest(full);
        }
        catch (Exception ex) { return $"its permissions could not be read ({ex.GetType().Name})"; }
    }

    public long? FreeBytes(string path)
    {
        try
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(path));
            return string.IsNullOrEmpty(root) ? null : new DriveInfo(root).AvailableFreeSpace;
        }
        catch { return null; }
    }

    /// <summary>Asks the service manager for the state. Works for a driver's service too. Needs no administrator rights.</summary>
    public DoctorServiceState Service(string name)
    {
        try
        {
            using var controller = new ServiceController(name);
            return controller.Status switch
            {
                ServiceControllerStatus.Running => DoctorServiceState.Running,
                ServiceControllerStatus.Stopped => DoctorServiceState.Stopped,
                _ => DoctorServiceState.Changing
            };
        }
        catch (InvalidOperationException ex) when (ex.InnerException is Win32Exception { NativeErrorCode: ErrorServiceDoesNotExist })
        {
            return DoctorServiceState.NotInstalled;
        }
        catch { return DoctorServiceState.Unknown; }
    }

    /// <summary>
    /// Asks the Task Scheduler for a task in its root folder. A SYSTEM task is not shown to a standard user, so
    /// without administrator rights "not found" means "not found or not visible"; the check words it that way.
    /// </summary>
    public DoctorTaskState ScheduledTask(string name)
    {
        object? service = null;
        try
        {
            var type = Type.GetTypeFromProgID("Schedule.Service");
            if (type is null) return DoctorTaskState.Unknown;
            service = Activator.CreateInstance(type);
            if (service is null) return DoctorTaskState.Unknown;
            dynamic scheduler = service;
            scheduler.Connect();
            dynamic folder = scheduler.GetFolder("\\");
            dynamic task = folder.GetTask(name);
            // TASK_STATE: 1 disabled, 2 queued, 3 ready, 4 running.
            int state = (int)task.State;
            bool enabled = (bool)task.Enabled;
            if (!enabled || state == 1) return DoctorTaskState.Disabled;
            return state == 4 ? DoctorTaskState.Running : state is 2 or 3 ? DoctorTaskState.Ready : DoctorTaskState.Unknown;
        }
        catch (FileNotFoundException) { return DoctorTaskState.NotFound; }
        catch (COMException ex) when ((uint)ex.HResult == 0x80070002) { return DoctorTaskState.NotFound; }
        catch { return DoctorTaskState.Unknown; }
        finally
        {
            try { if (service is not null) Marshal.FinalReleaseComObject(service); } catch { }
        }
    }

    public EngineHolder? EngineHolder
    {
        get { try { return EngineGuard.CurrentHolder(); } catch { return null; } }
    }

    public bool EngineRunning
    {
        get { try { return EngineGuard.IsHeld() && EngineHolder != BruceEDR.Core.EngineHolder.Cleanup; } catch { return false; } }
    }

    /// <summary>
    /// The age of the freshest heartbeat: the configured file, or the one in the "state" folder beside the agent that
    /// the service falls back to. The folders are private, so without administrator rights this is null.
    /// </summary>
    public TimeSpan? HeartbeatAge(string path)
    {
        TimeSpan? best = null;
        string name;
        try { name = Path.GetFileName(path); } catch { return null; }
        foreach (string candidate in new[] { path, Path.Combine(AppContext.BaseDirectory, "state", name) })
        {
            try
            {
                if (!File.Exists(candidate)) continue;
                if (!long.TryParse(File.ReadAllText(candidate).Trim(), out long unix)) continue;
                var age = DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(unix);
                if (best is null || age < best) best = age;
            }
            catch { /* unreadable: unknown */ }
        }
        return best;
    }

    public IReadOnlyList<string>? EtwSessions()
    {
        try { return TraceEventSession.GetActiveSessionNames().ToList(); }
        catch { return null; }
    }

    /// <summary>
    /// 64 unless an administrator changed it: HKLM\SYSTEM\CurrentControlSet\Control\WMI, value EtwMaxLoggers,
    /// 32 to 256 (Microsoft Learn, StartTrace, ERROR_NO_SYSTEM_RESOURCES).
    /// </summary>
    public int EtwSessionLimit
    {
        get
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\WMI", writable: false);
                return key?.GetValue("EtwMaxLoggers") is int n && n is >= 32 and <= 256 ? n : DefaultEtwSessionLimit;
            }
            catch { return DefaultEtwSessionLimit; }
        }
    }

    public (bool Active, DateTime? SinceUtc, string? Problem) ScoutLockdown()
    {
        try
        {
            var paths = ScoutPaths.Machine;
            if (!File.Exists(paths.State)) return (false, null, null);
            var state = new ScoutLockdownStore(paths).TryRead(out string? problem);
            return problem is not null ? (false, null, problem)
                : state is { Entries.Length: > 0 } ? (true, state.SinceUtc, null)
                : (false, null, null);
        }
        catch (UnauthorizedAccessException) { return (false, null, null); }
        catch (Exception ex) { return (false, null, $"{ex.GetType().Name}: {ex.Message}"); }
    }

    /// <summary>What Windows Security Center, or on a server Defender's own status, reports. Queries only.</summary>
    public SecurityProductReport SecurityProducts()
    {
        try { return SecurityProductProbe.ForMachine().Detect(); }
        catch (Exception ex)
        {
            return new SecurityProductReport(Array.Empty<SecurityProductInfo>(),
                $"the installed antivirus products could not be read ({ex.GetType().Name}: {ex.Message})", DateTime.UtcNow);
        }
    }

    /// <summary>Loads the list with the loader and the permission check the agent uses, and keeps every note it makes.</summary>
    public BruceEDR.Detection.Sigma.SigmaLoadResult SigmaRules(string folder)
        => BruceEDR.Detection.Sigma.SigmaLoader.LoadDirectory(folder, KernelPolicy.WriteRisk);

    public DoctorVendorList SecurityVendors(string file)
    {
        var notes = new List<string>();
        try
        {
            var vendors = BruceEDR.Security.SecurityVendors.Load(file, KernelPolicy.WriteRisk, notes.Add);
            return new DoctorVendorList(vendors.Count, notes);
        }
        catch (Exception ex)
        {
            notes.Add($"{Path.GetFileName(file)} not loaded: {ex.GetType().Name}: {ex.Message}");
            return new DoctorVendorList(0, notes);
        }
    }

    /// <summary>
    /// Asks the event log service about the log BruceEDR subscribes to while it monitors: whether it exists, whether
    /// it is switched on, and whether this account may read its properties. No event is read.
    /// </summary>
    public DoctorDefenderLog DefenderEventLog()
    {
        const string log = DefenderEventParser.LogName;
        try
        {
            using (var configuration = new EventLogConfiguration(log))
                if (!configuration.IsEnabled) return new DoctorDefenderLog(DoctorLogState.Disabled);
            _ = EventLogSession.GlobalSession.GetLogInformation(log, PathType.LogName);
            return new DoctorDefenderLog(DoctorLogState.Readable);
        }
        catch (EventLogNotFoundException) { return new DoctorDefenderLog(DoctorLogState.NotFound); }
        catch (UnauthorizedAccessException) { return new DoctorDefenderLog(DoctorLogState.Denied); }
        catch (Exception ex) { return new DoctorDefenderLog(DoctorLogState.Unknown, $"{ex.GetType().Name}: {ex.Message}"); }
    }

    /// <summary>
    /// The scanners as the agent builds them, asked only to describe themselves: AMSI lists the registered providers,
    /// the others check that their program exists and who can change it. Nothing is scanned.
    /// </summary>
    public IReadOnlyList<ScannerInfo> Scanners(ScanConfig scan, string? externalRefusal)
    {
        try { return FileScanService.ForMachine(() => scan, () => externalRefusal).Describe(); }
        catch (Exception ex)
        {
            return new[] { new ScannerInfo { Name = "File scanners", Detail = $"Their state could not be read ({ex.GetType().Name}: {ex.Message})." } };
        }
    }

    /// <summary>Reads the secret the way the webhook does and keeps only whether that worked. The value is dropped here.</summary>
    public (int Records, int PendingReview)? SuspensionRecords() => BruceEDR.Response.SuspendLedger.Peek();

    public string? WebhookSecretProblem(WebhookConfig webhook)
    {
        try
        {
            _ = WebhookSecret.Read(webhook, out string? problem);
            return problem;
        }
        catch (Exception ex) { return $"the secret could not be read ({ex.GetType().Name})"; }
    }
}
