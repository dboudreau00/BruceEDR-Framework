using System.Management;

namespace BruceEDR.Security;

/// <summary>
/// One antivirus, anti-malware or EDR product found on this PC, as plain values a screen can bind to. A null
/// bool means "Windows did not say", which is not the same as off.
/// </summary>
public sealed record SecurityProductInfo
{
    /// <summary>The product's name as Windows reports it, for example "Microsoft Defender Antivirus".</summary>
    public required string Name { get; init; }
    /// <summary>on, off, snoozed, expired, passive or unknown. See <see cref="SecurityProductStates"/>.</summary>
    public string State { get; init; } = SecurityProductStates.Unknown;
    /// <summary>The product says it is protecting the PC.</summary>
    public bool? Enabled { get; init; }
    /// <summary>The product says its definitions are current.</summary>
    public bool? UpToDate { get; init; }
    /// <summary>Real-time (on-access) protection is on. Known for Microsoft Defender only.</summary>
    public bool? RealTimeProtection { get; init; }
    /// <summary>True for Microsoft Defender Antivirus.</summary>
    public bool IsMicrosoftDefender { get; init; }
    /// <summary>Where the answer came from: Windows Security Center, the Defender WMI class, or the Defender service.</summary>
    public string Source { get; init; } = "";
    /// <summary>The program Windows Security Center names for the product, when it names one.</summary>
    public string ProductPath { get; init; } = "";
    /// <summary>Anything else worth a line: Defender's running mode, its version, the age of its definitions.</summary>
    public string Detail { get; init; } = "";

    /// <summary>One line for a log or a list: the name, then what is known about it.</summary>
    public string Summary
    {
        get
        {
            var parts = new List<string> { State };
            if (UpToDate is { } current) parts.Add(current ? "definitions up to date" : "definitions OUT OF DATE");
            if (RealTimeProtection is { } realTime) parts.Add(realTime ? "real-time protection on" : "real-time protection OFF");
            if (Detail.Length > 0) parts.Add(Detail);
            return Name + ": " + string.Join(", ", parts);
        }
    }
}

/// <summary>The words <see cref="SecurityProductInfo.State"/> takes.</summary>
public static class SecurityProductStates
{
    public const string On = "on";
    public const string Off = "off";
    /// <summary>Switched off for a while by its user.</summary>
    public const string Snoozed = "snoozed";
    /// <summary>Its licence ran out; it no longer protects.</summary>
    public const string Expired = "expired";
    /// <summary>Microsoft Defender beside another antivirus: it scans on request and reports, and does not block.</summary>
    public const string Passive = "passive";
    public const string Unknown = "unknown";
}

/// <summary>What one look at this PC found.</summary>
/// <param name="Products">The products, in the order Windows listed them. Empty when none was found.</param>
/// <param name="Note">Why the list is empty or partial, in plain words; empty when there is nothing to add.</param>
/// <param name="CheckedUtc">When the look was taken.</param>
public sealed record SecurityProductReport(IReadOnlyList<SecurityProductInfo> Products, string Note, DateTime CheckedUtc)
{
    public static SecurityProductReport NotChecked { get; } =
        new(Array.Empty<SecurityProductInfo>(), "not checked yet", DateTime.MinValue);

    /// <summary>At least one product says it is protecting the PC.</summary>
    public bool AnyEnabled => Products.Any(p => p.Enabled == true);
}

/// <summary>
/// Finds the installed security products. Read only: it asks Windows and changes nothing. Get one for this PC
/// from <see cref="SecurityProductProbe.ForMachine"/>.
/// </summary>
public interface ISecurityProductProbe
{
    /// <summary>Looks now. Never throws: what could not be read is said in <see cref="SecurityProductReport.Note"/>.</summary>
    SecurityProductReport Detect();
}

/// <summary>A row of <c>root\SecurityCenter2</c> <c>AntiVirusProduct</c>.</summary>
public sealed record SecurityCenterProduct(string DisplayName, uint ProductState, string? ProductExe, string? ReportingExe);

/// <summary>The fields of <c>root\Microsoft\Windows\Defender</c> <c>MSFT_MpComputerStatus</c> this agent reads.</summary>
public sealed record DefenderStatus(bool AntivirusEnabled, bool RealTimeProtectionEnabled, bool ServiceEnabled,
    uint? SignatureAgeDays, string? RunningMode, string? ProductVersion);

/// <summary>
/// Where the probe gets its facts. Windows answers on a live PC; a test supplies its own, so no test depends on
/// what is installed where it runs.
/// </summary>
public interface ISecurityProductSource
{
    /// <summary>The products registered with Windows Security Center, or null where it does not exist (Windows Server).</summary>
    IReadOnlyList<SecurityCenterProduct>? SecurityCenterProducts();
    /// <summary>Microsoft Defender's own status, or null when its WMI class is not there or does not answer.</summary>
    DefenderStatus? DefenderStatus();
    /// <summary>True when the Defender service (WinDefend) is running, false when it is stopped, null when it is not installed.</summary>
    bool? DefenderServiceRunning();
}

/// <summary>
/// Turns what Windows reports into <see cref="SecurityProductInfo"/> rows. Windows Security Center is asked first:
/// every antivirus registers there, whoever made it. Windows Server has no Security Center, so there the probe
/// falls back to Defender's own WMI class, and to the Defender service when that does not answer either.
/// </summary>
public sealed class SecurityProductProbe : ISecurityProductProbe
{
    private readonly ISecurityProductSource _source;
    private readonly Func<DateTime> _now;

    public SecurityProductProbe(ISecurityProductSource source, Func<DateTime>? now = null)
    {
        _source = source;
        _now = now ?? (() => DateTime.UtcNow);
    }

    /// <summary>The probe for this PC.</summary>
    public static ISecurityProductProbe ForMachine() => new SecurityProductProbe(new WindowsSecurityProductSource());

    public SecurityProductReport Detect()
    {
        var notes = new List<string>();
        T? Ask<T>(Func<T?> read, string what) where T : class
        {
            try { return read(); }
            catch (Exception ex) { notes.Add($"{what} could not be read ({ex.GetType().Name}: {ex.Message})"); return null; }
        }

        var center = Ask(_source.SecurityCenterProducts, "Windows Security Center");
        var defender = Ask(_source.DefenderStatus, "Microsoft Defender's status");

        var products = new List<SecurityProductInfo>();
        if (center is { Count: > 0 })
        {
            foreach (var row in center)
            {
                var info = FromSecurityCenter(row);
                if (info.IsMicrosoftDefender && defender is not null) info = WithDefenderStatus(info, defender);
                // Security Center can list one product twice (an old registration beside the current one).
                if (!products.Any(p => p.Name.Equals(info.Name, StringComparison.OrdinalIgnoreCase) && p.State == info.State))
                    products.Add(info);
            }
        }
        else if (defender is not null)
        {
            products.Add(WithDefenderStatus(new SecurityProductInfo
            {
                Name = DefenderName, IsMicrosoftDefender = true, Source = "Microsoft Defender WMI class (MSFT_MpComputerStatus)"
            }, defender));
            if (center is null) notes.Add("Windows Security Center is not available here (it does not exist on Windows Server), " +
                                          "so only Microsoft Defender can be seen; another antivirus would not be listed");
        }
        else
        {
            bool? running = null;
            try { running = _source.DefenderServiceRunning(); }
            catch (Exception ex) { notes.Add($"the Microsoft Defender service could not be read ({ex.GetType().Name}: {ex.Message})"); }
            if (running is { } up)
                products.Add(new SecurityProductInfo
                {
                    Name = DefenderName, IsMicrosoftDefender = true, Enabled = up,
                    State = up ? SecurityProductStates.On : SecurityProductStates.Off,
                    Source = "the Microsoft Defender service (WinDefend)",
                    Detail = "only the service state could be read"
                });
            if (center is null) notes.Add("Windows Security Center is not available here, so another antivirus would not be listed");
        }

        if (products.Count == 0)
            notes.Insert(0, "no antivirus product was found");
        return new SecurityProductReport(products, string.Join("; ", notes), _now());
    }

    internal const string DefenderName = "Microsoft Defender Antivirus";

    /// <summary>
    /// One Security Center row. <c>productState</c> packs three bytes: the middle one says whether the product is on
    /// (its high half is 1 for on, 0 for off, 2 for snoozed, 3 for expired, the WSC_SECURITY_PRODUCT_STATE values with
    /// on and off swapped), the low one is 0 when the definitions are current. Microsoft does not document the field;
    /// this is the reading every inventory tool uses, and the Windows 11 check in docs/AV_COEXISTENCE.md covers it.
    /// </summary>
    internal static SecurityProductInfo FromSecurityCenter(SecurityCenterProduct row)
    {
        uint running = (row.ProductState >> 12) & 0xF;
        string state = running switch
        {
            1 => SecurityProductStates.On,
            0 => SecurityProductStates.Off,
            2 => SecurityProductStates.Snoozed,
            3 => SecurityProductStates.Expired,
            _ => SecurityProductStates.Unknown
        };
        string name = (row.DisplayName ?? "").Trim();
        bool defender = name.Contains("Defender", StringComparison.OrdinalIgnoreCase)
                        && (name.Contains("Windows", StringComparison.OrdinalIgnoreCase) || name.Contains("Microsoft", StringComparison.OrdinalIgnoreCase));
        return new SecurityProductInfo
        {
            Name = defender ? DefenderName : name.Length > 0 ? name : "an unnamed product",
            State = state,
            Enabled = state == SecurityProductStates.Unknown ? null : state == SecurityProductStates.On,
            UpToDate = (row.ProductState & 0xF0) == 0,
            IsMicrosoftDefender = defender,
            Source = "Windows Security Center",
            ProductPath = (row.ReportingExe ?? row.ProductExe ?? "").Trim()
        };
    }

    /// <summary>Defender's own answer is the better one for Defender: it knows real-time protection and passive mode.</summary>
    internal static SecurityProductInfo WithDefenderStatus(SecurityProductInfo info, DefenderStatus d)
    {
        bool passive = (d.RunningMode ?? "").Contains("Passive", StringComparison.OrdinalIgnoreCase);
        bool on = d.ServiceEnabled && d.AntivirusEnabled && !passive;
        var detail = new List<string>();
        if (!string.IsNullOrWhiteSpace(d.RunningMode)) detail.Add("running mode " + d.RunningMode.Trim());
        // 65535 is what the class reports when the definitions were never updated.
        if (d.SignatureAgeDays is { } age) detail.Add(age >= 65535 ? "definitions never updated" : $"definitions {age} day(s) old");
        if (!string.IsNullOrWhiteSpace(d.ProductVersion)) detail.Add("version " + d.ProductVersion.Trim());
        return info with
        {
            State = passive ? SecurityProductStates.Passive : on ? SecurityProductStates.On : SecurityProductStates.Off,
            Enabled = on,
            RealTimeProtection = d.RealTimeProtectionEnabled,
            // Security Center's own word on the definitions is kept when there is one.
            UpToDate = info.UpToDate ?? (d.SignatureAgeDays is { } a ? a <= 7 : (bool?)null),
            Detail = string.Join(", ", detail)
        };
    }
}

/// <summary>The live answers, through WMI and the service manager. Queries only; no method of any class is called.</summary>
internal sealed class WindowsSecurityProductSource : ISecurityProductSource
{
    private static readonly System.Management.EnumerationOptions Quick = new() { Timeout = TimeSpan.FromSeconds(10), ReturnImmediately = false };

    public IReadOnlyList<SecurityCenterProduct>? SecurityCenterProducts()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(new ManagementScope(@"root\SecurityCenter2"),
                new ObjectQuery("SELECT displayName, productState, pathToSignedProductExe, pathToSignedReportingExe FROM AntiVirusProduct"), Quick);
            var rows = new List<SecurityCenterProduct>();
            using var results = searcher.Get();
            foreach (ManagementBaseObject o in results)
                using (o)
                    rows.Add(new SecurityCenterProduct(o["displayName"] as string ?? "", Convert.ToUInt32(o["productState"] ?? 0u),
                        o["pathToSignedProductExe"] as string, o["pathToSignedReportingExe"] as string));
            return rows;
        }
        // No such namespace or class: Windows Server, or a stripped-down image.
        catch (ManagementException ex) when (ex.ErrorCode is ManagementStatus.InvalidNamespace or ManagementStatus.InvalidClass or ManagementStatus.NotFound)
        {
            return null;
        }
    }

    public DefenderStatus? DefenderStatus()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(new ManagementScope(@"root\Microsoft\Windows\Defender"),
                new ObjectQuery("SELECT * FROM MSFT_MpComputerStatus"), Quick);
            using var results = searcher.Get();
            foreach (ManagementBaseObject o in results)
                using (o)
                    return new DefenderStatus(Flag(o, "AntivirusEnabled"), Flag(o, "RealTimeProtectionEnabled"), Flag(o, "AMServiceEnabled"),
                        Value(o, "AntivirusSignatureAge") is { } age ? Convert.ToUInt32(age) : null,
                        Value(o, "AMRunningMode") as string, Value(o, "AMProductVersion") as string);
            return null;
        }
        // Defender removed or its provider not registered: there is no status to give.
        catch (ManagementException) { return null; }
        catch (System.Runtime.InteropServices.COMException) { return null; }
    }

    public bool? DefenderServiceRunning()
    {
        try
        {
            using var service = new System.ServiceProcess.ServiceController("WinDefend");
            return service.Status == System.ServiceProcess.ServiceControllerStatus.Running;
        }
        catch (InvalidOperationException) { return null; }   // no such service
    }

    // A property an older build of the class does not have (AMRunningMode) reads as null instead of failing the row.
    private static object? Value(ManagementBaseObject o, string name)
    {
        try { return o[name]; }
        catch (ManagementException) { return null; }
    }

    private static bool Flag(ManagementBaseObject o, string name) => Value(o, name) is bool b && b;
}
