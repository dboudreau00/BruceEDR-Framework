namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj).

/// <summary>
/// What the Dashboard's Suspend, Release and End buttons say about themselves. While this app's engine runs they act on the process
/// and say when they are off. While the BruceEDR service is the engine the rows are the service's: the service owns those
/// processes, this window cannot act on them, and the buttons are off and say how to act instead.
/// </summary>
public static class ServiceControls
{
    /// <summary>The watchdog the service installs with itself (Hosting/Hosting.cs, ServiceControl): it restarts a stopped service.</summary>
    public const string WatchdogTask = "BruceEDRWatchdog";

    public const string SuspendLive =
        "Freeze the process until it is released. Off for a process that is already suspended or has ended, and during a replay.";
    public const string ReleaseLive =
        "Give back what BruceEDR holds: resume a process it suspended and remove its firewall block. Off when nothing is held, as on a " +
        "row that is only Flagged, Would contain or Would not contain.";
    public const string EndLive =
        "End the process and its child tree. Off for a process that has already ended, and during a replay.";

    private static string Name(string? serviceName) => string.IsNullOrWhiteSpace(serviceName) ? "BruceEDR" : serviceName.Trim();

    /// <summary>How to stop the service so that something else can act: the watchdog first, or it starts the service again.</summary>
    public static string StopIt(string? serviceName)
        => $"stop the service from an administrator prompt (schtasks /End /TN {WatchdogTask}, then sc stop {Name(serviceName)})";

    /// <summary>The line above the buttons while the rows are the service's.</summary>
    public static string Note(string? serviceName)
        => $"The {Name(serviceName)} service found these processes and owns them, so Suspend, Release and End are off in this window. " +
           "Point at a button to see how to act.";

    public static string Suspend(string? serviceName)
        => $"Off: the {Name(serviceName)} service is the engine on this PC and owns this process. To suspend it, {StopIt(serviceName)}, " +
           "then start monitoring in this app, or run the console agent (BruceEDR.exe --console).";

    public static string Release(string? serviceName)
        => $"Off: the {Name(serviceName)} service holds what it suspended or blocked. To give it back, {StopIt(serviceName)}, then use " +
           "Clean up in Settings (Response), or BruceEDR.exe --cleanup as administrator.";

    public static string End(string? serviceName)
        => $"Off: the {Name(serviceName)} service is the engine on this PC and owns this process. To end it, {StopIt(serviceName)}, " +
           "then start monitoring in this app, or run the console agent (BruceEDR.exe --console).";
}
