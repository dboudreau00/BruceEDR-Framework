using BruceEDR.Companions;
using BruceEDR.Core;
using BruceEDR.Security;

namespace BruceEDR.Hosting;

public sealed partial class Composition
{
    /// <summary>The bridge notice's look again after the grace time, while it is pending; <see cref="Dispose"/> ends it.</summary>
    private IDisposable? _avBridgeNotice;

    /// <summary>
    /// Says once, as an Info event, what the config asks of the antivirus bridge companion when it is not running (the second opinion,
    /// Microsoft Defender's detections, VirusTotal): since 3.9 the core does none of it itself. A bridge that is not installed is said
    /// at once; an installed one that is not running yet is given <see cref="AvBridgeNotice.StartGrace"/> to start (its service starts
    /// after the core's at boot), and nothing is said when it runs (U14).
    /// </summary>
    internal void LogAvBridgeNotice() => _avBridgeNotice = AvBridgeNotice.Start(() => Config.Integrations, Log.Info);

    /// <summary>The Forwarder notice's look again after the grace time, while it is pending; <see cref="Dispose"/> ends it.</summary>
    private IDisposable? _forwarderNotice;

    /// <summary>
    /// The same for syslog and the webhook, which the Forwarder companion sends: said at the start and after each reload that wants one of
    /// them. An installed Forwarder gets the same time to start, because its service starts after the core's at boot.
    /// </summary>
    private void LogForwarderNotice()
    {
        var before = _forwarderNotice;
        _forwarderNotice = null;
        before?.Dispose();
        _forwarderNotice = Telemetry.ForwarderNotice.Start(() => Config.Telemetry, Log.Info);
    }

    /// <summary>
    /// The playbook action ScanWithAntivirus: asks the connected antivirus bridge to scan the program file of this process. The scan runs
    /// in the bridge, on its own thread, and the answer comes back as an event and, for a detection, as points through the hub. With no
    /// bridge connected nothing is scanned and the event log says so.
    /// </summary>
    internal void SendScanRequest(ProfileSnapshot s)
    {
        var hub = CompanionHub;
        if (hub is null || !hub.IsConnected(CompanionNames.AvBridge))
        {
            Log.Action($"pid {s.Pid}: ScanWithAntivirus skipped; the antivirus bridge is not connected " +
                       "(BruceEDR.AvBridge.exe is not installed or not running), so no antivirus was asked");
            return;
        }
        var request = new RequestMessage
        {
            Id = Guid.NewGuid().ToString("N"),
            Kind = CompanionRequestKinds.Scan,
            Pid = s.Pid,
            ProcessStartUtc = s.StartSeen ? s.StartedUtc : null,
            ProcessName = s.ProcessName,
            ImagePath = s.ImagePath,
            IncidentId = s.IncidentId
        };
        if (!hub.Dispatch(CompanionNames.AvBridge, request))
            Log.Action($"pid {s.Pid}: ScanWithAntivirus could not be handed to the antivirus bridge (it just disconnected, or its queue is full)");
    }
}
