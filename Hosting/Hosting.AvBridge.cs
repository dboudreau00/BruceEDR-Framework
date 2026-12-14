using BruceEDR.Companions;
using BruceEDR.Core;
using BruceEDR.Security;

namespace BruceEDR.Hosting;

public sealed partial class Composition
{
    /// <summary>
    /// Says once, as an Info event, what the config asks of the antivirus bridge companion when it is not running (the second opinion,
    /// Microsoft Defender's detections, VirusTotal): since 3.9 the core does none of it itself.
    /// </summary>
    internal void LogAvBridgeNotice() => AvBridgeNotice.Log(Config.Integrations, Log.Info);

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
