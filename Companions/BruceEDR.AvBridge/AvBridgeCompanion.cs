using BruceEDR.Companions;

namespace BruceEDR.AvBridgeExe;

/// <summary>
/// BruceEDR Antivirus Bridge. This build is the empty skeleton: it connects to the core, writes its status file and says in --doctor that the antivirus bridge
/// is not in it yet. The work moves in with its own unit.
/// </summary>
public sealed class AvBridgeCompanion : ICompanion
{
    public CompanionDescriptor Descriptor { get; } = new(
        Name: CompanionNames.AvBridge,
        ServiceName: "BruceEDRAvBridge",
        DisplayName: "BruceEDR Antivirus Bridge",
        Description: "Asks the installed antivirus about a program, reads Microsoft Defender detections and looks files up at VirusTotal, kept apart from the core.",
        ExeName: "BruceEDR.AvBridge.exe")
    {
        Subscribes = true,
        Feature = "AvBridge"
    };

    public Task StartAsync(CompanionContext context)
    {
        context.Degrade("this build of BruceEDR Antivirus Bridge does not do anything yet");
        return Task.CompletedTask;
    }

    public Task StopAsync() => Task.CompletedTask;

    public Task<int> DoctorAsync(TextWriter output, CompanionContext context)
    {
        output.WriteLine("BruceEDR Antivirus Bridge: not implemented in this build.");
        return Task.FromResult(1);
    }

    public string? StatusDetail() => "not implemented in this build";

    public Task<int?> RunCommandAsync(string[] args, TextWriter output, TextReader input, CompanionContext context)
        => Task.FromResult<int?>(null);

    public string CommandHelp() => "";
}
