using BruceEDR.Companions;

namespace BruceEDR.ForwarderExe;

/// <summary>
/// BruceEDR Forwarder. This build is the empty skeleton: it connects to the core, writes its status file and says in --doctor that the forwarder
/// is not in it yet. The work moves in with its own unit.
/// </summary>
public sealed class ForwarderCompanion : ICompanion
{
    public CompanionDescriptor Descriptor { get; } = new(
        Name: CompanionNames.Forwarder,
        ServiceName: "BruceEDRForwarder",
        DisplayName: "BruceEDR Forwarder",
        Description: "Sends BruceEDR events to a SIEM over syslog and webhook, kept apart from the core.",
        ExeName: "BruceEDR.Forwarder.exe")
    {
        Subscribes = true,
        Feature = "Forwarder"
    };

    public Task StartAsync(CompanionContext context)
    {
        context.Degrade("this build of BruceEDR Forwarder does not do anything yet");
        return Task.CompletedTask;
    }

    public Task StopAsync() => Task.CompletedTask;

    public Task<int> DoctorAsync(TextWriter output, CompanionContext context)
    {
        output.WriteLine("BruceEDR Forwarder: not implemented in this build.");
        return Task.FromResult(1);
    }

    public string? StatusDetail() => "not implemented in this build";

    public Task<int?> RunCommandAsync(string[] args, TextWriter output, TextReader input, CompanionContext context)
        => Task.FromResult<int?>(null);

    public string CommandHelp() => "";
}
