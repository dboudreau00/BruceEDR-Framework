using BruceEDR.Companions;

namespace BruceEDR.ScoutExe;

/// <summary>
/// BruceEDR Scout. This build is the empty skeleton: it connects to the core, writes its status file and says in --doctor that Scout
/// is not in it yet. The work moves in with its own unit.
/// </summary>
public sealed class ScoutCompanion : ICompanion
{
    public CompanionDescriptor Descriptor { get; } = new(
        Name: CompanionNames.Scout,
        ServiceName: "BruceEDRScout",
        DisplayName: "BruceEDR Scout",
        Description: "Scout tripwires: exact-name rules that react to a program starting, kept apart from the core.",
        ExeName: "BruceEDR.Scout.exe")
    {
        Subscribes = false,
        Feature = "Scout"
    };

    public Task StartAsync(CompanionContext context)
    {
        context.Degrade("this build of BruceEDR Scout does not do anything yet");
        return Task.CompletedTask;
    }

    public Task StopAsync() => Task.CompletedTask;

    public Task<int> DoctorAsync(TextWriter output, CompanionContext context)
    {
        output.WriteLine("BruceEDR Scout: not implemented in this build.");
        return Task.FromResult(1);
    }

    public string? StatusDetail() => "not implemented in this build";

    public Task<int?> RunCommandAsync(string[] args, TextWriter output, TextReader input, CompanionContext context)
        => Task.FromResult<int?>(null);

    public string CommandHelp() => "";
}
