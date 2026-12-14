using BruceEDR.Companions;
using BruceEDR.Telemetry;

namespace BruceEDR.Scout;

/// <summary>
/// An unlock undoes changes to the PC (network adapters, USB storage, blocked programs, isolation), which only the Scout companion's
/// code does. This asks <c>BruceEDR.Scout.exe --scout-unlock --password-stdin</c> to do it. The password goes to that program on its
/// standard input and is never put on a command line, in an event or in a file. The program works with its service stopped, so an
/// unlock never needs the engine or the network; when it is not installed the answer says which installer feature to add.
/// </summary>
internal static class CompanionUnlock
{
    internal static ScoutResult Run(ScoutPaths paths, IUnlockFactor factor, string secret, string via, Action<BruceEvent> emit, Func<DateTime> now)
        => Run(secret, via, new CompanionPassThroughOptions());

    /// <summary>The arguments the Scout program is given. The password is never one of them.</summary>
    internal static string[] Arguments(string via) => new[] { "--scout-unlock", "--password-stdin", "--via", via };

    internal static ScoutResult Run(string secret, string via, CompanionPassThroughOptions options,
        Func<string[], TextWriter, TextReader, int>? run = null)
    {
        var output = new StringWriter();
        var input = new StringReader(secret + "\n");
        int rc = run is not null ? run(Arguments(via), output, input)
            : CompanionPassThrough.Run(CompanionNames.Scout, Arguments(via), output, input, options);
        string text = output.ToString().Trim();
        if (text.Length == 0) text = rc == 0 ? "Unlocked." : $"BruceEDR.Scout.exe --scout-unlock did not finish (exit code {rc}).";
        return rc == 0 ? ScoutResult.Success(text) : ScoutResult.Fail(text);
    }
}
