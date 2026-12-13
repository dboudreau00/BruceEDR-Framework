using BruceEDR.Scout;
using BruceEDR.Hosting;

namespace BruceEDR.ScoutExe;

/// <summary>
/// The Scout commands that used to be <c>BruceEDR.exe --scout-...</c>, now also (and for the unlock, only) in <c>BruceEDR.Scout.exe</c>.
/// The core keeps the old names: the ones that only read or write Scout's files run in the core through the same code, and the unlock is
/// passed here. Exit codes are the ones they always had.
/// </summary>
internal static class ScoutCommandDispatch
{
    private const string Program = "BruceEDR.Scout.exe";

    internal const string Help =
        "  BruceEDR.Scout.exe --scout-test <rule-id|name>   dry run: the steps and times that would run; executes nothing (no admin)\n" +
        "  BruceEDR.Scout.exe --scout-set-password          set or replace the Scout unlock password at a prompt (admin)\n" +
        "  BruceEDR.Scout.exe --scout-unlock                lift a Scout lockdown with the unlock password; works with the service stopped (admin)\n" +
        "  BruceEDR.Scout.exe --scout-ack-commands          read the custom commands warning and type the phrase (admin)\n" +
        "  BruceEDR.Scout.exe --scout-ack-poweroff          accept the four PowerOff override consequences, one at a time (admin)\n" +
        "  BruceEDR.Scout.exe --scout-rearm <rule-id>       lift the boot loop breaker's hold on a rule's PowerOff (admin)";

    private static readonly string[] Commands =
    {
        "--scout-test", "--scout-set-password", "--scout-unlock", "--scout-ack-commands", "--scout-ack-poweroff", "--scout-rearm"
    };

    /// <summary>The exit code of the command named in <paramref name="args"/>, or null when it names none of them.</summary>
    internal static int? Run(string[] args, TextWriter output, TextReader input, string configPath)
    {
        int at = Array.FindIndex(args, a => Commands.Contains(a, StringComparer.OrdinalIgnoreCase));
        if (at < 0) return null;
        string cmd = args[at].ToLowerInvariant();
        string? value = at + 1 < args.Length && !args[at + 1].StartsWith("--", StringComparison.Ordinal) ? args[at + 1] : null;
        switch (cmd)
        {
            case "--scout-test": return ScoutCommandLine.Test(configPath, value ?? "", output, Program);
            case "--scout-set-password": return ScoutCommandLine.SetPassword(configPath, Program);
            case "--scout-ack-commands": return ScoutCommandLine.AcknowledgeCommands(configPath, Program);
            case "--scout-ack-poweroff": return ScoutCommandLine.AcknowledgePowerOff(configPath, Program);
            case "--scout-rearm": return ScoutCommandLine.Rearm(configPath, value ?? "", Program);
            case "--scout-unlock":
            {
                bool stdin = args.Contains("--password-stdin", StringComparer.OrdinalIgnoreCase);
                int via = Array.FindIndex(args, a => string.Equals(a, "--via", StringComparison.OrdinalIgnoreCase));
                string who = via >= 0 && via + 1 < args.Length ? Clean(args[via + 1]) : Program + " --scout-unlock";
                return ScoutUnlockCommand.Run(configPath, output, input, stdin, who);
            }
        }
        return null;
    }

    /// <summary>The name of the caller goes into audit events: plain text, short, no control characters.</summary>
    private static string Clean(string via)
    {
        var chars = via.Where(c => !char.IsControl(c)).Take(80).ToArray();
        return chars.Length == 0 ? Program + " --scout-unlock" : new string(chars);
    }
}
