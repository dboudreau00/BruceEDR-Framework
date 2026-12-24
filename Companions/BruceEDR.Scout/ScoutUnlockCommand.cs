using System.Text;
using BruceEDR.Configuration;
using BruceEDR.Hosting;

namespace BruceEDR.Scout;

/// <summary>
/// The unlock, in the program that can change the PC back. It uses the same lockdown store and the same password files as the desktop
/// app and the console, never the engine and never the network, so it works with the Scout service stopped. The steps that ask the core
/// (isolation) fall back to releasing the firewall rules here, so a core that is down never keeps a PC locked.
/// </summary>
public static class ScoutUnlockCommand
{
    /// <summary>An unlock that undoes changes with <paramref name="actuators"/>. The real one is <see cref="WindowsScoutActuators.ForOfflineUse"/>.</summary>
    internal static ScoutService.UnlockHandler Handler(IScoutActuators actuators)
        => (paths, factor, secret, via, emit, now) =>
            new ScoutLockdownManager(new ScoutLockdownStore(paths), actuators, emit, now).Unlock(factor, secret, via);

    /// <summary>
    /// <c>--scout-unlock</c>. With <paramref name="passwordFromInput"/> the password is the first line of <paramref name="input"/> and
    /// only the answer is printed (the desktop app and the core's console use this, so the password never sits on a command line).
    /// Otherwise it lists the lockdown, asks for the password at a prompt that does not echo, and prints the answer. 0 unlocked or
    /// nothing to unlock, 1 not unlocked or not elevated.
    /// </summary>
    public static int Run(string configPath, TextWriter output, TextReader input, bool passwordFromInput, string via,
        ScoutPaths? paths = null, IScoutActuators? actuators = null, IUnlockFactor? factor = null, Func<bool>? elevated = null,
        Func<string, string>? readSecret = null)
    {
        if (!(elevated ?? ScoutCommandLine.Elevated)())
        {
            output.WriteLine(ScoutCommandLine.NeedsAdmin);
            return 1;
        }
        var service = ScoutService.Offline(configPath, paths ?? ScoutPaths.Machine, Handler(actuators ?? WindowsScoutActuators.ForOfflineUse()), factor, via);
        string secret;
        if (passwordFromInput)
        {
            // The console's own reader decodes with the console's code page; the desktop app sends UTF-8 (CompanionPassThrough.StartInfo).
            if (ReferenceEquals(input, Console.In))
            {
                using var raw = Console.OpenStandardInput();
                secret = ReadPasswordLine(raw, Console.InputEncoding);
            }
            else secret = input.ReadLine() ?? "";
        }
        else
        {
            var status = service.Status();
            if (status.Lockdown is null)
            {
                new ScoutLockdownStore(paths ?? ScoutPaths.Machine).SyncMarker();
                output.WriteLine("This machine is not in a Scout lockdown. Nothing to unlock.");
                return 0;
            }
            output.WriteLine($"LOCKDOWN since {status.Lockdown.SinceUtc.ToLocalTime():yyyy-MM-dd HH:mm} by rule '{status.Lockdown.RuleId}':");
            foreach (var c in status.Lockdown.Changes) output.WriteLine("  - " + c);
            output.WriteLine(ScoutWarnings.UnlockIsNotABoundary);
            if (status.UnlockRetryAfterSeconds > 0)
            {
                output.WriteLine($"Too many wrong passwords. Wait {status.UnlockRetryAfterSeconds} s and try again.");
                return 1;
            }
            secret = (readSecret ?? ScoutCommandLine.ReadSecret)("Unlock password: ");
        }
        var r = service.Unlock(secret);
        output.WriteLine(r.Message);
        return r.Ok ? 0 : 1;
    }

    /// <summary>
    /// The first line of <paramref name="input"/>, read as UTF-8, which is what the desktop app and the core's console send. A line that is
    /// not valid UTF-8 was piped in by hand from a prompt, so it is read in <paramref name="consoleEncoding"/> as before.
    /// </summary>
    internal static string ReadPasswordLine(Stream input, Encoding consoleEncoding)
    {
        var line = new List<byte>();
        for (int b; line.Count < 64 * 1024 && (b = input.ReadByte()) >= 0 && b != '\n';) line.Add((byte)b);
        if (line.Count > 0 && line[^1] == '\r') line.RemoveAt(line.Count - 1);
        var bytes = line.ToArray();
        int start = bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? Encoding.UTF8.Preamble.Length : 0;
        try { return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes, start, bytes.Length - start); }
        catch (DecoderFallbackException) { return consoleEncoding.GetString(bytes); }
    }
}
