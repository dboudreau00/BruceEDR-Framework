using System.Diagnostics;
using BruceEDR.Security;

namespace BruceEDR.Companions;

/// <summary>Seams for <see cref="CompanionPassThrough"/>; the defaults are the real folder and the real check.</summary>
public sealed class CompanionPassThroughOptions
{
    /// <summary>The folder of BruceEDR.exe. Null is this program's folder.</summary>
    public string? BaseDirectory { get; init; }
    /// <summary>Why a standard user could change the program at this path, or null. Null here is the real check (<see cref="BruceEDR.Driver.KernelPolicy.WriteRisk"/>).</summary>
    public Func<string, string?>? WriteRisk { get; init; }
}

/// <summary>
/// Keeps the old command names working after a feature moved into a companion. <c>BruceEDR.exe --scan file</c> finds
/// <c>BruceEDR.AvBridge.exe</c> beside itself, runs it with the same arguments (file names as full paths) on the same console and returns
/// its exit code. When the companion is not installed it says which installer feature to add and returns 2. A program a standard user
/// could replace is never run.
/// </summary>
public static class CompanionPassThrough
{
    /// <summary>The exit code when the companion is missing or may not be run.</summary>
    public const int NotRun = 2;

    private static readonly Dictionary<string, (string Exe, string Feature)> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        [CompanionNames.Scout] = ("BruceEDR.Scout.exe", "Scout"),
        [CompanionNames.Forwarder] = ("BruceEDR.Forwarder.exe", "Forwarder"),
        [CompanionNames.AvBridge] = ("BruceEDR.AvBridge.exe", "AvBridge")
    };

    /// <summary>The options of the companions' commands whose value names a file. <c>--lookup</c> also takes a SHA-256.</summary>
    private static readonly string[] FileOptions = { "--config", "--scan", "--submit", "--lookup" };

    /// <summary>The companion's program name, or null for a name that is not one.</summary>
    public static string? ExeName(string name) => Known.TryGetValue(name, out var k) ? k.Exe : null;

    /// <summary>Where the companion's program is, looking in <c>companions\</c> first and then beside the core; null when it is in neither.</summary>
    public static string? Find(string name, string baseDirectory)
    {
        if (ExeName(name) is not { } exe) return null;
        foreach (var dir in new[] { Path.Combine(baseDirectory, "companions"), baseDirectory })
        {
            string candidate = Path.Combine(dir, exe);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    /// <summary>
    /// Runs the companion <paramref name="name"/> with <paramref name="args"/> and returns its exit code, or <see cref="NotRun"/> with a
    /// sentence on <paramref name="stdout"/>. When <paramref name="stdout"/> and <paramref name="stdin"/> are the real console the
    /// companion shares it; with any other writer or reader (a test) the companion's output is copied to the writer and the reader's text is its input.
    /// </summary>
    public static int Run(string name, string[] args, TextWriter stdout, TextReader stdin, CompanionPassThroughOptions? options = null)
    {
        options ??= new CompanionPassThroughOptions();
        if (!Known.TryGetValue(name, out var known))
        {
            stdout.WriteLine($"BruceEDR: '{name}' is not a companion program.");
            return NotRun;
        }
        string baseDirectory = options.BaseDirectory ?? AppContext.BaseDirectory;
        string? exe = Find(name, baseDirectory);
        if (exe is null)
        {
            stdout.WriteLine($"This command is part of the {known.Feature} companion, which is not installed ({known.Exe} was not found beside BruceEDR.exe).");
            stdout.WriteLine($"Run the BruceEDR installer again and add the feature '{known.Feature}' (under Companions), then repeat the command.");
            return NotRun;
        }
        if (SafePaths.FindLink(exe) is { } link)
        {
            stdout.WriteLine($"{known.Exe} was not run: {link} is a link, not a plain file.");
            return NotRun;
        }
        string? risk = (options.WriteRisk ?? BruceEDR.Driver.KernelPolicy.WriteRisk)(exe);
        if (risk is not null)
        {
            stdout.WriteLine($"{known.Exe} was not run: a standard user could replace it ({risk}). Reinstall BruceEDR so it sits under Program Files.");
            return NotRun;
        }

        bool shareConsole = ReferenceEquals(stdout, Console.Out) && ReferenceEquals(stdin, Console.In);
        var psi = StartInfo(exe, WithFullPaths(args), shareConsole);

        try
        {
            using var p = Process.Start(psi);
            if (p is null) { stdout.WriteLine($"{known.Exe} could not be started."); return NotRun; }
            if (!shareConsole)
            {
                var outTask = p.StandardOutput.ReadToEndAsync();
                var errTask = p.StandardError.ReadToEndAsync();
                try { p.StandardInput.Write(stdin.ReadToEnd()); } catch { }
                try { p.StandardInput.Close(); } catch { }
                p.WaitForExit();
                stdout.Write(outTask.GetAwaiter().GetResult());
                stdout.Write(errTask.GetAwaiter().GetResult());
            }
            else p.WaitForExit();
            return p.ExitCode;
        }
        catch (Exception ex)
        {
            stdout.WriteLine($"{known.Exe} could not be started: {ex.Message}");
            return NotRun;
        }
    }

    /// <summary>
    /// The arguments with every file name as a full path, seen from the folder the person is in (<paramref name="here"/>; null is this
    /// process's current folder). The companion works in its own folder, where <c>--scan setup.exe</c> or <c>--config my.json</c> names
    /// another file, or none. What is not a file name, or cannot be a path, is passed on as typed and the companion says what is wrong with it.
    /// </summary>
    internal static string[] WithFullPaths(string[] args, string? here = null)
    {
        var full = (string[])args.Clone();
        for (int i = 0; i + 1 < full.Length; i++)
        {
            string value = full[i + 1];
            if (!FileOptions.Contains(full[i], StringComparer.OrdinalIgnoreCase)) continue;
            if (string.IsNullOrWhiteSpace(value) || value.StartsWith("--", StringComparison.Ordinal)) continue;
            bool sha256 = value.Trim() is { Length: 64 } v && v.All(Uri.IsHexDigit);
            if (sha256 && string.Equals(full[i], "--lookup", StringComparison.OrdinalIgnoreCase)) continue;
            try { full[i + 1] = here is null ? Path.GetFullPath(value) : Path.GetFullPath(value, here); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException) { /* not a path: as typed */ }
        }
        return full;
    }

    /// <summary>How the companion is started. On the caller's console it shares it; otherwise its input and output are taken, and it gets no window of its own.</summary>
    internal static ProcessStartInfo StartInfo(string exe, string[] args, bool shareConsole)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            // A program that is not on the console (the desktop app) must not open a window of its own for the companion.
            CreateNoWindow = !shareConsole,
            WorkingDirectory = Path.GetDirectoryName(exe)!,
            RedirectStandardOutput = !shareConsole,
            RedirectStandardError = !shareConsole,
            RedirectStandardInput = !shareConsole,
            // An unlock password goes in here. Without a name for the encoding this program writes in one code page and the companion
            // reads in another, so every letter outside ASCII arrives changed. Both ends say UTF-8 (ScoutUnlockCommand.ReadPasswordLine).
            StandardInputEncoding = shareConsole ? null : new System.Text.UTF8Encoding(false)
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        return psi;
    }
}
