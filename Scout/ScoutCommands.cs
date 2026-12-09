using System.Text;
using BruceEDR.Assistant;
using BruceEDR.Configuration;

namespace BruceEDR.Scout;

/// <summary>
/// Everything about a RunCommand step that can be decided without starting anything: which program runs, its command
/// line, its fresh environment, and how its output is cleaned. The matched process's details reach the command ONLY as
/// BRUCE_SCOUT_* environment variables, never in the command line: they are attacker-controlled.
/// </summary>
public static class ScoutCommands
{
    public const int HeadChars = 2000;
    public const int TailChars = 2000;
    public const int MaxValueChars = 1024;

    /// <summary>Characters a batch file's own path may not hold: cmd.exe expands or re-parses them even inside quotes.</summary>
    private static readonly char[] BatchPathRefused = { '%', '!', '"', '^' };

    /// <summary>
    /// The launch plan for <paramref name="step"/> against <paramref name="match"/>; null with <paramref name="error"/>
    /// when the step cannot be run (its shape is wrong). Starts nothing and reads nothing.
    /// </summary>
    public static ScoutLaunchPlan? BuildPlan(ScoutStepConfig step, ScoutMatch match, string installDirectory, string workDirectory,
        bool lockdown, out string error, string? systemDirectory = null, string? windowsDirectory = null)
    {
        error = "";
        string sys = systemDirectory ?? Environment.SystemDirectory;
        string win = windowsDirectory ?? Path.GetDirectoryName(sys) ?? @"C:\Windows";
        string command = step.Command ?? "";
        if (ScoutCommandPath.ShapeProblem(command) is { } shape) { error = shape; return null; }
        string script = ScoutCommandPath.Resolve(command, installDirectory);
        var args = step.Arguments ?? Array.Empty<string>();
        if (args.Length > ScoutLimits.MaxArguments || args.Any(a => a is null || a.Length > ScoutLimits.MaxArgumentLength || a.Any(char.IsControl)))
        {
            error = "the arguments break the limits (count, length or a control character)";
            return null;
        }

        string app;
        var line = new StringBuilder();
        string ext = Path.GetExtension(script).ToLowerInvariant();
        switch (ext)
        {
            case ".exe":
                app = script;
                line.Append(Quote(script));
                foreach (var a in args) line.Append(' ').Append(Quote(a));
                break;
            case ".cmd":
            case ".bat":
                if (script.IndexOfAny(BatchPathRefused) >= 0) { error = "a batch file's path may not hold % ! \" or ^"; return null; }
                if (args.Any(a => !ScoutValidation.BatchArgument.IsMatch(a))) { error = "a batch argument holds a character cmd.exe would read as a command"; return null; }
                app = Path.Combine(sys, "cmd.exe");
                // cmd.exe /c strips the first and the last quote of what follows when there are more than two, so the
                // whole command is wrapped in one more pair. The arguments hold no cmd metacharacters (checked above).
                line.Append(Quote(app)).Append(" /d /q /c \"").Append('"').Append(script).Append('"');
                foreach (var a in args) line.Append(' ').Append(a.Length == 0 || a.Contains(' ') ? "\"" + a + "\"" : a);
                line.Append('"');
                break;
            case ".ps1":
                app = Path.Combine(sys, "WindowsPowerShell", "v1.0", "powershell.exe");
                line.Append(Quote(app)).Append(" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ").Append(Quote(script));
                foreach (var a in args) line.Append(' ').Append(Quote(a));
                break;
            default:
                error = "only .exe, .cmd, .bat and .ps1 files can be run";
                return null;
        }

        return new ScoutLaunchPlan
        {
            ApplicationName = app,
            CommandLine = line.ToString(),
            Script = script,
            Environment = BuildEnvironment(match, step, workDirectory, lockdown, sys, win),
            WorkingDirectory = workDirectory,
            TimeoutSeconds = Math.Clamp(step.TimeoutSeconds ?? ScoutLimits.DefaultTimeoutSeconds, ScoutLimits.TimeoutSeconds.Min, ScoutLimits.TimeoutSeconds.Max)
        };
    }

    /// <summary>A fresh environment block: the Windows basics, the run's work folder, and the BRUCE_SCOUT_* details. Nothing of the agent's.</summary>
    public static IReadOnlyList<KeyValuePair<string, string>> BuildEnvironment(ScoutMatch m, ScoutStepConfig step, string workDirectory,
        bool lockdown, string sys, string win)
    {
        string drive = (Path.GetPathRoot(win) ?? "C:\\").TrimEnd('\\');
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["SystemRoot"] = win,
            ["windir"] = win,
            ["SystemDrive"] = drive,
            ["ComSpec"] = Path.Combine(sys, "cmd.exe"),
            ["PATHEXT"] = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
            ["PATH"] = string.Join(";", sys, win, Path.Combine(sys, "Wbem"), Path.Combine(sys, "WindowsPowerShell", "v1.0")),
            ["PSModulePath"] = Path.Combine(sys, "WindowsPowerShell", "v1.0", "Modules"),
            ["TEMP"] = workDirectory,
            ["TMP"] = workDirectory,
            ["BRUCE_SCOUT_RUN_ID"] = Value(m.RunId),
            ["BRUCE_SCOUT_RULE_ID"] = Value(m.RuleId),
            ["BRUCE_SCOUT_STEP_ID"] = Value(step.Id),
            ["BRUCE_SCOUT_PROCESS_NAME"] = Value(m.ConfiguredName),
            ["BRUCE_SCOUT_PID"] = m.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["BRUCE_SCOUT_PROCESS_START_UTC"] = m.ProcessStartUtc is { } t ? t.ToUniversalTime().ToString("o", System.Globalization.CultureInfo.InvariantCulture) : "",
            ["BRUCE_SCOUT_IMAGE_PATH"] = Value(m.ImagePath),
            ["BRUCE_SCOUT_PARENT_PID"] = m.ParentPid.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["BRUCE_SCOUT_SESSION_ID"] = m.SessionId.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["BRUCE_SCOUT_LOCKDOWN"] = lockdown ? "1" : "0"
        };
        return env.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    /// <summary>An environment value: control characters (a NUL would end the block early) removed, at most 1024 characters.</summary>
    public static string Value(string? v)
    {
        var s = new string((v ?? "").Where(c => !char.IsControl(c)).ToArray());
        return s.Length > MaxValueChars ? s[..MaxValueChars] : s;
    }

    /// <summary>The Unicode environment block CreateProcessW takes: "name=value\0" each, sorted, then a final "\0".</summary>
    public static byte[] EnvironmentBlock(IReadOnlyList<KeyValuePair<string, string>> env)
    {
        var sb = new StringBuilder();
        foreach (var (k, v) in env.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)) sb.Append(k).Append('=').Append(v).Append('\0');
        sb.Append('\0');
        return Encoding.Unicode.GetBytes(sb.ToString());
    }

    /// <summary>
    /// One argument quoted the way the C runtime and CommandLineToArgvW read it back (the rules
    /// <c>ProcessStartInfo.ArgumentList</c> uses): quoted when empty or holding a space, tab or quote; backslashes doubled
    /// before a quote.
    /// </summary>
    public static string Quote(string arg)
    {
        if (arg.Length > 0 && arg.IndexOfAny(new[] { ' ', '\t', '\n', '\v', '"' }) < 0) return arg;
        var sb = new StringBuilder("\"");
        int slashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\') { slashes++; continue; }
            if (c == '"') { sb.Append('\\', slashes * 2 + 1).Append('"'); slashes = 0; continue; }
            sb.Append('\\', slashes).Append(c);
            slashes = 0;
        }
        sb.Append('\\', slashes * 2).Append('"');
        return sb.ToString();
    }

    /// <summary>
    /// A command's output as it goes into the step result and its event: the head and the tail kept, control characters
    /// other than newline and tab removed, then redacted (secrets, user names, the machine name, long encoded runs), then
    /// capped at <see cref="ScoutLimits.CommandOutputChars"/>.
    /// </summary>
    public static string CleanOutput(string head, string tail, long droppedBytes)
    {
        string first = head.Length > HeadChars ? head[..HeadChars] : head;
        string rest = (head.Length > HeadChars ? head[HeadChars..] : "") + tail;
        string last = rest.Length > TailChars ? rest[^TailChars..] : rest;
        long notKept = droppedBytes + (rest.Length - last.Length);
        string text = notKept > 0 ? first + $"\n[... about {notKept} characters of output not kept ...]\n" + last : first + last;
        text = new string(text.Where(c => c is '\n' or '\t' || !char.IsControl(c)).ToArray());
        text = IncidentDigest.Redact(text, redact: true);
        return text.Length > ScoutLimits.CommandOutputChars ? text[..ScoutLimits.CommandOutputChars] : text;
    }

    /// <summary>Decodes output bytes: UTF-8 when they are valid UTF-8, else the console's OEM code page.</summary>
    public static string Decode(byte[] bytes, int count)
    {
        try { return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes, 0, count); }
        catch (DecoderFallbackException) { }
        try
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            int oem = OperatingSystem.IsWindows() ? (int)Native.ScoutNative.GetOEMCP() : 437;
            return Encoding.GetEncoding(oem).GetString(bytes, 0, count);
        }
        catch { return Encoding.Latin1.GetString(bytes, 0, count); }
    }

    /// <summary>
    /// What a dry run shows for a RunCommand step: the program by full path and the interpreter that starts it, the
    /// arguments from the config, the account, the command line, the timeout, the file check's verdict and the file's
    /// SHA-256 now, and the BRUCE_SCOUT_* environment the hypothetical start would get. The matched process's details appear
    /// only in that environment list, never in the program, the arguments or the command line. Executes nothing.
    /// </summary>
    public static string Describe(ScoutLaunchPlan plan, IReadOnlyList<string> arguments, string account, string? fileProblem, string? sha256)
    {
        var sb = new StringBuilder();
        sb.Append("run ").Append(plan.Script).Append(" as ").Append(account);
        if (!string.Equals(plan.ApplicationName, plan.Script, StringComparison.OrdinalIgnoreCase))
            sb.Append(" through ").Append(plan.ApplicationName);
        sb.Append("; arguments: ").Append(arguments.Count == 0 ? "none" : string.Join(" ", arguments.Select(a => "'" + a + "'")));
        sb.Append("; command line: ").Append(plan.CommandLine);
        sb.Append("; timeout ").Append(plan.TimeoutSeconds).Append(" s");
        sb.Append("; file check: ").Append(fileProblem is null
            ? "passed, only administrators can change it"
            : "FAILED, " + fileProblem + ", so the step would be refused when it runs");
        if (sha256 is not null) sb.Append("; SHA-256 now ").Append(sha256);
        sb.Append("; environment for this start: ").Append(string.Join(" ", plan.Environment.Where(p => p.Key.StartsWith("BRUCE_SCOUT_", StringComparison.Ordinal))
            .Select(p => p.Key + "=" + p.Value)));
        return sb.ToString();
    }
}
