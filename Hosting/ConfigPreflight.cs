using System.Text.Json;
using BruceEDR.Configuration;

namespace BruceEDR.Hosting;

/// <summary>
/// Says in plain words why a config file cannot be used, before a mode that needs it starts. A file with a missing
/// comma used to end <c>--console</c> and <c>--install</c> in a .NET stack trace, which tells a learner nothing about
/// their file. The loader's refusal itself is unchanged (a file that exists and does not parse is never replaced by
/// defaults); this only turns it into a message with the line, the reason and what to do next.
/// </summary>
public static class ConfigPreflight
{
    /// <summary>
    /// Null when the config at <paramref name="configPath"/> can be loaded (a missing file is a first run and loads as
    /// defaults); otherwise the message to print. Reads the file and changes nothing.
    /// </summary>
    public static string? Problem(string configPath)
    {
        try { ConfigLoader.Load(configPath); return null; }
        catch (Exception ex) { return Describe(configPath, ex); }
    }

    /// <summary>True when <paramref name="ex"/> is the loader refusing a config file, as opposed to any other start-up failure.</summary>
    public static bool IsConfigFailure(Exception ex)
        => ex is InvalidOperationException && ex.Message.StartsWith("config '", StringComparison.Ordinal);

    /// <summary>The message for a config the loader refused: the file, where it stops making sense, why, and the next step.</summary>
    public static string Describe(string configPath, Exception ex)
    {
        string full;
        try { full = Path.GetFullPath(configPath); } catch { full = configPath; }

        var lines = new List<string>
        {
            "BruceEDR did not start: its config file could not be read, and it never runs on default settings in place of a file that is there.",
            "  File:  " + full
        };
        var cause = ex.InnerException ?? ex;
        if (cause is JsonException json)
        {
            if (json.LineNumber is { } line)
                lines.Add($"  Where: line {line + 1}, character {(json.BytePositionInLine ?? 0) + 1}" +
                          (string.IsNullOrEmpty(json.Path) || json.Path == "$" ? "" : $" (setting {json.Path.TrimStart('$', '.')})"));
            lines.Add("  Why:   " + JsonReason(json.Message));
            lines.Add("Fix that line (a missing comma, quote or bracket is the usual cause), or delete the file to start again from the defaults.");
        }
        else
        {
            lines.Add("  Why:   " + cause.Message);
            lines.Add("Check that the file exists, is not open in another program, and that this account may read it.");
        }
        lines.Add("Then check it with: BruceEDR.exe --selftest --config \"" + full + "\"");
        return string.Join(Environment.NewLine, lines);
    }

    /// <summary>The parser's sentence without the position it appends, which <see cref="Describe"/> prints on its own line.</summary>
    private static string JsonReason(string message)
    {
        foreach (string marker in new[] { " Path: ", " LineNumber: " })
        {
            int at = message.IndexOf(marker, StringComparison.Ordinal);
            if (at > 0) message = message[..at];
        }
        // "could not be converted to System.Int32" is the parser naming a .NET type; say what was expected instead.
        foreach (var (type, plain) in new[]
                 {
                     ("System.Int32", "a whole number"), ("System.Int64", "a whole number"), ("System.Double", "a number"),
                     ("System.Boolean", "true or false"), ("System.String[]", "a list of texts in [ ]"), ("System.String", "text in quotes")
                 })
            message = message.Replace(type, plain, StringComparison.Ordinal);
        return message.Trim();
    }
}
