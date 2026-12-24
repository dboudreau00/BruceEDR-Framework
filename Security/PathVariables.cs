using System.Text.RegularExpressions;

namespace BruceEDR.Security;

/// <summary>
/// Expands the %VARIABLES% in a path somebody wrote into a watchlist entry or an exception. The service compiles those entries
/// as SYSTEM and the desktop app checks them as the person who is signed in, so only a variable that means the same folder for both
/// can be expanded: %LOCALAPPDATA% in the service is the SYSTEM profile, and an entry made with it is armed and never matches.
/// </summary>
internal static class PathVariables
{
    // A name starts with a letter, so the percent signs of a file called "50% off%20.exe" are left alone.
    private static readonly Regex Variable = new(@"%([A-Za-z][^%\\/:]*)%", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    // Set for the machine as well, but every user has another value.
    private static readonly HashSet<string> PerUser = new(StringComparer.OrdinalIgnoreCase) { "TEMP", "TMP", "USERNAME", "PATH" };

    /// <summary>
    /// <paramref name="path"/> with its machine-wide variables expanded. <paramref name="problem"/> is null, or says in plain words
    /// which variable cannot be used; the text then comes back as it was written.
    /// </summary>
    public static string Expand(string path, out string? problem)
    {
        string? refused = null;
        string expanded = Variable.Replace(path, m =>
        {
            if (Value(m.Groups[1].Value) is { Length: > 0 } value) return value;
            refused ??= m.Value;
            return m.Value;
        });
        problem = refused is null ? null
            : Example(refused) is { Length: > 0 } example
                ? $"{refused} is another folder for each user and for the service, so it is not used. Write the full path instead{example}"
                : $"{refused} is not set for the whole PC, so it is not used. Write the full path instead";
        return refused is null ? expanded : path;
    }

    private static string Example(string variable) => variable.Trim('%').ToUpperInvariant() switch
    {
        "LOCALAPPDATA" => @", such as C:\Users\<name>\AppData\Local\...",
        "APPDATA" => @", such as C:\Users\<name>\AppData\Roaming\...",
        "USERPROFILE" or "HOMEPATH" => @", such as C:\Users\<name>\...",
        "TEMP" or "TMP" => @", such as C:\Users\<name>\AppData\Local\Temp\...",
        _ => "",
    };

    private static string? Value(string name)
    {
        try
        {
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            return name.ToUpperInvariant() switch
            {
                "SYSTEMROOT" or "WINDIR" => windows,
                "SYSTEMDRIVE" => Path.GetPathRoot(windows)?.TrimEnd('\\'),
                "PROGRAMFILES" or "PROGRAMW6432" => Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "PROGRAMFILES(X86)" => Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                "COMMONPROGRAMFILES" or "COMMONPROGRAMW6432" => Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles),
                "COMMONPROGRAMFILES(X86)" => Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFilesX86),
                "PROGRAMDATA" or "ALLUSERSPROFILE" => Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "PUBLIC" => Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments)),
                // One an administrator defined for the machine (%JAVA_HOME%): read from there, not from this process, whose user may
                // have a value of their own.
                _ => PerUser.Contains(name) ? null : Environment.GetEnvironmentVariable(name, EnvironmentVariableTarget.Machine),
            };
        }
        catch { return null; }
    }
}
