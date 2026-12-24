using System.IO;

namespace BruceEDR.Gui.ViewModels;

/// <summary>
/// Starts File Explorer with the rights of the desktop, never with this app's. The one real implementation is Services/DesktopStarter.
/// </summary>
public interface IDesktopStarter
{
    /// <summary>Starts Windows' own explorer.exe with these arguments. Null when it was started, else the reason it was not.</summary>
    string? Start(string explorerArguments);
}

/// <summary>What became of a request to open something.</summary>
/// <param name="Opened">The desktop took it over.</param>
/// <param name="Message">One sentence for the person when it did not; "" when it did.</param>
/// <param name="CopyText">The address or path to offer for copying when only the hand-over failed; "" when there is nothing to offer.</param>
public sealed record OpenResult(bool Opened, string Message, string CopyText)
{
    public static OpenResult Done { get; } = new(true, "", "");
}

/// <summary>
/// The only way the app opens a web address, a folder or "show in folder". The app runs as administrator, and which program opens a
/// link or a folder is set in the user's own part of the registry, which any program of the user can change. Started from here, that
/// program would run as administrator without a prompt. So the request goes to an Explorer that has the desktop's rights
/// (<see cref="IDesktopStarter"/>), and when that is not possible nothing is started: the person gets the address to copy.
/// </summary>
public sealed class DesktopOpen
{
    // TOKEN_ELEVATION_TYPE.
    private const int ElevationDefault = 1;
    private const int ElevationLimited = 3;

    private readonly IDesktopStarter _starter;
    private readonly Func<string, bool> _fileExists;
    private readonly Func<string, bool> _folderExists;

    public DesktopOpen(IDesktopStarter starter, Func<string, bool>? fileExists = null, Func<string, bool>? folderExists = null)
    {
        _starter = starter;
        _fileExists = fileExists ?? File.Exists;
        _folderExists = folderExists ?? Directory.Exists;
    }

    /// <summary>Opens a web page in the person's browser. Only http and https: every other scheme can start a program.</summary>
    public OpenResult Address(string? address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || uri.Host.Length == 0)
            return new(false, "Not opened: this is not a web address.", "");
        string text = uri.AbsoluteUri;
        if (!IsPlain(text) || text.Contains(' ')) return new(false, "Not opened: this web address holds characters it should not.", "");
        return HandOver("\"" + text + "\"", text);
    }

    /// <summary>Opens an existing folder of this PC.</summary>
    public OpenResult Folder(string? path)
    {
        if (LocalPath(path) is not { } full) return NotLocal(path);
        // A file must never get here: Explorer runs a program it is given, and only opens a folder.
        if (!_folderExists(full)) return new(false, "This folder no longer exists: " + full, "");
        return HandOver("\"" + full + "\"", full);
    }

    /// <summary>Shows an existing file of this PC, selected in its folder. The file itself is never opened.</summary>
    public OpenResult ShowFile(string? path)
    {
        if (LocalPath(path) is not { } full) return NotLocal(path);
        if (!_fileExists(full)) return new(false, "This file no longer exists: " + full, "");
        return HandOver("/select,\"" + full + "\"", full);
    }

    /// <summary>
    /// Why a token of the desktop's process must not be used, or null when it may be. An Explorer that itself runs with the raised half
    /// of a split token would open links as administrator again. Default means there is no second half (a standard user, or an account
    /// whose programs all run as administrator anyway), so nothing is gained by going through it. Anything unknown is refused.
    /// </summary>
    public static string? TokenProblem(int elevationType)
        => elevationType is ElevationDefault or ElevationLimited ? null : "Explorer itself runs as administrator";

    private OpenResult HandOver(string arguments, string copyText)
        => _starter.Start(arguments) is { } reason
            ? new(false, "Not opened: " + reason + ". BruceEDR does not open it itself, because it would then run as administrator.", copyText)
            : OpenResult.Done;

    private static OpenResult NotLocal(string? path)
        => string.IsNullOrWhiteSpace(path)
            ? new(false, "Not opened: there is no path.", "")
            : new(false, "Not opened: this is not a path on a drive of this PC.", IsPlain(path) ? path : "");

    /// <summary>
    /// The full form of a path on a drive letter, or null. A share is refused before anything looks at it, because looking alone would
    /// sign this administrator in to that server. Commas and spaces are safe inside the quotes; a quote mark cannot be in a file name.
    /// </summary>
    private static string? LocalPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !IsPlain(path)) return null;
        if (path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] is not ('\\' or '/')) return null;
        if (path.IndexOf(':', 2) >= 0) return null;
        try
        {
            string full = Path.GetFullPath(path);
            return new DriveInfo(full[..3]).DriveType == DriveType.Network ? null : Path.TrimEndingDirectorySeparator(full);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or UnauthorizedAccessException) { return null; }
    }

    private static bool IsPlain(string text) => !text.Any(c => c == '"' || char.IsControl(c));
}
