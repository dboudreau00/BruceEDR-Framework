using BruceEDR.Security;

namespace BruceEDR.Companions;

/// <summary>
/// Where the companions keep their own files: <c>%ProgramData%\BruceEDR\companions</c>, with status files, cursors and a
/// <c>logs</c> folder. The folder is SYSTEM and Administrators only, made with its access list in the same call, and one that
/// a standard user created first is refused (the same rule as the Scout state folder).
/// </summary>
public sealed class CompanionPaths
{
    public CompanionPaths(string root, Func<string, string?>? folderCheck = null)
    {
        Root = Path.GetFullPath(root);
        _folderCheck = folderCheck ?? (p => SafePaths.EnsurePrivateDirectory(p, requireAdministrativeOwner: true));
    }

    private readonly Func<string, string?> _folderCheck;

    /// <summary>The machine's folder.</summary>
    public static CompanionPaths Machine { get; } = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) is { Length: > 0 } pd ? pd : @"C:\ProgramData",
        "BruceEDR", "companions"));

    public string Root { get; }
    public string Logs => Path.Combine(Root, "logs");

    public string StatusFile(string name) => Path.Combine(Root, name + ".status.json");
    public string CursorFile(string name) => Path.Combine(Root, name + ".cursor");
    public string LogFile(string name) => Path.Combine(Logs, name + ".log");

    /// <summary>Makes the folder (and <c>logs</c>) if needed and checks them; null when they can be trusted, otherwise why not.</summary>
    public string? FolderProblem()
    {
        try { return _folderCheck(Root) ?? _folderCheck(Logs); }
        catch (Exception ex) { return $"{Root}: {ex.GetType().Name}: {ex.Message}"; }
    }
}
