using System.Text.Json;
using BruceEDR.Security;

namespace BruceEDR.Response;

/// <summary>
/// Programs the agent never suspends, firewalls or kills, read from every *.json file in
/// <c>response.safeProcessesPath</c> (the safe-processes folder beside the agent). Detection still
/// scores and reports them; only the response is withheld, by <see cref="ContainmentGuard"/>.
///
/// An entry is a full image path (environment variables expand), never a name: a name is anyone's
/// to use. The guard honours an entry only for the real file (no account other than SYSTEM,
/// Administrators or TrustedInstaller could replace it) running under a service account, so a copy
/// a user starts and hollows out is still contained. A list file a non-administrator could edit is
/// not loaded at all, and script hosts are refused outright: everything a listed powershell.exe ran
/// would be beyond containment.
/// </summary>
public sealed class SafeProcesses
{
    public static SafeProcesses Empty { get; } = new(Array.Empty<string>());

    /// <summary>
    /// True for a program that runs whatever it is given inside its own process (<see cref="Security.ProgramHosts"/>, the one
    /// list every exemption shares): such a program is never exempt from containment.
    /// </summary>
    internal static bool IsScriptHost(string fileName) => Security.ProgramHosts.IsHost(fileName);

    private readonly HashSet<string> _images;

    private SafeProcesses(IEnumerable<string> images) => _images = new(images, StringComparer.OrdinalIgnoreCase);

    public int Count => _images.Count;

    public IReadOnlyCollection<string> Images => _images;

    /// <summary>
    /// True when the image path, expanded and made full, is on the list. Never for a path that making it full turns into another one
    /// (<see cref="Security.SafePaths.OpensAnotherFile"/>).
    /// </summary>
    public bool Contains(string? imagePath) => !Security.SafePaths.OpensAnotherFile(imagePath) && FullPath(imagePath) is { } path && _images.Contains(path);

    /// <summary>
    /// Loads every *.json file in <paramref name="directory"/>, in name order. <paramref name="writeRisk"/>
    /// is null for a file only administrators can change; any other file is skipped and noted.
    /// </summary>
    public static SafeProcesses Load(string directory, Func<string, string?> writeRisk, Action<string> note) => Load(directory, writeRisk, note, null);

    /// <param name="held">Reads the files, and knows afterwards which ones another program held. Null does not wait for any.</param>
    internal static SafeProcesses Load(string directory, Func<string, string?> writeRisk, Action<string> note, HeldFiles? held)
    {
        held ??= new HeldFiles(TimeSpan.Zero);
        var images = new List<string>();
        string[] files;
        try { files = held.GetFiles(directory, "*.json"); }
        catch (IOException ex) { note($"the folder {directory} could not be listed: {ex.Message}"); return Empty; }
        foreach (var file in files.Order(StringComparer.OrdinalIgnoreCase))
        {
            string name = Path.GetFileName(file);
            if (writeRisk(file) is { } risk)
            {
                note($"{name} not loaded: {risk}");
                continue;
            }
            try { images.AddRange(Parse(name, held.ReadAllText(file), note)); }
            catch (IOException ex) { note($"{name} not loaded: {ex.Message}"); }
            catch (UnauthorizedAccessException ex) { note($"{name} not loaded: {ex.Message}"); }
        }
        return new SafeProcesses(images);
    }

    internal static SafeProcesses Of(params string[] images) => new(images.Select(Normalize).OfType<string>());

    /// <summary>The image paths of one list file: <c>{ "processes": [ { "image": "...", "why": "..." } ] }</c>.</summary>
    internal static IReadOnlyList<string> Parse(string source, string json, Action<string> note)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            });
        }
        catch (JsonException ex)
        {
            note($"{source} not loaded: not valid JSON ({ex.Message})");
            return Array.Empty<string>();
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("processes", out var list) || list.ValueKind != JsonValueKind.Array)
            {
                note($"{source} not loaded: it has no \"processes\" array");
                return Array.Empty<string>();
            }

            var found = new List<string>();
            foreach (var entry in list.EnumerateArray())
            {
                string? image = entry.ValueKind == JsonValueKind.Object &&
                                entry.TryGetProperty("image", out var value) && value.ValueKind == JsonValueKind.String
                    ? value.GetString()
                    : null;
                var path = Normalize(image, out string? problem);
                if (path is null)
                {
                    note($"{source}: an entry is not a full image path ({image ?? "none"}{(problem is null ? "" : ": " + problem)}); ignored");
                    continue;
                }
                if (IsScriptHost(Path.GetFileName(path)))
                {
                    note($"{source}: {path} runs whatever it is given, so it can never be safe; ignored");
                    continue;
                }
                found.Add(path);
            }
            return found;
        }
    }

    internal static string? Normalize(string? path) => Normalize(path, out _);

    /// <summary>
    /// A path somebody wrote into a list: its machine-wide variables expanded, then the full path; null unless that is fully qualified.
    /// <paramref name="problem"/> names a variable that cannot be used. This process's own environment is never asked: in the service
    /// %LOCALAPPDATA% is the SYSTEM profile, and in the desktop app a variable is whatever the person who started it set.
    /// </summary>
    internal static string? Normalize(string? path, out string? problem)
    {
        problem = null;
        if (string.IsNullOrWhiteSpace(path)) return null;
        string expanded = Security.PathVariables.Expand(path.Trim(), out problem);
        return problem is null ? FullPath(expanded) : null;
    }

    /// <summary>The path of a running program as it is: a folder can be called "%TEMP%", and that is its name.</summary>
    internal static string? FullPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) return null;
        try { return Path.GetFullPath(path); }
        catch (Exception) { return null; }
    }
}
