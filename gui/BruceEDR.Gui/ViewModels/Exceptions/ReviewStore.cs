using System.IO;
using System.Text.Json;
using BruceEDR.Driver;
using BruceEDR.Security;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ProgramAllow.cs).

/// <summary>
/// What the person told the app not to show: the verdicts set aside by hand (<see cref="ReviewedIncidents"/>) and the switch for
/// detection notifications. Kept in <c>%ProgramData%\BruceEDR</c>, beside the record of suspended processes, where only SYSTEM and
/// administrators can write. Both used to be in ui-state.json in the user's own profile, which every program that user runs can write:
/// one could list its own verdict as reviewed before the app was opened, and then the Dashboard, its counts and the header said nothing
/// about it. What an older version left there is not read. A file somebody else could have changed counts for nothing, so every
/// verdict is listed and notifications are on. Not thread-safe; the window uses it on its own thread.
/// </summary>
public sealed class ReviewStore
{
    public const string FileName = "desktop-review.json";

    private sealed class Stored
    {
        public bool ShowDetectionNotifications { get; set; } = true;
        public List<ReviewedIncident>? ReviewedIncidents { get; set; }
    }

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly string _folder;
    private readonly string _path;
    private readonly Func<string, string?> _folderProblem;
    private List<ReviewedIncident> _reviewed = new();

    /// <param name="folder">The folder of the machine's data, <c>%ProgramData%\BruceEDR</c>.</param>
    /// <param name="folderProblem">Makes the folder private and says why it cannot be trusted, or null. A test gives its own.</param>
    /// <param name="writeRisk">Who else could change the file, or null when only administrators can. A test gives its own.</param>
    public ReviewStore(string folder, Func<string, string?>? folderProblem = null, Func<string, string?>? writeRisk = null)
    {
        _folder = folder;
        _path = Path.Combine(folder, FileName);
        _folderProblem = folderProblem ?? PrivateFolderProblem;
        Load(writeRisk ?? KernelPolicy.WriteRisk);
    }

    private static string? PrivateFolderProblem(string folder) => SafePaths.EnsurePrivateDirectory(folder, requireAdministrativeOwner: true);

    /// <summary>The verdicts that were set aside, for <see cref="ReviewedIncidents"/>.</summary>
    public IReadOnlyList<ReviewedIncident> Reviewed => _reviewed;

    /// <summary>Tray notifications for new detections (Settings, Interface). Those about BruceEDR's own health are always shown.</summary>
    public bool ShowDetectionNotifications { get; private set; } = true;

    /// <summary>Why the file was not read, or null. There being no file yet is not a problem.</summary>
    public string? Problem { get; private set; }

    private void Load(Func<string, string?> writeRisk)
    {
        try
        {
            if (!File.Exists(_path)) return;
            if ((SafePaths.FindLink(_path) is { } link ? link + " is a link" : writeRisk(_path)) is { } risk)
            {
                Problem = risk;
                return;
            }
            if (JsonSerializer.Deserialize<Stored>(File.ReadAllBytes(_path), Json) is not { } stored) return;
            ShowDetectionNotifications = stored.ShowDetectionNotifications;
            _reviewed = stored.ReviewedIncidents ?? new();
        }
        catch (Exception ex) { Problem = ex.Message; }
    }

    /// <summary>Keeps this list for the next start. Null when it was written, else why not (it then holds until the app closes).</summary>
    public string? SaveReviewed(IEnumerable<ReviewedIncident> reviewed)
    {
        _reviewed = reviewed.ToList();
        return Save();
    }

    /// <summary>Keeps the switch for the next start. Null when it was written, else why not (it then holds until the app closes).</summary>
    public string? SaveShowDetectionNotifications(bool show)
    {
        ShowDetectionNotifications = show;
        return Save();
    }

    private string? Save()
    {
        try
        {
            if (_folderProblem(_folder) is { } problem) return problem;
            SafePaths.ReplacePrivateFile(_path, JsonSerializer.SerializeToUtf8Bytes(
                new Stored { ShowDetectionNotifications = ShowDetectionNotifications, ReviewedIncidents = _reviewed }, Json));
            return null;
        }
        catch (Exception ex) { return ex.Message; }
    }
}
