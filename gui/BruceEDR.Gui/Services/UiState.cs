using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BruceEDR.Gui.Services;

/// <summary>
/// Small persisted bag of interface preferences (window placement, last tab, tray
/// behaviour). Lives next to the GUI log in %LOCALAPPDATA%\BruceEDR, NOT in
/// bruce.config.json: these are per-analyst conveniences, not detection posture,
/// and must never dirty the engine config file.
/// Load/save are best-effort — a corrupt or missing file just means defaults.
/// </summary>
public sealed class UiState
{
    public double WindowLeft { get; set; } = double.NaN;
    public double WindowTop { get; set; } = double.NaN;
    public double WindowWidth { get; set; }
    public double WindowHeight { get; set; }
    public bool WindowMaximized { get; set; }
    public int LastTabIndex { get; set; }
    /// <summary>Which sidebar order <see cref="LastTabIndex"/> was saved under; an older order is ignored, not misread.</summary>
    public int TabLayout { get; set; }
    public bool MinimizeToTray { get; set; } = true;
    /// <summary>Tray balloons for new detections (Settings, Interface). Balloons about BruceEDR's own health are always shown.</summary>
    public bool ShowDetectionNotifications { get; set; } = true;

    /// <summary>Incident triage assistant. The API key is not here: it is DPAPI-encrypted in its own file.</summary>
    public string AssistantProvider { get; set; } = "Claude";
    public Dictionary<string, string> AssistantModels { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public bool AssistantRedact { get; set; } = true;

    /// <summary>True once the first-start baseline scan has pre-populated verified signing authorities.</summary>
    public bool BaselineInitialized { get; set; }

    /// <summary>
    /// Verdicts taken off the Dashboard by hand (marked reviewed as a false positive, or excepted under the warn score), so a restart
    /// of the app does not list them again. They come back on their own when the process scores something new (ReviewedIncidents).
    /// </summary>
    public List<ViewModels.ReviewedIncident> ReviewedIncidents { get; set; } = new();

    [JsonIgnore]
    public static string FilePath { get; } = BuildPath();

    private static string BuildPath()
    {
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "BruceEDR");
            Directory.CreateDirectory(dir);
            return Path.Combine(dir, "ui-state.json");
        }
        catch
        {
            try { return Path.Combine(AppContext.BaseDirectory, "ui-state.json"); }
            catch { return "ui-state.json"; }
        }
    }

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        // Tolerate hand-edits and forward/backward version drift.
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        // The window position starts as NaN ("not placed yet"); without this the first save of a session threw
        // "number values such as positive and negative infinity cannot be written as valid JSON".
        NumberHandling = System.Text.Json.Serialization.JsonNumberHandling.AllowNamedFloatingPointLiterals,
    };

    public static UiState Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var state = JsonSerializer.Deserialize<UiState>(File.ReadAllText(FilePath), Options) ?? new UiState();
                // "assistantModels": null in a hand-edited file made the assistant's model picker throw.
                state.AssistantModels ??= new(StringComparer.OrdinalIgnoreCase);
                state.ReviewedIncidents ??= new();
                return state;
            }
        }
        catch (Exception ex) { AppLog.Error("ui-state load", ex); }
        return new UiState();
    }

    public void Save()
    {
        try { File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Options)); }
        catch (Exception ex) { AppLog.Error("ui-state save", ex); }
    }
}
