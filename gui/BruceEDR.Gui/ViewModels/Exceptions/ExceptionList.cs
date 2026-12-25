using System.Collections.ObjectModel;
using System.Windows.Input;
using BruceEDR.Configuration;
using BruceEDR.Detection;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types (see the note at the top of ProgramAllow.cs). Shown on the Watchlist page (Views/WatchlistView.xaml).

/// <summary>One entry of <c>detection.exceptions</c> as the Watchlist page lists it.</summary>
public sealed class ExceptionRow
{
    public ExceptionRow(DetectionExceptionConfig config, Func<string, bool> isAdminOnly)
    {
        Config = config;
        Rule = (config.Rule ?? "").Trim();
        string path = (config.Path ?? "").Trim();
        string sha = (config.Sha256 ?? "").Trim();
        Program = path.Length > 0 ? path : sha.Length > 0 ? "the file with SHA-256 " + sha : "no program named";
        var parts = new List<string>();
        if ((config.Signer ?? "").Trim() is { Length: > 0 } signer) parts.Add("signed by " + signer);
        if (path.Length > 0 && sha.Length > 0) parts.Add("this build only (SHA-256)");
        if ((config.Parent ?? "").Trim() is { Length: > 0 } parent) 
            parts.Add("started by " + parent + ((config.ParentSigner ?? "").Trim() is { Length: > 0 } by ? ", signed by " + by : ""));
        if ((config.CommandLineContains ?? "").Trim() is { Length: > 0 } cmd) parts.Add($"command line containing \"{cmd}\"");
        if ((config.Folder ?? "").Trim() is { Length: > 0 } folder) parts.Add("only below " + folder);
        Narrowing = parts.Count > 0 ? string.Join("; ", parts) : "only this program";
        Note = (config.Note ?? "").Trim();
        Enabled = config.Enabled;
        string? why = null;
        try { why = DetectionExceptionList.Problem(config, isAdminOnly); } catch (Exception) { }
        Problem = why is null ? "" : "The engine skips this entry: " + why + ".";
    }

    /// <summary>The entry as it is in the file; Remove finds it by this.</summary>
    public DetectionExceptionConfig Config { get; }
    public string Rule { get; }
    /// <summary>The program's full path, or its SHA-256 when the entry names it by hash only.</summary>
    public string Program { get; }
    /// <summary>What else must hold: the signer, this build only, the parent, a part of the command line, the folder; "only this program" when nothing.</summary>
    public string Narrowing { get; }
    public string Note { get; }
    public bool HasNote => Note.Length > 0;
    public bool Enabled { get; }
    /// <summary>Why the engine skips the entry (it names too little), or "".</summary>
    public string Problem { get; }
    public bool HasProblem => Problem.Length > 0;

    /// <summary>What a screen reader says for the row: the rule and the program, not the type name.</summary>
    public override string ToString() => $"{Rule} stopped for {Program}" + (Enabled ? "" : ", switched off");
}

/// <summary>
/// The exceptions section of the Watchlist page: every <c>detection.exceptions</c> entry, with Remove. Removing writes the config at
/// once (read, change, save), and the engine reloads it: the rule counts for that program again.
/// </summary>
public sealed class ExceptionList : ScoutObservable
{
    private readonly string _configPath;
    private readonly Func<string, bool> _isAdminOnly;

    public ExceptionList(string configPath, Func<string, bool>? isAdminOnly = null)
    {
        _configPath = configPath;
        _isAdminOnly = isAdminOnly ?? DetectionExceptionList.AdminOnly;
        RemoveCommand = new ScoutCommand(p => { if (p is ExceptionRow row) Remove(row); });
    }

    public ObservableCollection<ExceptionRow> Rows { get; } = new();
    public bool IsEmpty => Rows.Count == 0;
    public ICommand RemoveCommand { get; }

    /// <summary>Asked before an entry is removed (the window shows a message box); null removes without asking.</summary>
    public Func<ExceptionRow, bool>? Confirm { get; set; }

    /// <summary>An entry is out of the file: its rule counts for that program again, so what it took off the Dashboard comes back.</summary>
    public event Action<ExceptionRow>? Removed;

    private string _message = "";
    /// <summary>What the last Remove did; "" before one.</summary>
    public string Message { get => _message; private set { if (Set(ref _message, value)) OnPropertyChanged(nameof(HasMessage)); } }
    public bool HasMessage => _message.Length > 0;

    public void Load(IEnumerable<DetectionExceptionConfig>? entries)
    {
        Rows.Clear();
        foreach (var e in entries ?? Array.Empty<DetectionExceptionConfig>())
            if (e is not null) Rows.Add(new ExceptionRow(e, _isAdminOnly));
        OnPropertyChanged(nameof(IsEmpty));
    }

    /// <summary>Reads the entries from the file again (after the Dashboard added one).</summary>
    public void Reload() => Load(ExceptionFile.Read(_configPath));

    public void Remove(ExceptionRow row)
    {
        if (Confirm is { } ask && !ask(row)) return;
        try
        {
            string note = "";
            bool removed = ExceptionFile.Remove(_configPath, row.Config, n => note = n);
            if (removed) Removed?.Invoke(row);
            Message = removed
                ? $"{row.Rule} counts again for {row.Program}." + note
                : $"{row.Rule} for {row.Program} was not in the file any more.";
            Reload();
        }
        catch (Exception ex) { Message = "Not removed: " + ex.Message; }
    }
}
