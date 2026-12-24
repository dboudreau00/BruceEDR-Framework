using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows.Input;
using BruceEDR.Response;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj) and run there against a vault in a temp folder.

/// <summary>The vault this window can reach for one selected process.</summary>
public interface IVaultAccess
{
    /// <summary>What the vault holds. May read a file; called off the UI thread.</summary>
    IReadOnlyList<VaultEntry> List();
    /// <summary>False when the vault is the service's: this window lists it and says how to restore, it does not restore.</summary>
    bool CanRestore { get; }
    /// <summary>Writes one item back to <paramref name="destination"/>; false with the reason when it could not.</summary>
    bool Restore(string id, string destination, out string error);
}

/// <summary>The vault of the engine this app runs: the same <see cref="QuarantineVault"/> it stores into, so restoring goes through it.</summary>
public sealed class EngineVault : IVaultAccess
{
    private readonly QuarantineVault _vault;
    public EngineVault(QuarantineVault vault) => _vault = vault;
    public IReadOnlyList<VaultEntry> List() => _vault.List();
    public bool CanRestore => true;
    public bool Restore(string id, string destination, out string error) => _vault.Restore(id, destination, out error);
}

/// <summary>
/// The service's vault, read from its manifest without opening the vault: the service holds the vault while it runs, and opening it
/// here could create a key or a folder. Creates nothing, writes nothing, restores nothing.
/// </summary>
public sealed class ServiceVault : IVaultAccess
{
    private readonly string _directory;
    public ServiceVault(string directory) => _directory = directory;
    public IReadOnlyList<VaultEntry> List() => VaultManifest.Read(_directory);
    public bool CanRestore => false;
    public bool Restore(string id, string destination, out string error)
    {
        error = "the vault belongs to the BruceEDR service";
        return false;
    }
}

/// <summary>
/// The vault's index as QuarantineVault keeps it: <c>manifest.jsonl</c> in the vault folder, one row per change (an entry stored, restored
/// or purged), the newest row for an id winning and a purged one dropping out. Read only, and sharing the file with its writer.
/// </summary>
public static class VaultManifest
{
    /// <summary>The manifest's name in the vault folder (Response/QuarantineVault.cs).</summary>
    public const string FileName = "manifest.jsonl";

    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    private sealed class Row
    {
        public VaultEntry? Entry { get; set; }
        public bool Purged { get; set; }
    }

    /// <summary>The entries the vault holds. A missing manifest is an empty vault; a line that is not a row is skipped.</summary>
    /// <exception cref="IOException">The manifest is there but could not be read (it is also thrown for a denied read).</exception>
    public static IReadOnlyList<VaultEntry> Read(string vaultDirectory)
    {
        if (string.IsNullOrWhiteSpace(vaultDirectory)) return Array.Empty<VaultEntry>();
        string path = Path.Combine(vaultDirectory, FileName);
        if (!File.Exists(path)) return Array.Empty<VaultEntry>();
        var index = new Dictionary<string, VaultEntry>(StringComparer.Ordinal);
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream);
            for (string? line = reader.ReadLine(); line is not null; line = reader.ReadLine())
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                Row? row;
                try { row = JsonSerializer.Deserialize<Row>(line, Json); }
                catch (JsonException) { continue; }
                if (row?.Entry is not { Id.Length: > 0 } entry) continue;
                if (row.Purged) index.Remove(entry.Id);
                else index[entry.Id] = entry;
            }
        }
        catch (UnauthorizedAccessException ex) { throw new IOException(ex.Message, ex); }
        return index.Values.OrderBy(e => e.Id, StringComparer.Ordinal).ToList();
    }
}

/// <summary>One vaulted file under the selected process.</summary>
public sealed class VaultFileRow
{
    public VaultFileRow(VaultEntry e)
    {
        Id = e.Id;
        OriginalPath = e.OriginalPath;
        Name = Path.GetFileName(e.OriginalPath) is { Length: > 0 } n ? n : e.OriginalPath;
        Detail = $"{Size(e.OriginalSize)}, moved to the vault {e.QuarantinedUtc.ToLocalTime().ToString("d MMM HH:mm:ss", CultureInfo.CurrentCulture)}";
    }

    public string Id { get; }
    public string OriginalPath { get; }
    public string Name { get; }
    public string Detail { get; }

    /// <summary>What a screen reader says for the row: its content, not the type name.</summary>
    public override string ToString() => $"{Name}, {OriginalPath}, {Detail}";

    private static string Size(long bytes)
        => bytes >= 1 << 20 ? (bytes / (double)(1 << 20)).ToString("0.#", CultureInfo.CurrentCulture) + " MB"
         : bytes >= 1 << 10 ? (bytes / 1024.0).ToString("0.#", CultureInfo.CurrentCulture) + " KB"
         : bytes.ToString(CultureInfo.CurrentCulture) + " bytes";
}

/// <summary>Which vaulted files belong to a process, and the words around them.</summary>
public static class VaultFiles
{
    /// <summary>How far a vault time may sit before the start time the telemetry gave (clock drift between the two).</summary>
    public static readonly TimeSpan StartTolerance = TimeSpan.FromSeconds(2);

    /// <summary>
    /// The files containment moved to the vault for this process: stored under its pid, not restored since, and stored after it
    /// started (an earlier process with the same pid had its own files).
    /// </summary>
    public static IReadOnlyList<VaultEntry> Of(IEnumerable<VaultEntry> entries, int pid, DateTime processStartUtc)
        => entries.Where(e => e.Pid == pid && pid > 0 && !e.Restored && e.QuarantinedUtc >= processStartUtc - StartTolerance)
                  .OrderBy(e => e.Id, StringComparer.Ordinal).ToList();

    /// <summary>What Release adds to its line when the process has files in the vault.</summary>
    public static string ReleaseOffer(int files)
        => files == 1 ? "1 file it staged is still in the vault: Restore files, under the process, puts it back."
         : $"{files} files it staged are still in the vault: Restore files, under the process, puts them back.";

    /// <summary>How to restore from the service's vault, which this window does not open.</summary>
    public static string ServiceNote(string? serviceName)
        => $"These files are in the {(string.IsNullOrWhiteSpace(serviceName) ? "BruceEDR" : serviceName.Trim())} service's vault, which this " +
           "window does not open. To restore one, " + ServiceControls.StopIt(serviceName) + ", then run BruceEDR.exe --vault list and " +
           "BruceEDR.exe --vault restore <id> as administrator.";

    public const string EngineNote =
        "Restore files puts each one back where it was. They are the files this process staged: restore only what you know is safe.";

    public const string ConfirmTitle = "Restore these files?";

    public static string ConfirmText(IReadOnlyList<VaultFileRow> files)
        => (files.Count == 1 ? "This puts 1 file back where it was: " : $"This puts {files.Count} files back where they were: ") +
           string.Join("; ", files.Select(f => f.OriginalPath)) + ". They are the files this process staged, and a restored file can be " +
           "run again. A file that is there already is left alone and its item stays in the vault.";

    /// <summary>The buttons of the question: Cancel first, the default, since restoring puts runnable files back.</summary>
    public static IReadOnlyList<string> ConfirmLabels { get; } = new[] { "Cancel", "Restore files" };
    public const int RestoreIndex = 1;
}

/// <summary>
/// The inspector's "In the vault" section for the selected process (usage review U12): the files containment moved to the vault,
/// with their original paths, and Restore files (after a question; each file says what happened). With the service as the engine the
/// vault is the service's: the list is shown when it can be read, with how to restore instead of a button.
/// </summary>
public sealed class VaultFilesViewModel : ScoutObservable
{
    private IVaultAccess? _vault;
    private int _pid;
    private DateTime _startUtc;
    private int _showing;

    public VaultFilesViewModel()
    {
        RestoreCommand = new ScoutCommand(() => _ = RestoreAsync(), () => CanRestore);
    }

    /// <summary>The question before restoring; null or false is "no".</summary>
    public Func<IReadOnlyList<VaultFileRow>, Task<bool>>? Confirm { get; set; }
    public Action<string>? Log { get; set; }

    public ObservableCollection<VaultFileRow> Files { get; } = new();
    public bool HasFiles => Files.Count > 0;
    /// <summary>The section is there for files or for what the last restore did: it used to vanish together with "restored to ...".</summary>
    public bool HasSection => HasFiles || Result.Length > 0;
    public string Heading => Files.Count == 0 ? "No file this process staged is in the vault any more." : Files.Count == 1 ? "1 file this process staged is in the vault." : $"{Files.Count} files this process staged are in the vault.";

    private string _note = "";
    public string Note { get => _note; private set => Set(ref _note, value); }

    private bool _isRestoring;
    public bool CanRestore => _vault is { CanRestore: true } && Files.Count > 0 && !_isRestoring;
    /// <summary>The button is there only for a vault this window may restore from.</summary>
    public bool ShowRestore => _vault is { CanRestore: true } && HasFiles;

    private string _result = "";
    /// <summary>What the last restore did, a line per file; "" before one.</summary>
    public string Result { get => _result; private set { if (Set(ref _result, value)) OnPropertyChanged(nameof(HasSection)); } }

    public ICommand RestoreCommand { get; }

    /// <summary>Nothing selected, or nothing to look in.</summary>
    public void Clear()
    {
        Interlocked.Increment(ref _showing);
        _vault = null;
        _pid = 0;
        Files.Clear();
        Result = "";
        Note = "";
        Raise();
    }

    /// <summary>
    /// Lists the files of process <paramref name="pid"/> that started at <paramref name="startUtc"/>; reads off the calling thread.
    /// Called again for the same process when its files may have changed: what the last restore said then stays, and a restore under way
    /// (its question may be open) is left alone, since it reads the list again itself when it is done.
    /// </summary>
    public async Task ShowAsync(IVaultAccess? vault, int pid, DateTime startUtc, string serviceName)
    {
        bool Shown() => _pid == pid && _startUtc == startUtc && ReferenceEquals(_vault, vault);
        if (_isRestoring && vault is not null && Shown()) return;
        int ticket = Interlocked.Increment(ref _showing);
        if (vault is null || pid <= 0) { Clear(); return; }
        IReadOnlyList<VaultEntry> files;
        try { files = await Task.Run(() => VaultFiles.Of(vault.List(), pid, startUtc)); }
        catch (Exception ex)
        {
            // A vault that cannot be read says nothing about the process: the section stays away, and the log says why.
            Log?.Invoke("vault list: " + ex.Message);
            files = Array.Empty<VaultEntry>();
        }
        if (ticket != Volatile.Read(ref _showing)) return;   // another process was selected meanwhile
        bool sameProcess = Shown();
        _vault = vault;
        _pid = pid;
        _startUtc = startUtc;
        Files.Clear();
        foreach (var e in files) Files.Add(new VaultFileRow(e));
        Note = Files.Count == 0 ? "" : vault.CanRestore ? VaultFiles.EngineNote : VaultFiles.ServiceNote(serviceName);
        if (!sameProcess) Result = "";
        Raise();
    }

    /// <summary>Asks, then restores each file to its original path through the vault and says per file what happened.</summary>
    public async Task RestoreAsync()
    {
        if (!CanRestore || _vault is not { } vault) return;
        int pid = _pid;
        DateTime startUtc = _startUtc;
        int ticket = Volatile.Read(ref _showing);
        var files = Files.ToList();
        _isRestoring = true;
        Raise();
        try
        {
            bool yes;
            try { yes = Confirm is { } confirm && await confirm(files); }
            catch (Exception) { yes = false; }
            if (!yes || ticket != Volatile.Read(ref _showing) || !ReferenceEquals(vault, _vault)) return;

            var lines = await Task.Run(() => files.Select(f => vault.Restore(f.Id, f.OriginalPath, out string error)
                ? $"{f.Name}: restored to {f.OriginalPath}" + (error.Length > 0 ? $" ({error})" : "") + "."
                : $"{f.Name}: not restored: {error}.").ToList());
            if (ticket == Volatile.Read(ref _showing))
                Result = string.Join(Environment.NewLine, lines);
            Log?.Invoke("restore from the vault: " + string.Join(" | ", lines));
        }
        catch (Exception ex)
        {
            if (ticket == Volatile.Read(ref _showing))
                Result = "The files could not be restored: " + ex.Message;
        }
        finally
        {
            _isRestoring = false;
            if (ticket == Volatile.Read(ref _showing) && ReferenceEquals(vault, _vault))
                await ShowAsync(vault, pid, startUtc, "");
            else
                Raise();
        }
    }

    private void Raise()
    {
        OnPropertyChanged(nameof(HasFiles));
        OnPropertyChanged(nameof(HasSection));
        OnPropertyChanged(nameof(Heading));
        OnPropertyChanged(nameof(CanRestore));
        OnPropertyChanged(nameof(ShowRestore));
        ((ScoutCommand)RestoreCommand).Raise();
    }
}
