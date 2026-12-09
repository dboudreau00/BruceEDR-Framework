using System.Text.Json;
using System.Text.Json.Serialization;
using BruceEDR.Security;

namespace BruceEDR.Scout;

/// <summary>
/// Where Scout keeps its machine state: <c>%ProgramData%\BruceEDR\scout</c>, the same folder whichever engine runs (the
/// service or the desktop app), because a lockdown is about the machine, not the account. The folder must be private
/// and owned by SYSTEM or Administrators; a standard user can create <c>%ProgramData%\BruceEDR</c> before BruceEDR does,
/// and such a folder is refused rather than trusted.
/// </summary>
public sealed class ScoutPaths
{
    public const string MachineMutexName = @"Global\BruceEDR-Scout-State";

    public ScoutPaths(string root, string mutexName = MachineMutexName, Func<string, string?>? folderCheck = null)
    {
        Root = Path.GetFullPath(root);
        MutexName = mutexName;
        _folderCheck = folderCheck ?? (p => SafePaths.EnsurePrivateDirectory(p, requireAdministrativeOwner: true));
    }

    private readonly Func<string, string?> _folderCheck;

    /// <summary>The machine's folder.</summary>
    public static ScoutPaths Machine { get; } = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) is { Length: > 0 } pd ? pd : @"C:\ProgramData",
        "BruceEDR", "scout"));

    public string Root { get; }
    public string MutexName { get; }
    public string State => Path.Combine(Root, "state.json");
    public string Key => Path.Combine(Root, "unlock.key");
    public string Attempts => Path.Combine(Root, "unlock.attempts");
    public string Ack => Path.Combine(Root, "commands.ack");
    public string History => Path.Combine(Root, "history.jsonl");
    public string Status => Path.Combine(Root, "status.json");
    public string Dumps => Path.Combine(Root, "dumps");
    public string Runs => Path.Combine(Root, "runs");

    /// <summary>Creates the folder if needed and checks it; null when it can be trusted, otherwise why not.</summary>
    public string? FolderProblem()
    {
        try { return _folderCheck(Root); }
        catch (Exception ex) { return $"{Root}: {ex.GetType().Name}: {ex.Message}"; }
    }

    /// <summary>As <see cref="FolderProblem"/> for a folder that exists; null (nothing to check yet) while it does not, so a status read never creates it.</summary>
    public string? ExistingFolderProblem() => Directory.Exists(Root) ? FolderProblem() : null;

    /// <summary>A private sub-folder (dumps, a run's work folder), checked the same way.</summary>
    public string? SubFolderProblem(string path)
    {
        try { return _folderCheck(path); }
        catch (Exception ex) { return $"{path}: {ex.GetType().Name}: {ex.Message}"; }
    }
}

/// <summary>The JSON shape of every file Scout writes: camelCase, enums as words, nothing indented.</summary>
internal static class ScoutJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.Never
    };

    public static byte[] Bytes<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Options);
    public static T? Read<T>(byte[] bytes) => JsonSerializer.Deserialize<T>(bytes, Options);
}

/// <summary>
/// The machine-wide lock held for every read-modify-write of Scout's state and for a whole unlock, so the engine, the
/// desktop app and <c>--scout-unlock</c> never interleave. A mutex abandoned by a crashed holder is taken over: the
/// state file is replaced atomically, so the holder can only have left the old content or the new.
/// </summary>
internal sealed class ScoutStateLock : IDisposable
{
    private readonly Mutex _mutex;
    private bool _held;

    private ScoutStateLock(Mutex mutex) { _mutex = mutex; _held = true; }

    public static ScoutStateLock Acquire(string name, TimeSpan timeout)
    {
        var mutex = new Mutex(false, name);
        try
        {
            bool got;
            try { got = mutex.WaitOne(timeout); }
            catch (AbandonedMutexException) { got = true; }
            if (!got) throw new TimeoutException($"another BruceEDR process has held the Scout state lock for over {timeout.TotalSeconds:0} s");
            return new ScoutStateLock(mutex);
        }
        catch
        {
            mutex.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (_held)
        {
            _held = false;
            try { _mutex.ReleaseMutex(); } catch { /* released by a crash path */ }
        }
        _mutex.Dispose();
    }
}
