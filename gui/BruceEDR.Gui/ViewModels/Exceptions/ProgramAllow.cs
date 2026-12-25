using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Security;

namespace BruceEDR.Gui.ViewModels;

// Everything under ViewModels/Exceptions is plain C#, free of WPF types: the test project compiles these files itself (see
// BruceEDR.Tests.csproj) and runs them against a fake IProgramFacts and a config file in a temporary folder. The questions the
// person is asked first (a message box, a dialog card) are in MainViewModel and Views/.

/// <summary>What allowing or excepting a program needs to know about its file. <see cref="DiskProgramFacts"/> reads the disk.</summary>
public interface IProgramFacts
{
    bool Exists(string path);
    /// <summary>Only SYSTEM, Administrators or TrustedInstaller can change the file (a missing one is judged by its folder).</summary>
    bool AdminOnly(string path);
    /// <summary>Whether a valid signature covers the file, and the publisher it names ("" when none).</summary>
    (bool Signed, string Publisher) Signature(string path);
    /// <summary>The file's SHA-256 in lower-case hex, or "" when it cannot be read.</summary>
    string Sha256(string path);
    /// <summary>The file is larger than the engine hashes (<see cref="DetectionExceptionList.MaxHashedBytes"/>).</summary>
    bool TooLargeToHash(string path) => false;
}

/// <summary>The production answers: the same judgements the engine makes (the admin-only check of the exceptions, Authenticode).</summary>
public sealed class DiskProgramFacts : IProgramFacts
{
    public static DiskProgramFacts Instance { get; } = new();

    public bool Exists(string path) => File.Exists(path);

    public bool AdminOnly(string path) => DetectionExceptionList.AdminOnly(path);

    public bool TooLargeToHash(string path)
    {
        try { return new FileInfo(path).Length > DetectionExceptionList.MaxHashedBytes; }
        catch (Exception) { return false; }
    }

    public (bool Signed, string Publisher) Signature(string path)
    {
        var (state, publisher) = AuthenticodeVerifier.Inspect(path);
        return state == SignatureState.Signed && !string.IsNullOrWhiteSpace(publisher) ? (true, publisher.Trim()) : (false, "");
    }

    public string Sha256(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception) { return ""; }
    }
}

/// <summary>How a program would be allowed, or why it is not. Nothing is written until <see cref="ProgramAllow.Write"/>.</summary>
public sealed record AllowPlan
{
    /// <summary>The watchlist entry to add, or null when nothing may be allowed (see <see cref="Refusal"/>).</summary>
    public WatchlistEntryConfig? Entry { get; init; }
    /// <summary>Why nothing is written, in words for the person who pressed Allow; "" when an entry is planned.</summary>
    public string Refusal { get; init; } = "";
    /// <summary>The program runs whatever it is given (<see cref="ProgramHosts"/>): offer to stop one rule for it instead.</summary>
    public bool IsHost { get; init; }
    /// <summary>How the entry names the program, for the confirmation and the result: "by its path", "by its path and publisher ...".</summary>
    public string How { get; init; } = "";
}

/// <summary>
/// The Allow action of the Dashboard and Live events. An allow entry stops all scoring of one program, so it names one exact file:
///  - a program where only administrators can write: by its path, which survives its updates;
///  - a signed program in a folder a standard user can write (a per-user install): by its path and its publisher, which survives its
///    updates, while another or an unsigned file put at that path does not match (the engine checks the signature);
///  - an unsigned program there: by the file's SHA-256, which matches only this build;
///  - never a program that runs whatever it is given (a shell, a script engine, an interpreter): one entry for powershell.exe would stop
///    scoring every script on the PC. Stopping one rule for it, narrowed to what starts it, is offered instead.
/// </summary>
public static class ProgramAllow
{
    public static AllowPlan Plan(string imagePath, string name, IProgramFacts facts, DateTime now)
    {
        imagePath = (imagePath ?? "").Trim();
        string label = Label(imagePath, name);
        if (ProgramHosts.IsHost(name) || ProgramHosts.IsHost(imagePath))
            return new AllowPlan { IsHost = true, Refusal = HostRefusal(label) };
        if (!Path.IsPathFullyQualified(imagePath) || !facts.Exists(imagePath))
            return new AllowPlan { Refusal = $"Not allowed: {label}'s file could not be found, so there is nothing exact to allow." };

        string date = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        bool versioned = HasVersionFolder(imagePath);
        if (facts.AdminOnly(imagePath))
            return new AllowPlan
            {
                How = versioned ? "by its path; " + VersionFolderNote : "by its path",
                Entry = Allow("path", imagePath, "", $"{SetupReset.DashboardAllowNote} on {date}"),
            };

        var (signed, publisher) = facts.Signature(imagePath);
        if (signed && publisher.Length > 0)
            return new AllowPlan
            {
                How = versioned ? $"by its path and its publisher ({publisher}); {VersionFolderNote}"
                    : $"by its path and its publisher ({publisher}), so its updates stay allowed",
                Entry = Allow("path", imagePath, publisher, $"{SetupReset.DashboardAllowNote} on {date}, signed by {publisher}"),
            };

        if (facts.TooLargeToHash(imagePath))
            return new AllowPlan { Refusal = "Not allowed: " + TooLargeToName(label) + " Or mark it reviewed." };

        string sha = facts.Sha256(imagePath);
        if (sha.Length != 64)
            return new AllowPlan { Refusal = $"Not allowed: {label}'s file could not be read, so there is nothing exact to allow." };
        return new AllowPlan
        {
            How = "by the file's SHA-256, so it needs allowing again after an update",
            Entry = Allow("hash", sha, "", $"{imagePath}: {SetupReset.DashboardAllowNote} on {date}"),
        };
    }

    /// <summary>What is said when a folder of the path carries a version number: the entry names that folder, and an update moves.</summary>
    public const string VersionFolderNote = "its folder carries a version number, so it needs allowing again after an update";

    /// <summary>True for a path such as ...\Discord\app-1.0.9271\Discord.exe, where each update runs from a new folder.</summary>
    public static bool HasVersionFolder(string? path)
        => Path.GetDirectoryName((path ?? "").Trim()) is { Length: > 0 } folder
           && folder.Split('\\', '/').Any(part => Regex.IsMatch(part, @"\d+\.\d+\.\d+", RegexOptions.CultureInvariant));

    /// <summary>Why an unsigned file over the hashing limit, where a standard user can write, can be named by nothing.</summary>
    public static string TooLargeToName(string name)
        => $"{name} is unsigned, in a folder a standard user can change, and over 1 GB. BruceEDR does not hash files that large, " +
           "so an entry by its hash would never match. Move the program to a folder only administrators can write, where it is " +
           "named by its path.";

    /// <summary>The refusal for a program that runs whatever it is given, and what to do instead.</summary>
    public static string HostRefusal(string name)
        => $"{name} runs whatever script or command it is given, so allowing it would stop BruceEDR from scoring every script on this PC. " +
           "Nothing was allowed. Stop one rule for this program instead: the exception names the rule, and what starts the program or part of its command line.";

    /// <summary>
    /// Adds the planned entry to the watchlist in <paramref name="configPath"/> (read, change, save, like every editor here,
    /// so what another page saved is kept). An entry that is already there is not added twice. <c>Saved</c> is the config as written,
    /// or null when nothing was written.
    /// </summary>
    public static (bool Ok, string Message, WatchlistEntryConfig? Added, BruceConfig? Saved) Write(string configPath, string name, AllowPlan plan)
    {
        if (plan.Entry is not { } entry) return (false, plan.Refusal, null, null);
        var onDisk = ConfigLoader.Load(configPath);
        if (ConfigLoader.EditProblem(onDisk, configPath) is { } problem) return (false, "Not allowed: " + problem, null, null);
        var entries = (onDisk.Watchlist.Entries ?? Array.Empty<WatchlistEntryConfig>()).ToList();
        // The first matching entry wins, so the allow entry goes to the front: it names one exact file and changes nothing for any
        // other program. Behind an older rule for the same path, name or hash it did nothing at all, and the app said "allowed".
        if (entries.Count > 0 && entries[0] is { Enabled: true } first && Same(first, entry))
            return (true, $"{name} is already allowed.", null, null);
        entries.RemoveAll(e => e is not null && Same(e, entry));
        var overruled = entries.FirstOrDefault(e => e is not null && e.Enabled && AlsoNames(e, name, entry));

        entries.Insert(0, entry);
        onDisk.Watchlist.Entries = entries.ToArray();
        ConfigLoader.Save(onDisk, configPath);
        string older = overruled is null ? ""
            : $" It comes before your older {overruled.Action} entry for {overruled.Value}, which no longer applies to this file.";
        return (true, (onDisk.Watchlist.Enabled
            ? $"{name} is allowed {plan.How}.{older} Undo it on the Watchlist tab."
            : $"{name} is allowed {plan.How}, but the watchlist is turned off, so the entry is not in force yet. Turn it on in the Watchlist tab.") + onDisk.SaveNote,
            entry, onDisk);
    }

    /// <summary>
    /// The tooltip of every Allow control: what it does, or why it is off. A process known only by its name cannot be allowed,
    /// because an allow entry by name would cover any program that copies the name.
    /// </summary>
    public static string Hint(bool hasProcess, bool isReplay, string imagePath, string name)
    {
        if (!hasProcess) return "Select a process first.";
        if (isReplay) return "Actions are off during a replay. These processes are not on this machine.";
        string label = Label(imagePath, name);
        if (!Path.IsPathFullyQualified((imagePath ?? "").Trim()))
            return $"Allow is off: BruceEDR knows {label} only by its name, and an allow entry needs the program's full path. " +
                   "Stop one rule for it, or mark it reviewed, instead.";
        if (ProgramHosts.IsHost(name) || ProgramHosts.IsHost(imagePath))
            return $"{label} runs whatever script it is given, so it cannot be allowed as a whole. Stop one rule for it instead.";
        return "Stop scoring this program and take it off the list. Undo it on the Watchlist tab.";
    }

    /// <summary>An older entry of another action that the engine's own matching also applies to the program being allowed.</summary>
    private static bool AlsoNames(WatchlistEntryConfig older, string name, WatchlistEntryConfig allow)
    {
        if (string.Equals(older.Action, "allow", StringComparison.OrdinalIgnoreCase)) return false;
        bool byPath = allow.Match == "path";
        return Watchlist.Compile(new[] { older }).Match(name, byPath ? allow.Value : "", "", byPath ? null : allow.Value) is not null;
    }

    private static WatchlistEntryConfig Allow(string match, string value, string signer, string note) => new()
    {
        Match = match, Value = value, Signer = signer, Action = "allow", Score = 0, Enabled = true, Note = note,
    };

    private static bool Same(WatchlistEntryConfig a, WatchlistEntryConfig b)
        => string.Equals(a.Action, "allow", StringComparison.OrdinalIgnoreCase)
           && string.Equals(a.Match, b.Match, StringComparison.OrdinalIgnoreCase)
           && string.Equals((a.Value ?? "").Trim(), b.Value, StringComparison.OrdinalIgnoreCase)
           && string.Equals((a.Signer ?? "").Trim(), b.Signer, StringComparison.OrdinalIgnoreCase);

    private static string Label(string? imagePath, string? name)
        => !string.IsNullOrWhiteSpace(name) ? name.Trim()
         : Path.GetFileName((imagePath ?? "").Trim()) is { Length: > 0 } file ? file : "this program";
}
