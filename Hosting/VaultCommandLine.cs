using System.Globalization;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Response;

namespace BruceEDR.Hosting;

/// <summary>
/// <c>BruceEDR.exe --vault list</c> and <c>--vault restore &lt;id&gt; [--force]</c>: the quarantine vault with no engine running (U12).
/// In enforce mode containment moves a flagged process's staged files into the vault; after a false positive they had to be restored
/// from the console agent, which cannot start while the app or the service monitors. This takes the one-engine lock for as long as it
/// works, so no engine starts meanwhile, and refuses while an engine holds it: that engine holds the vault, and the app's inspector
/// restores from it. A restore puts the file back where it was and never replaces a file that is there now, unless
/// <c>--force</c> moves that file aside first.
/// </summary>
public static class VaultCommandLine
{
    public static int Run(string configPath, IReadOnlyList<string> args, TextWriter output)
        => Run(configPath, args, output, EngineGuard.MachineWideName);

    /// <summary>Test seam: the lock's name is the test's own.</summary>
    internal static int Run(string configPath, IReadOnlyList<string> args, TextWriter output, string guardName)
    {
        string verb = (LaunchModes.Value(args, "--vault") ?? "").Trim().ToLowerInvariant();
        if (verb is not ("list" or "restore"))
        {
            output.WriteLine($"'--vault {verb}' is not something the vault does: use --vault list or restore, for example --vault list, or --vault restore <id>.");
            return 2;
        }
        bool restore = verb == "restore";
        BruceConfig config;
        // Strict: a config that does not parse must not send this to the default vault folder instead of the configured one.
        try { config = ConfigLoader.Load(configPath); }
        catch (Exception ex)
        {
            output.WriteLine(ConfigPreflight.Describe(configPath, ex));
            return 1;
        }
        string folder = Path.GetFullPath(Composition.ResolvePath(config.Response.QuarantineVaultPath));
        // What the vault took while it was on stays in it, and switching it off is what one does after a false positive.
        if (!config.Response.UseEncryptedVault)
        {
            if (!Directory.Exists(folder))
            {
                output.WriteLine("The encrypted quarantine vault is off in the config (response.useEncryptedVault), so containment keeps nothing in it.");
                return restore ? 1 : 0;
            }
            output.WriteLine("The encrypted quarantine vault is switched off now (response.useEncryptedVault): no new file is put into it.");
        }

        using var guard = EngineGuard.TryAcquire(EngineHolder.Cleanup, out _, guardName);
        if (guard is null)
        {
            output.WriteLine("Nothing was read from the vault. " + HeldBy(EngineGuard.CurrentHolder(guardName)));
            return 2;
        }

        // A vault that was never created is empty: listing it must not create its folder and key.
        if (!Directory.Exists(folder))
        {
            output.WriteLine(restore
                ? $"The quarantine vault {folder} has no item with that id: containment has not moved anything there. Nothing was restored."
                : $"The quarantine vault {folder} is empty: containment has not moved anything there.");
            return restore ? 1 : 0;
        }

        QuarantineVault vault;
        try { vault = new QuarantineVault(folder); }
        catch (Exception ex)
        {
            output.WriteLine($"The quarantine vault {folder} could not be opened: {ex.Message}");
            return 1;
        }
        using (vault)
        {
            if (!restore) return List(vault, folder, output);
            string id = LaunchModes.Value(args, "restore") ?? "";
            bool force = args.Any(a => string.Equals(a, "--force", StringComparison.OrdinalIgnoreCase));
            return Restore(vault, id, force, output);
        }
    }

    private static int List(QuarantineVault vault, string folder, TextWriter output)
    {
        var entries = vault.List();
        if (entries.Count == 0)
        {
            output.WriteLine($"The quarantine vault {folder} is empty.");
            return 0;
        }
        output.WriteLine($"The quarantine vault {folder} holds {entries.Count} item(s), oldest first:");
        foreach (var e in entries)
        {
            output.WriteLine($"  {e.Id}");
            output.WriteLine($"      from     {e.OriginalPath} ({Size(e.OriginalSize)})");
            output.WriteLine($"      taken    {e.QuarantinedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} from pid {e.Pid} {e.ProcessName}" +
                             (e.Reason.Length > 0 ? $": {e.Reason}" : ""));
            if (e.Restored)
                output.WriteLine($"      restored {e.RestoredUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "before"} (the vault keeps its copy)");
        }
        output.WriteLine("To put one back where it was: BruceEDR.exe --vault restore <id>   (from an administrator prompt, with no engine monitoring)");
        return 0;
    }

    private static int Restore(QuarantineVault vault, string id, bool force, TextWriter output)
    {
        if (vault.Get(id) is not { } entry)
        {
            output.WriteLine("The vault has no item with that id. Nothing was restored. BruceEDR.exe --vault list shows the ids.");
            return 1;
        }
        string target = entry.OriginalPath;
        string? aside = null;
        if (File.Exists(target) || Directory.Exists(target))
        {
            if (!force)
            {
                output.WriteLine($"Nothing was restored: a file is already at {target}. Move it away first, or add --force to move it aside " +
                                 "(beside it, with .before-restore- and the time added to its name) and put the vaulted file back.");
                return 1;
            }
            // Moved aside, never deleted: it may be a clean replacement or evidence. Not through a link (the folder is usually one a
            // standard user controls), and put back if the restore then fails.
            if (BruceEDR.Security.SafePaths.FindLink(target) is { } link)
            {
                output.WriteLine($"Nothing was restored: {link} is a link (a junction or symbolic link), which is not followed.");
                return 1;
            }
            aside = target + ".before-restore-" + DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
            try { File.Move(target, aside); }
            catch (Exception ex)
            {
                output.WriteLine($"Nothing was restored: the file at {target} could not be moved aside ({ex.Message}).");
                return 1;
            }
        }

        if (!vault.Restore(entry.Id, target, out string error))
        {
            if (aside is not null)
            {
                try { File.Move(aside, target); }
                catch { output.WriteLine($"The file that was at {target} is now at {aside}."); }
            }
            output.WriteLine($"Nothing was restored: {error}");
            return 1;
        }
        if (aside is not null) output.WriteLine($"Moved the file that was at {target} to {aside}.");
        output.WriteLine($"Restored {target} from the vault (item {entry.Id}, {Size(entry.OriginalSize)}; its SHA-256 matches the one recorded when it was taken)." +
                         (error.Length > 0 ? " Note: " + error : ""));
        return 0;
    }

    /// <summary>Why the vault cannot be used now, and where to go instead, by who holds the one-engine lock.</summary>
    internal static string HeldBy(EngineHolder? holder) => holder switch
    {
        EngineHolder.DesktopApp => "The BruceEDR app is monitoring this PC and holds the vault: restore the file from the app (select the " +
                                   "process on the Dashboard, then Restore files in its inspector), or press Stop monitoring there and run this again.",
        EngineHolder.Service => "The BruceEDR service is monitoring this PC and holds the vault. Stop it first, from an administrator prompt: " +
                                "schtasks /End /TN BruceEDRWatchdog, then sc stop BruceEDR. Then run this again.",
        EngineHolder.Console => "A BruceEDR console agent is monitoring this PC and holds the vault: use vault restore <id> <path> in that " +
                                "console, or type quit there and run this again.",
        EngineHolder.Cleanup => "A BruceEDR clean-up, purge or vault command is running. Wait for it to finish, then run this again.",
        _ => "A BruceEDR engine is monitoring this PC and holds the vault. Stop it, then run this again."
    };

    private static string Size(long bytes)
        => bytes >= 1L << 20 ? $"{bytes / (1L << 20)} MB" : bytes >= 1024 ? $"{bytes / 1024} KB" : bytes == 1 ? "1 byte" : $"{bytes} bytes";
}
