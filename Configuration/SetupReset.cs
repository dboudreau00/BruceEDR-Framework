namespace BruceEDR.Configuration;

/// <summary>
/// "Set up again": puts the choices the set-up screen makes back to how a fresh install starts, without
/// uninstalling. Only those choices move (response mode, monitoring profile and its scores, trusted publishers
/// and, if asked, the trust marks made from the baseline scan and the Allow button). Everything else in the
/// config, such as telemetry paths, the Assistant, API Studio, kernel settings and the operator's own
/// watchlist rules, is left as it is. The config is copied to a dated backup first.
/// </summary>
public static class SetupReset
{
    /// <summary>Written by the baseline scan on every entry it adds.</summary>
    public const string BaselineNoteTag = "[baseline]";

    /// <summary>The start of the note the Dashboard's Allow button writes.</summary>
    public const string DashboardAllowNote = "Allowed from the dashboard";

    /// <param name="SaveNote">What the person should read about the save itself (<see cref="BruceConfig.SaveNote"/>).</param>
    public sealed record Result(string BackupPath, int TrustEntriesRemoved, string SaveNote = "");

    /// <summary>
    /// Resets the set-up choices in <paramref name="configPath"/> and returns where the backup went. Throws if the
    /// config cannot be read or written, having changed nothing.
    /// </summary>
    public static Result Run(string configPath, bool clearTrustMarks, DateTime? now = null)
    {
        // The settings below are set anew on purpose, and a Scout rule stays as typed: a mistake there is no reason to refuse.
        var config = ConfigLoader.LoadToEdit(configPath, "response.mode", "detection.profile", "detection.warnThreshold",
            "detection.quarantineThreshold", BruceConfig.ScoutRulesSetting);

        // Backup first: a failure here must stop everything, so the config is never changed without one.
        string stamp = (now ?? DateTime.Now).ToString("yyyyMMdd-HHmmss");
        string backup = configPath + ".bak-" + stamp;
        for (int i = 2; File.Exists(backup); i++) backup = configPath + ".bak-" + stamp + "-" + i;
        File.Copy(configPath, backup);

        // What a new install starts with: the code defaults, and the profile the shipped config names. The code default
        // profile is Aggressive only so that a config written before profiles keeps behaving as it did.
        var fresh = new BruceConfig();
        var profile = MonitoringProfiles.NewInstall;
        config.Response.Mode = fresh.Response.Mode;
        config.Detection.Profile = profile.Id;
        config.Detection.WarnThreshold = profile.WarnAt;
        config.Detection.QuarantineThreshold = profile.ContainAt;
        config.Allowlist.Publishers = fresh.Allowlist.Publishers;

        int removed = 0;
        if (clearTrustMarks)
        {
            var kept = (config.Watchlist.Entries ?? Array.Empty<WatchlistEntryConfig>())
                .Where(e => !IsTrustMark(e)).ToArray();
            removed = (config.Watchlist.Entries?.Length ?? 0) - kept.Length;
            config.Watchlist.Entries = kept;
        }

        ConfigLoader.Save(config, configPath);
        return new Result(backup, removed, config.SaveNote);
    }

    /// <summary>An entry made by a trust choice (baseline scan, or the Allow button) rather than written by the operator.</summary>
    public static bool IsTrustMark(WatchlistEntryConfig e)
    {
        string note = e.Note ?? "";
        if (note.Contains(BaselineNoteTag, StringComparison.OrdinalIgnoreCase)) return true;
        return string.Equals(e.Action, "allow", StringComparison.OrdinalIgnoreCase)
               && note.Contains(DashboardAllowNote, StringComparison.OrdinalIgnoreCase);
    }
}
