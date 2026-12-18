using System.Globalization;
using System.IO;
using BruceEDR.Configuration;
using BruceEDR.Response;

namespace BruceEDR.Gui.ViewModels;

// Everything under ViewModels/Status is free of WPF types, like ViewModels/ScoutEditor and for the same reason: the test project
// does not reference the WPF app (see BruceEDR.Tests.csproj), so it compiles these files itself. What the window says about the
// PC while this app runs no engine of its own is decided here, where a test can reach it, and MainViewModel only shows it.

/// <summary>What the BruceEDR Windows service is doing, as far as an app without an engine of its own can tell.</summary>
public enum ServiceWatchKind
{
    /// <summary>The service is not running (or not installed): nothing on this PC is being checked by BruceEDR.</summary>
    NotRunning,
    /// <summary>The service runs and its heartbeat is fresh. It writes one only while it is monitoring.</summary>
    Monitoring,
    /// <summary>The service runs, but its heartbeat is old or cannot be read, so this app cannot say it is monitoring.</summary>
    Unconfirmed,
}

/// <summary>Asks Windows whether a service is running. The real one is in Services; the tests use a fake.</summary>
public interface IServiceProbe
{
    /// <summary>True only when the service exists and is in the Running state. Never throws.</summary>
    bool IsRunning(string serviceName);
}

/// <summary>The four facts about the service that come from the config file.</summary>
public sealed record ServiceWatchSettings(string ServiceName, string HeartbeatPath, string FallbackHeartbeatPath, int StaleSeconds, string EventsPath)
{
    /// <summary>
    /// The service's name, where it writes its heartbeat (and the "state" folder beside the agent it falls back to when the
    /// configured folder cannot be trusted), how old a heartbeat may be (the watchdog's own limit), and the file its events go
    /// to. Relative paths are resolved against the agent's folder, as the service resolves them.
    /// </summary>
    public static ServiceWatchSettings From(BruceConfig cfg, string baseDirectory)
    {
        string name = string.IsNullOrWhiteSpace(cfg.Service.ServiceName) ? "BruceEDR" : cfg.Service.ServiceName.Trim();
        string heartbeat = Rooted(cfg.Service.HeartbeatPath, baseDirectory);
        string file = heartbeat.Length > 0 ? Path.GetFileName(heartbeat) : "heartbeat";
        string fallback = Path.Combine(baseDirectory, "state", file.Length > 0 ? file : "heartbeat");
        int stale = Math.Max(cfg.Service.WatchdogStaleSeconds, Math.Max(1, cfg.Service.HeartbeatIntervalSeconds) * 3);
        return new ServiceWatchSettings(name, heartbeat, fallback, stale, Rooted(cfg.Telemetry.JsonlPath, baseDirectory))
        {
            ScansOnVerdict = cfg.Integrations.Scan.ScansOnVerdict,
            MonitorOnly = !cfg.Response.IsEnforcing,
            WarnAt = cfg.Detection.WarnThreshold,
            ContainAt = cfg.Detection.QuarantineThreshold,
            TrustDiscount = Math.Max(0, cfg.Detection.TrustDiscount),
            VaultDirectory = cfg.Response.UseEncryptedVault ? Rooted(cfg.Response.QuarantineVaultPath, baseDirectory) : "",
        };
    }

    /// <summary>Whether the config asks for an antivirus scan on every verdict, for the Dashboard's queue line.</summary>
    public bool ScansOnVerdict { get; init; }

    /// <summary>
    /// The service's response mode, thresholds and trusted-signer discount, from the same config it reads: the Dashboard's rows while
    /// the window follows the service are worded and coloured with the service's numbers, not this app's defaults.
    /// </summary>
    public bool MonitorOnly { get; init; } = true;
    public int WarnAt { get; init; } = 40;
    public int ContainAt { get; init; } = 70;
    public int TrustDiscount { get; init; }

    /// <summary>The service's quarantine vault folder (response.quarantineVaultPath), or "" when the encrypted vault is off.</summary>
    public string VaultDirectory { get; init; } = "";

    /// <summary>What is used when the config cannot be read: the shipped defaults.</summary>
    public static ServiceWatchSettings Default(string baseDirectory) => From(new BruceConfig(), baseDirectory);

    private static string Rooted(string? path, string baseDirectory)
    {
        if (string.IsNullOrWhiteSpace(path)) return "";
        try { return Path.IsPathRooted(path) ? Path.GetFullPath(path) : Path.GetFullPath(Path.Combine(baseDirectory, path)); }
        catch (Exception) { return path; }
    }
}

/// <summary>
/// What every part of the window says while this app runs no engine: the dashboard's empty state, the status word, the tray,
/// and the line after Stop. One value, so they cannot disagree.
/// </summary>
public sealed record ServiceWatchState(ServiceWatchKind Kind, string ServiceName, string Headline, string Detail, string Short,
    string IdleSentence, string TrayLine, string EventsPath)
{
    public bool ServiceRunning => Kind != ServiceWatchKind.NotRunning;
    public bool HasDetail => Detail.Length > 0;
    /// <summary>The state in a few words for the rail card and the health chip, where the full <see cref="Short"/> does not fit.</summary>
    public string RailShort => Kind == ServiceWatchKind.Unconfirmed ? "Monitoring unconfirmed" : Short;

    /// <summary>The Dashboard's health row while the service runs (suspensions on record, the antivirus queue); null while it does not.</summary>
    public DashboardHealth? Health { get; init; }
    /// <summary>True when there is an events file to point at (the service runs and the config names one).</summary>
    public bool CanShowEvents => ServiceRunning && EventsPath.Length > 0;

    /// <summary>
    /// The line under an empty list on Live events, API surface and the Network map while no engine runs here. "No events yet" on
    /// its own read as "nothing has happened", which the app cannot know. While the service runs, the window follows its event log:
    /// what it writes from now on reaches the Dashboard and Live events, and the endpoints it sees stay with it.
    /// </summary>
    public string EmptyListNote => !ServiceRunning
        ? "Nothing is being monitored, so nothing will appear here. Set up and start, or replay a recorded attack."
        : EventsPath.Length == 0
            ? Headline + " Its config names no events file (telemetry.jsonlPath), so nothing it finds can be shown in this window."
            : Headline + " What it writes from now on appears on the Dashboard and on Live events; the network endpoints it sees are " +
              "not shown in this window. Its earlier events are in " + EventsPath + ".";

    /// <summary>Nothing runs: the words the window used before it looked at the service.</summary>
    public static readonly ServiceWatchState NotRunning = new(ServiceWatchKind.NotRunning, "BruceEDR",
        "Not monitoring. Nothing is being checked.", "", "Not monitoring", "Nothing is being monitored.", "BruceEDR: not monitoring", "");
}

public static class ServiceWatch
{
    /// <summary>
    /// The words for a service state. "Not monitoring. Nothing is being checked." is true of this app on its own and false of
    /// the PC while the service monitors it, which is how a default install runs: the dashboard said it while the service was
    /// watching every process (issue 67). The heartbeat decides between "monitoring" and "running": the service writes it only
    /// while it is monitoring, and stops when it has gone blind.
    /// </summary>
    public static ServiceWatchState Describe(bool serviceRunning, TimeSpan? heartbeatAge, ServiceWatchSettings s)
    {
        if (!serviceRunning) return ServiceWatchState.NotRunning;
        string name = s.ServiceName;
        string events = s.EventsPath.Length > 0
            ? $"The service writes what it finds, and its own errors, to {s.EventsPath}."
            : "The service's config names no events file (telemetry.jsonlPath), so its findings go only to the outputs set up there.";

        string follows = s.EventsPath.Length > 0
            ? "This window runs no engine of its own while the service does the monitoring: it follows the service's event log, so " +
              "what the service finds from now on appears here, on Live events and as a notification. The service owns those processes, " +
              "so Suspend, Release and End stay with it. "
            : "This window runs no engine of its own while the service does the monitoring. ";
        if (heartbeatAge is { } age && age <= TimeSpan.FromSeconds(s.StaleSeconds))
            return new ServiceWatchState(ServiceWatchKind.Monitoring, name,
                $"The {name} service is monitoring this PC.",
                follows + events + " Scout runs are on the Scout tab.",
                "Service is monitoring",
                $"The {name} service is monitoring this PC.",
                "BruceEDR: the service is monitoring",
                s.EventsPath);

        string why = heartbeatAge is { } old
            ? $"Its last heartbeat is {Span(old)} old. A service that is monitoring writes one every few seconds and stops writing it " +
              "when it can no longer see what happens on the PC; the watchdog then restarts it."
            : $"Its heartbeat could not be read ({(s.HeartbeatPath.Length > 0 ? s.HeartbeatPath : "service.heartbeatPath is empty")}), " +
              "so this app cannot tell whether it is monitoring. A service that has only just started writes its first heartbeat within a few seconds.";
        return new ServiceWatchState(ServiceWatchKind.Unconfirmed, name,
            $"The {name} service is running, but this app cannot confirm that it is monitoring.",
            why + " " + follows + events,
            "Service running, monitoring not confirmed",
            $"The {name} service is running, but this app cannot confirm that it is monitoring.",
            "BruceEDR: service running, monitoring not confirmed",
            s.EventsPath);
    }

    /// <summary>
    /// Asks the probe and reads the heartbeat, and while the service runs, the Dashboard's health row through
    /// <paramref name="health"/> (null leaves it out). Reads only; safe to call from any thread.
    /// </summary>
    public static ServiceWatchState Read(ServiceWatchSettings s, IServiceProbe probe, DateTimeOffset now, Func<DashboardHealth>? health = null)
    {
        bool running;
        try { running = probe.IsRunning(s.ServiceName); }
        catch (Exception) { running = false; }
        if (!running) return ServiceWatchState.NotRunning;
        // The newer of the two: the service uses the fallback only when it refused the configured folder, and an old file may
        // still lie in the one it does not use.
        var ages = new[] { HeartbeatAge(s.HeartbeatPath, now), HeartbeatAge(s.FallbackHeartbeatPath, now) };
        TimeSpan? age = ages.Where(a => a is not null).OrderBy(a => a!.Value).FirstOrDefault();
        var state = Describe(true, age, s);
        if (health is null) return state;
        DashboardHealth row;
        // A record that cannot be read is said on the row, never shown as "0 suspensions on record".
        try { row = health(); }
        catch (Exception) { row = ServiceHealth(null, null, s.ScansOnVerdict); }
        return state with { Health = row };
    }

    /// <summary>What the row says when the record of suspended processes cannot be read from this app.</summary>
    public const string UnreadableRecord = "The record of suspended processes could not be read from this app.";

    /// <summary>
    /// The Dashboard's health row while the service is the engine (issue 88). It used to come only from this app's own engine, so
    /// with the service monitoring the Dashboard said nothing about suspensions on record, even when some existed. The service keeps
    /// the same record (suspended.json under ProgramData) and the antivirus bridge's queue is the same whoever the engine is, so both
    /// are read from their files: <paramref name="record"/> is null when the record cannot be read from here, and the row says so.
    /// </summary>
    public static DashboardHealth ServiceHealth((int Records, int PendingReview)? record, (int Pending, long Dropped)? queue, bool automatic,
        bool bridgeInstalled = true)
        => new(record is { } r ? new RecoveryHealth(r.Records, r.PendingReview, null) : new RecoveryHealth(0, 0, UnreadableRecord),
               queue, automatic) { BridgeInstalled = bridgeInstalled };

    /// <summary>
    /// How long ago the heartbeat was written: the Unix time the file holds, or the file's own write time when the content
    /// cannot be parsed (the service rewrites it in place, so a read can land in the middle of a write). Null when there is no
    /// file or it cannot be read. Never creates or changes anything.
    /// </summary>
    public static TimeSpan? HeartbeatAge(string path, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (!File.Exists(path)) return null;
                string text;
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var reader = new StreamReader(stream))
                    text = reader.ReadToEnd().Trim();
                DateTimeOffset written = long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long unix)
                    ? DateTimeOffset.FromUnixTimeSeconds(unix)
                    : new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero);
                var age = now - written;
                return age < TimeSpan.Zero ? TimeSpan.Zero : age;
            }
            catch (Exception)
            {
                Thread.Sleep(40);
            }
        }
        return null;
    }

    private static string Span(TimeSpan t)
        => t.TotalDays >= 1 ? Count((int)t.TotalDays, "day")
         : t.TotalHours >= 1 ? Count((int)t.TotalHours, "hour")
         : t.TotalMinutes >= 1 ? Count((int)t.TotalMinutes, "minute")
         : Count(Math.Max(1, (int)Math.Round(t.TotalSeconds)), "second");

    private static string Count(int n, string unit) => n.ToString(CultureInfo.InvariantCulture) + " " + unit + (n == 1 ? "" : "s");
}
