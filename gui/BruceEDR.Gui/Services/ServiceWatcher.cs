using System.IO;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Gui.ViewModels;

namespace BruceEDR.Gui.Services;

/// <summary>The real answer to "is the service running": the Windows service control manager. Reads only.</summary>
internal sealed class WindowsServiceProbe : IServiceProbe
{
    public bool IsRunning(string serviceName)
    {
        try
        {
            using var sc = new System.ServiceProcess.ServiceController(string.IsNullOrWhiteSpace(serviceName) ? "BruceEDR" : serviceName);
            return sc.Status == System.ServiceProcess.ServiceControllerStatus.Running;
        }
        catch (Exception) { return false; }   // no such service, or no permission to ask: not running as far as this app can tell
    }
}

/// <summary>
/// Reads what the BruceEDR service is doing for the window that runs no engine of its own (see <see cref="ServiceWatch"/>).
/// The config is read again only when the file has changed, so a poll every few seconds costs one service query and a few small
/// file reads (the heartbeat, and while the service runs the suspension record and the antivirus bridge's status). It starts
/// nothing, stops nothing and writes nothing.
/// </summary>
internal sealed class ServiceWatcher
{
    private readonly string _configPath;
    private readonly IServiceProbe _probe = new WindowsServiceProbe();
    private readonly object _gate = new();
    private ServiceWatchSettings? _settings;
    private DateTime _settingsStampUtc;

    public ServiceWatcher(string configPath) => _configPath = configPath;

    /// <summary>True while the window's own engine holds, takes or lets go of the engine lock, so that it is not named as another one.</summary>
    public Func<bool> RunsEngineHere { get; init; } = () => false;

    /// <summary>The state now, with the Dashboard's health row while the service runs. Safe on any thread; never throws.</summary>
    public ServiceWatchState Read()
    {
        try
        {
            var s = Settings();
            // Read-only file reads: the record of suspended processes, the antivirus bridge's status file, and whether the bridge is installed.
            return ServiceWatch.Read(s, _probe, DateTimeOffset.UtcNow,
                otherEngine: () => RunsEngineHere() ? null : EngineGuard.CurrentHolder(),
                health: () => ServiceWatch.ServiceHealth(BruceEDR.Response.SuspendLedger.Peek(), BruceEDR.Security.AvBridgeNotice.Queue(), s.ScansOnVerdict,
                    BridgeCommand.Installed));
        }
        catch (Exception ex)
        {
            AppLog.Error("service state", ex);
            return ServiceWatchState.NotRunning;
        }
    }

    /// <summary>
    /// What the config says about the service (its events file, mode, thresholds, vault), read again only when the file changed.
    /// The window follows the service's log with it. Safe on any thread; never throws.
    /// </summary>
    public ServiceWatchSettings Current()
    {
        try { return Settings(); }
        catch (Exception ex)
        {
            AppLog.Error("service settings", ex);
            return ServiceWatchSettings.Default(AppContext.BaseDirectory);
        }
    }

    private ServiceWatchSettings Settings()
    {
        lock (_gate)
        {
            DateTime stamp;
            try { stamp = File.GetLastWriteTimeUtc(_configPath); }
            catch (Exception) { stamp = default; }
            if (_settings is not null && stamp == _settingsStampUtc) return _settings;
            try { _settings = ServiceWatchSettings.From(ConfigLoader.Load(_configPath), AppContext.BaseDirectory); }
            catch (Exception)
            {
                // A config that does not parse is reported on the set-up screen; here the shipped defaults still find the service.
                _settings = ServiceWatchSettings.Default(AppContext.BaseDirectory);
            }
            _settingsStampUtc = stamp;
            return _settings;
        }
    }
}
