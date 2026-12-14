using System.Diagnostics;
using BruceEDR.Configuration;
using BruceEDR.Hosting;

namespace BruceEDR.Companions;

/// <summary>Everything that names one companion: its short name, its Windows service, its program.</summary>
public sealed record CompanionDescriptor(string Name, string ServiceName, string DisplayName, string Description, string ExeName)
{
    /// <summary>True when the companion follows the core's event stream (Scout does not need to).</summary>
    public bool Subscribes { get; init; } = true;

    /// <summary>The installer feature that carries this companion, for the sentence that says what to add when it is missing.</summary>
    public string Feature { get; init; } = "";
}

/// <summary>
/// Installs and removes a companion's Windows service through sc.exe, the way the core does it (<see cref="ServiceControl"/>): the
/// program must live where a standard user cannot write, the service runs as LocalSystem and starts automatically a little after
/// the core (delayed), and the service manager restarts it after 5 seconds, then 30 seconds, then 5 minutes, counting failures
/// from the last day. There is no scheduled task: the recovery actions are the watchdog. A hard dependency on the core service is
/// left out on purpose: a companion must keep working when the core is stopped (Scout's tripwires do not need it).
/// </summary>
public sealed class CompanionServiceInstaller
{
    /// <summary>Runs a tool and returns its exit code and what it printed. Tests pass a recorder.</summary>
    public delegate (int Code, string Output) ToolRunner(string tool, string[] arguments);

    private const int ErrorServiceExists = 1073;
    private const int ErrorServiceDoesNotExist = 1060;
    private const int ErrorServiceAlreadyRunning = 1056;
    private const int StateStopped = 1;
    private const int StateRunning = 4;

    private readonly ToolRunner _run;
    private readonly TextWriter _out;
    private readonly TextWriter _err;
    private readonly Func<TimeSpan, bool> _waitCheck;

    public CompanionServiceInstaller(TextWriter output, TextWriter error, ToolRunner? runner = null, Func<TimeSpan, bool>? waitCheck = null)
    {
        _out = output;
        _err = error;
        _run = runner ?? RunTool;
        _waitCheck = waitCheck ?? (_ => true);
    }

    /// <summary>The sc.exe calls that create (or, when the service exists, update) the service, in order. Public so the test can read them.</summary>
    public static IReadOnlyList<string[]> CreateCommands(CompanionDescriptor d, string exe, string configPath, bool alreadyExists)
    {
        string binPath = $"\"{exe}\" --config \"{configPath}\"";
        var commands = new List<string[]>
        {
            alreadyExists
                ? new[] { "config", d.ServiceName, "binPath=", binPath, "start=", "delayed-auto", "DisplayName=", d.DisplayName }
                : new[] { "create", d.ServiceName, "binPath=", binPath, "start=", "delayed-auto", "DisplayName=", d.DisplayName },
            new[] { "description", d.ServiceName, d.Description },
            // Restart after 5 s, then 30 s, then 5 min, and forget the count after a day.
            new[] { "failure", d.ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/30000/restart/300000" },
            // Also when the program ends with a failing exit code and not only when it crashes.
            new[] { "failureflag", d.ServiceName, "1" }
        };
        return commands;
    }

    public int Install(CompanionDescriptor d, string exe, string configPath)
    {
        string fileName = Path.GetFileName(exe).ToLowerInvariant();
        if (string.IsNullOrEmpty(exe) || fileName is "dotnet.exe" or "dotnet")
        {
            _err.WriteLine($"Install needs the published {d.ExeName}, not 'dotnet {d.ExeName}'. Run it from the BruceEDR folder.");
            return 1;
        }
        // A service runs as LocalSystem from wherever its path points: a program in a folder a standard user can write is a SYSTEM shell for them.
        if (!ServiceControl.IsProtectedInstallLocation(exe, out string why))
        {
            _err.WriteLine($"Refusing to install a SYSTEM service from '{Path.GetDirectoryName(exe)}': {why}");
            _err.WriteLine(@"Install the BruceEDR package (it puts the companions under Program Files) and run --install from there.");
            return 1;
        }
        string fullConfig = Path.GetFullPath(configPath);
        if (ConfigLoader.TrustProblem(fullConfig) is { } configProblem)
        {
            _err.WriteLine($"Refusing to install: {configProblem}");
            _err.WriteLine("A standard user who can change that file controls what the SYSTEM service does. Use the config beside the BruceEDR exe under Program Files, and pass --config again.");
            return 1;
        }

        bool exists = QueryState(d.ServiceName) is not null;
        int rc = 0;
        foreach (var args in CreateCommands(d, exe, fullConfig, exists))
        {
            var (code, output) = _run("sc", args);
            if (!string.IsNullOrWhiteSpace(output)) _out.WriteLine(output.Trim());
            if (code != 0 && args[0] is "create" or "config") { rc = code; break; }
            if (code != 0) rc |= code;
        }
        if (rc != 0)
        {
            _out.WriteLine($"Service '{d.ServiceName}' could not be set up (sc exit {rc}); see the sc output above.");
            return rc;
        }

        int start = StartService(d.ServiceName);
        bool running = start == 0 && WaitForState(d.ServiceName, StateRunning, TimeSpan.FromSeconds(30));
        _out.WriteLine(running
            ? $"Service '{d.ServiceName}' installed and running. It starts a little after the core at every boot, and Windows restarts it if it stops."
            : $"Service '{d.ServiceName}' installed but NOT running (sc start exit {start}). The reason is in {d.Name}'s log and in Event Viewer > Windows Logs > Application. Fix it, then run: sc start {d.ServiceName}");
        return running ? 0 : start != 0 ? start : 1;
    }

    // Repair replaces the binaries, but the existing service registration stays.
    // Remember only a running service so a deliberately stopped one stays stopped.
    public int Repair(CompanionDescriptor d, bool resume)
    {
        using var state = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\BruceEDR\Repair");
        if (resume)
        {
            if (state.GetValue(d.ServiceName) is not 1) return 0;
            int result = StartService(d.ServiceName);
            if (result == 0) state.DeleteValue(d.ServiceName, false);
            return result;
        }
        state.DeleteValue(d.ServiceName, false);
        if (QueryState(d.ServiceName) != StateRunning) return 0;
        state.SetValue(d.ServiceName, 1);
        _run("sc", new[] { "stop", d.ServiceName });
        return WaitForState(d.ServiceName, StateStopped, TimeSpan.FromSeconds(20)) ? 0 : 1;
    }

    public int Uninstall(CompanionDescriptor d)
    {
        if (QueryState(d.ServiceName) == StateRunning)
        {
            _run("sc", new[] { "stop", d.ServiceName });
            if (!WaitForState(d.ServiceName, StateStopped, TimeSpan.FromSeconds(20)))
                ForceKill(d.ServiceName);
        }
        var (rc, output) = _run("sc", new[] { "delete", d.ServiceName });
        if (!string.IsNullOrWhiteSpace(output)) _out.WriteLine(output.Trim());
        if (rc == ErrorServiceDoesNotExist)
        {
            _out.WriteLine($"Service '{d.ServiceName}' is not installed; nothing to remove.");
            return 0;
        }
        _out.WriteLine(rc == 0 ? $"Service '{d.ServiceName}' removed." : $"Service '{d.ServiceName}' could not be removed (sc exit {rc}).");
        return rc;
    }

    private int StartService(string service)
    {
        var (rc, output) = _run("sc", new[] { "start", service });
        if (!string.IsNullOrWhiteSpace(output)) _out.WriteLine(output.Trim());
        return rc == ErrorServiceAlreadyRunning ? 0 : rc;
    }

    private int? QueryState(string service)
    {
        var (rc, output) = _run("sc", new[] { "query", service });
        return rc != 0 || string.IsNullOrEmpty(output) ? null : ServiceControl.ParseServiceState(output);
    }

    private bool WaitForState(string service, int target, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            if (QueryState(service) == target) return true;
            if (!_waitCheck(sw.Elapsed)) break;
            Thread.Sleep(500);
        }
        return QueryState(service) == target;
    }

    private void ForceKill(string service)
    {
        var (rc, output) = _run("sc", new[] { "queryex", service });
        if (rc != 0 || string.IsNullOrEmpty(output)) return;
        foreach (var line in output.Split('\n'))
        {
            int idx = line.IndexOf("PID", StringComparison.OrdinalIgnoreCase);
            if (idx < 0) continue;
            int colon = line.IndexOf(':', idx);
            if (colon >= 0 && int.TryParse(line[(colon + 1)..].Trim(), out int pid) && pid > 0)
                _run("taskkill", new[] { "/F", "/PID", pid.ToString() });
            return;
        }
    }

    private static (int Code, string Output) RunTool(string tool, string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(tool)
            {
                CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p is null) return (-1, "");
            string output = p.StandardOutput.ReadToEnd();
            string error = p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            return (p.HasExited ? p.ExitCode : -1, output + error);
        }
        catch (Exception ex) { return (-1, $"{tool} failed: {ex.Message}"); }
    }
}
