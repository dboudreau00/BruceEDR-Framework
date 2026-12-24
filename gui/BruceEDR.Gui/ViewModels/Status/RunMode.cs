using System.IO;
using System.Windows.Input;

namespace BruceEDR.Gui.ViewModels;

// Plain C#, no WPF types: compiled into the test project (see BruceEDR.Tests.csproj) and run there against a fake runner. Nothing in
// this file starts a program: IAgentRunner does, and the tests never give it a real one.

/// <summary>What running the agent gave: its exit code, and what it printed when that could be read.</summary>
public sealed record AgentRun(int ExitCode, string Output);

/// <summary>
/// Starts the installed agent (BruceEDR.exe) with arguments and waits for it. The real one is Services/AgentRunner.cs; tests use a fake.
/// </summary>
public interface IAgentRunner
{
    /// <param name="elevate">Ask Windows for administrator rights first, with its normal prompt. What the agent prints cannot be read then.</param>
    AgentRun Run(string exe, IReadOnlyList<string> arguments, bool elevate, TimeSpan timeout);
}

/// <summary>What installing the service came to, in words for the card.</summary>
public sealed record ServiceInstallOutcome(bool Ok, string Message);

/// <summary>
/// "Monitor even when this app is closed" (usage review U6): runs <c>BruceEDR.exe --install</c>, the agent beside this app, which
/// registers the BruceEDR service and its watchdog task and starts it. The service runs that program as SYSTEM, so it is refused unless
/// only administrators can change it and it is a plain file, not a link (the agent refuses such a place too). Fail closed: a check that
/// cannot be made is a refusal.
/// </summary>
public sealed class ServiceInstaller
{
    public const string AgentExe = "BruceEDR.exe";

    /// <summary>The exit code the runner reports when the administrator prompt was answered No (ERROR_CANCELLED).</summary>
    public const int ElevationDeclined = 1223;

    /// <summary>How long --install may take: it waits up to 30 seconds for the service to start, and creates the watchdog task.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromMinutes(2);

    private readonly IAgentRunner _runner;
    private readonly bool _elevated;
    private readonly Func<string, bool> _exists;
    private readonly Func<string, string?> _findLink;
    private readonly Func<string, string?> _writeRisk;

    /// <param name="elevated">This app runs as administrator (it asks to, in its manifest); otherwise Windows is asked first.</param>
    /// <param name="writeRisk">Why a standard user could change the program at this path, or null when only administrators can.</param>
    /// <param name="findLink">The link on the way to the path (a junction, a symbolic link), or null.</param>
    public ServiceInstaller(IAgentRunner runner, bool elevated, Func<string, string?> writeRisk, Func<string, string?> findLink,
        Func<string, bool>? exists = null)
    {
        _runner = runner;
        _elevated = elevated;
        _writeRisk = writeRisk;
        _findLink = findLink;
        _exists = exists ?? File.Exists;
    }

    /// <summary>The agent beside this app, or why it may not be run.</summary>
    public (string? Agent, string Refusal) FindAgent(string appDirectory)
    {
        string agent = Path.Combine(appDirectory, AgentExe);
        bool exists;
        try { exists = _exists(agent); }
        catch (Exception) { exists = false; }
        if (!exists)
            return (null, $"BruceEDR.exe was not found beside this app ({appDirectory}), so the service cannot be installed from here. " +
                          "Install BruceEDR with its installer (the MSI), which puts both in Program Files.");
        string? link, risk;
        try
        {
            link = _findLink(agent);
            risk = link is null ? _writeRisk(agent) : null;
        }
        catch (Exception ex) { return (null, $"BruceEDR.exe was not run: its permissions could not be read ({ex.GetType().Name})."); }
        if (link is not null)
            return (null, $"BruceEDR.exe was not run: {link} is a link, not a plain file, and the service would run what it points at as SYSTEM.");
        if (risk is not null)
            return (null, $"BruceEDR.exe was not run: a standard user could replace it ({risk}), and the service runs it as SYSTEM. " +
                          "Install BruceEDR with its installer so it sits in Program Files.");
        return (agent, "");
    }

    /// <summary>The same config file the app uses, so the service runs with the mode and rules set here.</summary>
    public static IReadOnlyList<string> Arguments(string configPath)
        => new[] { "--install", "--no-pause", "--config", configPath };

    public ServiceInstallOutcome Install(string appDirectory, string configPath)
    {
        var (agent, refusal) = FindAgent(appDirectory);
        if (agent is null) return new ServiceInstallOutcome(false, refusal);
        AgentRun run;
        try { run = _runner.Run(agent, Arguments(configPath), elevate: !_elevated, Timeout); }
        catch (Exception ex) { return new ServiceInstallOutcome(false, "BruceEDR.exe --install could not be started: " + ex.Message); }
        return Outcome(run, outputRead: _elevated);
    }

    /// <summary>The agent's answer in words. Its own summary ("installed and running", or why not) is quoted when it could be read.</summary>
    public static ServiceInstallOutcome Outcome(AgentRun run, bool outputRead)
    {
        string said = Said(run.Output);
        if (run.ExitCode == 0)
            return new ServiceInstallOutcome(true,
                "The BruceEDR service is installed and running. It monitors this PC from Windows start-up, also when this app is closed, " +
                "and this app now shows what it finds." + (said.Length > 0 ? " BruceEDR.exe said: " + said : ""));
        if (run.ExitCode == ElevationDeclined)
            return new ServiceInstallOutcome(false, "Nothing was installed: Windows was not given administrator rights (the prompt was answered No).");
        return new ServiceInstallOutcome(false,
            $"The service was not installed, or did not start (BruceEDR.exe --install ended with code {run.ExitCode})." +
            (said.Length > 0 ? " It said: " + said
             : outputRead ? "" : " What it said could not be read from here; Event Viewer, Windows Logs, Application, source BruceEDR, has the reason."));
    }

    /// <summary>The agent's lines as one paragraph, cut to a length a card can hold.</summary>
    private static string Said(string? output)
    {
        string text = string.Join(" ", (output ?? "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0));
        return text.Length <= 600 ? text : text[..597] + "...";
    }
}

/// <summary>
/// The card on the set-up page and in Settings, "When BruceEDR monitors": monitoring from this app runs while the app is open (closing
/// asks first), and "Monitor even when this app is closed" installs the service (<see cref="ServiceInstaller"/>). The window lends it
/// what only a window has: the question, stopping its own engine, and reading the service's state again.
/// </summary>
public sealed class RunModeViewModel : ScoutObservable
{
    private readonly ServiceInstaller _installer;
    private readonly string _appDirectory;
    private readonly string _configPath;

    public RunModeViewModel(ServiceInstaller installer, string appDirectory, string configPath)
    {
        _installer = installer;
        _appDirectory = appDirectory;
        _configPath = configPath;
        InstallCommand = new ScoutCommand(() => _ = InstallAsync(), () => CanInstall);
        CheckCommand = new ScoutCommand(() => _ = CheckAsync(), () => CanCheck);
    }

    // -------------------------------------------------------------- Check this PC (usage review U18)
    /// <summary>Runs the doctor's read-only checks (<see cref="PcCheck"/>); called off the calling thread. Null: the button is off.</summary>
    public Func<PcCheckReport>? RunCheck { get; set; }
    /// <summary>Shows the findings with their fixes (a dialog card in the window).</summary>
    public Func<PcCheckReport, Task>? ShowReport { get; set; }

    public ICommand CheckCommand { get; }

    private bool _isChecking;
    public bool IsChecking
    {
        get => _isChecking;
        private set
        {
            if (!Set(ref _isChecking, value)) return;
            OnPropertyChanged(nameof(CanCheck));
            OnPropertyChanged(nameof(CheckHint));
            ((ScoutCommand)CheckCommand).Raise();
        }
    }

    public bool CanCheck => !_isChecking && RunCheck is not null;

    public string CheckHint => _isChecking
        ? "Checking this PC..."
        : "The same read-only checks as BruceEDR.exe --doctor: rights, the config, folders, the service, event tracing, the antivirus. " +
          "Each finding comes with what to do. Nothing is started or changed.";

    private string _checkMessage = "";
    /// <summary>The verdict of the last check; "" before one.</summary>
    public string CheckMessage { get => _checkMessage; private set => Set(ref _checkMessage, value); }

    /// <summary>Runs the checks off the calling thread and shows the report.</summary>
    public async Task CheckAsync()
    {
        if (!CanCheck || RunCheck is not { } run) return;
        IsChecking = true;
        CheckMessage = "Checking this PC...";
        try
        {
            var report = await Task.Run(run);
            CheckMessage = "Last check: " + report.Summary;
            if (ShowReport is { } show) await show(report);
        }
        catch (Exception ex) { CheckMessage = "The checks could not be run: " + ex.Message; }
        finally { IsChecking = false; }
    }

    /// <summary>Asks before anything happens; null or false is "no" (fail closed).</summary>
    public Func<bool, Task<bool>>? Confirm { get; set; }
    /// <summary>
    /// Writes what is chosen on the set-up page to the config the service is about to read. Null when it is in the file (or that page is
    /// not open), else why it was not saved: then nothing is installed, or the service would run without it.
    /// </summary>
    public Func<string?>? SaveChoices { get; set; }
    /// <summary>Stops this app's engine and waits until it has let go; false when it still runs (its suspended-process check was cancelled).</summary>
    public Func<Task<bool>>? StopEngine { get; set; }
    /// <summary>Starts this app's engine again after an install that failed; false when it does not run then.</summary>
    public Func<Task<bool>>? StartEngine { get; set; }
    /// <summary>Reads the service's state again, so the window follows the service once it runs.</summary>
    public Func<Task>? ServiceChanged { get; set; }
    /// <summary>Whether the service runs now, and whether this app's own engine does.</summary>
    public Func<bool> ServiceRunning { get; set; } = () => false;
    public Func<bool> EngineLiveHere { get; set; } = () => false;
    /// <summary>Where the outcome is logged besides the card.</summary>
    public Action<string>? Log { get; set; }

    public ICommand InstallCommand { get; }

    private bool _isInstalling;
    public bool IsInstalling { get => _isInstalling; private set { if (Set(ref _isInstalling, value)) Refresh(); } }

    public bool CanInstall => !_isInstalling && !ServiceRunning();

    public const string Title = "Monitor even when this app is closed";

    /// <summary>What the card says, by the state of the service.</summary>
    public string Caption => ServiceRunning()
        ? "The BruceEDR service monitors this PC from Windows start-up, also when this app is closed, and this app shows what it finds."
        : "Monitoring from this app runs only while the app is open; closing it asks first. To monitor from Windows start-up, also when " +
          "this app is closed and after a sign-out, install the BruceEDR service. This app then shows what the service finds.";

    /// <summary>Beside the button: what it does, or why it is off.</summary>
    public string InstallHint => ServiceRunning()
        ? "The BruceEDR service is already installed and running."
        : _isInstalling ? "Installing the service..."
        : "Installs the BruceEDR Windows service and its watchdog task with BruceEDR.exe --install, then starts it.";

    private string _message = "";
    /// <summary>What the last install came to; "" before one.</summary>
    public string Message { get => _message; private set => Set(ref _message, value); }

    private bool _failed;
    public bool Failed { get => _failed; private set => Set(ref _failed, value); }

    /// <summary>The question before installing. Live: this app's own engine stops first.</summary>
    public static string ConfirmText(bool engineLiveHere)
        => "This installs the BruceEDR Windows service and its watchdog task, and starts the service. It runs as SYSTEM from the folder " +
           "this app is in, monitors this PC from Windows start-up, also when this app is closed, and reads the same config file, so the " +
           "mode and the rules set here are its own. This app then runs no engine of its own: it shows what the service finds, and " +
           "Suspend, Release and End stay with the service." +
           (engineLiveHere ? " Monitoring in this app stops first." : "") +
           " To remove the service later: BruceEDR.exe --uninstall as administrator, or uninstall BruceEDR.";

    public static IReadOnlyList<string> ConfirmLabels { get; } = new[] { "Install the service", "Cancel" };

    /// <summary>The service state changed, or the install started or ended: the button, the caption and the hint follow.</summary>
    public void Refresh()
    {
        OnPropertyChanged(nameof(CanInstall));
        OnPropertyChanged(nameof(Caption));
        OnPropertyChanged(nameof(InstallHint));
        ((ScoutCommand)InstallCommand).Raise();
    }

    /// <summary>
    /// Asks, saves what the set-up page shows, stops this app's engine if it runs, runs --install off the calling thread, and says what
    /// came of it. Whatever can refuse the install is looked at first, while this app still monitors; an install that fails later
    /// starts this app's engine again, so a failure never leaves the PC unwatched without a word.
    /// </summary>
    public async Task InstallAsync()
    {
        if (!CanInstall) return;
        var (agent, refusal) = _installer.FindAgent(_appDirectory);
        if (agent is null)
        {
            Failed = true;
            Message = "Nothing was installed. " + refusal;
            return;
        }
        bool live = EngineLiveHere();
        bool stopped = false;
        bool yes;
        try { yes = Confirm is { } confirm && await confirm(live); }
        catch (Exception) { yes = false; }
        if (!yes) return;

        IsInstalling = true;
        Failed = false;
        Message = "Installing the service...";
        try
        {
            if (SaveChoices?.Invoke() is { } notSaved)
            {
                Failed = true;
                Message = "Nothing was installed. " + notSaved;
                return;
            }
            if (live && !(StopEngine is { } stop && await stop()))
            {
                Failed = true;
                Message = "Nothing was installed: monitoring in this app is still running.";
                return;
            }
            stopped = live;
            var outcome = await Task.Run(() => _installer.Install(_appDirectory, _configPath));
            Failed = !outcome.Ok;
            Message = outcome.Message;
            Log?.Invoke("install the service: " + outcome.Message);
            if (ServiceChanged is { } changed) await changed();
        }
        catch (Exception ex)
        {
            Failed = true;
            Message = "The service could not be installed: " + ex.Message;
        }
        finally
        {
            if (stopped && Failed) await MonitorAgainAsync();
            IsInstalling = false;
        }
    }

    /// <summary>After a failed install: this app's engine runs again, or the message says that nothing monitors now.</summary>
    private async Task MonitorAgainAsync()
    {
        try
        {
            if (ServiceRunning()) return;   // installed after all: the service monitors, and one engine per PC is the rule
            Message += StartEngine is { } start && await start()
                ? " Monitoring in this app has started again."
                : " Monitoring in this app has stopped; press Start to go on.";
        }
        catch (Exception) { Message += " Monitoring in this app has stopped; press Start to go on."; }
    }
}
