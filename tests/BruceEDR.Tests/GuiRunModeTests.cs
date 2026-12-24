using BruceEDR.Gui.ViewModels;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// "Monitor even when this app is closed" (usage review U6): the set-up page and Settings install the BruceEDR service with the agent
/// beside the app (BruceEDR.exe --install). The flow is in ViewModels/Status/RunMode.cs (compiled into this project) and runs here
/// against a fake runner: no test starts a program.
/// </summary>
public class GuiRunModeTests
{
    [Fact]
    public async Task The_SetUp_Choices_Are_Saved_Before_The_Service_Is_Installed_And_Nothing_Is_Installed_Without_Them()
    {
        var runner = new FakeRunner();
        var refused = Card(runner);
        refused.SaveChoices = () => "The scores are the wrong way round.";
        await refused.InstallAsync();
        Assert.Empty(runner.Calls);
        Assert.True(refused.Failed);
        Assert.Contains("Nothing was installed. The scores", refused.Message);

        var saved = Card(runner);
        bool asked = false;
        saved.SaveChoices = () => { asked = true; Assert.Empty(runner.Calls); return null; };
        await saved.InstallAsync();
        Assert.True(asked);
        Assert.Single(runner.Calls);
        Assert.Contains("SaveChoices = SaveChoicesForService,", Gui("ViewModels", "MainViewModel.Service.cs"));
    }

    private const string AppDir = @"C:\Program Files\BruceEDR";
    private const string Config = @"C:\Program Files\BruceEDR\bruce.config.json";
    private static readonly string Agent = Path.Combine(AppDir, "BruceEDR.exe");

    private sealed class FakeRunner : IAgentRunner
    {
        public readonly List<(string Exe, string[] Args, bool Elevate)> Calls = new();
        public AgentRun Answer = new(0, "Service 'BruceEDR' installed and running.\r\nThe watchdog task is created and running.\r\n");
        public AgentRun Run(string exe, IReadOnlyList<string> arguments, bool elevate, TimeSpan timeout)
        {
            Calls.Add((exe, arguments.ToArray(), elevate));
            return Answer;
        }
    }

    private static ServiceInstaller Installer(FakeRunner runner, bool elevated = true, string? risk = null, string? link = null, bool exists = true)
        => new(runner, elevated, writeRisk: _ => risk, findLink: _ => link, exists: _ => exists);

    // -------------------------------------------------------------- what may be run
    [Fact]
    public void An_Agent_A_Standard_User_Could_Replace_Is_Never_Run()
    {
        var runner = new FakeRunner();
        var outcome = Installer(runner, risk: @"C:\Users\Public\BruceEDR allows Users to write").Install(AppDir, Config);
        Assert.False(outcome.Ok);
        Assert.Contains("a standard user could replace it", outcome.Message);
        Assert.Contains("runs it as SYSTEM", outcome.Message);
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public void A_Link_A_Missing_Agent_And_A_Check_That_Cannot_Be_Made_Are_Refusals_Too()
    {
        var runner = new FakeRunner();
        var linked = Installer(runner, link: @"C:\Program Files\BruceEDR is a junction").Install(AppDir, Config);
        Assert.False(linked.Ok);
        Assert.Contains("is a link, not a plain file", linked.Message);

        var missing = Installer(runner, exists: false).Install(AppDir, Config);
        Assert.False(missing.Ok);
        Assert.Contains("was not found beside this app", missing.Message);
        Assert.Contains("MSI", missing.Message);

        var unreadable = new ServiceInstaller(runner, elevated: true, writeRisk: _ => throw new UnauthorizedAccessException(), findLink: _ => null, exists: _ => true)
            .Install(AppDir, Config);
        Assert.False(unreadable.Ok);
        Assert.Contains("could not be read", unreadable.Message);
        Assert.Empty(runner.Calls);                                             // fail closed: nothing was started
    }

    [Fact]
    public void The_Agent_Beside_The_App_Installs_The_Service_With_The_Apps_Own_Config_And_Its_Words_Are_Shown()
    {
        var runner = new FakeRunner();
        var outcome = Installer(runner).Install(AppDir, Config);

        var call = Assert.Single(runner.Calls);
        Assert.Equal(Agent, call.Exe);
        Assert.Equal(new[] { "--install", "--no-pause", "--config", Config }, call.Args);
        Assert.False(call.Elevate);                                            // the app runs as administrator: no second prompt
        Assert.True(outcome.Ok);
        Assert.Contains("installed and running", outcome.Message);
        Assert.Contains("also when this app is closed", outcome.Message);
        Assert.Contains("The watchdog task is created and running.", outcome.Message);   // the agent's own summary, quoted
    }

    [Fact]
    public void Without_Administrator_Rights_Windows_Is_Asked_And_A_No_Or_A_Failure_Is_Said_Plainly()
    {
        var runner = new FakeRunner { Answer = new AgentRun(ServiceInstaller.ElevationDeclined, "") };
        var declined = Installer(runner, elevated: false).Install(AppDir, Config);
        Assert.True(Assert.Single(runner.Calls).Elevate);
        Assert.False(declined.Ok);
        Assert.Contains("answered No", declined.Message);

        var failed = ServiceInstaller.Outcome(new AgentRun(1, ""), outputRead: false);
        Assert.False(failed.Ok);
        Assert.Contains("ended with code 1", failed.Message);
        Assert.Contains("Event Viewer", failed.Message);                       // where the reason is when the words could not be read

        var refused = ServiceInstaller.Outcome(new AgentRun(1, "Refusing to install: the config can be changed by Users\r\n"), outputRead: true);
        Assert.Contains("It said: Refusing to install: the config can be changed by Users", refused.Message);
        foreach (var words in new[] { declined.Message, failed.Message, refused.Message, RunModeViewModel.ConfirmText(true) })
            Assert.DoesNotContain("—", words);
    }

    // -------------------------------------------------------------- the card
    private static RunModeViewModel Card(FakeRunner runner, bool confirm = true, bool live = false, bool stopped = true, bool serviceRuns = false)
    {
        var card = new RunModeViewModel(Installer(runner), AppDir, Config)
        {
            Confirm = _ => Task.FromResult(confirm),
            EngineLiveHere = () => live,
            ServiceRunning = () => serviceRuns,
        };
        card.StopEngine = () => Task.FromResult(stopped);
        return card;
    }

    [Fact]
    public async Task Nothing_Is_Installed_Without_A_Yes_Or_While_This_Apps_Engine_Still_Runs()
    {
        var runner = new FakeRunner();
        await Card(runner, confirm: false).InstallAsync();
        Assert.Empty(runner.Calls);

        var noQuestion = new RunModeViewModel(Installer(runner), AppDir, Config);   // no way to ask: no
        await noQuestion.InstallAsync();
        Assert.Empty(runner.Calls);

        var kept = Card(runner, live: true, stopped: false);                       // the suspended-process question was cancelled
        await kept.InstallAsync();
        Assert.Empty(runner.Calls);
        Assert.True(kept.Failed);
        Assert.Contains("still running", kept.Message);
    }

    [Fact]
    public async Task An_Agent_That_May_Not_Be_Run_Is_Refused_Before_The_Question_And_Before_Monitoring_Stops()
    {
        var runner = new FakeRunner();
        bool asked = false, stopped = false;
        var card = new RunModeViewModel(Installer(runner, risk: @"BUILTIN\Users can write it"), AppDir, Config)
        {
            Confirm = _ => { asked = true; return Task.FromResult(true); },
            EngineLiveHere = () => true,
            StopEngine = () => { stopped = true; return Task.FromResult(true); },
        };
        await card.InstallAsync();
        Assert.False(asked);
        Assert.False(stopped);
        Assert.Empty(runner.Calls);
        Assert.True(card.Failed);
        Assert.StartsWith("Nothing was installed. ", card.Message);
        Assert.Contains("a standard user could replace it", card.Message);
        Assert.True(card.CanInstall);
    }

    [Theory]
    [InlineData(true, true, false, "Monitoring in this app has started again.", 1)]
    [InlineData(true, false, false, "Monitoring in this app has stopped; press Start to go on.", 1)]
    [InlineData(true, true, true, "ended with code 1", 0)]              // the service runs after all: never two engines
    [InlineData(false, true, false, "ended with code 1", 0)]            // nothing was stopped, so nothing is started
    public async Task An_Install_That_Fails_After_The_Stop_Starts_Monitoring_Here_Again(bool live, bool starts, bool serviceRuns, string said, int started)
    {
        var runner = new FakeRunner { Answer = new AgentRun(1, "") };
        bool service = false;
        int starting = 0;
        var card = Card(runner, live: live);
        card.ServiceRunning = () => service;
        card.ServiceChanged = () => { service = serviceRuns; return Task.CompletedTask; };
        card.StartEngine = () => { starting++; return Task.FromResult(starts); };
        await card.InstallAsync();
        Assert.True(card.Failed);
        Assert.Contains(said, card.Message);
        Assert.Equal(started, starting);
        Assert.Equal(started == 1, card.Message.Contains("Monitoring in this app"));
        Assert.Contains("StartEngine = StartEngineAgainAsync,", Gui("ViewModels", "MainViewModel.Service.cs"));
    }

    [Fact]
    public async Task A_Yes_Stops_This_Apps_Engine_First_Installs_And_Reads_The_Service_Again()
    {
        var runner = new FakeRunner();
        var order = new List<string>();
        bool asked = false, askedLive = false;
        var card = new RunModeViewModel(Installer(runner), AppDir, Config)
        {
            Confirm = live => { asked = true; askedLive = live; return Task.FromResult(true); },
            EngineLiveHere = () => true,
            StopEngine = () => { order.Add("stop"); return Task.FromResult(true); },
            ServiceChanged = () => { order.Add("service read again"); return Task.CompletedTask; },
        };
        await card.InstallAsync();

        Assert.True(asked && askedLive);                                       // the question says monitoring here stops first
        Assert.Contains("Monitoring in this app stops first.", RunModeViewModel.ConfirmText(true));
        Assert.DoesNotContain("stops first", RunModeViewModel.ConfirmText(false));
        Assert.Single(runner.Calls);
        Assert.Equal(new[] { "stop", "service read again" }, order);
        Assert.False(card.Failed);
        Assert.Contains("installed and running", card.Message);
        Assert.False(card.IsInstalling);
    }

    [Fact]
    public void With_The_Service_Running_The_Button_Is_Off_And_Says_Why_And_The_Card_Says_What_The_App_Shows()
    {
        var running = Card(new FakeRunner(), serviceRuns: true);
        Assert.False(running.CanInstall);
        Assert.False(running.InstallCommand.CanExecute(null));
        Assert.Equal("The BruceEDR service is already installed and running.", running.InstallHint);
        Assert.Contains("also when this app is closed", running.Caption);

        var none = Card(new FakeRunner());
        Assert.True(none.CanInstall);
        Assert.Contains("only while the app is open", none.Caption);           // the plain truth about monitoring from the app
        Assert.Contains("BruceEDR.exe --install", none.InstallHint);
    }

    // -------------------------------------------------------------- the window
    private static string Gui(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "gui", "BruceEDR.Gui" }.Concat(parts).ToArray()));

    [Fact]
    public void The_Window_Checks_The_Agent_With_The_Agents_Own_Rules_And_Offers_The_Card_On_Set_Up_And_In_Settings()
    {
        string service = Gui("ViewModels", "MainViewModel.Service.cs");
        Assert.Contains("new ServiceInstaller(new AgentRunner(),", service);
        Assert.Contains("writeRisk: BruceEDR.Driver.KernelPolicy.WriteRisk,", service);
        Assert.Contains("findLink: BruceEDR.Security.SafePaths.FindLink);", service);
        Assert.Contains("BruceEDR.Security.SafePaths.ProcessIsAdministrative", service);
        Assert.Contains("new RunModeViewModel(installer, AppContext.BaseDirectory, _configPath)", service);   // the agent beside the app, the app's config

        // The runner asks Windows with its normal prompt only when it must, and otherwise starts the agent with no window and reads its words.
        string runner = Gui("Services", "AgentRunner.cs");
        Assert.Contains("psi.Verb = \"runas\";", runner);
        Assert.Contains("psi.CreateNoWindow = true;", runner);
        Assert.Contains("psi.UseShellExecute = false;", runner);

        foreach (var view in new[] { "SetupView.xaml", "SettingsView.xaml" })
            Assert.Contains("<v:RunModeCard/>", Gui("Views", view));
        // The card takes the window's view model itself, so the page around it keeps its own (Settings binds SettingsViewModel).
        Assert.Contains("if (Window.GetWindow(this)?.DataContext is MainViewModel vm) DataContext = vm.RunMode;", Gui("Views", "RunModeCard.xaml.cs"));
        string card = Gui("Views", "RunModeCard.xaml");
        Assert.Contains("Command=\"{Binding InstallCommand}\"", card);
        Assert.Contains("AutomationProperties.Name=\"Monitor even when this app is closed\"", card);
        Assert.Contains("ToolTipService.ShowOnDisabled=\"True\"", card);
        Assert.Contains("Text=\"{Binding Caption}\"", card);
        Assert.Contains("Text=\"{Binding Message}\"", card);
    }
}
