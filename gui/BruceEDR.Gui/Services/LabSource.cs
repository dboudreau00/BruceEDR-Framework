using System.IO;
using BruceEDR.Configuration;
using BruceEDR.Detection;
using BruceEDR.Detection.Sigma;
using BruceEDR.Driver;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Hosting;
using BruceEDR.Replay;

namespace BruceEDR.Gui.Services;

/// <summary>
/// The machine's side of the Lab page (see <see cref="LabViewModel"/>): it reads a replay file through
/// <see cref="ReplayLoader"/>, reads the rules the agent would run, and writes an exported scenario through the same code
/// as <c>--convert-replay</c>. It starts nothing, monitors nothing and never overwrites a file. Called off the UI thread.
/// </summary>
internal sealed class LabSource : ILabSource
{
    private readonly string _configPath;

    public LabSource(string configPath) => _configPath = configPath;

    private static string Resolve(string path)
        => Path.IsPathRooted(path) ? path : Path.Combine(AppContext.BaseDirectory, path);

    public ReplayFile Load(string path) => ReplayLoader.Load(path);

    public LabRuleSources LoadRules(string? sigmaFolder)
    {
        DetectionConfig d;
        try { d = ConfigLoader.Load(_configPath).Detection; }
        catch (Exception) { d = new BruceConfig().Detection; }

        RuleSet? packs = null;
        string packsFolder = "", packsProblem = "";
        if (!d.EnableRuleEngine) packsProblem = "The rule packs are turned off in the config (detection.enableRuleEngine).";
        else
        {
            packsFolder = Resolve(d.RulesPath);
            if (!Directory.Exists(packsFolder)) packsProblem = $"No rule packs folder at {packsFolder}.";
            else
            {
                try { packs = RuleEngine.LoadDirectory(packsFolder); }
                catch (Exception ex) { packsProblem = $"The rule packs in {packsFolder} could not be read: {ex.Message}"; }
            }
        }

        // A folder picked on the page is read as --sigma-report and --selftest --sigma read one: these rules only score a
        // replay, they never reach the agent, so the administrator-only check is the agent's, not the Lab's.
        if (!string.IsNullOrWhiteSpace(sigmaFolder))
        {
            return new LabRuleSources
            {
                Packs = packs, PacksFolder = packsFolder, PacksProblem = packsProblem,
                Sigma = Directory.Exists(sigmaFolder) ? SigmaLoader.LoadDirectory(sigmaFolder) : null,
                SigmaFolder = sigmaFolder, SigmaFromChosenFolder = true,
                SigmaProblem = Directory.Exists(sigmaFolder) ? "" : $"There is no folder {sigmaFolder}.",
            };
        }

        SigmaLoadResult? sigma = null;
        string sigmaDir = "", sigmaProblem = "";
        if (!d.EnableRuleEngine) sigmaProblem = "The rule engine is off in the config, so no Sigma rule is read.";
        else if (string.IsNullOrWhiteSpace(d.SigmaRulesPath)) sigmaProblem = "Sigma rules are turned off in the config (detection.sigmaRulesPath is empty). Pick a folder to try some here.";
        else
        {
            sigmaDir = Resolve(d.SigmaRulesPath);
            if (!Directory.Exists(sigmaDir)) sigmaProblem = $"No Sigma rules folder at {sigmaDir}. Pick a folder to try some here.";
            // The folder the agent reads, read as the agent reads it: a file a standard user can change is refused here too.
            else sigma = SigmaLoader.LoadDirectory(sigmaDir, KernelPolicy.WriteRisk);
        }
        return new LabRuleSources
        {
            Packs = packs, PacksFolder = packsFolder, PacksProblem = packsProblem,
            Sigma = sigma, SigmaFolder = sigmaDir, SigmaProblem = sigmaProblem,
        };
    }

    public string? WriteScenario(string path, IReadOnlyList<string> lines) => ReplayConvert.WriteNew(path, lines);
}
