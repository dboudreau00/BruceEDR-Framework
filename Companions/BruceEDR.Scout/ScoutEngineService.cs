using BruceEDR.Configuration;

namespace BruceEDR.Scout;

/// <summary>
/// <see cref="IScoutService"/> over a running <see cref="ScoutEngine"/>: the engine answers what only it knows (its status, its
/// runs, the dry run of its own config, its queue) and the same file stores as the offline service do the rest. The product never
/// needs this (the app and the core use the offline service, which reads what the companion writes); the companion's tests drive a
/// whole engine through the interface the screens use.
/// </summary>
internal sealed class ScoutEngineService : IScoutService
{
    private readonly ScoutEngine _engine;
    private readonly ScoutService _files;

    private readonly string _via;

    private ScoutEngineService(ScoutEngine engine, string via)
    {
        _engine = engine;
        _via = via;
        var o = engine.Options;
        _files = ScoutService.Offline("", o.Paths, ScoutUnlockCommand.Handler(o.Actuators), engine.UnlockFactor, via, o.Now, o.InstallDirectory, emit: o.Emit);
    }

    public static ScoutEngineService For(ScoutEngine engine, string via) => new(engine, via);

    public ScoutStatus Status() => _engine.Status();
    public IReadOnlyList<ScoutRun> History(int max = 50) => _engine.History(max);
    public ScoutPlan Test(ScoutRuleConfig rule, ScoutConfig scout, string processName) => _engine.Test(rule, scout, processName);
    public IReadOnlyList<ScoutIssue> Validate(ScoutConfig scout) => _engine.Validate(scout);
    public bool HasUnlockPassword => _files.HasUnlockPassword;
    public ScoutResult SetUnlockPassword(string? currentPassword, string newPassword) => _files.SetUnlockPassword(currentPassword, newPassword);
    public ScoutResult Unlock(string password) => _engine.Lockdown.Unlock(_engine.UnlockFactor, password, _via);
    public ScoutResult AcknowledgeCustomCommands(string typedPhrase) => _files.AcknowledgeCustomCommands(typedPhrase);
    public ScoutResult AcknowledgePowerOff(IReadOnlyList<bool> stagesTicked) => _files.AcknowledgePowerOff(stagesTicked);
    public ScoutResult RearmPowerOff(string ruleId) => _files.RearmPowerOff(ruleId);

    public IReadOnlyList<ScoutRunningProcess> RunningMatches(ScoutRuleConfig rule)
    {
        var names = new HashSet<string>(rule.Names ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        return (_engine.Options.Processes ?? new WindowsProcessReader()).Running()
            .Where(p => names.Contains(p.ImagePath is { Length: > 0 } path ? Path.GetFileName(path) : p.Name)).ToArray();
    }
}
