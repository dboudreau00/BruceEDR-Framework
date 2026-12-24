using BruceEDR.Scout;
using System.Security.Principal;
using BruceEDR.Companions;
using BruceEDR.Configuration;

namespace BruceEDR.ScoutExe;

/// <summary>
/// <c>BruceEDR.Scout.exe --doctor</c>: whether this PC is ready for Scout to do its job. It reads the config, the Scout folder, the lockdown
/// record and the state of the core's door; it starts nothing and changes nothing. Exit code 0 ready, 1 warnings, 2 problems.
/// </summary>
public static class ScoutDoctor
{
    public static int Run(TextWriter o, string configPath, ScoutPaths? paths = null, Func<bool>? coreReachable = null)
    {
        paths ??= ScoutPaths.Machine;
        int warnings = 0, problems = 0;
        void Ok(string text) => o.WriteLine("  [ok]      " + text);
        void Warn(string text, string fix) { warnings++; o.WriteLine("  [warning] " + text); o.WriteLine("            Fix: " + fix); }
        void Problem(string text, string fix) { problems++; o.WriteLine("  [PROBLEM] " + text); o.WriteLine("            Fix: " + fix); }

        o.WriteLine("BruceEDR Scout: checking this PC (nothing is started or changed)");

        if (!IsAdministrator()) Warn("This window is not elevated, so some checks below may be wrong.", "Run it from an elevated prompt.");

        BruceConfig? cfg = null;
        if (!File.Exists(configPath)) Problem($"The config {configPath} does not exist, so Scout would start with every rule off.", "Pass --config <path>, or reinstall.");
        else if (ConfigLoader.TrustProblem(configPath) is { } trust)
            Problem($"Scout will not run on this config: {trust}.", "Make the file writable by administrators only (the installer does this under Program Files).");
        else
        {
            try { cfg = ConfigLoader.Load(configPath, strict: true); Ok($"The config {configPath} is readable and only administrators can change it."); }
            catch (Exception ex) { Problem($"The config cannot be read: {ex.Message}", "Fix the file; Scout does nothing until it can read it."); }
        }

        if (cfg is not null)
        {
            var scout = ScoutShared.WithStarterRules(cfg.Scout, ScoutShared.InstallDirectory());
            var issues = ScoutValidation.Validate(scout, ScoutValidationContext.ForMachine(cfg.Response));
            var invalid = ScoutValidation.InvalidRuleIds(issues);
            int armed = scout.Rules.Count(r => ScoutPlanner.EffectiveMode(scout, r) == ScoutModes.Armed);
            int dry = scout.Rules.Count(r => ScoutPlanner.EffectiveMode(scout, r) == ScoutModes.DryRun);
            if (string.Equals(scout.Mode?.Trim(), ScoutModes.Off, StringComparison.OrdinalIgnoreCase) || (armed == 0 && dry == 0))
                Ok("Scout is off or has no rule to run (the default): it watches nothing and acts on nothing.");
            else
                Ok($"Scout mode '{scout.Mode}': {armed} armed rule(s) and {dry} dry-run rule(s). An armed rule acts even while the core is in monitor mode.");
            foreach (var i in issues.Where(i => i.Severity == ScoutIssueSeverity.Error))
                Problem($"Scout config{(i.RuleId.Length > 0 ? $", rule '{i.RuleId}'" : "")}: {i.Message}",                     i.RuleId.Length == 0 ? "Correct the setting." : ScoutValidation.FallbackFields.Contains(i.Field) ? "Correct the rule; until then it runs as the line above says."
                        : "Correct the rule; one with this error never loads.");
            foreach (var i in issues.Where(i => i.Severity == ScoutIssueSeverity.Warning))
                Warn($"Scout config{(i.RuleId.Length > 0 ? $", rule '{i.RuleId}'" : "")}: {i.Message}", "Read docs/SCOUT.md for that step.");
            if (invalid.Count > 0) Warn($"{invalid.Count} rule(s) do not load and will never fire.", "See the problems above.");
            if (armed > 0 && !new PasswordUnlockFactor(paths).IsConfigured &&
                scout.Rules.Any(r => ScoutPlanner.EffectiveMode(scout, r) == ScoutModes.Armed && r.Steps.Any(s => ScoutActions.IsNeedsUnlock(ScoutValidation.CanonicalAction(s.Action)))))
                Warn("An armed rule holds a step only an unlock can undo, and no unlock password is set, so it runs as a dry run.", "BruceEDR.exe --scout-set-password (administrator).");
            if (scout.AllowCustomCommands)
                Warn("Scout custom commands are allowed: a RunCommand step runs a program with this service's rights (SYSTEM).", "Turn scout.allowCustomCommands off when you no longer need it.");
        }

        if (paths.ExistingFolderProblem() is { } folder) Problem($"Scout's private folder cannot be trusted: {folder}", "Delete the folder as an administrator so Scout can recreate it.");
        else Ok("Scout's private folder is private to SYSTEM and administrators (or not created yet).");
        if (paths.LockProblem() is { } squatted) Problem(squatted, "Restart the PC; if it comes back, someone is blocking Scout's state lock.");

        try
        {
            if (File.Exists(paths.State))
            {
                var state = new ScoutLockdownStore(paths).TryRead(out string? readProblem);
                if (readProblem is not null) Problem(readProblem, "Follow the manual recovery in docs/SCOUT.md.");
                else if (state is { Entries.Length: > 0 })
                    Warn($"A Scout lockdown is in force since {state.SinceUtc.ToLocalTime():yyyy-MM-dd HH:mm} (rule '{state.RuleId}', {state.Entries.Length} change(s)).",
                        "BruceEDR.Scout.exe --scout-unlock, as administrator, with the unlock password.");
            }
        }
        catch (Exception ex) { Warn($"The lockdown record could not be read ({ex.GetType().Name}).", "Run this command as an administrator."); }

        bool core = (coreReachable ?? (() => File.Exists(@"\\.\pipe\" + CompanionProtocol.PipeName)))();
        if (core) Ok("The core's door (the local pipe) is open.");
        else Warn("The core is not running or its companion door is off, so Scout's steps that need the core engine (suspend, end, triage, memory dump, firewall block, vault, isolation) report 'needs the core engine'. The rest of each schedule still runs.",
            "Start the BruceEDR service, or set companions.hub.enabled to true.");

        var status = CompanionStatusFile.Read(CompanionNames.Scout);
        o.WriteLine("  Service: " + CompanionStatusFile.Describe(CompanionNames.Scout, status));

        o.WriteLine(problems > 0 ? $"Result: {problems} problem(s), {warnings} warning(s)." : warnings > 0 ? $"Result: {warnings} warning(s)." : "Result: ready.");
        return problems > 0 ? 2 : warnings > 0 ? 1 : 0;
    }

    private static bool IsAdministrator()
    {
        try { using var id = WindowsIdentity.GetCurrent(); return id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }
}
