using System.Security.Principal;
using System.Text;
using BruceEDR.Configuration;
using BruceEDR.Scout;

namespace BruceEDR.Hosting;

/// <summary>
/// The Scout commands of BruceEDR.exe. None of them starts an engine (Scout's engine is the companion <c>BruceEDR.Scout.exe</c>,
/// docs/COMPANIONS.md). The ones that only read or write Scout's files (the dry run, the password, the acknowledgements and the
/// re-arm) run here, through the offline service and the same stores as the desktop app, so they work with no companion installed;
/// the companion's program runs the very same code for the same command. The unlock changes the PC, so it is passed to
/// <c>BruceEDR.Scout.exe --scout-unlock</c>, which works with its service stopped.
/// </summary>
public static class ScoutCommandLine
{
    internal const string NeedsAdmin =
        "This command changes BruceEDR's protected Scout folder, so it needs an elevated console: right-click the terminal, " +
        "choose 'Run as administrator', and run it again.";

    internal static bool Elevated()
    {
        try { using var id = WindowsIdentity.GetCurrent(); return id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }

    /// <summary>
    /// --scout-test: the value is matched first as a rule id, else as a process name against every rule. Prints the
    /// steps and their earliest starts. Executes nothing and needs no administrator. 0, or 2 for an unknown rule or a
    /// name no rule watches.
    /// </summary>
    public static int Test(string configPath, string value, TextWriter output, string program = "BruceEDR.exe")
    {
        // Strict: a config that does not parse has no rules to show, and "Rules: (none)" sent the reader to look at the id.
        BruceConfig cfg;
        try { cfg = ConfigLoader.Load(configPath); }
        catch (Exception ex)
        {
            output.WriteLine(ConfigPreflight.Describe(configPath, ex));
            return 2;
        }
        var rules = ScoutShared.WithStarterRules(cfg.Scout, ScoutShared.InstallDirectory()).Rules.ToList();
        var service = ScoutService.Offline(configPath, program + " --scout-test");
        var byId = rules.FirstOrDefault(r => string.Equals(r.Id?.Trim(), value.Trim(), StringComparison.OrdinalIgnoreCase));
        var targets = byId is not null
            ? new[] { (Rule: byId, Name: byId.Names.FirstOrDefault() ?? "") }
            : rules.Where(r => r.Names.Any(n => string.Equals(n, value.Trim(), StringComparison.OrdinalIgnoreCase))).Select(r => (Rule: r, Name: value.Trim())).ToArray();
        if (targets.Length == 0)
        {
            output.WriteLine($"No Scout rule has the id '{value}', and no rule watches a program named '{value}'.");
            output.WriteLine("Names are exact file names such as mimikatz.exe. Rules: " +
                             (rules.Count == 0 ? "(none)" : string.Join(", ", rules.Select(r => r.Id))));
            return 2;
        }
        output.WriteLine("Scout dry run: nothing below is executed.");
        foreach (var (rule, name) in targets)
        {
            var plan = service.Test(rule, cfg.Scout, name);
            output.WriteLine();
            output.WriteLine($"Rule '{rule.Id}' ({ScoutPlanner.EffectiveMode(cfg.Scout, rule)}), as if {name} had just started:");
            if (plan.Blocked.Length > 0) output.WriteLine("  Would not run at all: " + plan.Blocked);
            foreach (var s in plan.Steps)
                output.WriteLine($"  T+{s.AfterSeconds,4} s (earliest)  {s.StepId,-8} {s.Action,-16} {s.Outcome}: {s.Message}");
        }
        return 0;
    }

    /// <summary>--scout-set-password: asks twice at a prompt that does not echo; asks for the current one when one is set.</summary>
    public static int SetPassword(string configPath, string program = "BruceEDR.exe")
    {
        if (!Elevated()) { Console.Error.WriteLine(NeedsAdmin); return 1; }
        var service = ScoutService.Offline(configPath, program + " --scout-set-password");
        string? current = null;
        if (service.HasUnlockPassword) current = ReadSecret("Current unlock password: ");
        Console.WriteLine($"The new password must be at least {PasswordUnlockFactor.MinimumLength} characters. Keep it somewhere safe.");
        string first = ReadSecret("New unlock password: ");
        string second = ReadSecret("Type it again: ");
        if (!string.Equals(first, second, StringComparison.Ordinal))
        {
            Console.Error.WriteLine("The two entries differ; nothing was changed.");
            return 1;
        }
        var r = service.SetUnlockPassword(current, first);
        (r.Ok ? Console.Out : Console.Error).WriteLine(r.Message);
        return r.Ok ? 0 : 1;
    }

    /// <summary>
    /// --scout-unlock: runs <c>BruceEDR.Scout.exe --scout-unlock</c> on this console with the same arguments and returns its exit code.
    /// It shows what the lockdown holds, asks for the password and undoes the changes; when the program is not installed it says which
    /// installer feature to add and returns 2.
    /// </summary>
    public static int Unlock(string configPath, string[] args)
        => Companions.CompanionPassThrough.Run(Companions.CompanionNames.Scout, PassArguments(args, configPath), Console.Out, Console.In);

    /// <summary>The command line given to the companion: everything the user typed, and the config file when they named none.</summary>
    internal static string[] PassArguments(string[] args, string configPath)
    {
        bool named = args.Any(a => string.Equals(a, "--config", StringComparison.OrdinalIgnoreCase));
        return named ? args : args.Concat(new[] { "--config", configPath }).ToArray();
    }

    /// <summary>--scout-ack-commands: prints the warning word for word and records the acknowledgement on the exact phrase.</summary>
    public static int AcknowledgeCommands(string configPath, string program = "BruceEDR.exe")
    {
        if (!Elevated()) { Console.Error.WriteLine(NeedsAdmin); return 1; }
        Console.WriteLine(ScoutWarnings.CustomCommands);
        Console.WriteLine();
        Console.WriteLine("Under the BruceEDR service a command runs as SYSTEM; under the desktop app, as the signed-in administrator.");
        Console.Write($"Type {ScoutWarnings.CustomCommandsPhrase} to continue (anything else cancels): ");
        string typed = Console.ReadLine() ?? "";
        var r = ScoutService.Offline(configPath, program + " --scout-ack-commands").AcknowledgeCustomCommands(typed);
        (r.Ok ? Console.Out : Console.Error).WriteLine(r.Message);
        if (r.Ok) Console.WriteLine("This does not switch custom commands on: set scout.allowCustomCommands in bruce.config.json for that.");
        return r.Ok ? 0 : 1;
    }

    /// <summary>--scout-ack-poweroff: the four consequences, one at a time, each answered "yes".</summary>
    public static int AcknowledgePowerOff(string configPath, string program = "BruceEDR.exe")
    {
        if (!Elevated()) { Console.Error.WriteLine(NeedsAdmin); return 1; }
        var cfg = ConfigLoader.Load(configPath, strict: false);
        int limit = cfg.Scout.Rules.Where(r => r.PowerOffOnRunningMatch).Select(r => r.BootLoopLimit).DefaultIfEmpty(2).Max();
        var ticked = new List<bool>();
        for (int i = 0; i < ScoutWarnings.PowerOffStages.Count; i++)
        {
            Console.WriteLine();
            Console.WriteLine($"{i + 1} of {ScoutWarnings.PowerOffStages.Count}: {ScoutWarnings.PowerOffStageText(i, limit)}");
            Console.Write("Type yes if you understand and accept this (anything else cancels): ");
            bool yes = string.Equals((Console.ReadLine() ?? "").Trim(), "yes", StringComparison.OrdinalIgnoreCase);
            if (!yes) { Console.Error.WriteLine("Cancelled; nothing was recorded."); return 1; }
            ticked.Add(true);
        }
        var r = ScoutService.Offline(configPath, program + " --scout-ack-poweroff").AcknowledgePowerOff(ticked);
        (r.Ok ? Console.Out : Console.Error).WriteLine(r.Message);
        return r.Ok ? 0 : 1;
    }

    /// <summary>--scout-rearm &lt;rule&gt;: lifts the boot loop breaker's hold on the rule's PowerOff.</summary>
    public static int Rearm(string configPath, string rule, string program = "BruceEDR.exe")
    {
        if (!Elevated()) { Console.Error.WriteLine(NeedsAdmin); return 1; }
        var r = ScoutService.Offline(configPath, program + " --scout-rearm").RearmPowerOff(rule);
        (r.Ok ? Console.Out : Console.Error).WriteLine(r.Message);
        return r.Ok ? 0 : 1;
    }

    /// <summary>Reads a line without echoing it. The secret stays in this process only.</summary>
    public static string ReadSecret(string prompt)
    {
        Console.Write(prompt);
        if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
            if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
        }
        Console.WriteLine();
        return sb.ToString();
    }
}
