namespace BruceEDR.Hosting;

/// <summary>What one start of BruceEDR.exe does.</summary>
public enum LaunchMode
{
    Help,
    SelfTest,
    Install,
    Uninstall,
    Watchdog,
    /// <summary>Remove every firewall rule BruceEDR created and resume every process it suspended, then exit.</summary>
    Cleanup,
    /// <summary>--doctor: a read-only preflight that says whether this PC is ready. Starts and changes nothing.</summary>
    Doctor,
    Service,
    /// <summary>Open BruceEDR.Gui.exe and exit. Never monitors.</summary>
    DesktopApp,
    /// <summary>Run the live agent in this console. Only ever reached through --console.</summary>
    Console,
    /// <summary>--scout-test &lt;rule-id|name&gt;: a Scout dry run. Executes nothing, needs no administrator.</summary>
    ScoutTest,
    /// <summary>--scout-set-password: set or replace the Scout unlock password at a console prompt.</summary>
    ScoutSetPassword,
    /// <summary>--scout-unlock: lift a Scout lockdown with the password, with or without a running engine.</summary>
    ScoutUnlock,
    /// <summary>--scout-ack-commands: read the custom commands warning and type the phrase.</summary>
    ScoutAckCommands,
    /// <summary>--scout-ack-poweroff: tick the four PowerOff override consequences one at a time.</summary>
    ScoutAckPowerOff,
    /// <summary>--scout-rearm &lt;rule-id&gt;: lift the boot loop breaker's hold on a rule's PowerOff.</summary>
    ScoutRearm,
    /// <summary>--security-products: list the antivirus products on this PC and their state. Read only, needs no administrator.</summary>
    SecurityProducts,
    /// <summary>--scan &lt;file&gt;: ask the installed antivirus about one file and print each scanner's answer. Starts no engine.</summary>
    Scan,
    /// <summary>--test-outputs: send one marked test event through every output the config switches on, and report per output.</summary>
    TestOutputs,
    /// <summary>--set-webhook-secret: store the webhook's secret where only SYSTEM and Administrators can read it.</summary>
    SetWebhookSecret,
    /// <summary>--convert-replay &lt;in&gt; &lt;out.jsonl&gt;: turn a Windows event recording into a replay scenario. Starts no engine.</summary>
    ConvertReplay,
    /// <summary>--sigma-report &lt;folder&gt;: each Sigma rule in a folder, loaded or left out and why. Reads files only, starts no engine.</summary>
    SigmaReport,
    /// <summary>--exercise [&lt;incident&gt;]: play the education incidents as a timed exercise in the console. A replay: starts no monitor, changes nothing.</summary>
    Exercise,
    /// <summary>--verify-certificate &lt;file&gt;: check an exercise certificate against its verification code.</summary>
    VerifyCertificate,
    /// <summary>--lessons [&lt;id&gt; [--answers &lt;list&gt;]]: list the lessons, print one, or grade the answers to its questions. Reads files only.</summary>
    Lessons,
    /// <summary>--progress [--reset]: print the learner's education progress in plain words, or forget it. One small file in the app's data folder.</summary>
    Progress,
    /// <summary>--rule-challenge [&lt;id&gt;]: the rule-writing challenges of the Mastery module. A replay: starts no monitor, executes nothing the learner wrote, changes nothing.</summary>
    RuleChallenge,
    /// <summary>--set-virustotal-key: store the VirusTotal API key where only SYSTEM and Administrators can read it.</summary>
    SetVirusTotalKey,
    /// <summary>--set-unpacme-key: store the UnpacMe API key where only SYSTEM and Administrators can read it.</summary>
    SetUnpacMeKey,
    /// <summary>--lookup &lt;file|sha256&gt;: look one SHA-256 up at VirusTotal. Sends the hash only. Starts no engine.</summary>
    Lookup,
    /// <summary>--submit &lt;file&gt; --service &lt;name&gt;: upload one file after a confirmation, when allowUpload is on. Starts no engine.</summary>
    Submit,
    /// <summary>--purge [--include-vault] [--yes]: delete BruceEDR's data folders and run data after saying what and asking. Never the config or the program files.</summary>
    Purge,
    /// <summary>--vault list | --vault restore &lt;id&gt; [--force]: the quarantine vault while no engine runs.</summary>
    Vault,
    /// <summary>--audit-ack: accept a lost or damaged head anchor of the audit log, with or without a running engine.</summary>
    AuditAck,
    /// <summary>
    /// The arguments are not something BruceEDR understands: an option it does not have, an option that needs a
    /// value and has none, or two commands that cannot both run. Nothing is started; <see cref="LaunchModes.Problem"/> says why.
    /// </summary>
    Invalid
}

public static class LaunchModes
{
    /// <summary>
    /// Decides the mode from the arguments alone, in the precedence Program.cs applies.
    /// It lives here so it can be tested: a bare launch (a double-click, or an old shortcut
    /// that passes only --config) must resolve to the desktop app, and only an explicit
    /// --console may run the live agent in a console window.
    /// </summary>
    public static LaunchMode Resolve(IReadOnlyList<string> args, bool runningAsService)
    {
        if (Has(args, "--help") || Has(args, "-h")) return LaunchMode.Help;
        // A mistyped option used to open the desktop app as if nothing was wrong (--consle, --instal, --self-test),
        // and a command given twice over ran whichever came first. The service host is exempt: the SCM owns its
        // arguments and there is nobody to read an error.
        if (!runningAsService && Problem(args) is not null) return LaunchMode.Invalid;
        if (Has(args, "--selftest")) return LaunchMode.SelfTest;
        if (Has(args, "--install")) return LaunchMode.Install;
        if (Has(args, "--uninstall")) return LaunchMode.Uninstall;
        if (Has(args, "--watchdog")) return LaunchMode.Watchdog;
        if (Has(args, "--cleanup")) return LaunchMode.Cleanup;
        if (Has(args, "--doctor")) return LaunchMode.Doctor;
        if (Has(args, "--purge")) return LaunchMode.Purge;
        if (Has(args, "--vault")) return LaunchMode.Vault;
        if (Has(args, "--audit-ack")) return LaunchMode.AuditAck;
        if (Has(args, "--scout-test")) return LaunchMode.ScoutTest;
        if (Has(args, "--scout-set-password")) return LaunchMode.ScoutSetPassword;
        if (Has(args, "--scout-unlock")) return LaunchMode.ScoutUnlock;
        if (Has(args, "--scout-ack-commands")) return LaunchMode.ScoutAckCommands;
        if (Has(args, "--scout-ack-poweroff")) return LaunchMode.ScoutAckPowerOff;
        if (Has(args, "--scout-rearm")) return LaunchMode.ScoutRearm;
        if (Has(args, "--security-products")) return LaunchMode.SecurityProducts;
        if (Has(args, "--scan")) return LaunchMode.Scan;
        if (Has(args, "--test-outputs")) return LaunchMode.TestOutputs;
        if (Has(args, "--set-webhook-secret")) return LaunchMode.SetWebhookSecret;
        if (Has(args, "--convert-replay")) return LaunchMode.ConvertReplay;
        if (Has(args, "--sigma-report")) return LaunchMode.SigmaReport;
        if (Has(args, "--exercise")) return LaunchMode.Exercise;
        if (Has(args, "--verify-certificate")) return LaunchMode.VerifyCertificate;
        if (Has(args, "--rule-challenge")) return LaunchMode.RuleChallenge;
        if (Has(args, "--set-virustotal-key")) return LaunchMode.SetVirusTotalKey;
        if (Has(args, "--set-unpacme-key")) return LaunchMode.SetUnpacMeKey;
        if (Has(args, "--lookup")) return LaunchMode.Lookup;
        if (Has(args, "--submit")) return LaunchMode.Submit;
        // The words that only make sense beside --exercise, --lessons or --progress still reach that command, which says what is missing,
        // rather than falling through to a bare launch of the desktop app.
        if (Has(args, "--module")) return LaunchMode.Exercise;
        if (Has(args, "--lessons") || Has(args, "--answers")) return LaunchMode.Lessons;
        if (Has(args, "--progress") || Has(args, "--reset")) return LaunchMode.Progress;
        if (runningAsService) return LaunchMode.Service;
        return Has(args, "--console") ? LaunchMode.Console : LaunchMode.DesktopApp;
    }

    private static readonly string[] Commands =
    {
        "--selftest", "--install", "--uninstall", "--watchdog", "--cleanup", "--doctor", "--purge", "--audit-ack",
        "--scout-set-password", "--scout-unlock", "--scout-ack-commands", "--scout-ack-poweroff",
        "--security-products",
        "--test-outputs", "--set-webhook-secret",
        "--set-virustotal-key", "--set-unpacme-key"
    };
    /// <summary>Commands that take a value: one at a time like the others, and "needs a value" without one.</summary>
    private static readonly string[] CommandsWithValue = { "--scout-test", "--scout-rearm", "--scan", "--sigma-report", "--verify-certificate", "--lookup", "--submit" };
    /// <summary>Commands that take two values: an input and an output.</summary>
    private static readonly string[] CommandsWithTwoValues = { "--convert-replay" };
    /// <summary>Commands whose value may be left out: --exercise alone plays the whole set, --exercise 3 one incident.</summary>
    private static readonly string[] CommandsWithOptionalValue = { "--exercise", "--lessons", "--rule-challenge" };
    private static readonly string[] Switches = { "--help", "-h", "--console", "--no-pause", "--allow-empty", "--verbose", "--yes", "--json", "--progress", "--reset", "--events", "--reveal", "--include-vault", "--force",
        // The installer's own words: beside --uninstall and --install, they carry the service's config through an upgrade or a repair
        // (ServiceConfigRecord), and what is needed to undo a removal or the take-over of a service of another folder (ServiceUndo).
        "--remember-for-upgrade", "--after-upgrade", "--remember-for-undo", "--take-over", "--no-undo", "--undo", "--old-version-returns" };
    /// <summary>The vault command: a verb, and for restore the item's id.</summary>
    private const string VaultCommand = "--vault";
    private static readonly string[] OptionsWithValue = { "--config", "--rules", "--scenarios", "--sigma", "--speed", "--learner", "--out", "--service", "--module", "--answers", "--hint", "--rule" };

    /// <summary>
    /// What is wrong with <paramref name="args"/>, in a sentence for the person who typed them, or null when every
    /// argument is one BruceEDR knows. An unknown one names the nearest option that exists.
    /// </summary>
    public static string? Problem(IReadOnlyList<string> args)
    {
        var all = Commands.Concat(CommandsWithValue).Concat(CommandsWithTwoValues).Concat(CommandsWithOptionalValue).Concat(Switches).Concat(OptionsWithValue)
            .Append(VaultCommand).ToArray();
        var commands = new List<string>();
        for (int i = 0; i < args.Count; i++)
        {
            string a = args[i];
            if (OptionsWithValue.Any(o => string.Equals(o, a, StringComparison.OrdinalIgnoreCase)))
            {
                // The next word is this option's value unless it is another option, so "--rules --scenarios x" is a
                // missing value rather than a rules folder called "--scenarios".
                if (i + 1 >= args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    return $"'{a}' needs a value after it, for example {a} {(string.Equals(a, "--speed", StringComparison.OrdinalIgnoreCase) ? "<n>" : string.Equals(a, "--module", StringComparison.OrdinalIgnoreCase) ? "<name>" : string.Equals(a, "--answers", StringComparison.OrdinalIgnoreCase) ? "<list>" : "<path>")}";
                i++;
                continue;
            }
            if (string.Equals(a, VaultCommand, StringComparison.OrdinalIgnoreCase))
            {
                // The word after it is the vault's own command; the vault command says when it is not one it has.
                string? verb = i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal) ? args[i + 1] : null;
                if (verb is null)
                    return "'--vault' needs list or restore after it, for example --vault list, or --vault restore <id>";
                i++;
                if (string.Equals(verb, "restore", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                        return "'--vault restore' needs the id of the item after it, for example --vault restore <id> (--vault list shows the ids)";
                    i++;
                }
                if (!commands.Contains(a, StringComparer.OrdinalIgnoreCase)) commands.Add(a);
                continue;
            }
            if (CommandsWithOptionalValue.Any(c => string.Equals(c, a, StringComparison.OrdinalIgnoreCase)))
            {
                if (!commands.Contains(a, StringComparer.OrdinalIgnoreCase)) commands.Add(a);
                if (i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal)) i++;
                continue;
            }
            if (CommandsWithValue.Any(c => string.Equals(c, a, StringComparison.OrdinalIgnoreCase)))
            {
                if (i + 1 >= args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    return $"'{a}' needs a value after it, for example {a} {(a.ToLowerInvariant() is "--scan" or "--submit" or "--verify-certificate" ? "<file>" : a.ToLowerInvariant() == "--lookup" ? "<file|sha256>" : a.ToLowerInvariant() == "--sigma-report" ? "<folder>" : "<rule-id>")}";
                if (!commands.Contains(a, StringComparer.OrdinalIgnoreCase)) commands.Add(a);
                i++;
                continue;
            }
            if (CommandsWithTwoValues.Any(c => string.Equals(c, a, StringComparison.OrdinalIgnoreCase)))
            {
                if (i + 2 >= args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal) || args[i + 2].StartsWith("--", StringComparison.Ordinal))
                    return $"'{a}' needs two values after it, for example {a} <recording.evtx> <scenario.jsonl>";
                if (!commands.Contains(a, StringComparer.OrdinalIgnoreCase)) commands.Add(a);
                i += 2;
                continue;
            }
            if (Commands.Any(c => string.Equals(c, a, StringComparison.OrdinalIgnoreCase)))
            {
                if (!commands.Contains(a, StringComparer.OrdinalIgnoreCase)) commands.Add(a);
                continue;
            }
            if (Switches.Any(c => string.Equals(c, a, StringComparison.OrdinalIgnoreCase))) continue;

            int equals = a.IndexOf('=');
            string? near = BruceEDR.Configuration.ConfigKeyCheck.Nearest(equals > 0 ? a[..equals] : a, all);
            return $"'{a}' is not an option BruceEDR has" +
                   (equals > 0 && near is not null && OptionsWithValue.Contains(near, StringComparer.OrdinalIgnoreCase)
                       ? $"; write the value after a space: {near} <path>"
                       : near is not null ? $" (did you mean '{near}'?)" : "");
        }
        return commands.Count > 1 ? $"{commands[0]} and {commands[1]} cannot be used together; run one at a time" : null;
    }

    /// <summary>The word after <paramref name="option"/>, or null.</summary>
    public static string? Value(IReadOnlyList<string> args, string option)
    {
        for (int i = 0; i + 1 < args.Count; i++)
            if (string.Equals(args[i], option, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
        return null;
    }

    /// <summary>The two words after <paramref name="option"/>, each null when absent.</summary>
    public static (string? First, string? Second) TwoValues(IReadOnlyList<string> args, string option)
    {
        for (int i = 0; i < args.Count; i++)
            if (string.Equals(args[i], option, StringComparison.OrdinalIgnoreCase))
                return (i + 1 < args.Count ? args[i + 1] : null, i + 2 < args.Count ? args[i + 2] : null);
        return (null, null);
    }

    private static bool Has(IReadOnlyList<string> args, string flag)
        => args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));
}
