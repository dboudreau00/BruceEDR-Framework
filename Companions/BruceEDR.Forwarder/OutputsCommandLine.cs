using System.Security.Principal;
using BruceEDR.Configuration;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

/// <summary>
/// The output commands: <c>--test-outputs</c> and <c>--set-webhook-secret</c>, which are BruceEDR.Forwarder.exe's since 3.9
/// (<c>BruceEDR.exe</c> runs the Forwarder for both, with the same arguments). Neither starts the engine or a monitor.
/// </summary>
public static class OutputsCommandLine
{
    /// <summary>
    /// --test-outputs: one marked test event through every output the config switches on. Prints, per output, where
    /// it went and what came back, or what to fix. 0 when every output that is on took it, 1 when one did not, 2
    /// when the config could not be used (nothing is sent then).
    /// </summary>
    /// <param name="trustProblem">Test seam for <see cref="ConfigLoader.TrustProblem"/>.</param>
    /// <param name="json">Print one line of JSON (<see cref="OutputTestReport"/>) instead of the report, for the desktop app.</param>
    /// <param name="baseDirectory">The agent's folder, which a relative path in the config is read against; null finds it.</param>
    public static int Test(string configPath, TextWriter output, Func<string, string?>? trustProblem = null, bool json = false, string? baseDirectory = null)
    {
        string full;
        try { full = Path.GetFullPath(configPath); } catch { full = configPath; }
        string baseDir = baseDirectory ?? ForwarderPaths.InstallDirectory();

        // The config decides where the test event, and the webhook's secret with it, is sent. A file a standard user
        // can change must not be able to aim an administrator's test at a host of that user's choosing.
        if ((trustProblem ?? (p => ConfigLoader.TrustProblem(p)))(configPath) is { } trust)
        {
            if (json)
            {
                output.WriteLine(OutputTest.ToJson(new OutputTestReport("", Array.Empty<OutputTestResult>(),
                    trust + ". The config says where events and the webhook's secret go, so the test only runs on a config that only " +
                    "administrators can change. BruceEDR.exe --test-outputs prints the command that fixes the file's permissions")));
                return 2;
            }
            output.WriteLine($"Nothing was sent: {trust}.");
            output.WriteLine("The config says where events and the webhook's secret go, so this test only runs on a config that only");
            output.WriteLine("administrators can change. To fix the file's permissions, from an administrator prompt run:");
            output.WriteLine($"  icacls \"{full}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *S-1-5-32-545:R");
            return 2;
        }

        BruceConfig config;
        var notes = new List<string>();
        try { config = ConfigLoader.Load(configPath, notes.Add); }
        catch (InvalidOperationException ex)
        {
            if (json) output.WriteLine(OutputTest.ToJson(new OutputTestReport("", Array.Empty<OutputTestResult>(), "Nothing was sent: " + ex.Message)));
            else output.WriteLine("Nothing was sent: " + ex.Message);
            return 2;
        }

        string marker = OutputTest.NewMarker();
        if (json)
        {
            var found = OutputTester.Run(config, OutputTest.NewEvent(marker, DateTime.UtcNow), path => ForwarderPaths.Resolve(path, baseDir), baseDir);
            output.WriteLine(OutputTest.ToJson(new OutputTestReport(marker, found)));
            return found.Any(r => r.Status == OutputTestStatus.Failed) ? 1 : 0;
        }
        output.WriteLine("BruceEDR output test");
        output.WriteLine($"Config: {full}");
        output.WriteLine($"Format: {EventFormatters.Resolve(config.Telemetry.Format).Name} (telemetry.format)");
        foreach (var note in notes) output.WriteLine("config: " + note);
        output.WriteLine();
        output.WriteLine("One test event, marked as a test, goes to each output that is switched on in the config.");
        output.WriteLine("Nothing goes to an output that is off, and no monitoring is started.");
        output.WriteLine();

        var results = OutputTester.Run(config, OutputTest.NewEvent(marker, DateTime.UtcNow), path => ForwarderPaths.Resolve(path, baseDir), baseDir);
        Print(results, output);

        int failed = results.Count(r => r.Status == OutputTestStatus.Failed);
        int sent = results.Count(r => r.Status == OutputTestStatus.Ok && r.Output is "syslog" or "webhook");
        output.WriteLine();
        if (sent > 0)
            output.WriteLine($"Search your SIEM for the marker {marker} (it is in the message and in the incident id of the test event).");
        else if (failed == 0)
            output.WriteLine("No syslog or webhook output is switched on, so nothing left this PC. Turn one on under 'telemetry' in the " +
                             "config (docs/SIEM.md has a recipe per product), then run this again.");
        output.WriteLine(failed == 0
            ? "Result: every output that is switched on passed."
            : $"Result: {failed} output(s) FAILED. The agent's own events are not arriving there either.");
        return failed == 0 ? 0 : 1;
    }

    internal static void Print(IReadOnlyList<OutputTestResult> results, TextWriter output)
    {
        foreach (var r in results)
        {
            string tag = r.Status switch
            {
                OutputTestStatus.Ok => "[ OK ]",
                OutputTestStatus.Failed => "[FAIL]",
                OutputTestStatus.Off => "[ OFF]",
                _ => "[SKIP]"
            };
            output.WriteLine($"{tag} {r.Output}: {r.Destination}");
            output.WriteLine("       " + r.Detail);
            if (r.Advice.Length > 0) output.WriteLine("       What to check: " + r.Advice);
        }
    }

    /// <summary>
    /// --set-webhook-secret: asks for the secret twice at a prompt that does not echo and stores it where only SYSTEM
    /// and Administrators can read it. Prints the path to put in <c>telemetry.webhook.secretFile</c>; never the secret.
    /// </summary>
    public static int SetWebhookSecret(TextWriter output, TextWriter error, TextReader input, Func<bool>? elevated = null, string? secretPath = null)
    {
        if (!(elevated ?? Elevated)())
        {
            error.WriteLine("This command writes to BruceEDR's protected data folder, so it needs an elevated console: " +
                            "right-click the terminal, choose 'Run as administrator', and run it again.");
            return 1;
        }
        output.WriteLine("The secret is the token or key your SIEM gave you (a Splunk HEC token, an Elasticsearch API key).");
        output.WriteLine("Type or paste the secret only, without a prefix such as 'Splunk ' or 'Bearer '. It is not shown.");
        string first = ReadSecret("Webhook secret: ", output, input);
        string second = ReadSecret("Type or paste it again: ", output, input);
        if (!string.Equals(first, second, StringComparison.Ordinal))
        {
            error.WriteLine("The two entries differ; nothing was changed.");
            return 1;
        }
        if (WebhookSecret.Write(first, secretPath) is { } problem)
        {
            error.WriteLine("The secret was not saved: " + problem);
            return 1;
        }
        string path = secretPath ?? WebhookSecret.DefaultFile;
        output.WriteLine($"Saved to {path} (SYSTEM and Administrators only).");
        output.WriteLine("Now set these in bruce.config.json under telemetry.webhook (the Forwarder picks the change up by itself):");
        output.WriteLine($"  \"secretFile\": \"{path.Replace("\\", "\\\\")}\",");
        output.WriteLine("  \"secretHeader\": \"Authorization\",");
        output.WriteLine("  \"secretPrefix\": \"Splunk \"      (Splunk HEC; use \"ApiKey \" for Elasticsearch, \"Bearer \" for a bearer token)");
        output.WriteLine("Check the result with: BruceEDR.exe --test-outputs");
        return 0;
    }

    /// <summary>
    /// Reads one line without echoing it when this is a real console, and one line of <paramref name="input"/> otherwise (a pipe, a test).
    /// </summary>
    internal static string ReadSecret(string prompt, TextWriter output, TextReader input)
    {
        output.Write(prompt);
        if (!ReferenceEquals(input, Console.In) || Console.IsInputRedirected) return input.ReadLine() ?? "";
        var sb = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
            if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
        }
        output.WriteLine();
        return sb.ToString();
    }

    private static bool Elevated()
    {
        try { using var id = WindowsIdentity.GetCurrent(); return id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }
}
