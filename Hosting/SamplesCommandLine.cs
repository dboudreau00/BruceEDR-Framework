using System.Security.Principal;
using BruceEDR.Configuration;
using BruceEDR.Security.Samples;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

/// <summary>
/// The sample commands of BruceEDR.exe: <c>--set-virustotal-key</c>, <c>--set-unpacme-key</c>, <c>--lookup</c> and
/// <c>--submit</c>. None starts the engine or a monitor. <c>--lookup</c> sends a SHA-256; <c>--submit</c> sends one file,
/// only after the confirmation is answered (or <c>--yes</c> is given) and only when <c>allowUpload</c> is true.
/// </summary>
public static class SamplesCommandLine
{
    public const int ExitNothingFound = 0;
    public const int ExitNotSent = 2;
    public const int ExitDetected = 3;

    // ------------------------------------------------------------------ keys

    /// <summary>
    /// Asks for the key twice at a prompt that does not echo and stores it where only SYSTEM and Administrators can read
    /// it. Prints the path; never the key.
    /// </summary>
    public static int SetKey(SampleService service)
    {
        string name = SampleServices.Name(service);
        if (!Elevated())
        {
            Console.Error.WriteLine("This command writes to BruceEDR's protected data folder, so it needs an elevated console: " +
                                    "right-click the terminal, choose 'Run as administrator', and run it again.");
            return 1;
        }
        Console.WriteLine($"Paste your {name} API key. It is not shown, and it is never written to bruce.config.json, a log or an event.");
        if (service == SampleService.VirusTotal)
            Console.WriteLine("Find it on your VirusTotal profile, under API key.");
        string first = ScoutCommandLine.ReadSecret($"{name} API key: ");
        string second = ScoutCommandLine.ReadSecret("Paste it again: ");
        if (!string.Equals(first, second, StringComparison.Ordinal))
        {
            Console.Error.WriteLine("The two entries differ; nothing was changed.");
            return 1;
        }
        if (SampleKeys.Write(service, first) is { } problem)
        {
            Console.Error.WriteLine("The key was not saved: " + SampleKeys.Scrub(problem, first));
            return 1;
        }
        Console.WriteLine($"Saved to {SampleServices.DefaultKeyFile(service)} (SYSTEM and Administrators only).");
        Console.WriteLine($"Leave {SampleServices.Section(service)}.keyFile empty to use it, and set enabled to true there.");
        if (!SampleServices.Available(service)) Console.WriteLine(SampleServices.NotAvailableText(service));
        else Console.WriteLine("Check it with: BruceEDR.exe --doctor");
        return 0;
    }

    // ------------------------------------------------------------------ lookup

    /// <summary>--lookup &lt;file|sha256&gt; [--service virustotal]: one hash lookup. Exit 0 not flagged or unknown, 3 detected, 2 not sent or failed.</summary>
    public static int Lookup(string configPath, string target, string? serviceWord, TextWriter output)
    {
        if (Prepare(configPath, serviceWord, defaultService: true, output, out var config, out var service) is { } refused) return refused;
        using var sinks = Sinks(config, output);
        using var samples = new SampleSubmission(new SampleSubmissionOptions
        {
            Config = () => config.Integrations.Samples, Emit = sinks.Emit, Background = false,
        });
        return Lookup(samples, service, target, output);
    }

    /// <summary>The lookup with the service built by the caller. Tests pass one made of fakes.</summary>
    internal static int Lookup(SampleSubmission samples, SampleService service, string target, TextWriter output)
    {
        var subject = Subject(target, output);
        if (subject is null) return ExitNotSent;
        output.WriteLine($"Looking up SHA-256 {subject.Sha256} at {SampleServices.Name(service)}. Only the hash is sent, never the file.");
        var report = samples.LookupAsync(service, subject, StartedBy("--lookup"), output.WriteLine).GetAwaiter().GetResult();
        return Print(report, output);
    }

    // ------------------------------------------------------------------ submit

    /// <summary>
    /// --submit &lt;file&gt; --service virustotal|unpacme [--yes]: uploads one file after the confirmation. Refuses when
    /// <c>allowUpload</c> is false, before the file is even read.
    /// </summary>
    public static int Submit(string configPath, string file, string? serviceWord, bool yes, TextWriter output, TextReader input)
    {
        if (Prepare(configPath, serviceWord, defaultService: false, output, out var config, out var service) is { } refused) return refused;
        using var sinks = Sinks(config, output);
        using var samples = new SampleSubmission(new SampleSubmissionOptions
        {
            Config = () => config.Integrations.Samples, Emit = sinks.Emit, Background = false,
        });
        return Submit(samples, config.Integrations.Samples, service, file, yes, output, input);
    }

    /// <summary>The upload with the service built by the caller. Tests pass one made of fakes and a scripted answer.</summary>
    internal static int Submit(SampleSubmission samples, SamplesConfig config, SampleService service, string file, bool yes,
        TextWriter output, TextReader input)
    {
        string name = SampleServices.Name(service);
        if (!SampleServices.Enabled(config, service))
        {
            output.WriteLine($"Nothing was sent: {name} is switched off ({SampleServices.Section(service)}.enabled is false).");
            return ExitNotSent;
        }
        if (!SampleServices.Available(service))
        {
            output.WriteLine("Nothing was sent: " + SampleServices.NotAvailableText(service));
            return ExitNotSent;
        }
        if (!SampleServices.AllowUpload(config, service))
        {
            output.WriteLine($"Nothing was sent: uploads to {name} are not allowed ({SampleServices.Section(service)}.allowUpload is false). " +
                             "A hash lookup (--lookup) sends only the SHA-256 and needs no upload.");
            return ExitNotSent;
        }

        string full;
        try { full = Path.GetFullPath(file); }
        catch (Exception ex) { output.WriteLine($"Nothing was sent: '{file}' is not a valid path ({ex.GetType().Name})."); return ExitNotSent; }
        if (ScanFiles.Problem(full, long.MaxValue, out long bytes) is { } problem)
        {
            output.WriteLine($"Nothing was sent: {problem}.");
            return ExitNotSent;
        }
        string? sha = ScanFiles.Sha256(full, SampleServices.MaxUploadBytes(config, service));
        if (sha is null)
        {
            output.WriteLine($"Nothing was sent: the file is {bytes:N0} bytes, larger than maxUploadBytes ({SampleServices.MaxUploadBytes(config, service):N0}), " +
                             "or it could not be read.");
            return ExitNotSent;
        }

        output.WriteLine(SampleConfirmation.Text(service, full, bytes, sha));
        output.WriteLine();
        if (!yes)
        {
            output.Write("Type yes to upload it, anything else to cancel: ");
            string answer = (input.ReadLine() ?? "").Trim();
            if (!string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase))
            {
                output.WriteLine("Cancelled. Nothing was sent.");
                return ExitNotSent;
            }
        }

        var subject = new SampleSubject { Sha256 = sha, FilePath = full };
        var report = samples.SubmitAsync(service, subject, StartedBy("--submit" + (yes ? " --yes" : "")), output.WriteLine).GetAwaiter().GetResult();
        return Print(report, output);
    }

    // ------------------------------------------------------------------ shared

    /// <summary>
    /// The config, trusted and loaded, and the service. The config decides where the events go (with the webhook's
    /// secret) and which key file is read, so these commands run only on a config only administrators can change.
    /// </summary>
    private static int? Prepare(string configPath, string? serviceWord, bool defaultService, TextWriter output,
        out BruceConfig config, out SampleService service)
    {
        config = new BruceConfig();
        service = SampleService.VirusTotal;
        if (serviceWord is null)
        {
            if (!defaultService)
            {
                output.WriteLine("Nothing was sent: say where the file goes with --service virustotal or --service unpacme.");
                return ExitNotSent;
            }
        }
        else if (!SampleServices.TryParse(serviceWord, out service))
        {
            output.WriteLine($"Nothing was sent: '{serviceWord}' is not a service BruceEDR knows; use --service virustotal or --service unpacme.");
            return ExitNotSent;
        }

        string full;
        try { full = Path.GetFullPath(configPath); } catch { full = configPath; }
        if (ConfigLoader.TrustProblem(configPath) is { } trust)
        {
            output.WriteLine($"Nothing was sent: {trust}.");
            output.WriteLine("The config says which key file is read and where events go, so this command only runs on a config that only");
            output.WriteLine("administrators can change. To fix the file's permissions, from an administrator prompt run:");
            output.WriteLine($"  icacls \"{full}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *S-1-5-32-545:R");
            return ExitNotSent;
        }
        try { config = ConfigLoader.Load(configPath); }
        catch (InvalidOperationException ex)
        {
            output.WriteLine("Nothing was sent: " + ex.Message);
            return ExitNotSent;
        }
        foreach (var issue in config.Issues.Where(i => i.Message.Contains("integrations.samples", StringComparison.OrdinalIgnoreCase)))
            output.WriteLine("config: " + issue.Message);
        return null;
    }

    private static SampleSubject? Subject(string target, TextWriter output)
    {
        string t = (target ?? "").Trim();
        if (VirusTotalApi.IsSha256(t)) return new SampleSubject { Sha256 = t.ToUpperInvariant() };
        string full;
        try { full = Path.GetFullPath(t); }
        catch (Exception ex) { output.WriteLine($"Nothing was sent: '{t}' is neither a SHA-256 nor a valid path ({ex.GetType().Name})."); return null; }
        if (ScanFiles.Problem(full, long.MaxValue, out _) is { } problem)
        {
            output.WriteLine($"Nothing was sent: '{t}' is not a SHA-256 (64 hexadecimal characters), and as a file: {problem}.");
            return null;
        }
        string? sha = ScanFiles.Sha256(full, 1L << 30);
        if (sha is null) { output.WriteLine($"Nothing was sent: {full} could not be read (or is over 1 GiB)."); return null; }
        output.WriteLine($"File: {full}");
        return new SampleSubject { Sha256 = sha, FilePath = full };
    }

    private static int Print(SampleReport report, TextWriter output)
    {
        output.WriteLine("Result: " + report.Summary());
        if (report.Outcome is not (SampleOutcome.Refused or SampleOutcome.Unknown) && report.Detail.Length > 0 && report.Outcome != SampleOutcome.Pending)
            output.WriteLine("        " + report.Detail);
        if (report.Link.Length > 0 && report.Outcome != SampleOutcome.Refused) output.WriteLine("Report: " + report.Link);
        output.WriteLine("This was recorded as an event in the event log and every output that is switched on.");
        return report.Outcome switch
        {
            SampleOutcome.Detected => ExitDetected,
            SampleOutcome.NotFlagged or SampleOutcome.Unknown => ExitNothingFound,
            SampleOutcome.Pending => ExitNothingFound,
            _ => ExitNotSent,
        };
    }

    /// <summary>Who started a command line request, as the event says it.</summary>
    internal static string StartedBy(string command)
    {
        string user;
        try { user = Environment.UserDomainName + "\\" + Environment.UserName; } catch { user = "unknown account"; }
        return $"{user} at the command line (BruceEDR.exe {command})";
    }

    /// <summary>
    /// The event log file and the syslog and webhook outputs the config switches on, built as the agent builds them, so a
    /// command line lookup reaches the same places. The audit chain is the running agent's alone and is not written.
    /// </summary>
    private static CompositeSink Sinks(BruceConfig config, TextWriter output)
    {
        var t = config.Telemetry;
        var formatter = EventFormatters.Resolve(t.Format);
        bool native = string.Equals(formatter.Name, "native", StringComparison.OrdinalIgnoreCase);
        var sinks = new List<IEventSink>();
        string jsonl = Composition.ResolvePath(t.JsonlPath);
        try
        {
            JsonlSink.CheckWritable(jsonl);
            sinks.Add(native ? new JsonlSink(jsonl) : new FormattingSink(jsonl, formatter));
        }
        catch (Exception ex) { output.WriteLine("The event log cannot be written, so this request is not recorded there: " + ex.Message); }
        try
        {
            if (t.Syslog.Enabled) sinks.Add(OutputSinks.Syslog(t.Syslog, formatter));
            if (t.Webhook.Enabled && !string.IsNullOrWhiteSpace(t.Webhook.Url)) sinks.Add(OutputSinks.Webhook(t.Webhook, formatter));
        }
        catch (Exception ex) { output.WriteLine("An output could not be set up, so this request does not reach it: " + ex.Message); }
        return new CompositeSink(sinks);
    }

    private static bool Elevated()
    {
        try { using var id = WindowsIdentity.GetCurrent(); return id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }
}
