using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using BruceEDR.Companions;
using BruceEDR.Configuration;
using BruceEDR.Security.Samples;
using BruceEDR.Security.Scan;
using BruceEDR.Telemetry;

namespace BruceEDR.Hosting;

/// <summary>
/// The sample commands of BruceEDR.AvBridge.exe (and of BruceEDR.exe, which runs it): <c>--set-virustotal-key</c>,
/// <c>--set-unpacme-key</c>, <c>--lookup</c> and <c>--submit</c>. None starts the engine or a monitor. <c>--lookup</c> sends a
/// SHA-256; <c>--submit</c> sends one file, only after the confirmation is answered (or <c>--yes</c> is given) and only when
/// <c>allowUpload</c> is true. With <c>--json</c> the answer is one JSON object on one line and nothing else is printed: the desktop
/// app reads it, shows the confirmation itself, and only then runs <c>--submit --yes</c>.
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
    public static int SetKey(SampleService service, TextWriter? output = null, TextWriter? error = null, TextReader? input = null,
        Func<bool>? elevated = null, string? keyPath = null)
    {
        output ??= Console.Out; error ??= Console.Error; input ??= Console.In;
        string name = SampleServices.Name(service);
        if (!(elevated ?? Elevated)())
        {
            error.WriteLine("This command writes to BruceEDR's protected data folder, so it needs an elevated console: " +
                            "right-click the terminal, choose 'Run as administrator', and run it again.");
            return 1;
        }
        output.WriteLine($"Paste your {name} API key. It is not shown, and it is never written to bruce.config.json, a log or an event.");
        if (service == SampleService.VirusTotal)
            output.WriteLine("Find it on your VirusTotal profile, under API key.");
        string first = ReadSecret($"{name} API key: ", output, input);
        string second = ReadSecret("Paste it again: ", output, input);
        if (!string.Equals(first, second, StringComparison.Ordinal))
        {
            error.WriteLine("The two entries differ; nothing was changed.");
            return 1;
        }
        if (SampleKeys.Write(service, first, keyPath) is { } problem)
        {
            error.WriteLine("The key was not saved: " + SampleKeys.Scrub(problem, first));
            return 1;
        }
        output.WriteLine($"Saved to {keyPath ?? SampleServices.DefaultKeyFile(service)} (SYSTEM and Administrators only).");
        output.WriteLine($"Leave {SampleServices.Section(service)}.keyFile empty to use it, and set enabled to true there.");
        if (!SampleServices.Available(service)) output.WriteLine(SampleServices.NotAvailableText(service));
        else output.WriteLine("Check it with: BruceEDR.AvBridge.exe --doctor");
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

    // ------------------------------------------------------------------ lookup

    /// <summary>
    /// --lookup &lt;file|sha256&gt; [--service virustotal] [--json]: one hash lookup. Exit 0 not flagged or unknown, 3 detected, 2 not sent or failed.
    /// <paramref name="emit"/> records the lookup as an event (the bridge sends it to the core); null writes it to the event log file.
    /// </summary>
    public static int Lookup(string configPath, string target, string? serviceWord, TextWriter output, Action<BruceEvent>? emit = null, bool json = false,
        CompanionPaths? countIn = null)
    {
        var reply = new Reply(output, json);
        if (Prepare(configPath, serviceWord, defaultService: true, reply, out var config, out var service) is { } refused) return refused;
        using var fallback = emit is null ? LocalLog(config, reply) : null;
        using var samples = new SampleSubmission(new SampleSubmissionOptions
        {
            Config = () => config.Integrations.Samples, Emit = emit ?? fallback!.Emit, Background = false, CountIn = countIn,
        });
        return Lookup(samples, service, target, output, json);
    }

    /// <summary>The lookup with the service built by the caller. Tests pass one made of fakes.</summary>
    internal static int Lookup(SampleSubmission samples, SampleService service, string target, TextWriter output, bool json = false)
    {
        var reply = new Reply(output, json);
        var subject = Subject(target, reply, service);
        if (subject is null) return ExitNotSent;
        reply.Say($"Looking up SHA-256 {subject.Sha256} at {SampleServices.Name(service)}. Only the hash is sent, never the file.");
        var report = samples.LookupAsync(service, subject, StartedBy("--lookup"), reply.Json ? null : output.WriteLine).GetAwaiter().GetResult();
        return Print(report, reply);
    }

    // ------------------------------------------------------------------ submit

    /// <summary>
    /// --submit &lt;file&gt; --service virustotal|unpacme [--yes] [--json]: uploads one file after the confirmation. Refuses when
    /// <c>allowUpload</c> is false, before the file is even read. With <c>--json</c> there is no question to answer: it refuses unless
    /// <c>--yes</c> is given, which is for a caller that has already shown the confirmation to a person.
    /// </summary>
    public static int Submit(string configPath, string file, string? serviceWord, bool yes, TextWriter output, TextReader input,
        Action<BruceEvent>? emit = null, bool json = false, string? confirmedHash = null, CompanionPaths? countIn = null)
    {
        var reply = new Reply(output, json);
        if (Prepare(configPath, serviceWord, defaultService: false, reply, out var config, out var service) is { } refused) return refused;
        using var fallback = emit is null ? LocalLog(config, reply) : null;
        using var samples = new SampleSubmission(new SampleSubmissionOptions
        {
            Config = () => config.Integrations.Samples, Emit = emit ?? fallback!.Emit, Background = false, CountIn = countIn,
        });
        return Submit(samples, config.Integrations.Samples, service, file, yes, output, input, json, confirmedHash);
    }

    /// <summary>The upload with the service built by the caller. Tests pass one made of fakes and a scripted answer.</summary>
    internal static int Submit(SampleSubmission samples, SamplesConfig config, SampleService service, string file, bool yes,
        TextWriter output, TextReader input, bool json = false, string? confirmedHash = null)
    {
        var reply = new Reply(output, json);
        string name = SampleServices.Name(service);
        if (!SampleServices.Enabled(config, service))
            return reply.Refuse($"Nothing was sent: {name} is switched off ({SampleServices.Section(service)}.enabled is false).", service);
        if (!SampleServices.Available(service))
            return reply.Refuse("Nothing was sent: " + SampleServices.NotAvailableText(service), service);
        if (!SampleServices.AllowUpload(config, service))
            return reply.Refuse($"Nothing was sent: uploads to {name} are not allowed ({SampleServices.Section(service)}.allowUpload is false). " +
                                "A hash lookup (--lookup) sends only the SHA-256 and needs no upload.", service);

        string full;
        try { full = Path.GetFullPath(file); }
        catch (Exception ex) { return reply.Refuse($"Nothing was sent: '{file}' is not a valid path ({ex.GetType().Name}).", service); }
        if (ScanFiles.Problem(full, long.MaxValue, out long bytes) is { } problem)
            return reply.Refuse($"Nothing was sent: {problem}.", service);
        string? sha = ScanFiles.Sha256(full, SampleServices.MaxUploadBytes(config, service));
        if (sha is null)
            return reply.Refuse($"Nothing was sent: the file is {bytes:N0} bytes, larger than maxUploadBytes ({SampleServices.MaxUploadBytes(config, service):N0}), " +
                                "or it could not be read.", service);

        if (confirmedHash is not null && !string.Equals(sha, confirmedHash, StringComparison.OrdinalIgnoreCase))
            return reply.Refuse("The selected file changed after confirmation. Nothing was sent.", service);
        if (json)
        {
            // The caller shows SampleConfirmation.Text to a person and runs the command again with --yes once they said yes.
            if (!yes)
                return reply.Refuse("Nothing was sent: an upload needs a person's confirmation. Show them the confirmation text and run this command again " +
                                    "with --yes only after they agree.", service, sha);
        }
        else
        {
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
        }

        var subject = new SampleSubject { Sha256 = sha, FilePath = full };
        var report = samples.SubmitAsync(service, subject, StartedBy("--submit" + (yes ? " --yes" : "")), json ? null : output.WriteLine).GetAwaiter().GetResult();
        return Print(report, reply);
    }

    // ------------------------------------------------------------------ shared

    /// <summary>
    /// What a command says: lines for a person, or with <c>--json</c> exactly one JSON object and nothing else. The object:
    /// <c>ok</c> (the service answered; false for a refusal or a failure), <c>state</c> (detected, not-flagged, unknown, pending, refused,
    /// failed), <c>service</c>, <c>sha256</c>, <c>detections</c> (engines that call it malicious), <c>suspicious</c>, <c>engines</c> (engines
    /// that answered), <c>label</c>, <c>link</c> (the report page), <c>uploaded</c>, <c>pointsAdded</c>, <c>message</c>. Never the key.
    /// </summary>
    internal sealed class Reply
    {
        private readonly TextWriter _out;
        public bool Json { get; }
        public Reply(TextWriter output, bool json) { _out = output; Json = json; }

        /// <summary>A line for a person; nothing with --json.</summary>
        public void Say(string line) { if (!Json) _out.WriteLine(line); }

        /// <summary>The command did not send anything and says why. Exit code 2.</summary>
        public int Refuse(string message, SampleService? service = null, string sha = "")
        {
            if (Json)
                WriteJson(new JsonShape
                {
                    Ok = false, State = "refused", Service = service is { } s ? SampleServices.Name(s) : "", Sha256 = sha, Message = message
                });
            else _out.WriteLine(message);
            return ExitNotSent;
        }

        public void WriteJson(JsonShape shape) => _out.WriteLine(JsonSerializer.Serialize(shape, JsonOptions));
        public TextWriter Out => _out;
    }

    internal sealed record JsonShape
    {
        public bool Ok { get; init; }
        public string State { get; init; } = "";
        public string Service { get; init; } = "";
        public string Sha256 { get; init; } = "";
        public int Detections { get; init; }
        public int Suspicious { get; init; }
        public int Engines { get; init; }
        public string Label { get; init; } = "";
        public string Link { get; init; } = "";
        public bool Uploaded { get; init; }
        public int PointsAdded { get; init; }
        public string Message { get; init; } = "";
    }

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = false };

    internal static string StateWord(SampleOutcome outcome) => outcome switch
    {
        SampleOutcome.Detected => "detected",
        SampleOutcome.NotFlagged => "not-flagged",
        SampleOutcome.Unknown => "unknown",
        SampleOutcome.Pending => "pending",
        SampleOutcome.Refused => "refused",
        _ => "failed",
    };

    /// <summary>
    /// The config, trusted and loaded, and the service. The config decides which key file is read, so these commands run only on a
    /// config only administrators can change.
    /// </summary>
    private static int? Prepare(string configPath, string? serviceWord, bool defaultService, Reply reply, out BruceConfig config, out SampleService service)
    {
        config = new BruceConfig();
        service = SampleService.VirusTotal;
        if (serviceWord is null)
        {
            if (!defaultService)
                return reply.Refuse("Nothing was sent: say where the file goes with --service virustotal or --service unpacme.");
        }
        else if (!SampleServices.TryParse(serviceWord, out service))
            return reply.Refuse($"Nothing was sent: '{serviceWord}' is not a service BruceEDR knows; use --service virustotal or --service unpacme.");

        string full;
        try { full = Path.GetFullPath(configPath); } catch { full = configPath; }
        if (ConfigLoader.TrustProblem(configPath) is { } trust)
            return reply.Refuse($"Nothing was sent: {trust}.\n" +
                                "The config says which key file is read, so this command only runs on a config that only\n" +
                                "administrators can change. To fix the file's permissions, from an administrator prompt run:\n" +
                                $"  icacls \"{full}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *S-1-5-32-545:R", service);
        try { config = ConfigLoader.Load(configPath); }
        catch (InvalidOperationException ex)
        {
            return reply.Refuse("Nothing was sent: " + ex.Message, service);
        }
        foreach (var issue in config.Issues.Where(i => i.Message.Contains("integrations.samples", StringComparison.OrdinalIgnoreCase)))
            reply.Say("config: " + issue.Message);
        return null;
    }

    private static SampleSubject? Subject(string target, Reply reply, SampleService service)
    {
        string t = (target ?? "").Trim();
        if (VirusTotalApi.IsSha256(t)) return new SampleSubject { Sha256 = t.ToUpperInvariant() };
        string full;
        try { full = Path.GetFullPath(t); }
        catch (Exception ex) { reply.Refuse($"Nothing was sent: '{t}' is neither a SHA-256 nor a valid path ({ex.GetType().Name}).", service); return null; }
        if (ScanFiles.Problem(full, long.MaxValue, out _) is { } problem)
        {
            reply.Refuse($"Nothing was sent: '{t}' is not a SHA-256 (64 hexadecimal characters), and as a file: {problem}.", service);
            return null;
        }
        string? sha = ScanFiles.Sha256(full, 1L << 30);
        if (sha is null) { reply.Refuse($"Nothing was sent: {full} could not be read (or is over 1 GiB).", service); return null; }
        reply.Say($"File: {full}");
        return new SampleSubject { Sha256 = sha, FilePath = full };
    }

    private static int Print(SampleReport report, Reply reply)
    {
        int exit = report.Outcome switch
        {
            SampleOutcome.Detected => ExitDetected,
            SampleOutcome.NotFlagged or SampleOutcome.Unknown => ExitNothingFound,
            SampleOutcome.Pending => ExitNothingFound,
            _ => ExitNotSent,
        };
        if (reply.Json)
        {
            reply.WriteJson(new JsonShape
            {
                Ok = report.Outcome is SampleOutcome.Detected or SampleOutcome.NotFlagged or SampleOutcome.Unknown or SampleOutcome.Pending,
                State = StateWord(report.Outcome), Service = SampleServices.Name(report.Service), Sha256 = report.Sha256,
                Detections = report.Malicious, Suspicious = report.Suspicious, Engines = report.Answered, Label = report.Label,
                Link = report.Outcome == SampleOutcome.Refused ? "" : report.Link, Uploaded = report.Uploaded, PointsAdded = report.PointsAdded,
                Message = report.Summary() + (report.Outcome is not (SampleOutcome.Refused or SampleOutcome.Unknown or SampleOutcome.Pending) && report.Detail.Length > 0 ? " " + report.Detail : "")
            });
            return exit;
        }
        var output = reply.Out;
        output.WriteLine("Result: " + report.Summary());
        if (report.Outcome is not (SampleOutcome.Refused or SampleOutcome.Unknown) && report.Detail.Length > 0 && report.Outcome != SampleOutcome.Pending)
            output.WriteLine("        " + report.Detail);
        if (report.Link.Length > 0 && report.Outcome != SampleOutcome.Refused) output.WriteLine("Report: " + report.Link);
        output.WriteLine("This was recorded as an event in the event log and every output that is switched on.");
        return exit;
    }

    /// <summary>Who started a command line request, as the event says it.</summary>
    internal static string StartedBy(string command)
    {
        string user;
        try { user = Environment.UserDomainName + "\\" + Environment.UserName; } catch { user = "unknown account"; }
        return $"{user} at the command line (BruceEDR.AvBridge.exe {command})";
    }

    /// <summary>
    /// The event log file the config names, built as the agent builds it, for a request made when the core is not there to log it.
    /// The audit chain is the running agent's alone and is not written. With the core running, the request is sent to it instead and
    /// reaches every output, the Forwarder's included.
    /// </summary>
    private static LocalEventLog LocalLog(BruceConfig config, Reply reply)
    {
        var t = config.Telemetry;
        var formatter = EventFormatters.Resolve(t.Format);
        bool native = string.Equals(formatter.Name, "native", StringComparison.OrdinalIgnoreCase);
        // The agent's log, so a relative path is beside BruceEDR.exe and not beside this program in companions\.
        string jsonl = Path.Combine(BruceEDR.Scout.ScoutShared.InstallDirectory(), t.JsonlPath ?? "");
        try
        {
            JsonlSink.CheckWritable(jsonl);
            return new LocalEventLog(native ? new JsonlSink(jsonl) : new FormattingSink(jsonl, formatter));
        }
        catch (Exception ex)
        {
            reply.Say("The event log cannot be written, so this request is not recorded there: " + ex.Message);
            return new LocalEventLog(null);
        }
    }

    private sealed class LocalEventLog : IDisposable
    {
        private readonly IEventSink? _sink;
        public LocalEventLog(IEventSink? sink) => _sink = sink;
        public void Emit(BruceEvent e) { try { _sink?.Emit(e); } catch { } }
        public void Dispose() { try { _sink?.Dispose(); } catch { } }
    }

    private static bool Elevated()
    {
        try { using var id = WindowsIdentity.GetCurrent(); return id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }
}
