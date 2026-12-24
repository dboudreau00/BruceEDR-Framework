using System.Text;
using BruceEDR.Configuration;

namespace BruceEDR.Security.Samples;

/// <summary>The services a sample can be looked up at or sent to.</summary>
public enum SampleService { VirusTotal, UnpacMe }

/// <summary>Names, places and commands that belong to each <see cref="SampleService"/>.</summary>
public static class SampleServices
{
    public static IReadOnlyList<SampleService> All { get; } = new[] { SampleService.VirusTotal, SampleService.UnpacMe };

    /// <summary>The service's name as people write it.</summary>
    public static string Name(SampleService s) => s == SampleService.VirusTotal ? "VirusTotal" : "UnpacMe";

    /// <summary>The word <c>--service</c> takes.</summary>
    public static string Word(SampleService s) => s == SampleService.VirusTotal ? "virustotal" : "unpacme";

    /// <summary>The config section, for messages.</summary>
    public static string Section(SampleService s)
        => s == SampleService.VirusTotal ? "integrations.samples.virusTotal" : "integrations.samples.unpacMe";

    /// <summary>The command that writes the service's protected key file.</summary>
    public static string SetKeyCommand(SampleService s) => s == SampleService.VirusTotal ? "--set-virustotal-key" : "--set-unpacme-key";

    /// <summary>
    /// The one host each service may be reached at. Every call goes through <see cref="BruceEDR.Api.ApiClient"/> with a
    /// policy that allows this host only. The UnpacMe host is the one its API bindings document; nothing is sent there
    /// in this version.
    /// </summary>
    public static string Host(SampleService s) => s == SampleService.VirusTotal ? "www.virustotal.com" : "api.unpac.me";

    /// <summary>Where the set-key command writes: beside the control token, in the agent's protected data folder.</summary>
    public static string DefaultKeyFile(SampleService s)
        => Path.Combine(Environment.GetEnvironmentVariable("ProgramData") ?? @"C:\ProgramData", "BruceEDR",
                        s == SampleService.VirusTotal ? "virustotal.key" : "unpacme.key");

    public static bool TryParse(string? word, out SampleService service)
    {
        string w = (word ?? "").Trim();
        foreach (var s in All)
        {
            if (string.Equals(w, Word(s), StringComparison.OrdinalIgnoreCase) || string.Equals(w, Name(s), StringComparison.OrdinalIgnoreCase))
            {
                service = s;
                return true;
            }
        }
        service = SampleService.VirusTotal;
        return false;
    }

    /// <summary>Is the service switched on in <paramref name="c"/>?</summary>
    public static bool Enabled(SamplesConfig c, SampleService s) => s == SampleService.VirusTotal ? c.VirusTotal.Enabled : c.UnpacMe.Enabled;

    public static bool AllowUpload(SamplesConfig c, SampleService s) => s == SampleService.VirusTotal ? c.VirusTotal.AllowUpload : c.UnpacMe.AllowUpload;

    public static long MaxUploadBytes(SamplesConfig c, SampleService s) => s == SampleService.VirusTotal ? c.VirusTotal.MaxUploadBytes : c.UnpacMe.MaxUploadBytes;

    public static (string KeyFile, string KeyEnv) KeySource(SamplesConfig c, SampleService s)
        => s == SampleService.VirusTotal ? (c.VirusTotal.KeyFile, c.VirusTotal.KeyEnv) : (c.UnpacMe.KeyFile, c.UnpacMe.KeyEnv);

    /// <summary>
    /// False for a service this version can only describe: UnpacMe's API host, paths, header format, limits and terms
    /// could not all be confirmed from UnpacMe's own documentation, so nothing is ever sent to it.
    /// </summary>
    public static bool Available(SampleService s) => s == SampleService.VirusTotal;

    /// <summary>What a user is told when they ask a service this version cannot reach.</summary>
    public static string NotAvailableText(SampleService s)
        => $"{Name(s)} is not available in this version of BruceEDR: its API could not be confirmed from {Name(s)}'s own " +
           "documentation, so nothing is ever sent to it. The settings and the key are kept for a later version. " +
           "docs/SAMPLE_SUBMISSION.md says what is missing.";
}

/// <summary>
/// Reads and writes a sample service's API key. The key is never in the config file, which every user of the PC can
/// read: it is in a file only SYSTEM and Administrators can read (the mechanism of the webhook secret and the control
/// token, <see cref="SecretFiles"/>), or in an environment variable. A key file anyone else can read stops the service:
/// a key that has been readable by others is a key given away.
/// </summary>
public static class SampleKeys
{
    /// <summary>Longest key accepted. A VirusTotal key is 64 characters; a larger file is the wrong file.</summary>
    internal const int MaxBytes = 1024;

    /// <summary>The full path of a configured key file; a relative one is beside the agent. Empty means the default file.</summary>
    /// <param name="baseDirectory">A test's program folder; null is this program's. The bridge's own is companions\, beside the agent.</param>
    public static string ResolveFile(SampleService service, string configured, string? baseDirectory = null)
    {
        string c = (configured ?? "").Trim();
        if (c.Length == 0) return SampleServices.DefaultKeyFile(service);
        return Path.IsPathRooted(c) ? Path.GetFullPath(c) : Path.GetFullPath(Path.Combine(BruceEDR.Scout.ScoutShared.InstallDirectory(baseDirectory), c));
    }

    /// <summary>
    /// The key, or null with <paramref name="problem"/> saying why there is none, in words that never hold the key.
    /// <paramref name="fileRisk"/> (who else can read or change the file) and <paramref name="environment"/> are test seams.
    /// </summary>
    public static string? Read(SampleService service, SamplesConfig config, out string? problem,
        Func<string, string?>? fileRisk = null, Func<string, string?>? environment = null)
    {
        var (keyFile, keyEnv) = SampleServices.KeySource(config, service);
        return Read(service, keyFile, keyEnv, out problem, fileRisk, environment);
    }

    /// <inheritdoc cref="Read(SampleService, SamplesConfig, out string?, Func{string, string?}?, Func{string, string?}?)"/>
    public static string? Read(SampleService service, string? keyFile, string? keyEnv, out string? problem,
        Func<string, string?>? fileRisk = null, Func<string, string?>? environment = null)
    {
        problem = null;
        string name = SampleServices.Name(service);
        string command = "BruceEDR.exe " + SampleServices.SetKeyCommand(service);
        string file = (keyFile ?? "").Trim();
        string env = (keyEnv ?? "").Trim();

        if (file.Length == 0 && env.Length > 0)
        {
            string? value = (environment ?? Environment.GetEnvironmentVariable)(env);
            if (string.IsNullOrWhiteSpace(value))
            {
                problem = $"the environment variable {env} ({SampleServices.Section(service)}.keyEnv) is not set for this process. A " +
                          "service reads its environment when it starts: set the variable for the machine, then restart the service";
                return null;
            }
            return Clean(value, $"the environment variable {env}", out problem);
        }

        string path;
        try { path = ResolveFile(service, file); }
        catch (Exception ex) { problem = $"{SampleServices.Section(service)}.keyFile is not a valid path ({ex.GetType().Name})"; return null; }
        if (SampleSettings.KeyFileProblem(path) is { } bad) { problem = $"the key file {path} {bad}"; return null; }
        if (SafePaths.FindLink(path) is { } link)
        {
            problem = $"the {name} key file {path} is reached through a link ({link}), so it is not read";
            return null;
        }
        if (!File.Exists(path))
        {
            problem = $"no {name} key is set: the key file {path} does not exist. Create it from an administrator prompt with: {command}";
            return null;
        }
        try
        {
            // Opened before its permissions are judged: an account that may not open it at all (a console that is not
            // elevated) is told to elevate, not that the file is unsafe.
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if ((fileRisk ?? BruceEDR.Telemetry.WebhookSecret.FileRisk)(path) is { } risk)
            {
                problem = $"the {name} key file {path} is not private ({risk}), so it is not used and nothing is sent to {name}. " +
                          $"Treat the key as seen by others: make a new key on {name}'s site and store it with {command} from an " +
                          "administrator prompt";
                return null;
            }
            if (fs.Length > MaxBytes) { problem = $"the key file {path} is larger than {MaxBytes} bytes; that is not an API key"; return null; }
            var buffer = new byte[(int)fs.Length];
            int read = 0;
            while (read < buffer.Length)
            {
                int n = fs.Read(buffer, read, buffer.Length - read);
                if (n <= 0) break;
                read += n;
            }
            return Clean(Encoding.UTF8.GetString(buffer, 0, read), "the key file " + path, out problem);
        }
        catch (UnauthorizedAccessException)
        {
            problem = $"the {name} key file {path} cannot be read by this account. Only SYSTEM and Administrators can read it: run " +
                      "this from an administrator prompt (the installed service runs as SYSTEM and can read it)";
            return null;
        }
        catch (Exception ex) when (ex is IOException or System.Security.SecurityException)
        {
            problem = $"the {name} key file {path} could not be read ({ex.GetType().Name})";
            return null;
        }
    }

    /// <summary>
    /// A key is one line of printable ASCII without spaces: it travels in an HTTP header. The reason never quotes the
    /// value, so a mistyped key cannot reach a log through it.
    /// </summary>
    private static string? Clean(string raw, string source, out string? problem)
    {
        problem = null;
        // A text editor adds a byte order mark and a line end; neither is part of a key.
        string key = raw.Trim().Trim('\uFEFF').Trim();
        if (key.Length == 0) { problem = source + " is empty"; return null; }
        if (key.Any(c => c <= ' ' || c > '~'))
        {
            problem = source + " holds a space, a second line or a character an API key does not have";
            return null;
        }
        return key;
    }

    /// <summary>
    /// Writes <paramref name="key"/> so that only SYSTEM and Administrators can read it, replacing an older one, at the
    /// service's default file (or <paramref name="path"/>). Returns null, or why it could not.
    /// </summary>
    public static string? Write(SampleService service, string key, string? path = null)
    {
        string? clean = Clean(key ?? "", "the key", out string? problem);
        if (clean is null) return problem;
        if (Encoding.UTF8.GetByteCount(clean) > MaxBytes) return $"the key is longer than {MaxBytes} bytes";
        try
        {
            string full = path is null ? SampleServices.DefaultKeyFile(service) : Path.GetFullPath(path);
            // The folder is created private and a user-owned one is refused, as for the control token beside it.
            SafePaths.RequirePrivateDirectory(Path.GetDirectoryName(full)!, requireAdministrativeOwner: true);
            SafePaths.ReplacePrivateFile(full, Encoding.UTF8.GetBytes(clean + Environment.NewLine));
            return null;
        }
        catch (Exception ex) { return Scrub(ex.Message, clean); }
    }

    /// <summary>
    /// Takes <paramref name="key"/> out of text that is about to be shown, logged or sent as an event, should a service
    /// ever echo it back. Keys shorter than eight characters are not real keys and are left alone.
    /// </summary>
    public static string Scrub(string? text, string? key)
    {
        string t = text ?? "";
        if (string.IsNullOrEmpty(key) || key.Length < 8) return t;
        return t.Replace(key, "[key]", StringComparison.Ordinal);
    }
}
