using System.Text.Json;

namespace BruceEDR.Configuration;

/// <summary>Ranges for the <c>integrations.samples</c> settings.</summary>
public static class SampleLimits
{
    /// <summary>
    /// <c>maxUploadBytes</c>: 1 byte to 32 MiB. VirusTotal takes a file of up to 32 MB in one request; a larger one needs
    /// its separate large-file upload address, which BruceEDR does not use.
    /// </summary>
    public static readonly (long Min, long Max) MaxUploadBytes = (1, 32L * 1024 * 1024);
    /// <summary><c>detectedMinEngines</c>: how many engines must call a file malicious before points are added.</summary>
    public static readonly (int Min, int Max) DetectedMinEngines = (1, 100);
    /// <summary><c>minutelyLimit</c>. The public API allows 4 a minute.</summary>
    public static readonly (int Min, int Max) MinutelyLimit = (1, 1000);
    /// <summary><c>dailyLimit</c>. The public API allows 500 a day.</summary>
    public static readonly (int Min, int Max) DailyLimit = (1, 1_000_000);
}

/// <summary>
/// The <c>integrations</c> section, part <c>integrations.samples</c>: asking VirusTotal (and, documented first, UnpacMe)
/// about a file. Off by default, every part. The API keys are never in the config file, which every user of the PC can
/// read: they are in protected files (<c>--set-virustotal-key</c>, <c>--set-unpacme-key</c>) or environment variables.
/// </summary>
public sealed partial class IntegrationsConfig
{
    public SamplesConfig Samples { get; set; } = new();

    /// <summary>
    /// Makes <c>integrations.samples</c> safe to use and says what it changed. A value that looks like an API key is an
    /// error and is dropped: the config file is readable by every user, so a key written there is a key given away.
    /// </summary>
    internal void SettleSamples(ICollection<ConfigIssue>? issues)
    {
        void Warn(string m) => issues?.Add(new ConfigIssue(ConfigSeverity.Warning, m));
        void Error(string m) => issues?.Add(new ConfigIssue(ConfigSeverity.Error, m));

        if (Samples is null)
        {
            Warn("'integrations.samples' is null in the config; using the defaults (both services off)");
            Samples = new SamplesConfig();
        }
        if (Samples.VirusTotal is null)
        {
            Warn("'integrations.samples.virusTotal' is null in the config; using the defaults (off)");
            Samples.VirusTotal = new VirusTotalConfig();
        }
        if (Samples.UnpacMe is null)
        {
            Warn("'integrations.samples.unpacMe' is null in the config; using the defaults (off)");
            Samples.UnpacMe = new UnpacMeConfig();
        }

        var vt = Samples.VirusTotal;
        (vt.KeyFile, vt.KeyEnv) = SettleKeySource("integrations.samples.virusTotal", "--set-virustotal-key", vt.KeyFile, vt.KeyEnv, Warn, Error);
        vt.DetectedMinEngines = Within(vt.DetectedMinEngines, SampleLimits.DetectedMinEngines, "integrations.samples.virusTotal.detectedMinEngines");
        vt.DetectedScore = Within(vt.DetectedScore, ConfigLimits.Score, "integrations.samples.virusTotal.detectedScore");
        vt.MaxUploadBytes = WithinLong(vt.MaxUploadBytes, SampleLimits.MaxUploadBytes, "integrations.samples.virusTotal.maxUploadBytes");
        vt.MinutelyLimit = Within(vt.MinutelyLimit, SampleLimits.MinutelyLimit, "integrations.samples.virusTotal.minutelyLimit");
        vt.DailyLimit = Within(vt.DailyLimit, SampleLimits.DailyLimit, "integrations.samples.virusTotal.dailyLimit");
        if (!vt.Enabled && (vt.LookupOnVerdict || vt.AllowUpload))
            Warn("'integrations.samples.virusTotal.lookupOnVerdict' or 'allowUpload' is true while 'enabled' is false; nothing is " +
                 "sent to VirusTotal until 'enabled' is true");

        var um = Samples.UnpacMe;
        (um.KeyFile, um.KeyEnv) = SettleKeySource("integrations.samples.unpacMe", "--set-unpacme-key", um.KeyFile, um.KeyEnv, Warn, Error);
        um.MaxUploadBytes = WithinLong(um.MaxUploadBytes, SampleLimits.MaxUploadBytes, "integrations.samples.unpacMe.maxUploadBytes");
        if (um.Enabled)
            Warn("'integrations.samples.unpacMe.enabled' is true, but this version of BruceEDR does not send anything to UnpacMe yet: its " +
                 "API could not be confirmed from UnpacMe's own documentation (docs/SAMPLE_SUBMISSION.md says what is missing)");

        int Within(int value, (int Min, int Max) range, string setting)
        {
            if (value >= range.Min && value <= range.Max) return value;
            int used = Math.Clamp(value, range.Min, range.Max);
            Error($"'{setting}' is {value}, outside the supported range {range.Min} to {range.Max}; using {used}");
            return used;
        }

        long WithinLong(long value, (long Min, long Max) range, string setting)
        {
            if (value >= range.Min && value <= range.Max) return value;
            long used = Math.Clamp(value, range.Min, range.Max);
            Error($"'{setting}' is {value}, outside the supported range {range.Min} to {range.Max}; using {used}");
            return used;
        }
    }

    /// <summary>
    /// The two places a key may be named: a protected file, or the name of an environment variable. Either one holding
    /// what looks like the key itself is dropped with an error that says where the key belongs instead.
    /// </summary>
    private static (string KeyFile, string KeyEnv) SettleKeySource(string section, string command, string? keyFile, string? keyEnv,
        Action<string> warn, Action<string> error)
    {
        string file = (keyFile ?? "").Trim();
        string env = (keyEnv ?? "").Trim();
        string where = $"Store the key with BruceEDR.exe {command} from an administrator prompt (a file only SYSTEM and " +
                       "administrators can read), or name an environment variable in 'keyEnv'";

        if (SampleSettings.LooksLikeKey(file))
        {
            error($"'{section}.keyFile' holds what looks like an API key, not a path. The config file can be read by every user of " +
                  $"this PC, so it is not used. {where}");
            file = "";
        }
        else if (file.Length > 0 && SampleSettings.KeyFileProblem(file) is { } problem)
        {
            error($"'{section}.keyFile' {problem}; it is not used");
            file = "";
        }

        if (SampleSettings.LooksLikeKey(env))
        {
            error($"'{section}.keyEnv' holds what looks like an API key, not the name of an environment variable. The config file " +
                  $"can be read by every user of this PC, so it is not used. {where}");
            env = "";
        }
        else if (env.Length > 0 && !SampleSettings.IsVariableName(env))
        {
            error($"'{section}.keyEnv' is not the name of an environment variable (write the variable's name there, never the key " +
                  "itself); it is ignored");
            env = "";
        }

        if (file.Length > 0 && env.Length > 0)
            warn($"'{section}.keyFile' and 'keyEnv' are both set; the file is used");
        return (file, env);
    }
}

/// <summary><c>integrations.samples</c>.</summary>
public sealed class SamplesConfig
{
    public VirusTotalConfig VirusTotal { get; set; } = new();
    public UnpacMeConfig UnpacMe { get; set; } = new();
}

/// <summary>
/// <c>integrations.samples.virusTotal</c>: VirusTotal's API v3. A hash lookup sends only the file's SHA-256. An upload
/// sends the file itself and is never automatic.
/// </summary>
public sealed class VirusTotalConfig
{
    /// <summary>Nothing is sent to VirusTotal while this is false.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// The protected file that holds the API key. Empty means <c>C:\ProgramData\BruceEDR\virustotal.key</c>, which
    /// <c>BruceEDR.exe --set-virustotal-key</c> writes, unless <see cref="KeyEnv"/> names a variable.
    /// </summary>
    public string KeyFile { get; set; } = "";

    /// <summary>The name of an environment variable that holds the key. Never the key itself.</summary>
    public string KeyEnv { get; set; } = "";

    /// <summary>When true, the program file of a process that reaches a verdict is looked up by its SHA-256, once per file.</summary>
    public bool LookupOnVerdict { get; set; }

    /// <summary>When false, "Submit sample..." and <c>--submit</c> refuse. Each upload is still asked for one file at a time.</summary>
    public bool AllowUpload { get; set; }

    /// <summary>How many engines must call the file malicious before points are added. 1 to 100.</summary>
    public int DetectedMinEngines { get; set; } = 3;

    /// <summary>Points added once to the process when at least <see cref="DetectedMinEngines"/> engines flag its file. 0 adds nothing.</summary>
    public int DetectedScore { get; set; } = 40;

    /// <summary>A larger file is not uploaded. At most 32 MiB, VirusTotal's limit for one direct upload.</summary>
    public long MaxUploadBytes { get; set; } = 32L * 1024 * 1024;

    /// <summary>Requests a minute BruceEDR allows itself. 4 is the public API's limit; raise it for a paid key.</summary>
    public int MinutelyLimit { get; set; } = 4;

    /// <summary>Requests a day (UTC) BruceEDR allows itself. 500 is the public API's limit; raise it for a paid key.</summary>
    public int DailyLimit { get; set; } = 500;
}

/// <summary>
/// <c>integrations.samples.unpacMe</c>: the UnpacMe unpacking service. The settings and the key handling are in place;
/// sending is not, until UnpacMe's API is confirmed from its own documentation (docs/SAMPLE_SUBMISSION.md).
/// </summary>
public sealed class UnpacMeConfig
{
    public bool Enabled { get; set; }
    /// <summary>Empty means <c>C:\ProgramData\BruceEDR\unpacme.key</c>, which <c>BruceEDR.exe --set-unpacme-key</c> writes.</summary>
    public string KeyFile { get; set; } = "";
    public string KeyEnv { get; set; } = "";
    public bool AllowUpload { get; set; }
    public long MaxUploadBytes { get; set; } = 32L * 1024 * 1024;
}

/// <summary>The checks <c>integrations.samples</c> uses for what may and may not sit in the config file.</summary>
public static class SampleSettings
{
    private static readonly string[] CredentialWords =
    {
        "key", "token", "secret", "password", "passwd", "credential", "auth",
    };

    /// <summary>
    /// True for a value shaped like an API key rather than a path or a variable name: 32 or more characters with no space
    /// and no path separator, made only of the characters keys are made of, and holding at least six digits. A VirusTotal
    /// key is 64 hexadecimal characters.
    /// </summary>
    public static bool LooksLikeKey(string? value)
    {
        string v = (value ?? "").Trim();
        if (v.Length < 32) return false;
        if (!v.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '+' or '/' or '=')) return false;
        if (v.Contains('/') && v.Count(c => c == '/') > 2) return false;   // more like a path than base64
        return v.Count(char.IsAsciiDigit) >= 6;
    }

    /// <summary>An environment variable name: letters, digits, underscore, dot, dash and parentheses, nothing else.</summary>
    public static bool IsVariableName(string name)
        => name.Length is > 0 and <= 128 && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-' or '(' or ')');

    /// <summary>Null when <paramref name="path"/> can name a key file, else what is wrong with it (written to follow the setting's name).</summary>
    public static string? KeyFileProblem(string path)
    {
        if (path.Any(char.IsControl)) return "holds a control character";
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
            return "is a network or device path; an elevated process would sign in to that share to read it";
        if (path.IndexOfAny(new[] { '*', '?', '"', '<', '>', '|' }) >= 0) return "holds a character a file name cannot have";
        try { _ = Path.GetFullPath(path); }
        catch (Exception ex) { return $"is not a valid path ({ex.GetType().Name})"; }
        return null;
    }

    /// <summary>
    /// The raw-JSON half of the check: an unknown entry under <c>integrations.samples</c> named like a credential
    /// (<c>apiKey</c>, <c>token</c>) or holding a key-shaped value. The loader skips unknown entries anyway; this makes one
    /// that holds a key an error rather than a quiet warning, because the key in it is readable by every user.
    /// </summary>
    public static IReadOnlyList<ConfigIssue> InspectJson(string json)
    {
        var issues = new List<ConfigIssue>();
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            if (!TryProperty(doc.RootElement, "integrations", out var integrations)) return issues;
            if (!TryProperty(integrations, "samples", out var samples)) return issues;
            Walk(samples, "integrations.samples", issues);
        }
        catch (JsonException) { /* the strict parse already reported this */ }
        return issues;
    }

    private static readonly HashSet<string> KnownStrings = new(StringComparer.OrdinalIgnoreCase) { "keyFile", "keyEnv" };

    private static void Walk(JsonElement el, string path, List<ConfigIssue> issues)
    {
        if (el.ValueKind != JsonValueKind.Object) return;
        foreach (var p in el.EnumerateObject())
        {
            string where = path + "." + p.Name;
            if (p.Value.ValueKind == JsonValueKind.Object) { Walk(p.Value, where, issues); continue; }
            if (p.Value.ValueKind != JsonValueKind.String || KnownStrings.Contains(p.Name)) continue;
            string value = p.Value.GetString() ?? "";
            if (value.Trim().Length == 0) continue;
            string lower = p.Name.ToLowerInvariant();
            if (LooksLikeKey(value) || CredentialWords.Any(w => lower.Contains(w, StringComparison.Ordinal)))
                issues.Add(new ConfigIssue(ConfigSeverity.Error,
                    $"'{where}' looks like it holds an API key. The config file can be read by every user of this PC, so it is not " +
                    "used: delete it, store the key with BruceEDR.exe --set-virustotal-key or --set-unpacme-key from an administrator " +
                    "prompt, and treat the key as seen by others (make a new one on the service's site)"));
        }
    }

    private static bool TryProperty(JsonElement el, string name, out JsonElement value)
    {
        value = default;
        if (el.ValueKind != JsonValueKind.Object) return false;
        foreach (var p in el.EnumerateObject())
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)) { value = p.Value; return true; }
        return false;
    }
}
