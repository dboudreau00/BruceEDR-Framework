using System.Globalization;
using System.Text.Json;
using BruceEDR.Api;

namespace BruceEDR.Security.Samples;

/// <summary>What one lookup or upload came to.</summary>
public enum SampleOutcome
{
    /// <summary>At least the configured number of engines call the file malicious.</summary>
    Detected,
    /// <summary>The service knows the file and fewer engines than the threshold flag it. Not proof that it is harmless.</summary>
    NotFlagged,
    /// <summary>The service has never seen this file. Unknown, not clean.</summary>
    Unknown,
    /// <summary>An upload was taken, and its analysis had not finished within the time limit.</summary>
    Pending,
    /// <summary>BruceEDR did not send anything: the service is off, has no key, an upload is not allowed, a limit is reached.</summary>
    Refused,
    /// <summary>The request was sent and did not get a usable answer.</summary>
    Failed,
}

/// <summary>What a lookup or an upload found, as it is recorded on the incident and shown.</summary>
public sealed record SampleReport
{
    public SampleService Service { get; init; }
    /// <summary>Upper-case hex, as the rest of BruceEDR writes hashes.</summary>
    public string Sha256 { get; init; } = "";
    public SampleOutcome Outcome { get; init; }
    /// <summary>Engines that call the file malicious.</summary>
    public int Malicious { get; init; }
    /// <summary>Engines that call it suspicious (not counted towards the threshold).</summary>
    public int Suspicious { get; init; }
    /// <summary>Engines that gave a verdict (malicious, suspicious, harmless or undetected); timeouts and failures are not counted.</summary>
    public int Answered { get; init; }
    /// <summary>The service's suggested label, for example "trojan.cobaltstrike"; "" when it has none.</summary>
    public string Label { get; init; } = "";
    /// <summary>Family names, most common first.</summary>
    public IReadOnlyList<string> Families { get; init; } = Array.Empty<string>();
    public DateTime? FirstSeenUtc { get; init; }
    /// <summary>The service's own page for the hash; "" for a refusal.</summary>
    public string Link { get; init; } = "";
    /// <summary>What happened, in a sentence or two. Never holds the key.</summary>
    public string Detail { get; init; } = "";
    /// <summary>The file itself was sent.</summary>
    public bool Uploaded { get; init; }
    /// <summary>Points added to the process; 0 when none were.</summary>
    public int PointsAdded { get; init; }

    /// <summary>The engine count as people read it: "12 of 70 engines flag it as malicious".</summary>
    public string EngineLine()
    {
        string line = $"{Malicious} of {Answered} engine{(Answered == 1 ? "" : "s")} flag it as malicious";
        if (Suspicious > 0) line += $" ({Suspicious} more call it suspicious)";
        return line;
    }

    /// <summary>One plain line for the row, the console and the event.</summary>
    public string Summary()
    {
        string name = SampleServices.Name(Service);
        string label = Label.Length > 0 ? $", labelled {Label}" : "";
        string families = Families.Count > 0 ? $", family {string.Join(", ", Families)}" : "";
        string seen = FirstSeenUtc is { } f ? $", first seen {f.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}" : "";
        return Outcome switch
        {
            SampleOutcome.Detected => $"{name}: DETECTED. {EngineLine()}{label}{families}{seen}.",
            SampleOutcome.NotFlagged => $"{name}: {EngineLine()}{label}{families}{seen}. Too few to count, and not proof that it is harmless.",
            SampleOutcome.Unknown => $"{name} has never seen this file. That is unknown, not clean.",
            SampleOutcome.Pending => $"{name}: the file was taken, and its analysis had not finished. {Detail}",
            SampleOutcome.Refused => $"Not sent to {name}: {Detail}",
            _ => $"{name} did not give an answer: {Detail}",
        };
    }
}

/// <summary>
/// VirusTotal's API v3, as far as BruceEDR uses it: a file report by hash, a direct upload, and an analysis to poll. It
/// only builds requests and reads answers; <see cref="SampleSubmission"/> sends them through the one
/// <see cref="ApiClient"/>. Facts taken from VirusTotal's own reference (docs/SAMPLE_SUBMISSION.md lists them).
/// </summary>
public static class VirusTotalApi
{
    public const string Host = "www.virustotal.com";
    public const string Root = "https://" + Host + "/api/v3";
    /// <summary>The header the key travels in.</summary>
    public const string KeyHeader = "x-apikey";
    /// <summary>The multipart field an upload's file goes in.</summary>
    public const string FileField = "file";

    /// <summary>
    /// The only door: https to <see cref="Host"/>, nothing else. POST is allowed for the upload. Pacing is
    /// <see cref="SampleRateLimiter"/>'s job, so the client's own pacing is off.
    /// </summary>
    public static ApiSafetyPolicy Policy { get; } = new()
    {
        AllowedHosts = new[] { Host },
        AllowMutatingMethods = true,
        AllowInsecureHttp = false,
        MaxRequestsPerSecond = 0,
        MaxResponseBytes = 4L * 1024 * 1024,
    };

    /// <summary>The VirusTotal page for a hash, for a person to open.</summary>
    public static string Link(string sha256) => "https://" + Host + "/gui/file/" + sha256.ToLowerInvariant();

    public static bool IsSha256(string? s) => s is { Length: 64 } && s.All(Uri.IsHexDigit);

    private static ApiRequest Base(string method, string url, string key, int timeoutSeconds) => new()
    {
        Name = "VirusTotal " + method,
        Method = method,
        Url = url,
        Headers = new[] { ApiKeyValue.Of(KeyHeader, key), ApiKeyValue.Of("Accept", "application/json") },
        TimeoutSeconds = timeoutSeconds,
        // A redirect is not part of this API. Following one would be a way to move the key to another host.
        FollowRedirects = false,
    };

    /// <summary><c>GET /api/v3/files/{sha256}</c>.</summary>
    public static ApiRequest FileReport(string sha256, string key)
    {
        if (!IsSha256(sha256)) throw new ArgumentException("not a SHA-256", nameof(sha256));
        return Base("GET", $"{Root}/files/{sha256.ToLowerInvariant()}", key, 30);
    }

    /// <summary><c>POST /api/v3/files</c>, multipart, the file in the field <c>file</c>. Files over 32 MB are refused before this.</summary>
    public static ApiRequest Upload(string fileName, byte[] content, string key) => Base("POST", $"{Root}/files", key, 300) with
    {
        Body = new ApiBody
        {
            Kind = ApiBodyKind.Multipart,
            FilePart = new ApiFilePart(FileField, string.IsNullOrWhiteSpace(fileName) ? "sample" : fileName, content),
        },
    };

    /// <summary><c>GET /api/v3/analyses/{id}</c>. The id comes from the upload's answer and is checked before it goes in a path.</summary>
    public static ApiRequest Analysis(string id, string key)
    {
        if (!IsAnalysisId(id)) throw new ArgumentException("not an analysis id", nameof(id));
        return Base("GET", $"{Root}/analyses/{Uri.EscapeDataString(id)}", key, 30);
    }

    /// <summary>An analysis id is a short base64-like token; anything else is not put in a URL.</summary>
    public static bool IsAnalysisId(string? id)
        => id is { Length: > 0 and <= 256 } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '=' or '-' or '_' or ':');

    /// <summary>The counts and names a file report carries.</summary>
    public sealed record FileFacts(int Malicious, int Suspicious, int Answered, string Label, IReadOnlyList<string> Families, DateTime? FirstSeenUtc);

    /// <summary>Reads <c>data.attributes</c> of a file object. Null when the body is not one.</summary>
    public static FileFacts? ParseFile(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!Path(doc.RootElement, out var attributes, "data", "attributes")) return null;
            var (malicious, suspicious, answered) = Stats(attributes, "last_analysis_stats");
            string label = "";
            var families = new List<string>();
            if (Path(attributes, out var ptc, "popular_threat_classification"))
            {
                if (Path(ptc, out var l, "suggested_threat_label") && l.ValueKind == JsonValueKind.String) label = Clean(l.GetString());
                if (Path(ptc, out var names, "popular_threat_name") && names.ValueKind == JsonValueKind.Array)
                    foreach (var n in names.EnumerateArray())
                        if (Path(n, out var v, "value") && v.ValueKind == JsonValueKind.String && Clean(v.GetString()) is { Length: > 0 } name)
                            if (families.Count < 3) families.Add(name);
            }
            DateTime? first = null;
            if (Path(attributes, out var fs, "first_submission_date") && fs.TryGetInt64(out long secs) && secs > 0 && secs < 253402300799)
                first = DateTimeOffset.FromUnixTimeSeconds(secs).UtcDateTime;
            return new FileFacts(malicious, suspicious, answered, label, families, first);
        }
        catch (JsonException) { return null; }
    }

    /// <summary>The id of the analysis an upload started (<c>data.id</c>), or null.</summary>
    public static string? ParseUploadId(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            return Path(doc.RootElement, out var id, "data", "id") && id.ValueKind == JsonValueKind.String && IsAnalysisId(id.GetString())
                ? id.GetString()
                : null;
        }
        catch (JsonException) { return null; }
    }

    /// <summary>An analysis' <c>status</c> ("queued", "in-progress", "completed") and its counts. Null when the body is not one.</summary>
    public static (string Status, int Malicious, int Suspicious, int Answered)? ParseAnalysis(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!Path(doc.RootElement, out var attributes, "data", "attributes")) return null;
            string status = Path(attributes, out var s, "status") && s.ValueKind == JsonValueKind.String ? s.GetString() ?? "" : "";
            var (m, sus, a) = Stats(attributes, "stats");
            return (status, m, sus, a);
        }
        catch (JsonException) { return null; }
    }

    /// <summary>
    /// What went wrong, from the status and VirusTotal's <c>{"error": {"code", "message"}}</c> body, in plain words. The
    /// server's own words are cut short and pass through <see cref="SampleKeys.Scrub"/> before they go anywhere.
    /// </summary>
    public static string Problem(ApiResponse r, string key)
    {
        if (!r.Completed) return SampleKeys.Scrub("the request did not complete: " + r.Error, key);
        string code = "", message = "";
        try
        {
            using var doc = JsonDocument.Parse(r.BodyText);
            if (Path(doc.RootElement, out var c, "error", "code") && c.ValueKind == JsonValueKind.String) code = Clean(c.GetString());
            if (Path(doc.RootElement, out var m, "error", "message") && m.ValueKind == JsonValueKind.String) message = Clean(m.GetString());
        }
        catch (JsonException) { }
        string said = (code.Length > 0 ? code : "") + (message.Length > 0 ? (code.Length > 0 ? ": " : "") + message : "");
        if (said.Length > 200) said = said[..200] + "...";
        said = SampleKeys.Scrub(said, key);
        string what = r.StatusCode switch
        {
            401 => "VirusTotal did not accept the API key (HTTP 401). Check the key on your VirusTotal profile and store it again",
            403 => "VirusTotal refused this request for this key (HTTP 403)",
            429 => "VirusTotal says the key's quota is used up (HTTP 429). Wait, or check the limits of your key",
            >= 500 => $"VirusTotal had a server error (HTTP {r.StatusCode}). Try again later",
            _ => $"VirusTotal answered HTTP {r.StatusCode}",
        };
        return said.Length > 0 ? $"{what} (it said: {said})" : what;
    }

    private static (int Malicious, int Suspicious, int Answered) Stats(JsonElement attributes, string name)
    {
        if (!Path(attributes, out var stats, name) || stats.ValueKind != JsonValueKind.Object) return (0, 0, 0);
        int Get(string field) => Path(stats, out var v, field) && v.TryGetInt32(out int n) && n >= 0 ? n : 0;
        int malicious = Get("malicious"), suspicious = Get("suspicious");
        return (malicious, suspicious, malicious + suspicious + Get("harmless") + Get("undetected"));
    }

    private static bool Path(JsonElement el, out JsonElement value, params string[] names)
    {
        value = el;
        foreach (string n in names)
        {
            if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty(n, out var next)) return false;
            value = next;
        }
        return true;
    }

    /// <summary>Server text as one short printable line.</summary>
    private static string Clean(string? text)
    {
        var chars = (text ?? "").Trim().Take(120).Select(c => char.IsControl(c) ? ' ' : c).ToArray();
        return new string(chars);
    }
}
