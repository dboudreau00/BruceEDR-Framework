using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace BruceEDR.Api;

// ---------------------------------------------------------------------------
// Importers: turn a foreign API description into the ApiCollection contract in
// ApiModels.cs. Four formats are understood (Postman v2.x, OpenAPI 3.x /
// Swagger 2.0, HAR 1.2, curl) plus Postman environment files.
//
// Design notes:
//  * Every importer is total: malformed, hostile or simply unexpected input
//    yields an ImportResult carrying an Error, never an exception. Import runs
//    on whatever a user pasted into the GUI, so throwing is not an option.
//  * Nothing here performs I/O or resolves anything over the network. External
//    "$ref"s are reported as warnings, not fetched — an importer that fetched
//    URLs would be an SSRF primitive in a security tool.
//  * JavaScript in Postman scripts is NEVER executed. Only a couple of literal
//    assertion shapes are pattern-matched; everything else is reported as a
//    skipped statement so the operator knows coverage was lost.
//  * Recursion (folders, $ref graphs, schema examples) is depth-limited so a
//    crafted document cannot exhaust the stack.
// ---------------------------------------------------------------------------

/// <summary>
/// Outcome of an import. Exactly one of <see cref="Collection"/> and
/// <see cref="Error"/> is meaningful: the constructor forces an error string
/// whenever no collection was produced, so callers can never observe a
/// silent "nothing happened" result.
/// </summary>
public sealed record ImportResult(ApiCollection? Collection, IReadOnlyList<string> Warnings, string? Error)
{
    /// <summary>Non-fatal problems: things dropped, guessed at, or not supported.</summary>
    public IReadOnlyList<string> Warnings { get; init; } = Warnings ?? Array.Empty<string>();

    /// <summary>Fatal reason the import produced nothing; null on success.</summary>
    public string? Error { get; init; } =
        Collection is null && string.IsNullOrWhiteSpace(Error) ? "import produced no collection" : Error;

    public bool Ok => Collection is not null;

    internal static ImportResult Fail(string error) => new(null, Array.Empty<string>(), error);

    internal static ImportResult From(ApiCollection collection, List<string> warnings) =>
        new(collection, Dedupe(warnings), null);

    // Importers can hit the same limitation on every one of a hundred requests;
    // collapsing identical messages keeps the warning pane readable.
    private static IReadOnlyList<string> Dedupe(List<string> warnings)
    {
        if (warnings.Count == 0) return Array.Empty<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var outp = new List<string>(warnings.Count);
        foreach (var w in warnings)
            if (seen.Add(w)) outp.Add(w);
        return outp;
    }
}

/// <summary>Readers for the API description formats API Studio can ingest.</summary>
public static class ApiImporters
{
    /// <summary>Folder nesting beyond this is dropped rather than recursed into.</summary>
    internal const int MaxFolderDepth = 24;

    /// <summary>How far a generated JSON example walks into a schema.</summary>
    internal const int MaxExampleDepth = 4;

    private static readonly JsonDocumentOptions DocOptions = new()
    {
        AllowTrailingCommas = true,
        CommentHandling = JsonCommentHandling.Skip,
        MaxDepth = 128
    };

    // A process-lifetime empty object used as the "resolved" value for a $ref we
    // refuse to follow. Intentionally never disposed: it owns 2 bytes.
    private static readonly JsonDocument EmptyDoc = JsonDocument.Parse("{}");
    private static readonly JsonElement EmptyObject = EmptyDoc.RootElement;

    private static readonly HashSet<string> HttpMethods = new(StringComparer.OrdinalIgnoreCase)
        { "get", "put", "post", "delete", "options", "head", "patch", "trace" };

    // ------------------------------------------------------------------ auto

    /// <summary>
    /// Sniffs the format from the content itself rather than the file extension —
    /// people rename these files constantly. <paramref name="sourceName"/> is only
    /// used to name the collection when the document carries no name of its own.
    /// </summary>
    public static ImportResult Auto(string content, string sourceName)
    {
        if (string.IsNullOrWhiteSpace(content))
            return ImportResult.Fail("nothing to import: the input is empty");

        string trimmed = content.TrimStart();
        string label = string.IsNullOrWhiteSpace(sourceName) ? "Imported collection" : sourceName;

        if (trimmed.Length > 0 && trimmed[0] != '{' && trimmed[0] != '[')
        {
            // Not JSON. The only text format we read is a curl command line, and it has
            // to announce itself: curl treats any bare word as a hostname, so without
            // this gate every unrecognised blob would "successfully" import as a request. A saved BruceEDR export
            // puts '#' lines in front of the command, which the curl reader skips.
            string code = string.Join('\n', trimmed.Split('\n').SkipWhile(l => l.TrimStart().StartsWith('#') || l.Trim().Length == 0))
                                .TrimStart();
            bool looksLikeCurl =
                code.StartsWith("curl", StringComparison.OrdinalIgnoreCase) ||
                code.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                code.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            if (!looksLikeCurl)
                return ImportResult.Fail("unrecognised format: expected JSON (Postman, OpenAPI or HAR) or a curl command");

            var warnings = new List<string>();
            var request = ParseCurl(content, warnings);
            if (request is null)
                return ImportResult.Fail("unrecognised format: expected JSON (Postman, OpenAPI or HAR) or a curl command");
            var single = new ApiCollection
            {
                Name = label,
                Root = new ApiFolder { Name = label, Requests = new[] { request } }
            };
            return ImportResult.From(single, warnings);
        }

        JsonDocument doc;
        try { doc = JsonDocument.Parse(content, DocOptions); }
        catch (JsonException ex) { return ImportResult.Fail("not valid JSON: " + ex.Message); }

        string kind;
        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return ImportResult.Fail("expected a JSON object at the top level");

            if (Jx.Str(root, "_postman_variable_scope").Length > 0 ||
                (Jx.Prop(root, "values", out var vals) && vals.ValueKind == JsonValueKind.Array &&
                 !Jx.Prop(root, "item", out _)))
                return ImportResult.Fail(
                    "this looks like a Postman environment, not a collection: 'api import' in the console loads it as variables");

            if (Jx.Prop(root, "item", out var item) && item.ValueKind == JsonValueKind.Array) kind = "postman";
            else if (Jx.Str(root, "openapi").Length > 0 || Jx.Str(root, "swagger").Length > 0) kind = "openapi";
            else if (Jx.Prop(root, "log", out var log) && Jx.Prop(log, "entries", out _)) kind = "har";
            else return ImportResult.Fail(
                "unrecognised JSON: no Postman 'item', no 'openapi'/'swagger' version and no HAR 'log.entries'");
        }

        var result = kind switch
        {
            "postman" => FromPostman(content),
            "openapi" => FromOpenApi(content),
            _ => FromHar(content)
        };

        // Give an unnamed document the caller's label so it is not "Untitled" in the tree.
        if (result.Collection is { } c && string.IsNullOrWhiteSpace(c.Name))
            result = result with { Collection = c with { Name = label, Root = c.Root with { Name = label } } };
        return result;
    }

    // -------------------------------------------------------- shared helpers

    private static void SetVar(Dictionary<string, string> vars, string name, string value)
    {
        if (string.IsNullOrEmpty(name)) return;
        // First non-empty value wins: two operations may document the same path
        // parameter and only one of them supplies an example.
        if (vars.TryGetValue(name, out var existing) && existing.Length > 0) return;
        vars[name] = value;
    }

    private static string NameFromUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url)) return "request";
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return string.IsNullOrEmpty(uri.AbsolutePath) ? "/" : uri.AbsolutePath;
        int q = url.IndexOf('?');
        return q >= 0 ? url[..q] : url;
    }

    // --------------------------------------------------------------- postman

    // Recognises the two literal assertion shapes Postman users write most often.
    // These are matched as TEXT: no JavaScript engine is involved, and anything
    // that is not one of these patterns is reported as skipped rather than guessed at.
    private static readonly Regex PmStatusCall = new(
        @"pm\s*\.\s*response\s*\.\s*to\s*\.\s*have\s*\.\s*status\s*\(\s*(\d{3})\s*\)",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex PmTestName = new(
        "pm\\s*\\.\\s*test\\s*\\(\\s*[\"']([^\"']*)[\"']",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    // Braces, the pm.test(...) wrapper and comments carry no assertion, so they are
    // structural noise rather than "logic we failed to import".
    private static readonly Regex PmStructural = new(
        @"^(\}\s*\)?\s*;?|\)\s*;?|\{|function\s*\(\s*\)\s*\{)$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>
    /// Reads a Postman Collection v2.1 document. v2.0 quirks are tolerated: a request
    /// may be a bare URL string, headers may be a single "K: V" block, and auth
    /// parameters may be an object instead of an array.
    /// </summary>
    public static ImportResult FromPostman(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return ImportResult.Fail("nothing to import: the input is empty");

        JsonDocument doc;
        try { doc = JsonDocument.Parse(json, DocOptions); }
        catch (JsonException ex) { return ImportResult.Fail("not valid JSON: " + ex.Message); }

        using (doc)
        {
            try
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    return ImportResult.Fail("expected a JSON object at the top level");
                if (!Jx.Prop(root, "item", out var items) || items.ValueKind != JsonValueKind.Array)
                    return ImportResult.Fail("no 'item' array: this does not look like a Postman collection");

                var warnings = new List<string>();
                string name = "Imported collection";
                string description = "";

                if (Jx.Prop(root, "info", out var info) && info.ValueKind == JsonValueKind.Object)
                {
                    string infoName = Jx.Str(info, "name");
                    if (infoName.Length > 0) name = infoName;
                    description = Jx.Description(info);
                    string schema = Jx.Str(info, "schema");
                    if (schema.Length > 0 &&
                        schema.IndexOf("v2.1", StringComparison.OrdinalIgnoreCase) < 0 &&
                        schema.IndexOf("v2.0", StringComparison.OrdinalIgnoreCase) < 0)
                        warnings.Add($"collection schema '{schema}' is not v2.0/v2.1; it was parsed as v2.1 and fields may be missing");
                }

                var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var v in Jx.Arr(root, "variable"))
                {
                    string key = Jx.Str(v, "key");
                    if (key.Length == 0) continue;
                    if (Jx.Bool(v, "disabled")) continue;   // Postman treats these as inactive
                    vars[key] = Jx.Str(v, "value");
                }

                var defaults = new List<ApiKeyValue>();
                if (Jx.Prop(root, "_bruceedr", out var ext) && ext.ValueKind == JsonValueKind.Object)
                    defaults.AddRange(PostmanKeyValues(ext, "defaultHeaders"));

                var rootFolder = PostmanFolder(name, description, items, 0, warnings);
                var collection = new ApiCollection
                {
                    Name = name,
                    Description = description,
                    Root = rootFolder,
                    Auth = PostmanAuth(root, "the collection", warnings),
                    DefaultHeaders = defaults,
                    Variables = vars
                };

                foreach (var ev in Jx.Arr(root, "event"))
                    if (PostmanScriptLines(ev).Any(l => l.Trim().Length > 0))
                    {
                        warnings.Add("collection-level scripts were not imported; BruceEDR never executes JavaScript");
                        break;
                    }

                return ImportResult.From(collection, warnings);
            }
            catch (Exception ex)
            {
                return ImportResult.Fail("could not read the Postman collection: " + ex.Message);
            }
        }
    }

    private static ApiFolder PostmanFolder(string name, string description, JsonElement items, int depth, List<string> warnings)
    {
        if (depth > MaxFolderDepth)
        {
            warnings.Add($"folder '{name}' is nested deeper than {MaxFolderDepth} levels; its contents were not imported");
            return new ApiFolder { Name = name, Description = description };
        }

        var requests = new List<ApiRequest>();
        var folders = new List<ApiFolder>();

        foreach (var item in items.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            string itemName = Jx.Str(item, "name");

            if (Jx.Prop(item, "item", out var sub) && sub.ValueKind == JsonValueKind.Array)
                folders.Add(WithFolderAuth(PostmanFolder(itemName, Jx.Description(item), sub, depth + 1, warnings),
                                           PostmanAuth(item, $"folder '{itemName}'", warnings)));
            else if (Jx.Prop(item, "request", out var req))
            {
                var parsed = PostmanRequest(itemName, item, req, warnings);
                if (parsed is not null) requests.Add(parsed);
            }
            else
                warnings.Add($"item '{itemName}' has neither 'item' nor 'request' and was skipped");
        }

        return new ApiFolder { Name = name, Description = description, Requests = requests, Folders = folders };
    }

    private static ApiRequest? PostmanRequest(string name, JsonElement item, JsonElement req, List<string> warnings)
    {
        string label = name.Length > 0 ? name : "(unnamed)";
        string method = "GET";
        string url;
        var query = new List<ApiKeyValue>();
        var headers = new List<ApiKeyValue>();
        var body = ApiBody.None;
        var auth = ApiAuth.None;
        string description = "";

        if (req.ValueKind == JsonValueKind.String)
        {
            // v2.0 shorthand: "request": "https://host/path" means GET that URL.
            url = PostmanPathVariables(req.GetString() ?? "", default, label, warnings);
        }
        else if (req.ValueKind == JsonValueKind.Object)
        {
            string m = Jx.Str(req, "method").Trim();
            if (m.Length > 0) method = m.ToUpperInvariant();
            description = Jx.Description(req);
            (url, query) = PostmanUrl(req, label, warnings);
            headers = PostmanKeyValues(req, "header");
            body = PostmanBody(req, headers, label, warnings);
            auth = PostmanAuth(req, "request '" + label + "'", warnings);
        }
        else return null;

        var request = new ApiRequest
        {
            Name = name,
            Method = method,
            Url = url,
            Description = description,
            Headers = headers,
            Query = query,
            Body = body,
            Auth = auth,
            Assertions = PostmanAssertions(item, label, warnings)
        };

        string id = Jx.Str(item, "id");
        return id.Length > 0 ? request with { Id = id } : request;
    }

    private static (string Url, List<ApiKeyValue> Query) PostmanUrl(JsonElement req, string label, List<string> warnings)
    {
        var query = new List<ApiKeyValue>();
        if (!Jx.Prop(req, "url", out var u)) return ("", query);
        if (u.ValueKind == JsonValueKind.String) return (PostmanPathVariables(u.GetString() ?? "", default, label, warnings), query);
        if (u.ValueKind != JsonValueKind.Object) return ("", query);

        // Postman stores query values as they go on the wire. The client encodes them again, so they are decoded here. A raw
        // '+' is the exception: Postman sends it as it is and the client would send %2B, so that pair stays in the address.
        var onTheWire = new List<string>();
        foreach (var q in PostmanKeyValues(u, "query"))
        {
            string pair = q.Name + "=" + q.Value;
            if (q.Enabled && pair.Contains('+') && !pair.Contains("{{", StringComparison.Ordinal))
                onTheWire.Add(WireText(q.Name).Replace("=", "%3D", StringComparison.Ordinal) + "=" + WireText(q.Value));
            else
                query.Add(q with { Name = PostmanQueryText(q.Name, label, warnings), Value = PostmanQueryText(q.Value, label, warnings) });
        }

        static string WireText(string s) => s.Replace("&", "%26", StringComparison.Ordinal)
                                             .Replace("#", "%23", StringComparison.Ordinal)
                                             .Replace(" ", "%20", StringComparison.Ordinal);
        string WithWire(string url) => onTheWire.Count == 0 ? url
            : url + (url.Contains('?') ? "&" : "?") + string.Join('&', onTheWire);

        string raw = Jx.Str(u, "raw");
        if (raw.Length > 0)
        {
            // The raw form repeats the query string. When the structured array is present
            // it is authoritative, so the raw copy is stripped rather than sent twice.
            int qm = raw.IndexOf('?');
            bool listed = query.Count > 0 || onTheWire.Count > 0;
            return (WithWire(PostmanPathVariables(listed && qm >= 0 ? raw[..qm] : raw, u, label, warnings)), query);
        }

        var sb = new StringBuilder();
        string protocol = Jx.Str(u, "protocol");
        if (protocol.Length > 0) sb.Append(protocol).Append("://");
        sb.Append(JoinParts(u, "host", "."));
        string port = Jx.Str(u, "port");
        if (port.Length > 0) sb.Append(':').Append(port);
        string path = JoinParts(u, "path", "/");
        if (path.Length > 0)
        {
            if (!path.StartsWith("/", StringComparison.Ordinal)) sb.Append('/');
            sb.Append(path);
        }
        return (WithWire(PostmanPathVariables(sb.ToString(), u, label, warnings)), query);
    }

    private static readonly Regex EncodedByte = new("%[0-9A-Fa-f]{2}", RegexOptions.CultureInvariant);

    private static string PostmanQueryText(string text, string label, List<string> warnings)
    {
        if (!EncodedByte.IsMatch(text) || text.Contains("{{", StringComparison.Ordinal)) return text;
        // One stray '%' beside real escapes must not stop the others from being read.
        string? decoded = PercentDecode(StrayPercent.Replace(text, "%25"), plusIsBlank: false);
        // Encoded braces are text. Decoded, they would turn into a variable and send its value.
        if (decoded is not null && !decoded.Contains("{{", StringComparison.Ordinal)) return decoded;
        warnings.Add($"request '{label}' has an encoded query value that cannot be decoded safely; it will be sent encoded twice, so check it");
        return text;
    }

    private static readonly Regex StrayPercent = new("%(?![0-9A-Fa-f]{2})", RegexOptions.CultureInvariant);

    /// <summary>
    /// The reverse of the decoding on import, for the Postman export: a '%' that would be read as an escape is written as %25,
    /// and a '+' that is text as %2B, because a raw '+' is read back as the one Postman puts on the wire.
    /// </summary>
    internal static string EscapePostmanQueryText(string text) =>
        text.Contains("{{", StringComparison.Ordinal)
            ? text
            : EncodedByte.Replace(text, m => "%25" + m.Value[1..]).Replace("+", "%2B", StringComparison.Ordinal);

    private static readonly Regex PathVariable = new(@"^:([A-Za-z0-9_\-.]+)$", RegexOptions.CultureInvariant);

    /// <summary>
    /// Fills Postman's ":name" path segments from url.variable; one without a value becomes {{name}}, which API Studio shows
    /// as unresolved. The host and port are never touched.
    /// </summary>
    private static string PostmanPathVariables(string url, JsonElement u, string label, List<string> warnings)
    {
        int end = url.IndexOfAny(new[] { '?', '#' });
        string tail = end < 0 ? "" : url[end..];
        string path = end < 0 ? url : url[..end];
        var parts = path.Split('/');
        // "scheme://host" splits into three parts and "host" into one; an address that starts with '/' has an empty first one.
        int first = path.Contains("://", StringComparison.Ordinal) ? 3 : 1;
        for (int i = first; i < parts.Length; i++)
        {
            var m = PathVariable.Match(parts[i]);
            if (!m.Success) continue;
            string key = m.Groups[1].Value;
            string value = "";
            foreach (var v in Jx.Arr(u, "variable"))
                if (string.Equals(Jx.Str(v, "key"), key, StringComparison.Ordinal)) value = Jx.Str(v, "value");
            if (value.Length > 0)
                parts[i] = value.Replace("?", "%3F").Replace("#", "%23");
            else
            {
                parts[i] = "{{" + key + "}}";
                warnings.Add($"request '{label}' has no value for the path variable '{key}': set {{{{{key}}}}} before sending");
            }
        }
        return string.Join('/', parts) + tail;
    }

    private static string JoinParts(JsonElement owner, string name, string separator)
    {
        if (!Jx.Prop(owner, name, out var v)) return "";
        if (v.ValueKind == JsonValueKind.String) return v.GetString() ?? "";
        if (v.ValueKind != JsonValueKind.Array) return "";
        var parts = new List<string>();
        foreach (var e in v.EnumerateArray())
        {
            string? s = e.ValueKind == JsonValueKind.Object ? Jx.Str(e, "value") : Jx.AsString(e);
            if (!string.IsNullOrEmpty(s)) parts.Add(s);
        }
        return string.Join(separator, parts);
    }

    private const string FileUploadNote = "was a file upload; not imported";
    private const string FileReadNote = "was read from a file; not imported";

    /// <summary>True for a form field that was a file where it came from: kept, disabled, so an export can say the file is missing.</summary>
    internal static bool WasAFile(ApiKeyValue field) => !field.Enabled && field.Description is FileUploadNote or FileReadNote;

    /// <summary>Reads a Postman key/value array (header, query, urlencoded, formdata).</summary>
    private static List<ApiKeyValue> PostmanKeyValues(JsonElement owner, string name)
    {
        var list = new List<ApiKeyValue>();
        if (!Jx.Prop(owner, name, out var v)) return list;

        if (v.ValueKind == JsonValueKind.String)
        {
            // v2.0 sometimes stores headers as one raw block.
            foreach (var line in (v.GetString() ?? "").Split('\n'))
            {
                string t = line.Trim();
                if (t.Length == 0 || t.StartsWith("//", StringComparison.Ordinal)) continue;
                int colon = t.IndexOf(':');
                if (colon <= 0) continue;
                list.Add(new ApiKeyValue { Name = t[..colon].Trim(), Value = t[(colon + 1)..].Trim() });
            }
            return list;
        }

        if (v.ValueKind != JsonValueKind.Array) return list;
        foreach (var e in v.EnumerateArray())
        {
            if (e.ValueKind != JsonValueKind.Object) continue;
            string key = Jx.Str(e, "key");
            if (key.Length == 0) key = Jx.Str(e, "name");
            if (key.Length == 0) continue;
            // A file field names a path on its author's PC. It is never sent as text and never read on import.
            bool file = string.Equals(Jx.Str(e, "type"), "file", StringComparison.OrdinalIgnoreCase);
            list.Add(new ApiKeyValue
            {
                Name = key,
                Value = file ? "" : Jx.Str(e, "value"),
                Enabled = !file && !Jx.Bool(e, "disabled"),
                Description = file ? FileUploadNote : Jx.Description(e)
            });
        }
        return list;
    }

    private static ApiBody PostmanBody(JsonElement req, List<ApiKeyValue> headers, string label, List<string> warnings)
    {
        if (!Jx.Prop(req, "body", out var b) || b.ValueKind != JsonValueKind.Object) return ApiBody.None;
        string mode = Jx.Str(b, "mode").ToLowerInvariant();

        switch (mode)
        {
            case "":
            case "none":
                return ApiBody.None;

            case "urlencoded":
                return new ApiBody { Kind = ApiBodyKind.UrlEncoded, Form = PostmanKeyValues(b, "urlencoded") };

            case "formdata":
                foreach (var e in Jx.Arr(b, "formdata"))
                    if (string.Equals(Jx.Str(e, "type"), "file", StringComparison.OrdinalIgnoreCase))
                        warnings.Add($"request '{label}' uploads a file in form field '{Jx.Str(e, "key")}': files are not imported, so the field is disabled");
                return new ApiBody { Kind = ApiBodyKind.Multipart, Form = PostmanKeyValues(b, "formdata") };

            case "file":
            {
                string src = Jx.Prop(b, "file", out var f) ? Jx.Str(f, "src") : "";
                if (src.Length == 0)
                    warnings.Add($"request '{label}' has a file body with no path; nothing will be sent");
                else
                    warnings.Add($"request '{label}' sends a file as its body: the file was not read, and it is only sent when it is under api.studio.fileBodyRoot");
                return new ApiBody { Kind = ApiBodyKind.File, FilePath = src };
            }

            case "graphql":
            {
                // Flattened to the JSON envelope a GraphQL server actually receives.
                string q = Jx.Prop(b, "graphql", out var g) ? Jx.Str(g, "query") : "";
                string variables = "{}";
                if (Jx.Prop(b, "graphql", out var g2) && Jx.Prop(g2, "variables", out var gv))
                    variables = gv.ValueKind == JsonValueKind.String ? (gv.GetString() ?? "{}") : gv.GetRawText();
                if (variables.Trim().Length == 0) variables = "{}";
                warnings.Add($"request '{label}' uses a GraphQL body; it was flattened into the equivalent JSON envelope");
                return ApiBody.Json("{\"query\":" + JsonSerializer.Serialize(q) + ",\"variables\":" + variables + "}");
            }

            case "raw":
            {
                string text = Jx.Str(b, "raw");
                string language = "";
                if (Jx.Prop(b, "options", out var opts) && Jx.Prop(opts, "raw", out var rawOpts))
                    language = Jx.Str(rawOpts, "language").ToLowerInvariant();

                switch (language)
                {
                    case "json": return new ApiBody { Kind = ApiBodyKind.Json, Text = text };
                    case "xml": return new ApiBody { Kind = ApiBodyKind.Raw, Text = text, ContentType = "application/xml" };
                    case "html": return new ApiBody { Kind = ApiBodyKind.Raw, Text = text, ContentType = "text/html" };
                    case "javascript": return new ApiBody { Kind = ApiBodyKind.Raw, Text = text, ContentType = "application/javascript" };
                    case "text": return new ApiBody { Kind = ApiBodyKind.Raw, Text = text };
                }

                // No declared language. Believe an explicit Content-Type header, then
                // fall back to sniffing. An explicit "text" above is respected so a
                // JSON-looking body the user deliberately marked as text stays raw.
                string ct = headers.FirstOrDefault(h =>
                    string.Equals(h.Name, "Content-Type", StringComparison.OrdinalIgnoreCase))?.Value ?? "";
                if (ct.IndexOf("json", StringComparison.OrdinalIgnoreCase) >= 0)
                    return new ApiBody { Kind = ApiBodyKind.Json, Text = text };
                if (ct.Length > 0)
                    return new ApiBody { Kind = ApiBodyKind.Raw, Text = text, ContentType = ct };
                return LooksLikeJson(text)
                    ? new ApiBody { Kind = ApiBodyKind.Json, Text = text }
                    : new ApiBody { Kind = ApiBodyKind.Raw, Text = text };
            }

            default:
                warnings.Add($"request '{label}' uses body mode '{mode}', which is not supported; the body was dropped");
                return ApiBody.None;
        }
    }

    private static bool LooksLikeJson(string text)
    {
        string t = text.TrimStart();
        if (t.Length == 0 || (t[0] != '{' && t[0] != '[')) return false;
        try { using var _ = JsonDocument.Parse(text, DocOptions); return true; }
        catch (JsonException) { return false; }
    }

    /// <summary>
    /// Hands a folder's auth (No Auth included) to the requests in it that have none of their own. Inner folders were read first,
    /// so the nearest one wins.
    /// </summary>
    private static ApiFolder WithFolderAuth(ApiFolder folder, ApiAuth auth) => auth == ApiAuth.None
        ? folder
        : folder with
        {
            Requests = folder.Requests.Select(r => r.Auth == ApiAuth.None ? r with { Auth = auth } : r).ToList(),
            Folders = folder.Folders.Select(f => WithFolderAuth(f, auth)).ToList()
        };

    private static ApiAuth PostmanAuth(JsonElement owner, string label, List<string> warnings)
    {
        if (!Jx.Prop(owner, "auth", out var a) || a.ValueKind != JsonValueKind.Object) return ApiAuth.None;
        string type = Jx.Str(a, "type").ToLowerInvariant();
        var p = PostmanAuthParams(a, type);

        switch (type)
        {
            case "":
            case "inherit":
                return ApiAuth.None;

            case "noauth":
                return ApiAuth.None with { NoneOnPurpose = true };

            case "basic":
                return new ApiAuth
                {
                    Kind = ApiAuthKind.Basic,
                    Username = p.GetValueOrDefault("username", ""),
                    Password = p.GetValueOrDefault("password", "")
                };

            case "bearer":
                return new ApiAuth { Kind = ApiAuthKind.Bearer, Token = p.GetValueOrDefault("token", "") };

            case "apikey":
            {
                // Postman defaults an unspecified location to the header.
                bool inQuery = string.Equals(p.GetValueOrDefault("in", "header"), "query", StringComparison.OrdinalIgnoreCase);
                return new ApiAuth
                {
                    Kind = inQuery ? ApiAuthKind.ApiKeyQuery : ApiAuthKind.ApiKeyHeader,
                    KeyName = p.GetValueOrDefault("key", ""),
                    KeyValue = p.GetValueOrDefault("value", "")
                };
            }

            default:
                warnings.Add($"auth type '{type}' on {label} is not supported and was dropped; the request will send no credentials");
                return ApiAuth.None with { NoneOnPurpose = true };
        }
    }

    private static Dictionary<string, string> PostmanAuthParams(JsonElement auth, string type)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (type.Length == 0 || !Jx.Prop(auth, type, out var node)) return d;

        if (node.ValueKind == JsonValueKind.Array)
        {
            foreach (var e in node.EnumerateArray())
            {
                string k = Jx.Str(e, "key");
                if (k.Length > 0) d[k] = Jx.Str(e, "value");
            }
        }
        else if (node.ValueKind == JsonValueKind.Object)
        {
            // v2.0 stored the parameters as a plain object.
            foreach (var prop in node.EnumerateObject())
            {
                string? s = Jx.AsString(prop.Value);
                if (s is not null) d[prop.Name] = s;
            }
        }
        return d;
    }

    private static IEnumerable<string> PostmanScriptLines(JsonElement ev)
    {
        if (!Jx.Prop(ev, "script", out var script)) yield break;
        if (!Jx.Prop(script, "exec", out var exec))
        {
            string src = Jx.Str(script, "src");
            if (src.Length > 0) yield return src;
            yield break;
        }
        if (exec.ValueKind == JsonValueKind.String)
        {
            foreach (var l in (exec.GetString() ?? "").Split('\n')) yield return l;
            yield break;
        }
        if (exec.ValueKind != JsonValueKind.Array) yield break;
        foreach (var l in exec.EnumerateArray())
            yield return l.ValueKind == JsonValueKind.String ? (l.GetString() ?? "") : "";
    }

    private static IReadOnlyList<ApiAssertion> PostmanAssertions(JsonElement item, string label, List<string> warnings)
    {
        var found = new List<ApiAssertion>();

        foreach (var ev in Jx.Arr(item, "event"))
        {
            string listen = Jx.Str(ev, "listen").ToLowerInvariant();
            var lines = PostmanScriptLines(ev).ToList();

            if (listen != "test")
            {
                if (listen.Length > 0 && lines.Any(l => l.Trim().Length > 0))
                    warnings.Add($"'{listen}' script on request '{label}' was not imported; BruceEDR never executes JavaScript");
                continue;
            }

            int skipped = 0;
            string pendingName = "";
            foreach (var raw in lines)
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal)) continue;

                var nameMatch = PmTestName.Match(line);
                if (nameMatch.Success) pendingName = nameMatch.Groups[1].Value;

                // Status calls are matched first so a whole pm.test(...) written on one
                // line still yields its assertion instead of being treated as wrapper noise.
                var statuses = PmStatusCall.Matches(line);
                if (statuses.Count > 0)
                {
                    foreach (Match m in statuses)
                        if (int.TryParse(m.Groups[1].Value, out int code))
                            found.Add(new ApiAssertion
                            {
                                Kind = AssertionKind.StatusEquals,
                                Expected = code.ToString(),
                                Name = pendingName
                            });
                    pendingName = "";
                    continue;
                }

                if (nameMatch.Success || PmStructural.IsMatch(line)) continue;
                skipped++;
            }

            if (skipped > 0)
                warnings.Add($"test script on request '{label}' contains {skipped} statement(s) that were not imported; BruceEDR never executes JavaScript, so only literal pm.response.to.have.status(N) checks are recognised");
        }

        return found;
    }

    /// <summary>
    /// Reads a Postman environment export (or an array of them). Values whose Postman
    /// type is "secret", and values whose name matches a conservative credential
    /// pattern, are listed in <see cref="ApiEnvironment.Secrets"/> so reports mask
    /// them even when the exporting user never labelled them.
    /// </summary>
    public static IReadOnlyList<ApiEnvironment> PostmanEnvironments(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return Array.Empty<ApiEnvironment>();

        JsonDocument doc;
        try { doc = JsonDocument.Parse(json, DocOptions); }
        catch (JsonException) { return Array.Empty<ApiEnvironment>(); }

        using (doc)
        {
            var results = new List<ApiEnvironment>();
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (var e in root.EnumerateArray())
                {
                    var env = ReadEnvironment(e);
                    if (env is not null) results.Add(env);
                }
            }
            else
            {
                var env = ReadEnvironment(root);
                if (env is not null) results.Add(env);
            }
            return results;
        }
    }

    private static readonly string[] SecretNameHints =
    {
        "password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "api-key",
        "authorization", "bearer", "credential", "private_key", "client_secret", "access_key", "session"
    };

    private static bool LooksSecret(string name) =>
        SecretNameHints.Any(h => name.IndexOf(h, StringComparison.OrdinalIgnoreCase) >= 0);

    private static ApiEnvironment? ReadEnvironment(JsonElement e)
    {
        if (e.ValueKind != JsonValueKind.Object) return null;
        if (!Jx.Prop(e, "values", out var values) || values.ValueKind != JsonValueKind.Array) return null;

        var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var secrets = new List<string>();

        foreach (var v in values.EnumerateArray())
        {
            if (v.ValueKind != JsonValueKind.Object) continue;
            string key = Jx.Str(v, "key");
            if (key.Length == 0) continue;
            // "enabled" is absent on many exports; only an explicit false disables.
            if (Jx.Prop(v, "enabled", out var en) && en.ValueKind == JsonValueKind.False) continue;

            vars[key] = Jx.Str(v, "value");
            if (string.Equals(Jx.Str(v, "type"), "secret", StringComparison.OrdinalIgnoreCase) || LooksSecret(key))
                if (!secrets.Contains(key, StringComparer.OrdinalIgnoreCase))
                    secrets.Add(key);
        }

        string name = Jx.Str(e, "name");
        return new ApiEnvironment
        {
            Name = name.Length > 0 ? name : "default",
            Variables = vars,
            Secrets = secrets
        };
    }

    // --------------------------------------------------------------- openapi

    private static readonly Regex Placeholder = new(@"\{\{([^{}]+)\}\}", RegexOptions.CultureInvariant);

    private static readonly Regex BracedParam = new(@"\{([^{}/]+)\}",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex SuccessCode = new(@"^2\d\d$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>
    /// Reads an OpenAPI 3.0/3.1 or Swagger 2.0 document. JSON only — YAML would need a
    /// third-party parser and this project takes no extra dependencies. One request is
    /// produced per path+operation, grouped into folders by the operation's first tag.
    /// </summary>
    public static ImportResult FromOpenApi(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return ImportResult.Fail("nothing to import: the input is empty");

        JsonDocument doc;
        try { doc = JsonDocument.Parse(json, DocOptions); }
        catch (JsonException ex) { return ImportResult.Fail("not valid JSON: " + ex.Message); }

        using (doc)
        {
            try
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    return ImportResult.Fail("expected a JSON object at the top level");

                bool v3 = Jx.Str(root, "openapi").StartsWith("3", StringComparison.Ordinal);
                bool v2 = !v3 && Jx.Str(root, "swagger").StartsWith("2", StringComparison.Ordinal);
                if (!v3 && !v2)
                    return ImportResult.Fail(
                        "no 'openapi: 3.x' or 'swagger: 2.0' field: this does not look like an OpenAPI document (YAML is not supported, convert to JSON first)");

                if (!Jx.Prop(root, "paths", out var paths) || paths.ValueKind != JsonValueKind.Object)
                    return ImportResult.Fail("no 'paths' object: there is nothing to import");

                var warnings = new List<string>();
                var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

                string title = "OpenAPI import";
                string description = "";
                if (Jx.Prop(root, "info", out var info) && info.ValueKind == JsonValueKind.Object)
                {
                    string t = Jx.Str(info, "title");
                    if (t.Length > 0) title = t;
                    description = Jx.Description(info);
                }

                // What there is to say about the document's own address is kept aside until a request turns out to need it.
                var aboutDocumentServer = new List<string>();
                int documentServerAt = warnings.Count;
                string baseUrl = v3 ? Oas3Server(root, vars, aboutDocumentServer) : Swagger2Server(root, vars, aboutDocumentServer);
                bool documentServerUsed = false;

                var groups = new List<(string Name, List<ApiRequest> Items)>();
                foreach (var pathProp in paths.EnumerateObject())
                {
                    string rawPath = pathProp.Name;
                    if (!rawPath.StartsWith("/", StringComparison.Ordinal)) continue;   // x- extensions
                    var pathItem = Deref(root, pathProp.Value, warnings);
                    if (pathItem.ValueKind != JsonValueKind.Object) continue;

                    foreach (var opProp in pathItem.EnumerateObject())
                    {
                        if (!HttpMethods.Contains(opProp.Name)) continue;
                        if (opProp.Value.ValueKind != JsonValueKind.Object) continue;

                        // The nearest 'servers' says where an operation goes: its own, else the path's, else the document's.
                        string? own = v3 ? OwnServer(opProp.Value, vars, warnings) ?? OwnServer(pathItem, vars, warnings) : null;
                        documentServerUsed |= own is null;
                        string server = own ?? baseUrl;
                        var request = OpenApiOperation(root, v3, server, rawPath, opProp.Name,
                                                       pathItem, opProp.Value, vars, warnings);

                        string group = FirstTag(opProp.Value) ?? FirstSegment(rawPath);
                        int idx = groups.FindIndex(g => string.Equals(g.Name, group, StringComparison.Ordinal));
                        if (idx < 0) { groups.Add((group, new List<ApiRequest> { request })); }
                        else groups[idx].Items.Add(request);
                    }
                }

                if (groups.Count == 0)
                    warnings.Add("the document declares no operations; the imported collection is empty");

                if (documentServerUsed) warnings.InsertRange(documentServerAt, aboutDocumentServer.Where(w => !warnings.Contains(w)).ToList());
                else if (vars.TryGetValue("baseUrl", out var unused) && unused.Length == 0 &&
                         !groups.SelectMany(g => g.Items).Any(r => r.Url.Contains("{{baseUrl}}", StringComparison.Ordinal)))
                    vars.Remove("baseUrl");

                var unfilled = groups.SelectMany(g => g.Items)
                    .SelectMany(r => Placeholder.Matches(r.Url).Select(m => m.Groups[1].Value))
                    .Where(n => !vars.ContainsKey(n))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (unfilled.Count > 0)
                    warnings.Add($"no example for path parameter(s) {string.Join(", ", unfilled)}: set with 'api env set' before sending");

                var collection = new ApiCollection
                {
                    Name = title,
                    Description = description,
                    Root = new ApiFolder
                    {
                        Name = title,
                        Folders = groups.Select(g => new ApiFolder { Name = g.Name, Requests = g.Items }).ToList()
                    },
                    Variables = vars
                };
                return ImportResult.From(collection, warnings);
            }
            catch (Exception ex)
            {
                return ImportResult.Fail("could not read the OpenAPI document: " + ex.Message);
            }
        }
    }

    /// <summary>Braced OpenAPI path/server parameters become BruceEDR template variables.</summary>
    private static string Templatize(string s) => BracedParam.Replace(s, "{{$1}}");

    private static string Oas3Server(JsonElement root, Dictionary<string, string> vars, List<string> warnings)
    {
        if (OwnServer(root, vars, warnings) is { } server) return server;
        warnings.Add("no 'servers' entry: request URLs were prefixed with a {{baseUrl}} variable you must fill in");
        SetVar(vars, "baseUrl", "");
        return "{{baseUrl}}";
    }

    /// <summary>The first 'servers' entry of the document, a path or an operation, as a URL prefix; null without one.</summary>
    private static string? OwnServer(JsonElement element, Dictionary<string, string> vars, List<string> warnings)
    {
        foreach (var s in Jx.Arr(element, "servers"))
        {
            string url = Jx.Str(s, "url");
            if (url.Length == 0) continue;
            if (Jx.Prop(s, "variables", out var sv) && sv.ValueKind == JsonValueKind.Object)
                foreach (var p in sv.EnumerateObject())
                {
                    // Two servers may give one variable name different defaults (prod, staging): this one's is then written
                    // into its address, so that the request does not go to the other's host.
                    string value = Jx.Str(p.Value, "default");
                    if (value.Length > 0 && vars.TryGetValue(p.Name, out var other) && other.Length > 0 && other != value)
                        url = url.Replace("{" + p.Name + "}", value, StringComparison.Ordinal);
                    else SetVar(vars, p.Name, value);
                }
            string server = Templatize(url).TrimEnd('/');
            if (url.Contains("://", StringComparison.Ordinal) || url.StartsWith('{')) return server;
            // "//host/path" has a host and only lacks the scheme.
            if (url.StartsWith("//", StringComparison.Ordinal)) return "https:" + server;
            // A path relative to wherever the document was served from: without a host no request could be sent.
            const string relative = "the 'servers' address is relative: request URLs were prefixed with a {{baseUrl}} variable you must fill in";
            if (!warnings.Contains(relative)) warnings.Add(relative);
            SetVar(vars, "baseUrl", "");
            string path = server.TrimStart('.').TrimStart('/');
            return path.Length == 0 ? "{{baseUrl}}" : "{{baseUrl}}/" + path;
        }
        return null;
    }

    private static string Swagger2Server(JsonElement root, Dictionary<string, string> vars, List<string> warnings)
    {
        string host = Jx.Str(root, "host");
        string basePath = Jx.Str(root, "basePath").TrimEnd('/');
        string scheme = "https";
        foreach (var s in Jx.Arr(root, "schemes"))
        {
            string v = Jx.AsString(s) ?? "";
            // Prefer https when the document offers it; only fall back to http when it does not.
            if (string.Equals(v, "https", StringComparison.OrdinalIgnoreCase)) { scheme = "https"; break; }
            if (v.Length > 0) scheme = v.ToLowerInvariant();
        }
        if (host.Length == 0)
        {
            warnings.Add("no 'host' field: request URLs were prefixed with a {{baseUrl}} variable you must fill in");
            SetVar(vars, "baseUrl", "");
            return "{{baseUrl}}" + Templatize(basePath);
        }
        return (scheme + "://" + host + Templatize(basePath)).TrimEnd('/');
    }

    private static string? FirstTag(JsonElement op)
    {
        foreach (var t in Jx.Arr(op, "tags"))
        {
            string s = Jx.AsString(t) ?? "";
            if (s.Trim().Length > 0) return s.Trim();
        }
        return null;
    }

    private static string FirstSegment(string path)
    {
        string p = path.Trim('/');
        int slash = p.IndexOf('/');
        if (slash >= 0) p = p[..slash];
        p = p.Replace("{", "").Replace("}", "").Trim();
        return p.Length == 0 ? "root" : p;
    }

    private static ApiRequest OpenApiOperation(
        JsonElement root, bool v3, string baseUrl, string rawPath, string methodKey,
        JsonElement pathItem, JsonElement op, Dictionary<string, string> vars, List<string> warnings)
    {
        string method = methodKey.ToUpperInvariant();
        string name = Jx.Str(op, "summary");
        if (name.Length == 0) name = Jx.Str(op, "operationId");
        if (name.Length == 0) name = method + " " + rawPath;

        var headers = new List<ApiKeyValue>();
        var query = new List<ApiKeyValue>();
        var formData = new List<ApiKeyValue>();
        var body = ApiBody.None;

        // Path-item parameters apply to every operation; an operation parameter with the
        // same (name, in) pair overrides the inherited one in place, preserving order.
        var merged = new List<(string Key, JsonElement El)>();
        void AddParam(JsonElement p)
        {
            var d = Deref(root, p, warnings);
            if (d.ValueKind != JsonValueKind.Object) return;
            string key = Jx.Str(d, "in").ToLowerInvariant() + "\0" + Jx.Str(d, "name");
            int i = merged.FindIndex(x => string.Equals(x.Key, key, StringComparison.Ordinal));
            if (i >= 0) merged[i] = (key, d); else merged.Add((key, d));
        }
        foreach (var p in Jx.Arr(pathItem, "parameters")) AddParam(p);
        foreach (var p in Jx.Arr(op, "parameters")) AddParam(p);

        foreach (var (_, p) in merged)
        {
            string pin = Jx.Str(p, "in").ToLowerInvariant();
            string pname = Jx.Str(p, "name");
            if (pname.Length == 0) continue;
            bool required = Jx.Bool(p, "required");
            string value = ParamExample(root, p, warnings);
            string pdesc = Jx.Description(p);

            switch (pin)
            {
                // Optional parameters are imported disabled: they are documented, so the
                // operator can see and toggle them, but they are not sent by default.
                case "query":
                    query.Add(new ApiKeyValue { Name = pname, Value = value, Enabled = required, Description = pdesc });
                    break;
                case "header":
                    // The specification says these three are not described by parameters; an empty Authorization header
                    // would also beat the login the user sets.
                    if (pname.Equals("Accept", StringComparison.OrdinalIgnoreCase) ||
                        pname.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) break;
                    if (pname.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
                    {
                        warnings.Add($"header parameter Authorization on {method} {rawPath} was ignored: set the request's authorization instead");
                        break;
                    }
                    headers.Add(new ApiKeyValue { Name = pname, Value = value, Enabled = required, Description = pdesc });
                    break;
                case "path":
                    // Without an example the variable stays unknown, so {{name}} stays in the address instead of vanishing from it.
                    if (value.Length > 0) SetVar(vars, PathVariableName(pname), value);
                    break;
                case "formdata":
                    if (Jx.Str(p, "type").Equals("file", StringComparison.OrdinalIgnoreCase))
                    {
                        warnings.Add($"{method} {rawPath} uploads a file in form field '{pname}': files are not imported, so the field is disabled");
                        formData.Add(new ApiKeyValue { Name = pname, Enabled = false, Description = FileUploadNote });
                    }
                    else formData.Add(new ApiKeyValue { Name = pname, Value = value, Enabled = required, Description = pdesc });
                    break;
                case "body":
                    if (Jx.Prop(p, "schema", out var bodySchema))
                        body = ApiBody.Json(ExampleJson(root, bodySchema, warnings));
                    break;
                case "cookie":
                    warnings.Add($"cookie parameter '{pname}' on {method} {rawPath} was not imported");
                    break;
            }
        }

        if (formData.Count > 0 && body.Kind == ApiBodyKind.None)
        {
            // A file can only travel as multipart, whether or not the document says what it consumes.
            bool multipart = formData.Any(WasAFile) || Jx.Arr(op, "consumes").Concat(Jx.Arr(root, "consumes"))
                .Any(c => (Jx.AsString(c) ?? "").IndexOf("multipart", StringComparison.OrdinalIgnoreCase) >= 0);
            body = new ApiBody { Kind = multipart ? ApiBodyKind.Multipart : ApiBodyKind.UrlEncoded, Form = formData };
        }

        if (v3 && body.Kind == ApiBodyKind.None && Jx.Prop(op, "requestBody", out var rb))
            body = Oas3Body(root, Deref(root, rb, warnings), warnings);

        // A path parameter named like a credential must not share the credential's variable: the live value would go into the URL.
        string path = BracedParam.Replace(rawPath, m =>
        {
            string named = m.Groups[1].Value;
            string variable = PathVariableName(named);
            if (variable != named)
                warnings.Add($"path parameter '{named}' on {method} {rawPath} was imported as {{{{{variable}}}}}, so it does not take the value used to sign in");
            return "{{" + variable + "}}";
        });
        var auth = OpenApiAuth(root, v3, op, method + " " + rawPath, headers, vars, warnings);

        var assertions = new List<ApiAssertion>();
        if (Jx.Prop(op, "responses", out var responses) && responses.ValueKind == JsonValueKind.Object)
        {
            var success = responses.EnumerateObject()
                .Select(r => r.Name)
                .Where(k => SuccessCode.IsMatch(k))
                .ToList();
            // Only assert when the contract is unambiguous. Two documented 2xx codes mean
            // either could be correct, and a wrong assertion is worse than none.
            if (success.Count == 1 && int.TryParse(success[0], out int code))
                assertions.Add(ApiAssertion.Status(code));
        }

        return new ApiRequest
        {
            Name = name,
            Method = method,
            Url = baseUrl + path,
            Description = Jx.Description(op),
            Headers = headers,
            Query = query,
            Body = body,
            Auth = auth,
            Assertions = assertions
        };
    }

    private static ApiBody Oas3Body(JsonElement root, JsonElement requestBody, List<string> warnings)
    {
        if (requestBody.ValueKind != JsonValueKind.Object) return ApiBody.None;
        if (!Jx.Prop(requestBody, "content", out var content) || content.ValueKind != JsonValueKind.Object)
            return ApiBody.None;

        string chosen = "";
        JsonElement media = default;
        foreach (var m in content.EnumerateObject())
        {
            if (chosen.Length == 0) { chosen = m.Name; media = m.Value; }
            if (m.Name.IndexOf("json", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                chosen = m.Name; media = m.Value;
                break;   // JSON is preferred whenever it is offered
            }
        }
        if (chosen.Length == 0) return ApiBody.None;

        string explicitExample = MediaExample(media);

        if (chosen.IndexOf("json", StringComparison.OrdinalIgnoreCase) >= 0)
        {
            if (explicitExample.Length > 0) return ApiBody.Json(explicitExample);
            return Jx.Prop(media, "schema", out var schema)
                ? ApiBody.Json(ExampleJson(root, schema, warnings))
                : ApiBody.Json("{}");
        }

        if (chosen.IndexOf("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) >= 0 ||
            chosen.IndexOf("multipart/form-data", StringComparison.OrdinalIgnoreCase) >= 0)
        {
            var form = new List<ApiKeyValue>();
            bool multipart = chosen.IndexOf("multipart", StringComparison.OrdinalIgnoreCase) >= 0;
            if (Jx.Prop(media, "schema", out var schema))
            {
                var s = Deref(root, schema, warnings);
                var required = new HashSet<string>(
                    Jx.Arr(s, "required").Select(r => Jx.AsString(r) ?? "").Where(r => r.Length > 0),
                    StringComparer.Ordinal);
                if (Jx.Prop(s, "properties", out var props) && props.ValueKind == JsonValueKind.Object)
                    foreach (var p in props.EnumerateObject())
                    {
                        var property = Deref(root, p.Value, warnings);
                        // "format: binary" is how a multipart form says that a field is a file, alone or as a list of them.
                        bool file = multipart && (Jx.Str(property, "format").Equals("binary", StringComparison.OrdinalIgnoreCase) ||
                            Jx.Prop(property, "items", out var items) && Jx.Str(items, "format").Equals("binary", StringComparison.OrdinalIgnoreCase));
                        if (file)
                            warnings.Add($"a request uploads a file in form field '{p.Name}': files are not imported, so the field is disabled");
                        form.Add(new ApiKeyValue
                        {
                            Name = p.Name,
                            Value = file ? "" : ScalarPlaceholder(property),
                            Enabled = !file && (required.Count == 0 || required.Contains(p.Name)),
                            Description = file ? FileUploadNote : ""
                        });
                    }
            }
            return new ApiBody { Kind = multipart ? ApiBodyKind.Multipart : ApiBodyKind.UrlEncoded, Form = form };
        }

        return new ApiBody { Kind = ApiBodyKind.Raw, Text = explicitExample, ContentType = chosen };
    }

    private static string MediaExample(JsonElement media)
    {
        if (media.ValueKind != JsonValueKind.Object) return "";
        if (Jx.Prop(media, "example", out var ex))
            return ex.ValueKind == JsonValueKind.String ? (ex.GetString() ?? "") : ex.GetRawText();
        if (Jx.Prop(media, "examples", out var exs) && exs.ValueKind == JsonValueKind.Object)
            foreach (var e in exs.EnumerateObject())
                if (Jx.Prop(e.Value, "value", out var v))
                    return v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : v.GetRawText();
        return "";
    }

    private static string ParamExample(JsonElement root, JsonElement p, List<string> warnings)
    {
        if (Jx.Prop(p, "example", out var ex)) return Jx.AsString(ex) ?? ex.GetRawText();
        if (Jx.Prop(p, "schema", out var s))
        {
            var sd = Deref(root, s, warnings);
            if (Jx.Prop(sd, "example", out var se)) return Jx.AsString(se) ?? se.GetRawText();
            if (Jx.Prop(sd, "default", out var sdf)) return Jx.AsString(sdf) ?? sdf.GetRawText();
            foreach (var e in Jx.Arr(sd, "enum")) return Jx.AsString(e) ?? "";
        }
        // Swagger 2.0 puts type/default/enum directly on the parameter object.
        if (Jx.Prop(p, "default", out var df)) return Jx.AsString(df) ?? df.GetRawText();
        foreach (var e in Jx.Arr(p, "enum")) return Jx.AsString(e) ?? "";
        return "";
    }

    private static readonly string[] CredentialVariables = { "token", "username", "password", "apiKey" };

    private static string PathVariableName(string name)
    {
        string? credential = CredentialVariables.FirstOrDefault(c => c.Equals(name, StringComparison.OrdinalIgnoreCase));
        return credential is null ? name : "path_" + credential;
    }

    private static ApiAuth OpenApiAuth(JsonElement root, bool v3, JsonElement op, string label, List<ApiKeyValue> headers,
                                       Dictionary<string, string> vars, List<string> warnings)
    {
        JsonElement sec;
        bool have = Jx.Prop(op, "security", out sec) && sec.ValueKind == JsonValueKind.Array;
        if (!have) have = Jx.Prop(root, "security", out sec) && sec.ValueKind == JsonValueKind.Array;
        if (!have || sec.GetArrayLength() == 0) return ApiAuth.None;

        var first = sec[0];
        if (first.ValueKind != JsonValueKind.Object) return ApiAuth.None;
        string schemeName = "";
        foreach (var p in first.EnumerateObject()) { schemeName = p.Name; break; }
        if (schemeName.Length == 0) return ApiAuth.None;   // {} means "no auth required here"

        var others = first.EnumerateObject().Skip(1).Select(p => "'" + p.Name + "'").ToList();
        if (others.Count > 0)
            warnings.Add($"{label} needs several security schemes together: only '{schemeName}' was set up, add {string.Join(", ", others)} by hand");

        JsonElement defs;
        if (v3)
        {
            if (!Jx.Prop(root, "components", out var comp) ||
                !Jx.Prop(comp, "securitySchemes", out defs)) return ApiAuth.None;
        }
        else if (!Jx.Prop(root, "securityDefinitions", out defs)) return ApiAuth.None;

        if (!Jx.Prop(defs, schemeName, out var schemeRaw)) return ApiAuth.None;
        var scheme = Deref(root, schemeRaw, warnings);

        // Credentials are never invented: each kind gets a template variable the operator
        // fills in, so an imported collection carries no secret material at all.
        switch (Jx.Str(scheme, "type").ToLowerInvariant())
        {
            case "basic":
                SetVar(vars, "username", "");
                SetVar(vars, "password", "");
                return new ApiAuth { Kind = ApiAuthKind.Basic, Username = "{{username}}", Password = "{{password}}" };

            case "http":
            {
                string s = Jx.Str(scheme, "scheme").ToLowerInvariant();
                if (s == "basic")
                {
                    SetVar(vars, "username", "");
                    SetVar(vars, "password", "");
                    return new ApiAuth { Kind = ApiAuthKind.Basic, Username = "{{username}}", Password = "{{password}}" };
                }
                if (s == "bearer")
                {
                    SetVar(vars, "token", "");
                    return new ApiAuth { Kind = ApiAuthKind.Bearer, Token = "{{token}}" };
                }
                warnings.Add($"http security scheme '{s}' on '{schemeName}' is not supported; the request carries no credentials");
                return ApiAuth.None;
            }

            case "apikey":
            {
                SetVar(vars, "apiKey", "");
                if (string.Equals(Jx.Str(scheme, "in"), "cookie", StringComparison.OrdinalIgnoreCase))
                {
                    // There is no cookie kind of authorization, so the key is a Cookie header the user can see.
                    headers.Add(ApiKeyValue.Of("Cookie", Jx.Str(scheme, "name") + "={{apiKey}}"));
                    return ApiAuth.None;
                }
                bool inQuery = string.Equals(Jx.Str(scheme, "in"), "query", StringComparison.OrdinalIgnoreCase);
                return new ApiAuth
                {
                    Kind = inQuery ? ApiAuthKind.ApiKeyQuery : ApiAuthKind.ApiKeyHeader,
                    KeyName = Jx.Str(scheme, "name"),
                    KeyValue = "{{apiKey}}"
                };
            }

            case "oauth2":
            case "openidconnect":
                SetVar(vars, "token", "");
                warnings.Add($"security scheme '{schemeName}' needs an OAuth flow, which BruceEDR does not perform; the request sends a bearer {{{{token}}}} you must obtain yourself");
                return new ApiAuth { Kind = ApiAuthKind.Bearer, Token = "{{token}}" };

            default:
                return ApiAuth.None;
        }
    }

    // ------------------------------------------------ $ref and example bodies

    private static JsonElement Deref(JsonElement root, JsonElement node, List<string> warnings)
    {
        int hops = 0;
        while (node.ValueKind == JsonValueKind.Object &&
               Jx.Prop(node, "$ref", out var r) && r.ValueKind == JsonValueKind.String)
        {
            if (++hops > 16)
            {
                warnings.Add("a $ref chain was longer than 16 hops or circular; that part of the document was ignored");
                return EmptyObject;
            }
            string pointer = r.GetString() ?? "";
            if (!pointer.StartsWith("#", StringComparison.Ordinal))
            {
                // Fetching an external document would make the importer an SSRF primitive.
                warnings.Add($"external $ref '{pointer}' was not fetched; that schema was treated as empty");
                return EmptyObject;
            }
            if (!TryPointer(root, pointer[1..], out var target))
            {
                warnings.Add($"$ref '{pointer}' does not resolve inside this document");
                return EmptyObject;
            }
            node = target;
        }
        return node;
    }

    private static bool TryPointer(JsonElement root, string pointer, out JsonElement target)
    {
        var current = root;
        foreach (var segment in pointer.Split('/'))
        {
            if (segment.Length == 0) continue;
            string name = Uri.UnescapeDataString(segment).Replace("~1", "/").Replace("~0", "~");
            if (current.ValueKind == JsonValueKind.Array && int.TryParse(name, out int idx))
            {
                if (idx < 0 || idx >= current.GetArrayLength()) { target = EmptyObject; return false; }
                current = current[idx];
                continue;
            }
            if (current.ValueKind != JsonValueKind.Object || !current.TryGetProperty(name, out var next))
            {
                target = EmptyObject;
                return false;
            }
            current = next;
        }
        target = current;
        return true;
    }

    /// <summary>Renders a schema as an indented JSON example with placeholder values.</summary>
    private static string ExampleJson(JsonElement root, JsonElement schema, List<string> warnings)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            WriteExample(root, schema, w, 0, new HashSet<string>(StringComparer.Ordinal), warnings);
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    /// <summary>How many references one example may follow inside each other; more would run out of stack.</summary>
    private const int MaxExampleRefs = 24;

    /// <summary>Where an example body stops growing: a few shared schemas multiply into gigabytes.</summary>
    private const int MaxExampleBytes = 64 * 1024;

    private static void WriteExample(JsonElement root, JsonElement schema, Utf8JsonWriter w,
                                     int depth, HashSet<string> seen, List<string> warnings)
    {
        if (seen.Count >= MaxExampleRefs || w.BytesCommitted + w.BytesPending > MaxExampleBytes)
        {
            const string cut = "an example body was cut short: its schema nests or repeats too far";
            if (!warnings.Contains(cut)) warnings.Add(cut);
            w.WriteStringValue("");
            return;
        }
        if (schema.ValueKind != JsonValueKind.Object) { w.WriteStartObject(); w.WriteEndObject(); return; }

        // Cycle guard: a schema that references itself (Node.children -> Node) would
        // otherwise recurse forever. The second visit renders as an empty object.
        if (Jx.Prop(schema, "$ref", out var refNode) && refNode.ValueKind == JsonValueKind.String)
        {
            string pointer = refNode.GetString() ?? "";
            if (!seen.Add(pointer)) { w.WriteStartObject(); w.WriteEndObject(); return; }
            WriteExample(root, Deref(root, schema, warnings), w, depth, seen, warnings);
            seen.Remove(pointer);
            return;
        }

        if (Jx.Prop(schema, "example", out var example)) { example.WriteTo(w); return; }
        if (Jx.Prop(schema, "default", out var dflt)) { dflt.WriteTo(w); return; }
        foreach (var e in Jx.Arr(schema, "enum")) { e.WriteTo(w); return; }

        if (Jx.Prop(schema, "allOf", out var allOf) && allOf.ValueKind == JsonValueKind.Array)
        {
            w.WriteStartObject();
            if (depth < MaxExampleDepth)
            {
                var written = new HashSet<string>(StringComparer.Ordinal);
                foreach (var branch in allOf.EnumerateArray())
                {
                    string? pointer = null;
                    var target = branch;
                    if (Jx.Prop(branch, "$ref", out var br) && br.ValueKind == JsonValueKind.String)
                    {
                        pointer = br.GetString();
                        if (pointer is not null && !seen.Add(pointer)) continue;
                        target = Deref(root, branch, warnings);
                    }
                    if (Jx.Prop(target, "properties", out var props) && props.ValueKind == JsonValueKind.Object)
                        foreach (var p in props.EnumerateObject())
                        {
                            if (!written.Add(p.Name)) continue;
                            w.WritePropertyName(p.Name);
                            WriteExample(root, p.Value, w, depth + 1, seen, warnings);
                        }
                    if (pointer is not null) seen.Remove(pointer);
                }
            }
            w.WriteEndObject();
            return;
        }

        // oneOf/anyOf: the first branch is the only defensible deterministic choice.
        foreach (var key in new[] { "oneOf", "anyOf" })
            if (Jx.Prop(schema, key, out var union) && union.ValueKind == JsonValueKind.Array && union.GetArrayLength() > 0)
            {
                WriteExample(root, union[0], w, depth, seen, warnings);
                return;
            }

        string type = Jx.Str(schema, "type").ToLowerInvariant();
        bool hasProps = Jx.Prop(schema, "properties", out var properties) &&
                        properties.ValueKind == JsonValueKind.Object;
        if (type.Length == 0 && hasProps) type = "object";

        switch (type)
        {
            case "object":
                w.WriteStartObject();
                if (hasProps && depth < MaxExampleDepth)
                    foreach (var p in properties.EnumerateObject())
                    {
                        w.WritePropertyName(p.Name);
                        WriteExample(root, p.Value, w, depth + 1, seen, warnings);
                    }
                w.WriteEndObject();
                return;

            case "array":
                w.WriteStartArray();
                if (Jx.Prop(schema, "items", out var items) && depth < MaxExampleDepth)
                    WriteExample(root, items, w, depth + 1, seen, warnings);
                w.WriteEndArray();
                return;

            case "integer":
            case "number":
                w.WriteNumberValue(0);
                return;

            case "boolean":
                w.WriteBooleanValue(false);
                return;

            case "null":
                w.WriteNullValue();
                return;

            case "string":
                w.WriteStringValue(StringPlaceholder(schema));
                return;

            default:
                // Untyped schema (common in loosely written documents): an empty string is
                // the least surprising placeholder and never looks like real data.
                w.WriteStringValue("");
                return;
        }
    }

    private static string ScalarPlaceholder(JsonElement schema)
    {
        if (Jx.Prop(schema, "example", out var ex)) return Jx.AsString(ex) ?? "";
        if (Jx.Prop(schema, "default", out var df)) return Jx.AsString(df) ?? "";
        return Jx.Str(schema, "type").ToLowerInvariant() switch
        {
            "integer" or "number" => "0",
            "boolean" => "false",
            "string" => StringPlaceholder(schema),
            _ => ""
        };
    }

    private static string StringPlaceholder(JsonElement schema) =>
        Jx.Str(schema, "format").ToLowerInvariant() switch
        {
            "date-time" => "1970-01-01T00:00:00Z",
            "date" => "1970-01-01",
            "time" => "00:00:00",
            "uuid" => "00000000-0000-0000-0000-000000000000",
            "email" => "user@example.com",
            "uri" or "url" => "https://example.com",
            "hostname" => "example.com",
            "ipv4" => "127.0.0.1",
            "ipv6" => "::1",
            // Never fabricate something that looks like a credential or a file.
            "password" or "byte" or "binary" => "",
            _ => "string"
        };

    // ------------------------------------------------------------------- har

    /// <summary>
    /// Reads an HTTP Archive 1.2 export (browser devtools "Save all as HAR").
    /// One request per entry, grouped into a folder per host. Responses in the archive
    /// are ignored: this produces something to replay, not a recording to inspect.
    /// </summary>
    public static ImportResult FromHar(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return ImportResult.Fail("nothing to import: the input is empty");

        JsonDocument doc;
        try { doc = JsonDocument.Parse(json, DocOptions); }
        catch (JsonException ex) { return ImportResult.Fail("not valid JSON: " + ex.Message); }

        using (doc)
        {
            try
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    return ImportResult.Fail("expected a JSON object at the top level");
                if (!Jx.Prop(root, "log", out var log) || log.ValueKind != JsonValueKind.Object)
                    return ImportResult.Fail("no 'log' object: this does not look like a HAR file");
                if (!Jx.Prop(log, "entries", out var entries) || entries.ValueKind != JsonValueKind.Array)
                    return ImportResult.Fail("no 'log.entries' array: this does not look like a HAR file");

                var warnings = new List<string>();
                var groups = new List<(string Host, List<ApiRequest> Items)>();
                bool sawCredentials = false;

                int entryNumber = 0;
                foreach (var entry in entries.EnumerateArray())
                {
                    entryNumber++;
                    if (entry.ValueKind != JsonValueKind.Object) continue;
                    if (!Jx.Prop(entry, "request", out var req) || req.ValueKind != JsonValueKind.Object) continue;

                    string url = Jx.Str(req, "url");
                    if (url.Length == 0) continue;
                    string method = Jx.Str(req, "method").Trim();
                    if (method.Length == 0) method = "GET";

                    var headers = new List<ApiKeyValue>();
                    foreach (var h in Jx.Arr(req, "headers"))
                    {
                        string hn = Jx.Str(h, "name");
                        // HTTP/2 pseudo-headers (:method, :authority, ...) are protocol
                        // framing, not headers; sending them would be rejected.
                        if (hn.Length == 0 || hn[0] == ':' || HarConnectionHeaders.Contains(hn)) continue;
                        // Cookie is not a secret NAME for environments, but a recorded one is a live session.
                        if (LooksSecret(hn) || hn.Equals("Cookie", StringComparison.OrdinalIgnoreCase)) sawCredentials = true;
                        headers.Add(new ApiKeyValue { Name = hn, Value = Jx.Str(h, "value") });
                    }

                    string host = "unknown";
                    if (Uri.TryCreate(url, UriKind.Absolute, out var uri)) host = uri.Host;

                    var request = new ApiRequest
                    {
                        // The URL already carries its query string, so query parameters are
                        // deliberately not split out: doing both would send them twice.
                        Name = NameFromUrl(url),
                        Method = method.ToUpperInvariant(),
                        Url = url,
                        Headers = headers,
                        Body = HarBody(req, $"request {entryNumber} ({method.ToUpperInvariant()} {host})", headers, warnings)
                    };

                    int idx = groups.FindIndex(g => string.Equals(g.Host, host, StringComparison.OrdinalIgnoreCase));
                    if (idx < 0) groups.Add((host, new List<ApiRequest> { request }));
                    else groups[idx].Items.Add(request);
                }

                if (sawCredentials)
                    warnings.Add("some entries carry credential headers (Authorization/Cookie/API key); they were imported verbatim and every export redacts them, but treat this collection as sensitive");
                if (groups.Count == 0)
                    warnings.Add("the archive contained no usable requests");

                var collection = new ApiCollection
                {
                    Name = "HAR import",
                    Root = new ApiFolder
                    {
                        Name = "HAR import",
                        Folders = groups.Select(g => new ApiFolder { Name = g.Host, Requests = g.Items }).ToList()
                    }
                };
                return ImportResult.From(collection, warnings);
            }
            catch (Exception ex)
            {
                return ImportResult.Fail("could not read the HAR file: " + ex.Message);
            }
        }
    }

    // They describe the recorded connection. Replayed, a stale length stops the request, and an offered compression that
    // this client cannot unpack makes the answer unreadable.
    private static readonly HashSet<string> HarConnectionHeaders = new(StringComparer.OrdinalIgnoreCase)
        { "Content-Length", "Accept-Encoding", "Host", "Connection", "Transfer-Encoding" };

    private static readonly Regex PartName = new("\\bname=\"([^\"\r\n]*)\"", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static bool NamesASecret(string formText) =>
        formText.Split('&').Any(p => p.IndexOf('=') is > 0 and var eq && ApiExporters.IsSecretName(p[..eq]));

    /// <summary>
    /// The recorded text is what was sent, so it is kept as it is. A form that holds a field named like a credential is
    /// imported field by field instead, because only fields are redacted by the exports. The parameters are used when there
    /// is no text.
    /// </summary>
    private static ApiBody HarBody(JsonElement req, string label, List<ApiKeyValue> headers, List<string> warnings)
    {
        if (!Jx.Prop(req, "postData", out var pd) || pd.ValueKind != JsonValueKind.Object) return ApiBody.None;
        string mime = Jx.Str(pd, "mimeType");
        string text = Jx.Str(pd, "text");
        bool multipart = mime.IndexOf("multipart/form-data", StringComparison.OrdinalIgnoreCase) >= 0;
        bool urlEncoded = mime.IndexOf("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) >= 0;

        var parameters = new List<ApiKeyValue>();
        bool files = false;
        foreach (var p in Jx.Arr(pd, "params"))
        {
            string pn = Jx.Str(p, "name");
            if (pn.Length == 0) continue;
            bool file = Jx.Str(p, "fileName").Length > 0;
            files |= file;
            parameters.Add(new ApiKeyValue
            {
                Name = pn,
                Value = file ? "" : Jx.Str(p, "value"),
                Enabled = !file,
                Description = file ? FileUploadNote : ""
            });
        }

        if (mime.IndexOf("json", StringComparison.OrdinalIgnoreCase) >= 0)
            return new ApiBody { Kind = ApiBodyKind.Json, Text = text };

        // A form rebuilt from fields gets the client's own boundary, so the recorded content type would name the wrong one.
        ApiBody Rebuilt(ApiBodyKind kind, List<ApiKeyValue> fields)
        {
            if (kind == ApiBodyKind.Multipart)
                headers.RemoveAll(h => h.Name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase));
            return new ApiBody { Kind = kind, Form = fields };
        }

        if (text.Length == 0)
        {
            if (parameters.Count == 0) return ApiBody.None;
            if (files) warnings.Add($"{label} uploads a file that the recording does not hold: the field is disabled");
            if (multipart) return Rebuilt(ApiBodyKind.Multipart, parameters);
            if (urlEncoded) return Rebuilt(ApiBodyKind.UrlEncoded, parameters);
        }
        else if (urlEncoded)
        {
            bool decoded = TryFormFields(text, out var fields);
            if (decoded && fields.Any(f => ApiExporters.IsSecretName(f.Name)))
                return Rebuilt(ApiBodyKind.UrlEncoded, fields);
            if (!decoded && NamesASecret(text))
                warnings.Add($"{label} has a form field named like a credential in a body kept as recorded: exports do not redact it");
        }
        else if (multipart)
        {
            bool upload = files || text.Contains("filename=\"", StringComparison.OrdinalIgnoreCase);
            bool inFields = parameters.Any(f => ApiExporters.IsSecretName(f.Name));
            if (inFields && !upload) return Rebuilt(ApiBodyKind.Multipart, parameters);
            bool secret = inFields || PartName.Matches(text).Any(m => ApiExporters.IsSecretName(m.Groups[1].Value));
            if (upload)
                warnings.Add($"{label} holds an upload: browsers often leave file contents out of a recording, so check the body before sending");
            if (secret)
                warnings.Add($"{label} has a form field named like a credential in a body kept as recorded: exports do not redact it");
        }

        if (text.Contains('\uFFFD'))
            warnings.Add($"{label} has a binary body that the recording did not keep intact");
        // The full type: a multipart boundary is part of it.
        return new ApiBody { Kind = ApiBodyKind.Raw, Text = text, ContentType = mime.Trim() };
    }

    // ------------------------------------------------------------------ curl

    /// <summary>
    /// Parses one curl command line into a request. Returns null when no URL can be
    /// found, which is the only way this can fail. Unknown options are skipped rather
    /// than treated as errors, because "Copy as cURL" output varies between browsers.
    /// </summary>
    public static ApiRequest? FromCurl(string curlCommand) => ParseCurl(curlCommand, new List<string>());

    /// <summary>
    /// The same parse with its warnings, for callers that show them: a command that names a file or an option that was not
    /// imported must not look complete.
    /// </summary>
    public static ImportResult ImportCurl(string curlCommand)
    {
        var warnings = new List<string>();
        var request = ParseCurl(curlCommand, warnings);
        return request is null
            ? ImportResult.Fail("could not parse that curl command")
            : ImportResult.From(new ApiCollection { Name = "curl", Root = new ApiFolder { Name = "curl", Requests = new[] { request } } },
                                warnings);
    }

    // Every option that takes a value has to be listed, also the ones that are ignored: an unlisted value is taken for the URL.
    private static readonly HashSet<string> CurlValueFlags = new(StringComparer.Ordinal)
    {
        "-X", "--request", "-H", "--header", "-d", "--data", "--data-raw", "--data-binary",
        "--data-ascii", "--data-urlencode", "--json", "-u", "--user", "--url", "-F", "--form", "--form-string",
        "-A", "--user-agent", "-b", "--cookie", "-e", "--referer", "--oauth2-bearer",
        "-m", "--max-time", "-T", "--upload-file", "-r", "--range",
        // Not imported, with a warning because they change what is sent or where.
        "-K", "--config", "-C", "--continue-at", "-z", "--time-cond", "--url-query", "--aws-sigv4", "--request-target",
        "--variable", "--netrc-file", "--cert", "-E", "--key", "--pass", "--resolve", "--connect-to", "--unix-socket",
        "--abstract-unix-socket",
        // Consumed and ignored: their values must not be mistaken for the URL.
        "-o", "--output", "-c", "--cookie-jar", "-w", "--write-out", "--connect-timeout", "-D", "--dump-header",
        "-P", "--ftp-port", "-Q", "--quote", "-t", "--telnet-option", "-U", "--proxy-user", "-x", "--proxy", "--preproxy",
        "-y", "--speed-time", "-Y", "--speed-limit", "--retry", "--retry-delay", "--retry-max-time", "--max-redirs",
        "--max-filesize", "--limit-rate", "--rate", "--proto", "--proto-default", "--proto-redir", "--noproxy",
        "--cacert", "--capath", "--crlfile", "--cert-type", "--key-type", "--pinnedpubkey", "--ciphers", "--tls13-ciphers",
        "--tls-max", "--curves", "--interface", "--local-port", "--dns-servers", "--doh-url", "--proxy-header",
        "--proxy-cacert", "--proxy-cert", "--proxy-key", "--socks4", "--socks4a", "--socks5", "--socks5-hostname",
        "--trace", "--trace-ascii", "--stderr", "--output-dir", "--etag-save", "--etag-compare", "--keepalive-time",
        "--expect100-timeout", "--happy-eyeballs-timeout-ms", "--alt-svc", "--hsts", "--parallel-max"
    };

    private static ApiRequest? ParseCurl(string curlCommand, List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(curlCommand)) return null;

        var tokens = TokenizeShell(curlCommand);
        int start = 0;
        if (tokens.Count > 0)
        {
            string first = tokens[0];
            if (first.Equals("curl", StringComparison.OrdinalIgnoreCase) ||
                first.EndsWith("/curl", StringComparison.OrdinalIgnoreCase) ||
                first.EndsWith("\\curl.exe", StringComparison.OrdinalIgnoreCase) ||
                first.EndsWith("curl.exe", StringComparison.OrdinalIgnoreCase))
                start = 1;
        }

        string? method = null, url = null;
        var headers = new List<ApiKeyValue>();
        var form = new List<ApiKeyValue>();
        var data = new List<string>();
        // Data that the command takes from a file or from standard input. Nothing is read here: API Studio runs elevated.
        var fileData = new List<(string Path, string Field, bool Json)>();
        var jsonData = new StringBuilder();
        bool hasJson = false, follow = false, head = false, globOff = false, otherAuth = false, dataInQuery = false;
        string user = "", bearer = "", uploadFile = "";
        int timeout = 0;
        var notes = new List<string>();

        void Skipped(string option) => notes.Add($"curl option {option} was not imported.");

        void ApplyFlag(string flag)
        {
            switch (flag)
            {
                case "-L": case "--location": follow = true; break;
                case "-I": case "--head": head = true; break;
                case "-g": case "--globoff": globOff = true; break;
                case "-k": case "--insecure":
                    notes.Add("curl --insecure was ignored: BruceEDR never disables certificate validation.");
                    break;
                case "-G": case "--get": dataInQuery = true; break;
                case "--digest": case "--ntlm": case "--negotiate": case "--anyauth":
                    // Sending the same login as Basic would put the password on the wire, which the command did not.
                    otherAuth = true;
                    notes.Add($"curl {flag} is not supported: the login was not imported.");
                    break;
                case "-n": case "--netrc": case "--netrc-optional": Skipped(flag); break;
                // --compressed and the noise flags (-s, -v, -i, ...) affect curl's own
                // output, not the request, so they are dropped silently.
            }
        }

        void Apply(string name, string value)
        {
            switch (name)
            {
                case "-X": case "--request": method = value.Trim().ToUpperInvariant(); break;
                case "--url": url = value; break;

                case "-H": case "--header":
                {
                    int colon = value.IndexOf(':');
                    if (value.StartsWith('@'))
                        notes.Add("headers that curl would read from a file were not imported.");
                    else if (colon > 0)
                        headers.Add(new ApiKeyValue { Name = value[..colon].Trim(), Value = value[(colon + 1)..].Trim() });
                    else if (value.EndsWith(';'))
                        headers.Add(new ApiKeyValue { Name = value[..^1].Trim(), Value = "" });   // curl's "send empty header"
                    else
                        notes.Add("a header that is not in 'Name: value' form was ignored.");
                    break;
                }

                case "-d": case "--data": case "--data-ascii": case "--data-binary":
                    if (value.StartsWith('@')) fileData.Add((value[1..], "", false));
                    else data.Add(value);
                    break;

                case "--data-raw": data.Add(value); break;

                case "--data-urlencode":
                {
                    // curl's forms: content, =content, name=content, @file and name@file. A '=' decides before an '@'.
                    int eq = value.IndexOf('=');
                    int at = value.IndexOf('@');
                    if (eq >= 0) data.Add((eq == 0 ? "" : value[..eq] + "=") + Uri.EscapeDataString(value[(eq + 1)..]));
                    else if (at >= 0) fileData.Add((value[(at + 1)..], value[..at], false));
                    else data.Add(Uri.EscapeDataString(value));
                    break;
                }

                case "--json":
                    if (value.StartsWith('@')) fileData.Add((value[1..], "", true));
                    else { jsonData.Append(value); hasJson = true; }
                    break;

                case "-u": case "--user": user = value; break;
                case "--oauth2-bearer": bearer = value; break;

                case "-F": case "--form": case "--form-string":
                {
                    int eq = value.IndexOf('=');
                    if (eq <= 0) { notes.Add("a form field that is not in 'name=value' form was ignored."); break; }
                    string field = value[..eq], content = value[(eq + 1)..];
                    // --form-string is literal; -F reads '@' and '<' as files and ';type=' and the like as settings of the part.
                    if (name != "--form-string" && (content.StartsWith('@') || content.StartsWith('<')))
                    {
                        form.Add(new ApiKeyValue { Name = field, Enabled = false, Description = FileReadNote });
                        notes.Add($"form field '{field}' is a file: files are not imported or sent, so the field is disabled.");
                        break;
                    }
                    if (name != "--form-string" && FormPartSettings.Match(content) is { Success: true } settings)
                    {
                        content = content[..settings.Index];
                        notes.Add($"the content type or file name set on form field '{field}' was not imported.");
                    }
                    form.Add(new ApiKeyValue { Name = field, Value = content });
                    break;
                }

                case "-A": case "--user-agent": headers.Add(ApiKeyValue.Of("User-Agent", value)); break;
                case "-e": case "--referer": headers.Add(ApiKeyValue.Of("Referer", value)); break;
                case "-r": case "--range": headers.Add(ApiKeyValue.Of("Range", "bytes=" + value)); break;

                case "-b": case "--cookie":
                    // Without a '=' curl takes the value for the name of a cookie file.
                    if (value.Contains('=')) headers.Add(ApiKeyValue.Of("Cookie", value));
                    else notes.Add("cookies that curl would read from a file were not imported.");
                    break;

                case "-m": case "--max-time":
                    if (double.TryParse(value, System.Globalization.NumberStyles.Float,
                                        System.Globalization.CultureInfo.InvariantCulture, out double secs) && secs > 0)
                        timeout = (int)Math.Clamp(Math.Ceiling(secs), 1, 3600);
                    break;

                case "-T": case "--upload-file":
                    if (value is "-" or ".") notes.Add("the upload comes from standard input and was not imported.");
                    else uploadFile = value;
                    break;

                case "-K": case "--config": case "--netrc-file":
                    notes.Add($"curl option {name} reads a file, which was not read: what it holds is missing from the request.");
                    break;

                case "--cert": case "-E": case "--key": case "--pass":
                    notes.Add("the client certificate of the command was not imported.");
                    break;

                case "-C": case "--continue-at": case "-z": case "--time-cond": case "--url-query": case "--aws-sigv4":
                case "--request-target": case "--variable": case "--resolve": case "--connect-to": case "--unix-socket":
                case "--abstract-unix-socket":
                    Skipped(name);
                    break;
            }
        }

        for (int i = start; i < tokens.Count; i++)
        {
            string tok = tokens[i];
            if (tok.Length == 0) continue;

            if (tok[0] != '-' || tok == "-")
            {
                if (url is null) url = tok;
                else warnings.Add("the curl command lists more than one URL; only the first one was imported");
                continue;
            }

            string name = tok;
            string? attached = null;

            if (tok.StartsWith("--", StringComparison.Ordinal))
            {
                int eq = tok.IndexOf('=');
                if (eq > 2 && CurlValueFlags.Contains(tok[..eq]))
                {
                    name = tok[..eq];
                    attached = tok[(eq + 1)..];
                }
            }
            else
            {
                // Short options can be written together (-sSLo file, -sX POST): the first one that takes a value uses the
                // rest of the word, or else the next word.
                name = "";
                for (int k = 1; k < tok.Length; k++)
                {
                    string flag = "-" + tok[k];
                    if (!CurlValueFlags.Contains(flag)) { ApplyFlag(flag); continue; }
                    name = flag;
                    if (k + 1 < tok.Length) attached = tok[(k + 1)..];
                    break;
                }
                if (name.Length == 0) continue;
            }

            if (!CurlValueFlags.Contains(name)) { ApplyFlag(name); continue; }
            if (attached is not null) Apply(name, attached);
            else if (i + 1 < tokens.Count) Apply(name, tokens[++i]);
            else warnings.Add($"curl option {name} has no value and was ignored");
        }

        if (url is null) return null;
        // curl reads [] and {} in an address as patterns, so a browser writes \[ \] \{ \} where it means the character.
        if (!globOff) url = GlobEscape.Replace(url, "$1");
        if (url.IndexOf("://", StringComparison.Ordinal) < 0)
        {
            // curl would default to http. BruceEDR defaults to https instead: a silent
            // downgrade to cleartext is the wrong default for a security tool.
            url = "https://" + url.TrimStart('/');
            notes.Add("the URL had no scheme; https:// was assumed (curl would have used http://).");
        }
        url = SplitLogin(url, out string login);

        string contentType = headers.FirstOrDefault(h =>
            string.Equals(h.Name, "Content-Type", StringComparison.OrdinalIgnoreCase))?.Value ?? "";
        if (dataInQuery)
        {
            // curl -G sends the data as the query of the address, and the request stays a GET.
            if (data.Count > 0) url = WithQuery(url, string.Join("&", data));
            if (fileData.Count > 0)
                notes.Add("data that curl would read from a file or from standard input was not read and is missing from the address.");
            data.Clear();
            fileData.Clear();
        }
        bool hasData = data.Count > 0 || hasJson || fileData.Count > 0;

        var body = ApiBody.None;
        if (uploadFile.Length > 0)
        {
            body = new ApiBody { Kind = ApiBodyKind.File, FilePath = uploadFile };
            notes.Add(FileBodyNote);
        }
        else if (form.Count > 0)
            body = new ApiBody { Kind = ApiBodyKind.Multipart, Form = form };
        else if (data.Count == 0 && !hasJson && fileData is [{ Field: "", Path: not "-" } only])
        {
            body = new ApiBody
            {
                Kind = ApiBodyKind.File,
                FilePath = only.Path,
                ContentType = contentType.Length > 0 ? contentType
                    : only.Json ? "application/json" : "application/x-www-form-urlencoded"
            };
            notes.Add(FileBodyNote + " It is sent as it is, line breaks included.");
        }
        else
        {
            if (hasJson)
                body = ApiBody.Json(jsonData.ToString());
            else if (data.Count > 0)
                body = CurlDataBody(string.Join("&", data), contentType, notes);

            if (fileData.Count > 0)
            {
                notes.Add("data that curl would read from a file or from standard input was not read and is missing from the body.");
                var missing = fileData.Where(f => f.Field.Length > 0).Select(f => new ApiKeyValue
                {
                    Name = f.Field,
                    Enabled = false,
                    Description = "was read from a file; not imported"
                }).ToList();
                if (body.Kind == ApiBodyKind.UrlEncoded || (body.Kind == ApiBodyKind.None && missing.Count > 0))
                    body = new ApiBody { Kind = ApiBodyKind.UrlEncoded, Form = body.Form.Concat(missing).ToList() };
                else if (body.Kind == ApiBodyKind.None)
                    body = new ApiBody { Kind = ApiBodyKind.Raw, ContentType = "application/x-www-form-urlencoded" };
            }
        }

        // The cmd form of "Copy as cURL" writes every line break the same way; a multipart body only works with CR LF.
        if (IsCmdQuoted(curlCommand) && body.Kind == ApiBodyKind.Raw &&
            contentType.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase))
            body = body with { Text = body.Text.ReplaceLineEndings("\r\n") };

        if (hasJson && !headers.Any(h => string.Equals(h.Name, "Accept", StringComparison.OrdinalIgnoreCase)))
            headers.Add(ApiKeyValue.Of("Accept", "application/json"));

        string resolvedMethod = method
            ?? (head ? "HEAD"
                : uploadFile.Length > 0 ? "PUT"
                : body.Kind != ApiBodyKind.None || hasData ? "POST"
                : "GET");

        var auth = ApiAuth.None;
        if (bearer.Length > 0)
            auth = new ApiAuth { Kind = ApiAuthKind.Bearer, Token = bearer };
        else if (user.Length > 0)
        {
            if (!otherAuth) auth = BasicLogin(user);
        }
        else if (login.Length > 0 && !otherAuth &&
                 !headers.Any(h => string.Equals(h.Name, "Authorization", StringComparison.OrdinalIgnoreCase)))
        {
            var written = BasicLogin(login);
            auth = written with
            {
                Username = Uri.UnescapeDataString(written.Username),
                Password = Uri.UnescapeDataString(written.Password)
            };
            notes.Add("the login written in the address was moved into Basic authentication.");
        }

        foreach (var n in notes) warnings.Add(n);

        return new ApiRequest
        {
            Name = NameFromUrl(url),
            Method = resolvedMethod,
            Url = url,
            // curl does NOT follow redirects unless -L is given; that fidelity is kept
            // even though ApiRequest defaults to following them.
            FollowRedirects = follow,
            Headers = headers,
            Body = body,
            Auth = auth,
            Description = string.Join(" ", notes),
            TimeoutSeconds = timeout > 0 ? timeout : 30
        };
    }

    private const string FileBodyNote =
        "the body comes from a file the command names: the file was not read, and it is only sent when it is under api.studio.fileBodyRoot.";

    private static readonly Regex FormPartSettings = new(";\\s*(type|filename|headers|encoder)=",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex GlobEscape = new(@"\\([\[\]{}])", RegexOptions.CultureInvariant);

    private static ApiAuth BasicLogin(string login)
    {
        int colon = login.IndexOf(':');
        return new ApiAuth
        {
            Kind = ApiAuthKind.Basic,
            Username = colon >= 0 ? login[..colon] : login,
            Password = colon >= 0 ? login[(colon + 1)..] : ""
        };
    }

    /// <summary>Takes "user:password@" out of an address: curl sends it as Basic authentication, the API client does not.</summary>
    /// <summary>The address with more query text, before its fragment. A '#' in the text would start one, so it is encoded.</summary>
    private static string WithQuery(string url, string query)
    {
        int hash = url.IndexOf('#');
        string head = hash < 0 ? url : url[..hash];
        string separator = !head.Contains('?') ? "?" : head.EndsWith('?') || head.EndsWith('&') ? "" : "&";
        return head + separator + query.Replace("#", "%23", StringComparison.Ordinal) + (hash < 0 ? "" : url[hash..]);
    }

    private static string SplitLogin(string url, out string login)
    {
        login = "";
        int scheme = url.IndexOf("://", StringComparison.Ordinal);
        if (scheme < 0) return url;
        int from = scheme + 3;
        int to = url.IndexOfAny(new[] { '/', '?', '#' }, from);
        if (to < 0) to = url.Length;
        int at = url.AsSpan(from, to - from).LastIndexOf('@');
        if (at < 0) return url;
        login = url.Substring(from, at);
        return url[..from] + url[(from + at + 1)..];
    }

    private static ApiBody CurlDataBody(string text, string ct, List<string> notes)
    {
        if (ct.IndexOf("json", StringComparison.OrdinalIgnoreCase) >= 0 ||
            (ct.Length == 0 && LooksLikeJson(text)))
            return new ApiBody { Kind = ApiBodyKind.Json, Text = text };

        // curl's default content type for -d is x-www-form-urlencoded, so a well-formed
        // pair list becomes a real form; anything else is kept as raw bytes.
        if (ct.Length == 0 || ct.IndexOf("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) >= 0)
        {
            if (TryFormFields(text, out var form))
            {
                if (text.Split('&', '=').Any(p => p.Contains("{{", StringComparison.Ordinal) && p.Contains('+')))
                    notes.Add("a + next to a {{variable}} in the form data was kept as a plus sign, not read as a blank.");
                return new ApiBody { Kind = ApiBodyKind.UrlEncoded, Form = form };
            }
        }

        return new ApiBody
        {
            Kind = ApiBodyKind.Raw,
            Text = text,
            ContentType = ct.Length > 0 ? ct : "application/x-www-form-urlencoded"
        };
    }

    /// <summary>
    /// Splits form data into decoded fields. False when a field has no name or no '=', or holds an escape that a text field
    /// cannot carry: the text then has to be sent as it is. A part with a {{variable}} keeps its '+', because the curl export
    /// writes such a value without encoding it.
    /// </summary>
    private static bool TryFormFields(string text, out List<ApiKeyValue> form)
    {
        form = new List<ApiKeyValue>();
        if (text.Length == 0) return false;
        foreach (var pair in text.Split('&'))
        {
            int eq = pair.IndexOf('=');
            if (eq <= 0) return false;
            string? name = DecodePart(pair[..eq]), value = DecodePart(pair[(eq + 1)..]);
            if (name is null || value is null) return false;
            form.Add(new ApiKeyValue { Name = name, Value = value });
        }
        return true;

        static string? DecodePart(string s) => PercentDecode(s, plusIsBlank: !s.Contains("{{", StringComparison.Ordinal));
    }

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Decodes %XX; null when a '%' is not an escape or the bytes are not UTF-8, so nothing is changed silently.</summary>
    private static string? PercentDecode(string s, bool plusIsBlank)
    {
        if (plusIsBlank) s = s.Replace('+', ' ');
        if (s.IndexOf('%') < 0) return s;
        var bytes = new List<byte>(s.Length);
        int plain = 0;
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] != '%') continue;
            if (i + 2 >= s.Length || !char.IsAsciiHexDigit(s[i + 1]) || !char.IsAsciiHexDigit(s[i + 2])) return null;
            bytes.AddRange(Encoding.UTF8.GetBytes(s[plain..i]));
            bytes.Add(Convert.ToByte(s.Substring(i + 1, 2), 16));
            i += 2;
            plain = i + 1;
        }
        bytes.AddRange(Encoding.UTF8.GetBytes(s[plain..]));
        try { return StrictUtf8.GetString(bytes.ToArray()); }
        catch (DecoderFallbackException) { return null; }
    }

    /// <summary>
    /// True for the Windows form of "Copy as cURL", where the quotes themselves are escaped for cmd (^"). Only the first
    /// quote of the command decides, so a ^" inside a quoted value changes nothing.
    /// </summary>
    private static bool IsCmdQuoted(string command)
    {
        int quote = command.AsSpan().IndexOfAny('"', '\'');
        return quote > 0 && command[quote] == '"' && command[quote - 1] == '^';
    }

    /// <summary>Undoes cmd's escaping: ^x is x, ^ before a line end joins the lines, ^ before two line ends is one.</summary>
    private static string UndoCmdCarets(string command)
    {
        static int LineEnd(string s, int at) =>
            at >= s.Length ? 0 : s[at] == '\n' ? 1 : s[at] == '\r' && at + 1 < s.Length && s[at + 1] == '\n' ? 2 : 0;

        var sb = new StringBuilder(command.Length);
        for (int i = 0; i < command.Length; i++)
        {
            if (command[i] != '^') { sb.Append(command[i]); continue; }
            if (++i >= command.Length) break;
            int first = LineEnd(command, i);
            if (first == 0) { sb.Append(command[i]); continue; }
            int second = LineEnd(command, i + first);
            sb.Append(second > 0 ? '\n' : ' ');
            i += first + second - 1;
        }
        return sb.ToString();
    }

    /// <summary>
    /// Splits a command line: single quotes (literal), $'...' (with its escapes), double quotes (backslash escapes, and ""
    /// for a quote as Windows writes it; in a command bash wrote, two parts side by side), backslash/caret line continuations,
    /// # comments and the caret escaping of the cmd form of "Copy as cURL". It is not a shell: no expansion, no substitution.
    /// </summary>
    internal static List<string> TokenizeShell(string command)
    {
        bool bash = IsBashCommand(command);
        if (IsCmdQuoted(command)) command = UndoCmdCarets(command);

        var tokens = new List<string>();
        var cur = new StringBuilder();
        bool started = false;   // distinguishes an empty quoted token from no token at all
        int i = 0;

        while (i < command.Length)
        {
            char c = command[i];

            if ((c == '\\' || c == '^') && i + 1 < command.Length &&
                (command[i + 1] == '\n' || command[i + 1] == '\r'))
            {
                i++;
                if (command[i] == '\r' && i + 1 < command.Length && command[i + 1] == '\n') i++;
                i++;
                continue;
            }

            if (char.IsWhiteSpace(c))
            {
                if (started) { tokens.Add(cur.ToString()); cur.Clear(); started = false; }
                i++;
                continue;
            }

            // A comment, such as the header lines of BruceEDR's own curl export.
            if (c == '#' && !started)
            {
                while (i < command.Length && command[i] != '\n') i++;
                continue;
            }

            if (c == '$' && i + 1 < command.Length && command[i + 1] == '\'')
            {
                started = true;
                i = ReadAnsiQuoted(command, i + 2, cur);
                continue;
            }

            if (c == '\'')
            {
                started = true;
                i++;
                while (i < command.Length && command[i] != '\'') { cur.Append(command[i]); i++; }
                if (i < command.Length) i++;
                continue;
            }

            if (c == '"')
            {
                started = true;
                i++;
                int from = cur.Length;
                while (i < command.Length)
                {
                    if (command[i] == '"')
                    {
                        if (i + 1 >= command.Length || command[i + 1] != '"') break;
                        // In bash "$HOST""/path" is two parts side by side. A quoted part that is only a variable is taken for
                        // that, and so is any "" in a command only bash would have written; elsewhere "" is Windows' way of writing
                        // a quote.
                        if (bash || LoneVariable.IsMatch(cur.ToString(from, cur.Length - from))) break;
                        cur.Append('"');
                        i += 2;
                        continue;
                    }
                    if (command[i] == '\\' && i + 1 < command.Length)
                    {
                        char next = command[i + 1];
                        if (next == '\n') { i += 2; continue; }
                        if (next is '\\' or '"' or '$' or '`') { cur.Append(next); i += 2; continue; }
                    }
                    cur.Append(command[i]);
                    i++;
                }
                if (i < command.Length) i++;
                continue;
            }

            if (c == '\\' && i + 1 < command.Length)
            {
                cur.Append(command[i + 1]);
                started = true;
                i += 2;
                continue;
            }

            cur.Append(c);
            started = true;
            i++;
        }

        if (started) tokens.Add(cur.ToString());
        return tokens;
    }

    private static readonly Regex LoneVariable = new(@"^\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})$", RegexOptions.CultureInvariant);

    // What only a Windows command holds: a ^ that joins lines, or doubled quotes around the names of a JSON value.
    private static readonly Regex WindowsMarks = new(@"\^\r?\n|\{\s*""""|\[\s*""""|""""[^""\s]{0,64}""""\s*:", RegexOptions.CultureInvariant);

    // $NAME as environment variables are written, or ${name}. Not $filter or $top, which are the words of an OData address.
    private static readonly Regex BashVariable = new(@"\G\$(?:\{[A-Za-z_]\w*\}|[A-Z_][A-Z0-9_]*(?![A-Za-z0-9_]))", RegexOptions.CultureInvariant);

    /// <summary>
    /// True when the command carries what only bash would have written: a single-quoted part ($'...' included), a backslash
    /// that joins lines or a variable, and nothing that marks it as a Windows command. Every quote opens or closes a part in
    /// both readings, so what is inside quotes does not depend on the answer.
    /// </summary>
    private static bool IsBashCommand(string command)
    {
        if (IsCmdQuoted(command) || WindowsMarks.IsMatch(command)) return false;
        bool bash = false, quoted = false;
        for (int i = 0; i < command.Length; i++)
        {
            char c = command[i];
            if (c == '\\')
            {
                bash |= !quoted && i + 1 < command.Length && command[i + 1] is '\n' or '\r';
                i++;
            }
            else if (c == '"') quoted = !quoted;
            else if (c == '\'' && !quoted)
            {
                int end = command.IndexOf('\'', i + 1);
                if (end < 0) continue;
                bash = true;
                i = end;
            }
            else if (c == '$') bash |= BashVariable.IsMatch(command, i);
        }
        return bash;
    }

    /// <summary>Reads the inside of bash's $'...' from <paramref name="i"/> and returns the position after its closing quote.</summary>
    private static int ReadAnsiQuoted(string s, int i, StringBuilder cur)
    {
        var bytes = new List<byte>();   // \xHH are bytes; a run of them is one piece of UTF-8
        void Flush()
        {
            if (bytes.Count == 0) return;
            cur.Append(Encoding.UTF8.GetString(bytes.ToArray()));
            bytes.Clear();
        }
        int Hex(int most)
        {
            int value = -1;
            for (int n = 0; n < most && i < s.Length && char.IsAsciiHexDigit(s[i]); n++, i++)
                value = Math.Max(value, 0) * 16 + Convert.ToInt32(s.Substring(i, 1), 16);
            return value;
        }

        while (i < s.Length && s[i] != '\'')
        {
            if (s[i] != '\\' || i + 1 >= s.Length) { Flush(); cur.Append(s[i++]); continue; }
            char e = s[i + 1];
            i += 2;
            if (e == 'x' && Hex(2) is >= 0 and var b) { bytes.Add((byte)b); continue; }
            Flush();
            if (e == 'u' && Hex(4) is >= 0 and var u) { cur.Append((char)u); continue; }
            switch (e)
            {
                case 'n': cur.Append('\n'); break;
                case 'r': cur.Append('\r'); break;
                case 't': cur.Append('\t'); break;
                case '\\' or '\'' or '"' or '?': cur.Append(e); break;
                default: cur.Append('\\').Append(e); break;
            }
        }
        Flush();
        return i < s.Length ? i + 1 : i;
    }
}

/// <summary>
/// Small tolerant reader over <see cref="JsonElement"/>. File-local so it cannot
/// collide with any other helper in the assembly.
/// </summary>
file static class Jx
{
    /// <summary>
    /// Property lookup that falls back to a case-insensitive scan. JSON is
    /// case-sensitive, but hand-edited collections routinely get the casing wrong and
    /// silently dropping the field is worse than accepting it.
    /// </summary>
    public static bool Prop(JsonElement e, string name, out JsonElement value)
    {
        value = default;
        if (e.ValueKind != JsonValueKind.Object) return false;
        if (e.TryGetProperty(name, out value)) return true;
        foreach (var p in e.EnumerateObject())
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = p.Value;
                return true;
            }
        return false;
    }

    public static string? AsString(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.String => v.GetString(),
        JsonValueKind.Number => v.GetRawText(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        _ => null
    };

    public static string Str(JsonElement e, string name, string fallback = "")
        => Prop(e, name, out var v) ? AsString(v) ?? fallback : fallback;

    public static bool Bool(JsonElement e, string name, bool fallback = false)
    {
        if (!Prop(e, name, out var v)) return fallback;
        return v.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.String => bool.TryParse(v.GetString(), out bool b) ? b : fallback,
            _ => fallback
        };
    }

    public static IEnumerable<JsonElement> Arr(JsonElement e, string name)
    {
        if (!Prop(e, name, out var v) || v.ValueKind != JsonValueKind.Array) yield break;
        foreach (var item in v.EnumerateArray()) yield return item;
    }

    /// <summary>Descriptions are a string in most documents and {content: "..."} in Postman.</summary>
    public static string Description(JsonElement e, string name = "description")
    {
        if (!Prop(e, name, out var v)) return "";
        return v.ValueKind switch
        {
            JsonValueKind.String => v.GetString() ?? "",
            JsonValueKind.Object => Str(v, "content"),
            _ => ""
        };
    }
}
