using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace BruceEDR.Api;

// ---------------------------------------------------------------------------
// Exporters: render an ApiCollection into the formats people hand to other
// tools and to each other.
//
// Design notes:
//  * Every exporter is pure and deterministic. Nothing here reads the clock,
//    generates a GUID or enumerates the environment, so the same collection
//    always produces byte-identical output and a diff of two exports means a
//    real change. That is why no IClock is injected: no timestamps are emitted.
//  * Secrets are removed on the way out. ApiAuth.Redacted() covers the auth
//    record; header, query and shell exports additionally redact by NAME using
//    a deliberately over-broad pattern. Over-redaction is an inconvenience,
//    a leaked bearer token in a pasted command is an incident.
//  * HONEST LIMITATION: request BODIES are exported verbatim. A body can carry a
//    password or a signed assertion and no name-based rule can find it, so every
//    textual export says so in a header comment.
// ---------------------------------------------------------------------------

/// <summary>Writers that turn an <see cref="ApiCollection"/> into a portable document.</summary>
public static class ApiExporters
{
    /// <summary>Replaces any value considered secret in textual exports.</summary>
    public const string RedactedPlaceholder = "REDACTED";

    internal const string PostmanSchema =
        "https://schema.getpostman.com/json/collection/v2.1.0/collection.json";

    // Substrings that make a header or query-parameter NAME suspicious. Matching on the
    // name rather than the value is crude and over-inclusive on purpose: an
    // "Idempotency-Key" that gets redacted costs a retype, a leaked "X-Api-Key" does not.
    private static readonly string[] SecretNameFragments =
    {
        "auth", "token", "secret", "password", "passwd", "pwd", "cookie",
        "key", "credential", "signature", "sig", "session", "csrf"
    };

    /// <summary>True when a header or parameter name looks like it carries a credential.</summary>
    internal static bool IsSecretName(string name) =>
        !string.IsNullOrEmpty(name) &&
        SecretNameFragments.Any(f => name.IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0);

    private static string RedactByName(string name, string value) =>
        value.Length > 0 && IsSecretName(name) ? RedactedPlaceholder : value;

    /// <summary>As <see cref="RedactByName"/> for a header: a Cookie header keeps each cookie's name and loses each value.</summary>
    private static string RedactHeader(string name, string value) =>
        string.Equals(name, "Cookie", StringComparison.OrdinalIgnoreCase)
            ? ApiReports.RedactCookie(value, RedactedPlaceholder, setCookie: false)
            : RedactByName(name, value);

    /// <summary>
    /// The variables whose values a redacted export must not print: those a Cookie, Authorization or key header, an auth block or
    /// a secret-named field uses, those named like a credential, and every variable such a value refers to in turn. Without this
    /// a request keeps {{sid}} while the list of variables beside it says what sid is.
    /// </summary>
    internal static HashSet<string> SecretVariables(ApiCollection collection) =>
        SecretVariables(collection.Requests(), collection.DefaultHeaders, collection.Auth, collection.Variables);

    private static HashSet<string> SecretVariables(IEnumerable<ApiRequest> requests, IEnumerable<ApiKeyValue> defaultHeaders,
        ApiAuth collectionAuth, IEnumerable<KeyValuePair<string, string>> variables)
    {
        var secret = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pending = new Queue<string>();
        void Use(string? text)
        {
            foreach (Match m in VariableUse.Matches(text ?? ""))
            {
                string name = m.Groups[1].Value.Trim();
                if (name.Length > 0 && secret.Add(name)) pending.Enqueue(name);
            }
        }
        void Named(IEnumerable<ApiKeyValue> fields)
        {
            foreach (var f in fields)
                if (IsSecretName(f.Name)) Use(f.Value);
        }
        void Login(ApiAuth auth)
        {
            Use(auth.Username); Use(auth.Password); Use(auth.Token); Use(auth.KeyValue); Use(auth.RawValue);
        }

        Named(defaultHeaders);
        Login(collectionAuth);
        foreach (var r in requests)
        {
            Named(r.Headers);
            Named(r.Query);
            Named(r.Body.Form);
            Login(r.Auth);
            foreach (Match m in UrlLogin.Matches(r.Url)) Use(m.Groups[1].Value);
            foreach (var written in new[] { r.Url, r.Body.Text })
                foreach (Match m in NamedInText.Matches(written))
                    if (IsSecretName(m.Groups["name"].Value)) Use(m.Groups["value"].Value);
        }

        var all = variables.ToList();
        foreach (var kv in all)
            if (IsSecretName(kv.Key) && secret.Add(kv.Key)) pending.Enqueue(kv.Key);
        while (pending.TryDequeue(out var next))
            foreach (var kv in all)
                if (string.Equals(kv.Key, next, StringComparison.OrdinalIgnoreCase)) Use(kv.Value);
        return secret;
    }

    private static readonly Regex VariableUse = new(@"\{\{([^{}]*)\}\}", RegexOptions.CultureInvariant);

    private static readonly Regex UrlLogin = new(@"://([^/?#]*)@", RegexOptions.CultureInvariant);

    // name=value of an address or a form written as text, "name": value of JSON, <name>value of XML.
    private static readonly Regex NamedInText = new(
        @"(?:^|[?&#])(?<name>[^=&#?\s""<>]+)=(?<value>[^&#\r\n]*)" +
        @"|""(?<name>[^""\\\r\n]*)""\s*:\s*(?<value>""(?:\\.|[^""\\])*""|[^,}\]\r\n]*)" +
        @"|<(?<name>[A-Za-z_][\w:.-]*)(?:\s[^<>]*)?>(?<value>[^<]*)",
        RegexOptions.CultureInvariant);

    /// <summary>A variable's value as a redacted list shows it. One that only names other variables says nothing by itself.</summary>
    private static string ShownVariable(string name, string value, HashSet<string> secret)
    {
        if (value.Length == 0) return value;
        if (IsSecretName(name)) return RedactedPlaceholder;
        return secret.Contains(name) && VariableUse.Replace(value, "").Length > 0 ? RedactedPlaceholder : value;
    }

    // ---------------------------------------------------------------- postman

    /// <summary>
    /// Writes a Postman Collection v2.1 document. Auth material is passed through
    /// <see cref="ApiAuth.Redacted"/> first, so the file carries {{token}}-style
    /// placeholders instead of credentials and is safe to attach to a ticket.
    /// </summary>
    public static string ToPostman(ApiCollection collection)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();

            w.WriteStartObject("info");
            w.WriteString("name", collection.Name);
            if (collection.Description.Length > 0) w.WriteString("description", collection.Description);
            w.WriteString("schema", PostmanSchema);
            w.WriteEndObject();

            w.WriteStartArray("item");
            foreach (var r in collection.Root.Requests) WritePostmanRequest(w, r);
            foreach (var f in collection.Root.Folders) WritePostmanFolder(w, f, 0);
            w.WriteEndArray();

            if (collection.Auth.Kind != ApiAuthKind.None)
                WritePostmanAuth(w, collection.Auth);

            if (collection.Variables.Count > 0)
            {
                var secret = SecretVariables(collection);
                w.WriteStartArray("variable");
                // Sorted so the output does not depend on dictionary insertion order.
                foreach (var kv in collection.Variables.OrderBy(k => k.Key, StringComparer.Ordinal))
                {
                    w.WriteStartObject();
                    w.WriteString("key", kv.Key);
                    w.WriteString("value", ShownVariable(kv.Key, kv.Value, secret));
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }

            if (collection.DefaultHeaders.Count > 0)
            {
                // Postman has no collection-level header concept. This extension block is
                // ignored by Postman and read back by ApiImporters.FromPostman, so a
                // BruceEDR round trip keeps them and other tools simply lose them.
                w.WriteStartObject("_bruceedr");
                w.WriteStartArray("defaultHeaders");
                foreach (var h in collection.DefaultHeaders) WritePostmanKeyValue(w, h, redact: true, header: true);
                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    private static void WritePostmanFolder(Utf8JsonWriter w, ApiFolder folder, int depth)
    {
        w.WriteStartObject();
        w.WriteString("name", folder.Name);
        if (folder.Description.Length > 0) w.WriteString("description", folder.Description);
        w.WriteStartArray("item");
        foreach (var r in folder.Requests) WritePostmanRequest(w, r);
        // Guarded to mirror the importer's limit; a cyclic tree cannot occur with
        // immutable records, but a pathological depth would still blow the stack.
        if (depth < ApiImporters.MaxFolderDepth)
            foreach (var f in folder.Folders) WritePostmanFolder(w, f, depth + 1);
        w.WriteEndArray();
        w.WriteEndObject();
    }

    private static void WritePostmanRequest(Utf8JsonWriter w, ApiRequest r)
    {
        w.WriteStartObject();
        w.WriteString("id", r.Id);
        w.WriteString("name", r.Name);

        w.WriteStartObject("request");
        w.WriteString("method", r.Method);
        if (r.Description.Length > 0) w.WriteString("description", r.Description);

        w.WriteStartArray("header");
        foreach (var h in r.Headers) WritePostmanKeyValue(w, h, redact: true, header: true);
        w.WriteEndArray();

        WritePostmanUrl(w, r);
        WritePostmanBody(w, r.Body);
        if (r.Auth.Kind != ApiAuthKind.None || r.Auth.NoneOnPurpose) WritePostmanAuth(w, r.Auth);

        w.WriteEndObject();   // request

        WritePostmanEvents(w, r);
        w.WriteEndObject();   // item
    }

    private static void WritePostmanKeyValue(Utf8JsonWriter w, ApiKeyValue kv, bool redact, bool header = false)
    {
        w.WriteStartObject();
        w.WriteString("key", kv.Name);
        w.WriteString("value", !redact ? kv.Value : header ? RedactHeader(kv.Name, kv.Value) : RedactByName(kv.Name, kv.Value));
        if (!kv.Enabled) w.WriteBoolean("disabled", true);
        if (kv.Description.Length > 0) w.WriteString("description", kv.Description);
        w.WriteEndObject();
    }

    /// <summary>
    /// Splits the request URL into Postman's structured form. Query parameters already
    /// written into <see cref="ApiRequest.Url"/> are merged with
    /// <see cref="ApiRequest.Query"/> so nothing is sent twice on re-import.
    /// </summary>
    private static void WritePostmanUrl(Utf8JsonWriter w, ApiRequest r)
    {
        string url = ApiReports.MaskUserInfo(r.Url, RedactedPlaceholder);
        string basePart = url;
        var query = new List<ApiKeyValue>();

        int qm = url.IndexOf('?');
        if (qm >= 0)
        {
            basePart = url[..qm];
            foreach (var pair in url[(qm + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = pair.IndexOf('=');
                query.Add(new ApiKeyValue
                {
                    Name = eq < 0 ? pair : pair[..eq],
                    Value = eq < 0 ? "" : pair[(eq + 1)..]
                });
            }
        }
        // The URL's own pairs are already encoded. A '%' in a query field is text, and the importer decodes what Postman stores.
        query.AddRange(r.Query.Select(q => q with
        {
            Name = ApiImporters.EscapePostmanQueryText(q.Name),
            Value = ApiImporters.EscapePostmanQueryText(q.Value)
        }));

        var enabled = query.Where(q => q.Enabled).ToList();
        string raw = basePart;
        if (enabled.Count > 0)
            raw += "?" + string.Join("&", enabled.Select(q =>
            {
                // Redacted here as well as in the structured array, otherwise the raw
                // string would leak the very value the array hides.
                string v = RedactByName(q.Name, q.Value);
                return v.Length == 0 ? q.Name : q.Name + "=" + v;
            }));

        w.WriteStartObject("url");
        w.WriteString("raw", raw);

        // Only a plain absolute http(s) URL can be decomposed. Anything templated
        // ("{{baseUrl}}/x") is left as raw, which Postman accepts.
        if (Uri.TryCreate(basePart, UriKind.Absolute, out var uri) &&
            (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
        {
            w.WriteString("protocol", uri.Scheme);
            w.WriteStartArray("host");
            foreach (var part in uri.Host.Split('.')) w.WriteStringValue(part);
            w.WriteEndArray();
            if (!uri.IsDefaultPort) w.WriteString("port", uri.Port.ToString());
            w.WriteStartArray("path");
            foreach (var seg in uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries))
                w.WriteStringValue(seg);
            w.WriteEndArray();
        }

        if (query.Count > 0)
        {
            w.WriteStartArray("query");
            foreach (var q in query) WritePostmanKeyValue(w, q, redact: true);
            w.WriteEndArray();
        }
        w.WriteEndObject();
    }

    private static void WritePostmanBody(Utf8JsonWriter w, ApiBody body)
    {
        if (body.Kind == ApiBodyKind.None) return;

        w.WriteStartObject("body");
        switch (body.Kind)
        {
            case ApiBodyKind.Json:
                w.WriteString("mode", "raw");
                w.WriteString("raw", body.Text);
                WriteRawLanguage(w, "json");
                break;

            case ApiBodyKind.Raw:
                w.WriteString("mode", "raw");
                w.WriteString("raw", body.Text);
                // Postman only models a handful of languages; an exotic content type
                // degrades to "text" and is not recovered on re-import.
                WriteRawLanguage(w, body.ContentType.ToLowerInvariant() switch
                {
                    "application/xml" or "text/xml" => "xml",
                    "text/html" => "html",
                    "application/javascript" or "text/javascript" => "javascript",
                    _ => "text"
                });
                break;

            case ApiBodyKind.UrlEncoded:
                w.WriteString("mode", "urlencoded");
                w.WriteStartArray("urlencoded");
                foreach (var f in body.Form) WritePostmanKeyValue(w, f, redact: true);
                w.WriteEndArray();
                break;

            case ApiBodyKind.Multipart:
                w.WriteString("mode", "formdata");
                w.WriteStartArray("formdata");
                foreach (var f in body.Form) WritePostmanKeyValue(w, f, redact: true);
                w.WriteEndArray();
                break;

            case ApiBodyKind.File:
                w.WriteString("mode", "file");
                w.WriteStartObject("file");
                w.WriteString("src", body.FilePath);
                w.WriteEndObject();
                break;
        }
        w.WriteEndObject();
    }

    private static void WriteRawLanguage(Utf8JsonWriter w, string language)
    {
        w.WriteStartObject("options");
        w.WriteStartObject("raw");
        w.WriteString("language", language);
        w.WriteEndObject();
        w.WriteEndObject();
    }

    private static void WritePostmanAuth(Utf8JsonWriter w, ApiAuth auth)
    {
        var a = auth.Redacted();
        w.WriteStartObject("auth");
        switch (a.Kind)
        {
            case ApiAuthKind.Basic:
                w.WriteString("type", "basic");
                w.WriteStartArray("basic");
                WriteAuthParam(w, "username", a.Username);
                WriteAuthParam(w, "password", a.Password);
                w.WriteEndArray();
                break;

            case ApiAuthKind.Bearer:
                w.WriteString("type", "bearer");
                w.WriteStartArray("bearer");
                WriteAuthParam(w, "token", a.Token);
                w.WriteEndArray();
                break;

            case ApiAuthKind.ApiKeyHeader:
            case ApiAuthKind.ApiKeyQuery:
                w.WriteString("type", "apikey");
                w.WriteStartArray("apikey");
                WriteAuthParam(w, "key", a.KeyName);
                WriteAuthParam(w, "value", a.KeyValue);
                WriteAuthParam(w, "in", a.Kind == ApiAuthKind.ApiKeyQuery ? "query" : "header");
                w.WriteEndArray();
                break;

            case ApiAuthKind.RawHeader:
                // Postman has no "send this Authorization value verbatim" mode, so it is
                // exported as an Authorization api-key. Re-importing yields ApiKeyHeader,
                // not RawHeader: the transport is preserved, the kind is not.
                w.WriteString("type", "apikey");
                w.WriteStartArray("apikey");
                WriteAuthParam(w, "key", "Authorization");
                WriteAuthParam(w, "value", a.RawValue);
                WriteAuthParam(w, "in", "header");
                w.WriteEndArray();
                break;

            default:
                w.WriteString("type", "noauth");
                break;
        }
        w.WriteEndObject();
    }

    private static void WriteAuthParam(Utf8JsonWriter w, string key, string value)
    {
        w.WriteStartObject();
        w.WriteString("key", key);
        w.WriteString("value", value);
        w.WriteString("type", "string");
        w.WriteEndObject();
    }

    private static void WritePostmanEvents(Utf8JsonWriter w, ApiRequest r)
    {
        if (r.Assertions.Count == 0) return;

        var lines = new List<string>();
        foreach (var a in r.Assertions)
        {
            if (a.Kind == AssertionKind.StatusEquals && int.TryParse(a.Expected, out int code))
            {
                string label = string.IsNullOrWhiteSpace(a.Name) ? "Status is " + code : a.Name;
                lines.Add($"pm.test(\"{EscapeJsString(label)}\", function () {{");
                lines.Add($"    pm.response.to.have.status({code});");
                lines.Add("});");
            }
            else
            {
                // Emitted as a comment: generating JavaScript for the other assertion
                // kinds would mean shipping a second, silently divergent implementation.
                lines.Add("// BruceEDR assertion not expressible in Postman: " + EscapeJsComment(a.DisplayName));
            }
        }
        if (lines.Count == 0) return;

        w.WriteStartArray("event");
        w.WriteStartObject();
        w.WriteString("listen", "test");
        w.WriteStartObject("script");
        w.WriteString("type", "text/javascript");
        w.WriteStartArray("exec");
        foreach (var l in lines) w.WriteStringValue(l);
        w.WriteEndArray();
        w.WriteEndObject();
        w.WriteEndObject();
        w.WriteEndArray();
    }

    // Only quotes and backslashes matter inside the generated string literal; the
    // Utf8JsonWriter escapes everything else on the way into the JSON document.
    private static string EscapeJsString(string s) =>
        s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", " ").Replace("\n", " ");

    private static string EscapeJsComment(string s) => s.Replace("\r", " ").Replace("\n", " ");

    // ------------------------------------------------------------------- curl

    /// <summary>Template expansion depth for exports; deep enough for nested variables, shallow enough to terminate.</summary>
    private const int TemplateDepth = 8;

    private static string Sub(string text, IReadOnlyDictionary<string, string>? vars) =>
        vars is null || vars.Count == 0 || string.IsNullOrEmpty(text)
            ? text
            : Templating.Resolve(text, vars, TemplateDepth);

    /// <summary>
    /// Renders a request as a POSIX sh curl command. Every value is single-quoted with
    /// the '\'' idiom, so no part of a URL, header or body can escape its quotes and
    /// become a second command. Credentials are replaced with
    /// <see cref="RedactedPlaceholder"/>; the comment header says so, because a command
    /// that silently sent REDACTED would be baffling.
    /// </summary>
    public static string ToCurl(ApiRequest request, IReadOnlyDictionary<string, string>? vars = null)
    {
        var parts = new List<string>();

        // Variables that hold a credential stay as {{name}}: a token in a path or a password in a body would be printed in clear.
        if (vars is not null)
        {
            var secret = SecretVariables(new[] { request }, Array.Empty<ApiKeyValue>(), ApiAuth.None, vars);
            vars = vars.Where(kv => !secret.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
        }

        string url = RedactUrlQuery(Sub(request.Url, vars));
        var enabledQuery = request.Query.Where(q => q.Enabled).ToList();
        if (request.Auth.Kind == ApiAuthKind.ApiKeyQuery && request.Auth.KeyName.Length > 0)
            enabledQuery.Add(new ApiKeyValue { Name = request.Auth.KeyName, Value = RedactedPlaceholder });

        if (enabledQuery.Count > 0)
        {
            var encoded = enabledQuery.Select(q =>
            {
                string value = RedactByName(q.Name, Sub(q.Value, vars));
                return Encode(q.Name) + "=" + Encode(value);
            });
            url += (url.Contains('?') ? "&" : "?") + string.Join("&", encoded);
        }

        // -I, because curl told only the verb HEAD still waits for the body the answer announces.
        bool head = request.Body.Kind == ApiBodyKind.None && string.Equals(request.Method, "HEAD", StringComparison.OrdinalIgnoreCase);
        parts.Add(head ? "-I" : "-X " + ShQuote(SingleLine(request.Method)));
        // -g: curl reads [ ] and { } in an address as a pattern, which fails or sends several requests.
        parts.Add("-g");
        parts.Add("--url " + ShQuote(SingleLine(url)));
        // curl reads a file for an address or a header that starts with '@'.
        bool readsFile = url.StartsWith('@') || request.Body.Kind == ApiBodyKind.File ||
                         request.Headers.Any(h => h.Enabled && h.Name.TrimStart().StartsWith('@'));

        bool hasContentType = false;
        foreach (var h in request.Headers)
        {
            if (!h.Enabled) continue;
            if (string.Equals(h.Name, "Content-Type", StringComparison.OrdinalIgnoreCase)) hasContentType = true;
            // A cookie header is redacted as written: a variable in it stays a variable instead of becoming its value.
            string value = string.Equals(h.Name, "Cookie", StringComparison.OrdinalIgnoreCase)
                ? RedactHeader(h.Name, h.Value)
                : RedactByName(h.Name, Sub(h.Value, vars));
            parts.Add("-H " + ShQuote(SingleLine(h.Name) + ": " + SingleLine(value)));
        }

        switch (request.Auth.Kind)
        {
            case ApiAuthKind.Basic:
                // -u keeps the credential out of a base64 blob that looks opaque but is not.
                parts.Add("-u " + ShQuote(SingleLine(Sub(request.Auth.Username, vars)) + ":" + RedactedPlaceholder));
                break;
            case ApiAuthKind.Bearer:
                parts.Add("-H " + ShQuote("Authorization: Bearer " + RedactedPlaceholder));
                break;
            case ApiAuthKind.ApiKeyHeader when request.Auth.KeyName.Length > 0:
                parts.Add("-H " + ShQuote(SingleLine(request.Auth.KeyName) + ": " + RedactedPlaceholder));
                break;
            case ApiAuthKind.RawHeader when request.Auth.RawValue.Length > 0:
                parts.Add("-H " + ShQuote("Authorization: " + RedactedPlaceholder));
                break;
        }

        var body = request.Body;
        if (body.Kind != ApiBodyKind.None && !hasContentType)
        {
            string ct = body.EffectiveContentType();
            // curl builds the multipart content type itself, boundary included.
            if (ct.Length > 0 && body.Kind != ApiBodyKind.Multipart)
                parts.Add("-H " + ShQuote("Content-Type: " + SingleLine(ct)));
        }

        switch (body.Kind)
        {
            case ApiBodyKind.Json:
            case ApiBodyKind.Raw:
                parts.Add("--data-raw " + ShQuote(Sub(body.Text, vars)));
                break;
            case ApiBodyKind.UrlEncoded:
                parts.Add("--data-raw " + ShQuote(string.Join("&", body.Form.Where(f => f.Enabled)
                    .Select(f => Encode(f.Name) + "=" + Encode(RedactByName(f.Name, Sub(f.Value, vars)))))));
                break;
            case ApiBodyKind.Multipart:
                foreach (var f in body.Form.Where(f => f.Enabled))
                    parts.Add("--form-string " + ShQuote(SingleLine(f.Name) + "=" + RedactByName(f.Name, Sub(f.Value, vars))));
                break;
            case ApiBodyKind.File:
                parts.Add("--data-binary " + ShQuote("@" + body.FilePath));
                break;
        }

        if (request.FollowRedirects) parts.Add("-L");
        if (request.TimeoutSeconds > 0) parts.Add("--max-time " + request.TimeoutSeconds);

        var sb = new StringBuilder();
        sb.Append("# ").Append(SingleLine(string.IsNullOrWhiteSpace(request.Name) ? request.DisplayName : request.Name)).Append('\n');
        sb.Append("# Credentials are replaced with ").Append(RedactedPlaceholder)
          .Append(" -- substitute the real values before running this.\n");
        sb.Append("# The request body is exported verbatim and may still contain sensitive data.\n");
        string command = "curl" + string.Concat(parts.Select(p => " \\\n  " + p));
        if (readsFile)
        {
            // Written as comments: a collection someone else made chooses the path, and running it would send that file.
            sb.Append("# Not runnable as written: curl would read a local file for part of this request.\n");
            sb.Append("# Read every line, and the file it names, before you remove the leading '# '.\n");
            command = "# " + command.Replace("\n", "\n# ");
        }
        return sb.Append(command).ToString();
    }

    /// <summary>
    /// Wraps a value for POSIX sh. Single quotes suppress every expansion; an embedded
    /// single quote is closed, escaped and reopened, which is the only safe form.
    /// </summary>
    internal static string ShQuote(string value)
    {
        if (value.Length == 0) return "''";
        return "'" + value.Replace("'", "'\\''") + "'";
    }

    private static readonly Regex KeptPlaceholder = new(@"(\{\{[^{}]*\}\})", RegexOptions.CultureInvariant);

    // An unresolved {{template}} stays as it is, because encoding the braces would destroy the placeholder the user still has
    // to fill in. The text around it is encoded: an '&' there would otherwise start another field.
    private static string Encode(string value) =>
        string.Concat(KeptPlaceholder.Split(value).Select((part, i) => i % 2 == 1 ? part : Uri.EscapeDataString(part)));

    // ---------------------------------------------------------------- openapi

    /// <summary>
    /// Describes the collection as an OpenAPI 3.0.3 document. This is a description of
    /// what the collection SENDS, reconstructed from concrete requests — it is not a
    /// substitute for a specification the API owner maintains. Response schemas are not
    /// invented; each operation documents only the status code its assertions expect.
    /// </summary>
    public static string ToOpenApi(ApiCollection collection, string title, string version)
    {
        // A login in the address is left out altogether: 'servers' and the paths describe the API, not who calls it.
        ApiRequest AsSent(ApiRequest r) => CollectionRunner.ApplyCollectionDefaults(r, collection) with { Url = WithoutLogin(r.Url) };
        string server = MostCommonServer(collection.Requests().Select(AsSent).ToList());

        // path -> method -> (request, tag, the servers that answer it)
        var paths = new List<(string Path, List<(string Method, ApiRequest Request, string Tag, List<string> Servers)> Ops)>();
        var operationIds = new HashSet<string>(StringComparer.Ordinal);
        var schemes = new List<(string Id, ApiAuthKind Kind, string Name)>();

        foreach (var (folder, original) in WalkTagged(collection.Root, ""))
        {
            var request = AsSent(original);
            string own = ServerPrefix(request.Url);
            string path = OpenApiPath(request.Url, own);
            if (own.Length == 0) own = server;
            string method = request.Method.ToLowerInvariant();
            int idx = paths.FindIndex(p => string.Equals(p.Path, path, StringComparison.Ordinal));
            if (idx < 0) { paths.Add((path, new() { (method, request, folder, new() { own }) })); continue; }
            // OpenAPI cannot express the same path+method twice; the first wins, and another host is listed beside it.
            int same = paths[idx].Ops.FindIndex(o => string.Equals(o.Method, method, StringComparison.Ordinal));
            if (same < 0) paths[idx].Ops.Add((method, request, folder, new() { own }));
            else if (!paths[idx].Ops[same].Servers.Contains(own, StringComparer.Ordinal)) paths[idx].Ops[same].Servers.Add(own);
        }

        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("openapi", "3.0.3");

            w.WriteStartObject("info");
            w.WriteString("title", string.IsNullOrWhiteSpace(title) ? collection.Name : title);
            w.WriteString("version", string.IsNullOrWhiteSpace(version) ? "1.0.0" : version);
            if (collection.Description.Length > 0) w.WriteString("description", collection.Description);
            w.WriteEndObject();

            if (server.Length > 0) WriteOpenApiServers(w, new[] { server }, collection);

            w.WriteStartObject("paths");
            foreach (var (path, ops) in paths)
            {
                w.WriteStartObject(path);
                foreach (var (method, request, tag, servers) in ops)
                {
                    bool elsewhere = servers.Count > 1 || !string.Equals(servers[0], server, StringComparison.Ordinal);
                    WriteOpenApiOperation(w, method, request, tag, path, operationIds, SchemeFor(schemes, request.Auth),
                                          elsewhere ? servers.Where(s => s.Length > 0).ToArray() : Array.Empty<string>(), collection);
                }
                w.WriteEndObject();
            }
            w.WriteEndObject();

            if (schemes.Count > 0)
            {
                w.WriteStartObject("components");
                w.WriteStartObject("securitySchemes");
                foreach (var (id, kind, name) in schemes)
                {
                    w.WriteStartObject(id);
                    if (kind is ApiAuthKind.Basic or ApiAuthKind.Bearer)
                    {
                        w.WriteString("type", "http");
                        w.WriteString("scheme", kind == ApiAuthKind.Basic ? "basic" : "bearer");
                    }
                    else
                    {
                        w.WriteString("type", "apiKey");
                        w.WriteString("name", name);
                        w.WriteString("in", kind == ApiAuthKind.ApiKeyQuery ? "query" : "header");
                    }
                    w.WriteEndObject();
                }
                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    /// <summary>
    /// The name of the security scheme for this auth, adding it when no scheme says the same yet; null without auth. Each key
    /// header or query name is a scheme of its own, so two never share one property name.
    /// </summary>
    private static string? SchemeFor(List<(string Id, ApiAuthKind Kind, string Name)> schemes, ApiAuth auth)
    {
        if (auth.Kind == ApiAuthKind.None) return null;
        var (stem, name) = auth.Kind switch
        {
            ApiAuthKind.Basic => ("basicAuth", ""),
            ApiAuthKind.Bearer => ("bearerAuth", ""),
            ApiAuthKind.RawHeader => ("authorizationHeader", "Authorization"),
            _ => (auth.Kind == ApiAuthKind.ApiKeyQuery ? "apiKeyQuery" : "apiKeyHeader",
                  auth.KeyName.Length > 0 ? auth.KeyName : "Authorization")
        };
        // Header names ignore case, query names do not.
        var comparison = auth.Kind == ApiAuthKind.ApiKeyQuery ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        foreach (var s in schemes)
            if (s.Kind == auth.Kind && string.Equals(s.Name, name, comparison)) return s.Id;

        int same = schemes.Count(s => s.Kind == auth.Kind);
        string id = same == 0 ? stem : stem + (same + 1);
        schemes.Add((id, auth.Kind, name));
        return id;
    }

    private static void WriteOpenApiServers(Utf8JsonWriter w, IReadOnlyList<string> servers, ApiCollection collection)
    {
        var secret = SecretVariables(collection);
        w.WriteStartArray("servers");
        foreach (var server in servers)
        {
            w.WriteStartObject();
            w.WriteString("url", TemplateToOpenApi(server));
            var serverVars = TemplateNames(server).ToList();
            if (serverVars.Count > 0)
            {
                w.WriteStartObject("variables");
                foreach (var v in serverVars)
                {
                    w.WriteStartObject(v);
                    w.WriteString("default", collection.Variables.TryGetValue(v, out var dv) && !secret.Contains(v) ? dv : "");
                    w.WriteEndObject();
                }
                w.WriteEndObject();
            }
            w.WriteEndObject();
        }
        w.WriteEndArray();
    }

    /// <summary>The query written in the address itself, decoded: HAR and curl imports keep it there.</summary>
    private static IEnumerable<ApiKeyValue> UrlQuery(string url)
    {
        int qm = url.IndexOf('?');
        if (qm < 0) yield break;
        int hash = url.IndexOf('#', qm);
        string query = hash < 0 ? url[(qm + 1)..] : url[(qm + 1)..hash];
        static string Decode(string s) => Uri.UnescapeDataString(s.Replace('+', ' '));
        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            yield return ApiKeyValue.Of(Decode(eq < 0 ? pair : pair[..eq]), eq < 0 ? "" : Decode(pair[(eq + 1)..]));
        }
    }

    private static void WriteOpenApiOperation(Utf8JsonWriter w, string method, ApiRequest r,
                                              string tag, string path, HashSet<string> usedIds, string? scheme,
                                              IReadOnlyList<string> servers, ApiCollection collection)
    {
        w.WriteStartObject(method);
        if (tag.Length > 0)
        {
            w.WriteStartArray("tags");
            w.WriteStringValue(tag);
            w.WriteEndArray();
        }
        if (r.Name.Length > 0) w.WriteString("summary", r.Name);
        if (r.Description.Length > 0) w.WriteString("description", r.Description);
        w.WriteString("operationId", UniqueOperationId(method, path, r.Name, usedIds));
        if (servers.Count > 0) WriteOpenApiServers(w, servers, collection);

        // Taken from the already server-stripped path, so a {{baseUrl}} that became a
        // server variable is not also declared as a path parameter.
        var pathVars = BracedNames(path).ToList();
        // A name appears once. The key an auth scheme sends is the scheme's to describe, and so is Authorization; Content-Type
        // is expressed by requestBody. Declaring any of them as a parameter as well is invalid OpenAPI.
        bool Keyed(ApiAuthKind kind, string name) =>
            r.Auth.Kind == kind && string.Equals(r.Auth.KeyName, name, StringComparison.OrdinalIgnoreCase);
        var query = UrlQuery(r.Url).Concat(r.Query).Where(q => !Keyed(ApiAuthKind.ApiKeyQuery, q.Name))
                                   .DistinctBy(q => q.Name, StringComparer.Ordinal).ToList();
        var headers = r.Headers.Where(h => !string.Equals(h.Name, "Content-Type", StringComparison.OrdinalIgnoreCase) &&
                                           !string.Equals(h.Name, "Authorization", StringComparison.OrdinalIgnoreCase) &&
                                           !Keyed(ApiAuthKind.ApiKeyHeader, h.Name))
                               .DistinctBy(h => h.Name, StringComparer.OrdinalIgnoreCase).ToList();
        bool anyParams = pathVars.Count > 0 || query.Count > 0 || headers.Count > 0;
        if (anyParams)
        {
            w.WriteStartArray("parameters");
            foreach (var v in pathVars)
            {
                w.WriteStartObject();
                w.WriteString("name", v);
                w.WriteString("in", "path");
                w.WriteBoolean("required", true);
                w.WriteStartObject("schema");
                w.WriteString("type", "string");
                w.WriteEndObject();
                w.WriteEndObject();
            }
            foreach (var q in query) WriteOpenApiParam(w, q, "query");
            foreach (var h in headers) WriteOpenApiParam(w, h, "header");
            w.WriteEndArray();
        }

        WriteOpenApiRequestBody(w, r.Body);

        w.WriteStartObject("responses");
        var expected = r.Assertions.FirstOrDefault(a => a.Kind == AssertionKind.StatusEquals);
        string code = expected is not null && int.TryParse(expected.Expected, out int c) ? c.ToString() : "200";
        w.WriteStartObject(code);
        w.WriteString("description", "Response observed by BruceEDR API Studio");
        w.WriteEndObject();
        w.WriteEndObject();

        if (scheme is not null)
        {
            w.WriteStartArray("security");
            w.WriteStartObject();
            w.WriteStartArray(scheme);
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteEndArray();
        }

        w.WriteEndObject();
    }

    private static void WriteOpenApiParam(Utf8JsonWriter w, ApiKeyValue kv, string location)
    {
        w.WriteStartObject();
        w.WriteString("name", kv.Name);
        w.WriteString("in", location);
        // Enabled in a collection means "sent by default", which is the closest honest
        // analogue of required. It is a guess, and it is the only signal available.
        w.WriteBoolean("required", kv.Enabled);
        if (kv.Description.Length > 0) w.WriteString("description", kv.Description);
        w.WriteStartObject("schema");
        w.WriteString("type", "string");
        w.WriteEndObject();
        string example = location == "header" ? RedactHeader(kv.Name, kv.Value) : RedactByName(kv.Name, kv.Value);
        if (example.Length > 0) w.WriteString("example", example);
        w.WriteEndObject();
    }

    private static void WriteOpenApiRequestBody(Utf8JsonWriter w, ApiBody body)
    {
        if (body.Kind == ApiBodyKind.None) return;
        string contentType = body.EffectiveContentType();
        if (contentType.Length == 0) return;

        w.WriteStartObject("requestBody");
        w.WriteStartObject("content");
        w.WriteStartObject(contentType);

        if (body.Kind is ApiBodyKind.UrlEncoded or ApiBodyKind.Multipart)
        {
            w.WriteStartObject("schema");
            w.WriteString("type", "object");
            w.WriteStartObject("properties");
            foreach (var name in body.Form.Select(f => f.Name).Distinct(StringComparer.Ordinal))
            {
                w.WriteStartObject(name);
                w.WriteString("type", "string");
                w.WriteEndObject();
            }
            w.WriteEndObject();
            w.WriteEndObject();
        }
        else
        {
            w.WriteStartObject("schema");
            w.WriteString("type", body.Kind == ApiBodyKind.Json ? "object" : "string");
            w.WriteEndObject();
            if (body.Kind == ApiBodyKind.Json && body.Text.Trim().Length > 0)
            {
                // Echo the body as an example only when it really is JSON; writing
                // malformed text into an "example" would produce an invalid document.
                try
                {
                    using var parsed = JsonDocument.Parse(body.Text);
                    w.WritePropertyName("example");
                    parsed.RootElement.WriteTo(w);
                }
                catch (JsonException) { /* not JSON after all: no example */ }
            }
            else if (body.Text.Length > 0)
            {
                w.WriteString("example", body.Text);
            }
        }

        w.WriteEndObject();
        w.WriteEndObject();
        w.WriteEndObject();
    }

    private static IEnumerable<(string Tag, ApiRequest Request)> WalkTagged(ApiFolder folder, string tag)
    {
        foreach (var r in folder.Requests) yield return (tag, r);
        foreach (var f in folder.Folders)
        {
            string child = string.IsNullOrWhiteSpace(f.Name) ? tag : f.Name;
            foreach (var pair in WalkTagged(f, child)) yield return pair;
        }
    }

    private static string MostCommonServer(IReadOnlyList<ApiRequest> requests)
    {
        var counts = new List<(string Prefix, int Count)>();
        foreach (var r in requests)
        {
            string prefix = ServerPrefix(r.Url);
            if (prefix.Length == 0) continue;
            int i = counts.FindIndex(c => string.Equals(c.Prefix, prefix, StringComparison.Ordinal));
            if (i < 0) counts.Add((prefix, 1)); else counts[i] = (prefix, counts[i].Count + 1);
        }
        if (counts.Count == 0) return "";
        // Ties break towards the first URL seen, so the output stays deterministic.
        int best = 0;
        for (int i = 1; i < counts.Count; i++)
            if (counts[i].Count > counts[best].Count) best = i;
        return counts[best].Prefix;
    }

    private static string ServerPrefix(string url)
    {
        if (url.StartsWith("{{", StringComparison.Ordinal))
        {
            int close = url.IndexOf("}}", StringComparison.Ordinal);
            if (close > 2) return url[..(close + 2)];
        }
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
            return uri.GetLeftPart(UriPartial.Authority);
        return "";
    }

    /// <summary>
    /// The path of an address under its own server. The server is cut where the address ends it, not by comparing text: the
    /// normalised server name differs from what was written in case and default port.
    /// </summary>
    private static string OpenApiPath(string url, string server)
    {
        string path = url;
        int scheme = url.IndexOf("://", StringComparison.Ordinal);
        if (server.StartsWith("{{", StringComparison.Ordinal)) path = url[server.Length..];
        else if (server.Length > 0 && scheme > 0)
        {
            int end = url.IndexOfAny(new[] { '/', '?', '#' }, scheme + 3);
            path = end < 0 ? "" : url[end..];
        }
        int q = path.IndexOfAny(new[] { '?', '#' });
        if (q >= 0) path = path[..q];
        path = TemplateToOpenApi(path);
        if (path.Length == 0) path = "/";
        if (!path.StartsWith("/", StringComparison.Ordinal)) path = "/" + path;
        return path;
    }

    /// <summary>Converts {{var}} template syntax into OpenAPI's single-brace {var}.</summary>
    private static string TemplateToOpenApi(string s) => s.Replace("{{", "{").Replace("}}", "}");

    private static IEnumerable<string> TemplateNames(string s)
    {
        int i = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            int open = s.IndexOf("{{", i, StringComparison.Ordinal);
            if (open < 0) yield break;
            int close = s.IndexOf("}}", open + 2, StringComparison.Ordinal);
            if (close < 0) yield break;
            string name = s[(open + 2)..close].Trim();
            if (name.Length > 0 && seen.Add(name)) yield return name;
            i = close + 2;
        }
    }

    /// <summary>Distinct single-brace {name} placeholders, in order of first appearance.</summary>
    private static IEnumerable<string> BracedNames(string s)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int i = 0;
        while (true)
        {
            int open = s.IndexOf('{', i);
            if (open < 0) yield break;
            int close = s.IndexOf('}', open + 1);
            if (close < 0) yield break;
            string name = s[(open + 1)..close].Trim();
            if (name.Length > 0 && seen.Add(name)) yield return name;
            i = close + 1;
        }
    }

    private static string UniqueOperationId(string method, string path, string name, HashSet<string> used)
    {
        var sb = new StringBuilder();
        string source = name.Length > 0 ? name : method + " " + path;
        foreach (char c in source)
            sb.Append(char.IsLetterOrDigit(c) ? c : '_');
        string candidate = method + "_" + sb.ToString().Trim('_');
        if (candidate.Length == 0) candidate = method;
        string unique = candidate;
        for (int n = 2; !used.Add(unique); n++) unique = candidate + "_" + n;
        return unique;
    }

    // -------------------------------------------------------------- .http file

    /// <summary>
    /// Writes the .http / REST Client format understood by the VS Code REST Client
    /// extension and by JetBrains IDEs. It shares BruceEDR's {{variable}} syntax,
    /// so collection variables become @name assignments and the requests need no rewriting.
    /// </summary>
    public static string ToHttpFile(ApiCollection collection)
    {
        var sb = new StringBuilder();
        void Line(string s = "") => sb.Append(s).Append('\n');

        Line("# " + SingleLine(collection.Name));
        if (collection.Description.Length > 0)
            foreach (var l in SplitLines(collection.Description)) Line("# " + SingleLine(l));
        Line("# Exported by BruceEDR API Studio. Credentials are replaced with " + RedactedPlaceholder + ".");
        Line("# Request bodies are exported verbatim and may still contain sensitive data.");
        Line();

        var secret = SecretVariables(collection);
        foreach (var kv in collection.Variables.OrderBy(k => k.Key, StringComparer.Ordinal))
            Line("@" + SingleLine(kv.Key) + " = " + SingleLine(ShownVariable(kv.Key, kv.Value, secret)));
        if (collection.Variables.Count > 0) Line();

        var values = collection.Variables.ToDictionary(kv => kv.Key, kv => SingleLine(kv.Value), StringComparer.OrdinalIgnoreCase);
        foreach (var (tag, original) in WalkTagged(collection.Root, ""))
        {
            var r = CollectionRunner.ApplyCollectionDefaults(original, collection);
            Line("### " + SingleLine((tag.Length > 0 ? tag + " / " : "") + r.DisplayName) + (r.Disabled ? "  (disabled)" : ""));
            if (r.Description.Length > 0)
                foreach (var l in SplitLines(r.Description)) Line("# " + SingleLine(l));

            string url = RedactUrlQuery(r.Url);
            var enabled = r.Query.Where(q => q.Enabled).ToList();
            if (r.Auth.Kind == ApiAuthKind.ApiKeyQuery && r.Auth.KeyName.Length > 0)
                enabled.Add(new ApiKeyValue { Name = r.Auth.KeyName, Value = RedactedPlaceholder });
            if (enabled.Count > 0)
                url += (url.Contains('?') ? "&" : "?") +
                       string.Join("&", enabled.Select(q => Encode(q.Name) + "=" + Encode(RedactByName(q.Name, q.Value))));

            var request = new List<(string Text, bool Off)> { (SingleLine(r.Method) + " " + SingleLine(url), false) };
            void Add(string text) => request.Add((text, false));

            // A multipart body brings its own Content-Type, with the boundary the parts below are written with.
            bool multipart = r.Body.Kind == ApiBodyKind.Multipart;
            bool upload = multipart && (r.Body.FilePart is not null || r.Body.Form.Any(ApiImporters.WasAFile));

            foreach (var h in r.Headers)
                if (!(multipart && h.Enabled && string.Equals(h.Name, "Content-Type", StringComparison.OrdinalIgnoreCase)))
                    request.Add((SingleLine(h.Name) + ": " + SingleLine(RedactHeader(h.Name, h.Value)), !h.Enabled));

            // A header written on the request wins over the auth block, as it does when BruceEDR sends it.
            bool Has(string name) => r.Headers.Any(h => h.Enabled && string.Equals(h.Name, name, StringComparison.OrdinalIgnoreCase));
            var redacted = r.Auth.Redacted();
            // Base64 of "name:{{password}}" could not be filled in, so Basic is written in the form REST Client and the
            // JetBrains client encode themselves: name, space, password. A login without a password is complete as it is.
            bool shortBasic = redacted.Kind == ApiAuthKind.Basic && redacted.Password.Length > 0;
            bool writable = !shortBasic || redacted.Username.Length > 0 && !redacted.Username.Any(c => char.IsWhiteSpace(c) || c == ':');
            string? authHeader = shortBasic ? "Basic " + redacted.Username + " " + redacted.Password : redacted.AuthorizationHeader();
            if (shortBasic && !Has("Authorization"))
                Line(writable
                    ? "# Basic auth: replace {{password}} with the password; the HTTP client encodes the line itself."
                    : "# Basic auth: this user name cannot be written in the short form; add the Authorization header yourself.");
            if (authHeader is not null && !Has("Authorization"))
            {
                if (writable) Add("Authorization: " + SingleLine(authHeader));
            }
            else if (r.Auth.Kind == ApiAuthKind.ApiKeyHeader && r.Auth.KeyName.Length > 0 && !Has(r.Auth.KeyName))
                Add(SingleLine(r.Auth.KeyName) + ": " + RedactedPlaceholder);

            string body;
            string? contentType;
            if (multipart)
            {
                string boundary = HttpBoundary(r.Body, values);
                string declared = r.Headers.FirstOrDefault(h => h.Enabled && string.Equals(h.Name, "Content-Type",
                    StringComparison.OrdinalIgnoreCase))?.Value ?? r.Body.EffectiveContentType();
                string type = declared.Split(';')[0].Trim();
                if (!type.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase)) type = "multipart/form-data";
                body = HttpMultipartText(r.Body, boundary);
                Add("Content-Type: " + SingleLine(type) + "; boundary=" + boundary);
                if (upload) UploadNote(text => Line(text), r.Body, boundary);
            }
            else
            {
                body = HttpBodyText(r.Body, out contentType);
                if (contentType is not null && !Has("Content-Type")) Add("Content-Type: " + SingleLine(contentType));
            }

            // REST Client drops every line of a request that begins with # or //, the body's too, and nothing escapes one.
            bool dropped = body.Length > 0 && SplitLines(body).Any(l => DroppedByAnHttpClient.IsMatch(l));
            if (dropped)
            {
                Line("# Not runnable as written: the body has lines that begin with # or //, which an HTTP client takes for comments");
                Line("# and leaves out, so it would send another body.");
            }

            if (body.Length > 0)
            {
                Add("");
                foreach (var l in SplitLines(body)) Add(l);
            }

            // Whole request or nothing: sent without the offending part it would be another request, such as an empty PUT.
            bool acts = r.Body.Kind == ApiBodyKind.File ||
                        request.Any(l => !l.Off && ActsInAnHttpFile.IsMatch(Sub(l.Text, values)));
            if (acts)
            {
                Line("# Not runnable as written: an HTTP client would read a file or send another request for part of it.");
                Line("# Read every line before you remove the leading '# '.");
            }

            // A disabled request is commented out rather than dropped so the operator can
            // see it exists; the query parameters of a disabled request are still redacted.
            foreach (var (text, off) in request)
                Line(r.Disabled || acts || upload || dropped || off ? "# " + text : text);
            Line();
        }

        return sb.ToString();
    }

    private static readonly Regex DroppedByAnHttpClient = new(@"^\s*(?:#|//)", RegexOptions.CultureInvariant);

    // What VS Code REST Client and the JetBrains client act on inside a request: a new request, a file read in place of a
    // line, a response script or output file, and the variables that read the user's environment or sign them in.
    private static readonly Regex ActsInAnHttpFile = new(
        @"^\s*(?:###|<(?=[\s@.>])|>(?=\s+\S|>))|\{\{\s*\$(?:dotenv|processEnv|env\b|aad|oidc)", RegexOptions.CultureInvariant);

    /// <summary>A boundary that no name or value holds, as written or with the file's variables filled in, so no value can end its part.</summary>
    private static string HttpBoundary(ApiBody body, IReadOnlyDictionary<string, string> values)
    {
        var texts = body.Form.SelectMany(f => new[] { f.Name, f.Value, Sub(f.Name, values), Sub(f.Value, values) }).ToList();
        string boundary = "BruceEDRFormBoundary";
        for (int n = 1; texts.Any(t => t.Contains(boundary, StringComparison.OrdinalIgnoreCase)); n++) boundary = "BruceEDRFormBoundary" + n;
        return boundary;
    }

    /// <summary>The text parts of a form as REST Client and the JetBrains client read them, up to the closing boundary.</summary>
    private static string HttpMultipartText(ApiBody body, string boundary)
    {
        var lines = new List<string>();
        foreach (var f in body.Form.Where(f => f.Enabled && f.Name.Length > 0))
        {
            lines.Add("--" + boundary);
            lines.Add("Content-Disposition: form-data; name=\"" + ApiClient.SanitizeMultipartName(f.Name) + "\"");
            lines.Add("");
            lines.Add(RedactByName(f.Name, f.Value));
        }
        lines.Add("--" + boundary + "--");
        return string.Join("\n", lines);
    }

    /// <summary>Why a form that uploads a file is commented out, and the lines that add the file by hand.</summary>
    private static void UploadNote(Action<string> line, ApiBody body, string boundary)
    {
        var fields = body.Form.Where(ApiImporters.WasAFile).Select(f => f.Name).ToList();
        if (body.FilePart is { } part) fields.Add(part.FieldName);
        line("# Not runnable as written: this request uploads a file, and the export never names or reads one.");
        line("# Put these lines before the closing boundary, with your own file, then remove the leading '# ' from the request:");
        foreach (var field in fields)
        {
            line("#     --" + boundary);
            line("#     Content-Disposition: form-data; name=\"" + ApiClient.SanitizeMultipartName(field) + "\"; filename=\"your-file\"");
            line("#     (an empty line)");
            line("#     < ./your-file");
        }
    }

    private static string HttpBodyText(ApiBody body, out string? contentType)
    {
        contentType = body.Kind == ApiBodyKind.None ? null : body.EffectiveContentType();
        switch (body.Kind)
        {
            case ApiBodyKind.None:
                return "";
            case ApiBodyKind.Json:
            case ApiBodyKind.Raw:
                return body.Text;
            case ApiBodyKind.UrlEncoded:
                return string.Join("&", body.Form.Where(f => f.Enabled)
                    .Select(f => Encode(f.Name) + "=" + Encode(RedactByName(f.Name, f.Value))));
            case ApiBodyKind.File:
                return "< " + body.FilePath;
            default:
                return "";
        }
    }

    // -------------------------------------------------------------- markdown

    /// <summary>
    /// Renders the collection as human-readable Markdown for a report or a wiki page.
    /// Everything the name-based redaction considers a credential is masked, including
    /// collection variables, because these documents get pasted into tickets.
    /// </summary>
    public static string ToMarkdown(ApiCollection collection)
    {
        var sb = new StringBuilder();
        void Line(string s = "") => sb.Append(s).Append('\n');

        Line("# " + collection.Name);
        Line();
        if (collection.Description.Length > 0) { Line(collection.Description); Line(); }
        Line($"{collection.RequestCount} request(s). Credential values are shown as `{RedactedPlaceholder}`; " +
             "request bodies are reproduced verbatim and may still contain sensitive data.");
        Line();

        if (collection.Variables.Count > 0)
        {
            Line("## Variables");
            Line();
            Line("| Name | Value |");
            Line("| --- | --- |");
            var secret = SecretVariables(collection);
            foreach (var kv in collection.Variables.OrderBy(k => k.Key, StringComparer.Ordinal))
                Line("| `" + kv.Key + "` | " + Cell(ShownVariable(kv.Key, kv.Value, secret)) + " |");
            Line();
        }

        foreach (var (tag, original) in WalkTagged(collection.Root, ""))
        {
            var r = CollectionRunner.ApplyCollectionDefaults(original, collection);
            Line("## " + (tag.Length > 0 ? tag + " / " : "") + r.DisplayName + (r.Disabled ? " (disabled)" : ""));
            Line();
            Line("`" + r.Method + " " + RedactUrlQuery(r.Url) + "`");
            Line();
            if (r.Description.Length > 0) { Line(r.Description); Line(); }

            if (r.Auth.Kind != ApiAuthKind.None)
            {
                var a = r.Auth.Redacted();
                string detail = a.Kind switch
                {
                    ApiAuthKind.Basic => "user `" + Cell(a.Username) + "`",
                    ApiAuthKind.ApiKeyHeader => "header `" + Cell(a.KeyName) + "`",
                    ApiAuthKind.ApiKeyQuery => "query parameter `" + Cell(a.KeyName) + "`",
                    _ => ""
                };
                Line("Auth: **" + a.Kind + "**" + (detail.Length > 0 ? " (" + detail + ")" : "") +
                     " -- the secret is not included in this document.");
                Line();
            }

            WriteMarkdownTable(Line, "Headers", r.Headers);
            WriteMarkdownTable(Line, "Query", r.Query);

            if (r.Body.Kind != ApiBodyKind.None)
            {
                Line("Body (" + r.Body.Kind + ", `" + r.Body.EffectiveContentType() + "`):");
                Line();
                if (r.Body.Kind is ApiBodyKind.UrlEncoded or ApiBodyKind.Multipart)
                {
                    WriteMarkdownTable(Line, "", r.Body.Form);
                }
                else if (r.Body.Kind == ApiBodyKind.File)
                {
                    Line("File: `" + r.Body.FilePath + "`");
                    Line();
                }
                else
                {
                    Line("```");
                    foreach (var l in SplitLines(r.Body.Text)) Line(l);
                    Line("```");
                    Line();
                }
            }

            if (r.Assertions.Count > 0)
            {
                Line("Assertions:");
                Line();
                foreach (var a in r.Assertions) Line("- " + a.DisplayName);
                Line();
            }
        }

        return sb.ToString();
    }

    private static void WriteMarkdownTable(Action<string> line, string heading, IReadOnlyList<ApiKeyValue> items)
    {
        if (items.Count == 0) return;
        if (heading.Length > 0) { line(heading + ":"); line(""); }
        line("| Name | Value | Enabled |");
        line("| --- | --- | --- |");
        foreach (var kv in items)
        {
            string shown = heading == "Headers" ? RedactHeader(kv.Name, kv.Value) : RedactByName(kv.Name, kv.Value);
            line("| `" + Cell(kv.Name) + "` | " + Cell(shown) + " | " +
                 (kv.Enabled ? "yes" : "no") + " |");
        }
        line("");
    }

    private static string SingleLine(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
            sb.Append(char.IsControl(c) ? ' ' : c);
        return sb.ToString();
    }

    private static string WithoutLogin(string url)
    {
        int start = url.IndexOf("://", StringComparison.Ordinal);
        if (start < 0) return url;
        start += 3;
        int end = url.IndexOfAny(new[] { '/', '?', '#' }, start);
        int at = url[start..(end < 0 ? url.Length : end)].LastIndexOf('@');
        return at < 0 ? url : url.Remove(start, at + 1);
    }

    private static string RedactUrlQuery(string url)
    {
        if (string.IsNullOrEmpty(url)) return "";
        url = ApiReports.MaskUserInfo(url, RedactedPlaceholder);
        int qm = url.IndexOf('?');
        if (qm < 0) return url;
        int hash = url.IndexOf('#', qm);
        string head = url[..(qm + 1)];
        string query = hash >= 0 ? url[(qm + 1)..hash] : url[(qm + 1)..];
        string tail = hash >= 0 ? url[hash..] : "";
        var parts = query.Split('&');
        for (int i = 0; i < parts.Length; i++)
        {
            int eq = parts[i].IndexOf('=');
            if (eq <= 0) continue;
            string k = parts[i][..eq];
            string v = parts[i][(eq + 1)..];
            if (v.Length > 0 && IsSecretName(k))
                parts[i] = k + "=" + RedactedPlaceholder;
        }
        return head + string.Join("&", parts) + tail;
    }

    // Pipes and newlines would break out of a Markdown table cell.
    private static string Cell(string value) =>
        value.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    private static IEnumerable<string> SplitLines(string text) =>
        text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
}
