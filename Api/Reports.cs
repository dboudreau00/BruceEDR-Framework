using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Xml.Linq;

namespace BruceEDR.Api;

// ---------------------------------------------------------------------------
// Renders an ApiRunResult as JSON, JUnit XML, Markdown, HTML or console text.
//
// Design notes:
//  * Every format is rendered from ONE intermediate projection (RunReport).
//    Redaction therefore happens exactly once, in one place. Five independent
//    renderers reading ApiRunResult directly is five chances to leak a bearer
//    token into a CI artifact, and the fifth one always gets forgotten.
//  * Request and response BODIES are not included. Bodies routinely carry tokens,
//    session identifiers and personal data, and there is no dependable way to
//    redact an arbitrary body. Size, content type and the assertion outcomes are
//    reported instead. This is a real loss of debugging detail and it is the
//    deliberate trade.
//  * The one body-derived value a report does show is a CAPTURE. A capture is
//    pulled out of a response by definition, so it is masked when the variable
//    name looks like a credential or the environment declares it secret, and is
//    otherwise truncated to MaxCapturedValueChars. That excerpt can still contain
//    response data: a report is far safer to share than a raw transcript, not
//    automatically safe.
//  * Pass the ApiEnvironment to a renderer and ApiEnvironment.Secrets is honoured
//    -- the named variables are masked, and literal occurrences of their values are
//    scrubbed out of URLs, headers and free text. Without the environment the
//    renderers fall back to the name-shaped heuristic in IsSecretName.
//  * Reports are pure functions of the result. Nothing reads the wall clock, so
//    rendering the same result twice produces byte-identical output.
// ---------------------------------------------------------------------------

/// <summary>
/// Report renderers for a collection run. All output is self-contained text; nothing
/// here writes files, so the caller decides where a report lands.
/// </summary>
public static class ApiReports
{
    /// <summary>What a redacted value is replaced with. Constant so tests and greps can find it.</summary>
    public const string RedactionPlaceholder = "[redacted]";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    // Query parameter names that carry credentials but do not contain "key"/"token"/"secret".
    private static readonly string[] SecretQueryNames =
    {
        "sig", "signature", "password", "passwd", "pwd", "credential", "auth", "code", "state", "session",
        "x-amz-signature", "x-goog-signature"
    };

    // ------------------------------------------------------------------- JSON

    /// <summary>
    /// Machine-readable report. Stable, camelCase, secrets redacted, no bodies.
    /// Intended for a CI artifact or for diffing two runs. Pass the environment the run
    /// used so the names in <see cref="ApiEnvironment.Secrets"/> are masked as promised.
    /// </summary>
    public static string ToJson(ApiRunResult result, ApiEnvironment? environment = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        return JsonSerializer.Serialize(Project(result, environment), JsonOptions);
    }

    // ------------------------------------------------------------------ JUnit

    /// <summary>
    /// JUnit XML for a CI test reporter. Built with <see cref="XDocument"/> rather than
    /// string concatenation so escaping is the serializer's problem, and every value is
    /// first stripped of characters XML 1.0 cannot represent at all (a NUL in a response
    /// header would otherwise make the document unwritable).
    /// </summary>
    public static string ToJUnitXml(ApiRunResult result, ApiEnvironment? environment = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        RunReport report = Project(result, environment);

        int errors = report.Executions.Count(e => !string.IsNullOrEmpty(e.Error));
        int failures = report.Executions.Count(e => string.IsNullOrEmpty(e.Error) && !e.Passed);
        double totalSeconds = report.DurationMs / 1000.0;

        var suite = new XElement("testsuite",
            new XAttribute("name", XmlSafe(report.Collection)),
            new XAttribute("tests", report.Summary.Total),
            new XAttribute("failures", failures),
            new XAttribute("errors", errors),
            new XAttribute("skipped", 0),
            new XAttribute("time", Seconds(totalSeconds)),
            new XAttribute("timestamp", XmlSafe(report.StartedUtc)),
            new XElement("properties",
                new XElement("property",
                    new XAttribute("name", "environment"),
                    new XAttribute("value", XmlSafe(report.Environment)))));

        foreach (var e in report.Executions)
        {
            var testcase = new XElement("testcase",
                new XAttribute("name", XmlSafe(e.Name)),
                new XAttribute("classname", XmlSafe(string.IsNullOrEmpty(report.Collection) ? "api" : report.Collection)),
                new XAttribute("time", Seconds(e.ElapsedMs / 1000.0)));

            if (!string.IsNullOrEmpty(e.Error))
            {
                testcase.Add(new XElement("error",
                    new XAttribute("type", "transport"),
                    new XAttribute("message", XmlSafe(e.Error)),
                    new XText(XmlSafe($"{e.Method} {e.Url}\n{e.Error}"))));
            }
            else if (!e.Passed)
            {
                var detail = new StringBuilder();
                foreach (var a in e.Assertions.Where(a => !a.Passed))
                    detail.Append(a.Name).Append(" -- ").Append(a.Detail).Append('\n');

                testcase.Add(new XElement("failure",
                    new XAttribute("type", "assertion"),
                    new XAttribute("message", XmlSafe($"{e.Assertions.Count(a => !a.Passed)} assertion(s) failed")),
                    new XText(XmlSafe(detail.ToString()))));
            }

            var systemOut = new StringBuilder();
            systemOut.Append(e.Method).Append(' ').Append(e.Url).Append('\n');
            systemOut.Append("status ").Append(e.StatusCode.ToString(CultureInfo.InvariantCulture));
            if (!string.IsNullOrEmpty(e.ReasonPhrase)) systemOut.Append(' ').Append(e.ReasonPhrase);
            systemOut.Append('\n');
            foreach (var w in e.Warnings)
                systemOut.Append("warning ").Append(w).Append('\n');
            foreach (var f in e.Findings)
                systemOut.Append("finding ").Append(f.Severity).Append(": ").Append(f.Title).Append('\n');
            testcase.Add(new XElement("system-out", new XText(XmlSafe(systemOut.ToString()))));

            suite.Add(testcase);
        }

        var root = new XElement("testsuites",
            new XAttribute("name", XmlSafe(report.Collection)),
            new XAttribute("tests", report.Summary.Total),
            new XAttribute("failures", failures),
            new XAttribute("errors", errors),
            new XAttribute("time", Seconds(totalSeconds)),
            suite);

        // XElement.ToString() omits the declaration, and some CI reporters insist on one.
        var declaration = new XDeclaration("1.0", "utf-8", null);
        return declaration.ToString() + "\n" + root.ToString();
    }

    // --------------------------------------------------------------- Markdown

    /// <summary>Markdown summary for a pull-request comment or a wiki page.</summary>
    public static string ToMarkdown(ApiRunResult result, ApiEnvironment? environment = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        RunReport report = Project(result, environment);
        var sb = new StringBuilder();

        sb.Append("# API run: ").Append(Md(report.Collection)).Append('\n').Append('\n');
        sb.Append("- Environment: `").Append(Md(report.Environment)).Append("`\n");
        sb.Append("- Started: `").Append(Md(report.StartedUtc)).Append("`\n");
        sb.Append("- Duration: ").Append(Ms(report.DurationMs)).Append('\n');
        sb.Append("- Result: **").Append(report.Summary.Success ? "PASS" : "FAIL").Append("** - ")
          .Append(report.Summary.Passed).Append('/').Append(report.Summary.Total).Append(" requests, ")
          .Append(report.Summary.AssertionsRun - report.Summary.AssertionsFailed).Append('/')
          .Append(report.Summary.AssertionsRun).Append(" assertions\n\n");

        sb.Append("| # | Result | Request | Method | Status | Time |\n");
        sb.Append("|---:|:---|:---|:---|---:|---:|\n");
        foreach (var e in report.Executions)
        {
            sb.Append("| ").Append(e.Index)
              .Append(" | ").Append(e.Passed ? "PASS" : "FAIL")
              .Append(" | ").Append(Md(e.Name))
              .Append(" | ").Append(Md(e.Method))
              .Append(" | ").Append(string.IsNullOrEmpty(e.Error) ? e.StatusCode.ToString(CultureInfo.InvariantCulture) : "-")
              .Append(" | ").Append(Ms(e.ElapsedMs))
              .Append(" |\n");
        }

        var problems = report.Executions.Where(e => !e.Passed).ToList();
        if (problems.Count > 0)
        {
            sb.Append("\n## Failures\n\n");
            foreach (var e in problems)
            {
                sb.Append("### ").Append(Md(e.Name)).Append('\n');
                sb.Append('`').Append(Md(e.Method)).Append(' ').Append(Md(e.Url)).Append("`\n\n");
                if (!string.IsNullOrEmpty(e.Error))
                    sb.Append("- transport error: ").Append(Md(e.Error)).Append('\n');
                foreach (var a in e.Assertions.Where(a => !a.Passed))
                    sb.Append("- failed `").Append(Md(a.Kind)).Append("`: ").Append(Md(a.Detail)).Append('\n');
                sb.Append('\n');
            }
        }

        var warned = report.Executions.Where(e => e.Warnings.Count > 0).ToList();
        if (warned.Count > 0)
        {
            sb.Append("\n## Warnings\n\n");
            foreach (var e in warned)
                foreach (var w in e.Warnings)
                    sb.Append("- ").Append(Md(e.Name)).Append(": ").Append(Md(w)).Append('\n');
        }

        var findings = report.Executions.SelectMany(e => e.Findings).ToList();
        if (findings.Count > 0)
        {
            sb.Append("\n## Security findings\n\n");
            sb.Append("| Severity | Id | Title | Endpoint | OWASP |\n");
            sb.Append("|:---|:---|:---|:---|:---|\n");
            foreach (var f in findings.OrderByDescending(SeverityRank))
            {
                sb.Append("| ").Append(Md(f.Severity))
                  .Append(" | ").Append(Md(f.Id))
                  .Append(" | ").Append(Md(f.Title))
                  .Append(" | ").Append(Md(f.Endpoint))
                  .Append(" | ").Append(Md(f.Owasp))
                  .Append(" |\n");
            }
        }

        sb.Append("\n_Secrets in headers and URLs are redacted; request and response bodies are not included. ")
          .Append("Captured variables are shown as a truncated excerpt of the value._\n");
        return sb.ToString();
    }

    // ------------------------------------------------------------------- HTML

    /// <summary>
    /// A single self-contained HTML file: inline CSS, no scripts, no external assets, so
    /// it can be opened from an air-gapped analyst workstation or attached to a ticket.
    /// Every interpolated value goes through <see cref="WebUtility.HtmlEncode"/>.
    /// </summary>
    public static string ToHtml(ApiRunResult result, ApiEnvironment? environment = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        RunReport report = Project(result, environment);
        var sb = new StringBuilder();

        sb.Append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
        sb.Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
        sb.Append("<title>API run: ").Append(H(report.Collection)).Append("</title>\n");
        sb.Append("<style>\n").Append(Css).Append("</style>\n</head>\n<body>\n");

        sb.Append("<h1>API run: ").Append(H(report.Collection)).Append("</h1>\n");
        sb.Append("<p class=\"meta\">environment <code>").Append(H(report.Environment)).Append("</code>")
          .Append(" &middot; started <code>").Append(H(report.StartedUtc)).Append("</code>")
          .Append(" &middot; ").Append(H(Ms(report.DurationMs))).Append("</p>\n");

        sb.Append("<div class=\"cards\">");
        sb.Append(Card("result", report.Summary.Success ? "PASS" : "FAIL", report.Summary.Success ? "ok" : "bad"));
        sb.Append(Card("requests", $"{report.Summary.Passed}/{report.Summary.Total}", "neutral"));
        sb.Append(Card("assertions",
            $"{report.Summary.AssertionsRun - report.Summary.AssertionsFailed}/{report.Summary.AssertionsRun}", "neutral"));
        sb.Append(Card("findings", report.Executions.Sum(e => e.Findings.Count).ToString(CultureInfo.InvariantCulture), "neutral"));
        sb.Append("</div>\n");

        sb.Append("<table>\n<thead><tr><th>#</th><th>Result</th><th>Request</th><th>Method</th>")
          .Append("<th>URL</th><th>Status</th><th>Time</th></tr></thead>\n<tbody>\n");
        foreach (var e in report.Executions)
        {
            sb.Append("<tr>");
            sb.Append("<td>").Append(e.Index).Append("</td>");
            sb.Append("<td class=\"").Append(e.Passed ? "ok" : "bad").Append("\">").Append(e.Passed ? "PASS" : "FAIL").Append("</td>");
            sb.Append("<td>").Append(H(e.Name)).Append("</td>");
            sb.Append("<td>").Append(H(e.Method)).Append("</td>");
            sb.Append("<td class=\"url\">").Append(H(e.Url)).Append("</td>");
            sb.Append("<td>").Append(string.IsNullOrEmpty(e.Error) ? e.StatusCode.ToString(CultureInfo.InvariantCulture) : "&mdash;").Append("</td>");
            sb.Append("<td>").Append(H(Ms(e.ElapsedMs))).Append("</td>");
            sb.Append("</tr>\n");
        }
        sb.Append("</tbody>\n</table>\n");

        foreach (var e in report.Executions)
        {
            sb.Append("<section>\n<h2>").Append(e.Index).Append(". ").Append(H(e.Name)).Append("</h2>\n");
            sb.Append("<p class=\"meta\"><code>").Append(H(e.Method)).Append(' ').Append(H(e.Url)).Append("</code></p>\n");

            if (!string.IsNullOrEmpty(e.Error))
                sb.Append("<p class=\"bad\">transport error: ").Append(H(e.Error)).Append("</p>\n");

            foreach (var w in e.Warnings)
                sb.Append("<p class=\"warn\">warning: ").Append(H(w)).Append("</p>\n");

            if (e.Assertions.Count > 0)
            {
                sb.Append("<table class=\"inner\"><thead><tr><th>Assertion</th><th>Result</th><th>Detail</th></tr></thead><tbody>\n");
                foreach (var a in e.Assertions)
                {
                    sb.Append("<tr><td>").Append(H(a.Name)).Append("</td>")
                      .Append("<td class=\"").Append(a.Passed ? "ok" : "bad").Append("\">")
                      .Append(a.Passed ? "pass" : "fail").Append("</td>")
                      .Append("<td>").Append(H(a.Detail)).Append("</td></tr>\n");
                }
                sb.Append("</tbody></table>\n");
            }

            if (e.ResponseHeaders.Count > 0)
            {
                sb.Append("<details><summary>response headers</summary><table class=\"inner\"><tbody>\n");
                foreach (var h in e.ResponseHeaders)
                    sb.Append("<tr><td>").Append(H(h.Name)).Append("</td><td>").Append(H(h.Value)).Append("</td></tr>\n");
                sb.Append("</tbody></table></details>\n");
            }

            if (e.Findings.Count > 0)
            {
                sb.Append("<table class=\"inner\"><thead><tr><th>Severity</th><th>Finding</th><th>Detail</th><th>OWASP</th></tr></thead><tbody>\n");
                foreach (var f in e.Findings.OrderByDescending(SeverityRank))
                {
                    sb.Append("<tr><td>").Append(H(f.Severity)).Append("</td>")
                      .Append("<td>").Append(H(f.Title)).Append("</td>")
                      .Append("<td>").Append(H(f.Detail)).Append("</td>")
                      .Append("<td>").Append(H(f.Owasp)).Append("</td></tr>\n");
                }
                sb.Append("</tbody></table>\n");
            }

            sb.Append("</section>\n");
        }

        sb.Append("<p class=\"foot\">Secrets in headers and URLs are redacted. ")
          .Append("Request and response bodies are deliberately omitted from this report; ")
          .Append("captured variables appear only as a truncated excerpt.</p>\n");
        sb.Append("</body>\n</html>\n");
        return sb.ToString();
    }

    // ---------------------------------------------------------------- console

    /// <summary>Plain text for a terminal or a log file. No ANSI colour, so it stays readable when redirected.</summary>
    public static string ToConsoleText(ApiRunResult result, ApiEnvironment? environment = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        RunReport report = Project(result, environment);
        var sb = new StringBuilder();

        sb.Append("API run: ").Append(report.Collection)
          .Append("  [env ").Append(report.Environment).Append("]\n");
        sb.Append("started ").Append(report.StartedUtc)
          .Append("  duration ").Append(Ms(report.DurationMs)).Append("\n\n");

        foreach (var e in report.Executions)
        {
            sb.Append(e.Passed ? "PASS  " : "FAIL  ");
            sb.Append(e.Index.ToString(CultureInfo.InvariantCulture).PadLeft(3)).Append("  ");
            sb.Append(Fit(e.Method, 6)).Append(' ');
            sb.Append(Fit(e.Name, 40)).Append("  ");
            sb.Append((string.IsNullOrEmpty(e.Error) ? e.StatusCode.ToString(CultureInfo.InvariantCulture) : "---").PadLeft(4));
            sb.Append("  ").Append(Ms(e.ElapsedMs).PadLeft(10)).Append('\n');

            if (!string.IsNullOrEmpty(e.Error))
                sb.Append("        error: ").Append(e.Error).Append('\n');
            foreach (var w in e.Warnings)
                sb.Append("        warning: ").Append(w).Append('\n');
            foreach (var a in e.Assertions.Where(a => !a.Passed))
                sb.Append("        assertion failed: ").Append(a.Name)
                  .Append(string.IsNullOrEmpty(a.Detail) ? "" : " -- " + a.Detail).Append('\n');
            foreach (var f in e.Findings.OrderByDescending(SeverityRank))
                sb.Append("        finding [").Append(f.Severity).Append("] ").Append(f.Title).Append('\n');
        }

        sb.Append('\n');
        sb.Append(report.Summary.Total).Append(" requests, ")
          .Append(report.Summary.Passed).Append(" passed, ")
          .Append(report.Summary.Failed).Append(" failed; ")
          .Append(report.Summary.AssertionsRun).Append(" assertions, ")
          .Append(report.Summary.AssertionsFailed).Append(" failed\n");
        sb.Append(report.Summary.Success ? "RESULT: PASS\n" : "RESULT: FAIL\n");
        return sb.ToString();
    }

    // ------------------------------------------------------------ projection

    /// <summary>
    /// The single redaction point. Everything a report can show is produced here.
    /// <paramref name="environment"/> is optional because an <see cref="ApiRunResult"/>
    /// does not carry the environment it ran against; when it is supplied,
    /// <see cref="ApiEnvironment.Secrets"/> is honoured on top of the name heuristic.
    /// </summary>
    internal static RunReport Project(ApiRunResult result, ApiEnvironment? environment = null)
    {
        var mask = new SecretMask(environment);
        var executions = new List<ExecutionReport>(result.Executions.Count);
        int index = 0;

        foreach (var e in result.Executions)
        {
            index++;
            // The request says which query parameter carries its key; the name itself need not look secret (appid).
            string? keyName = e.Request.Auth.Kind == ApiAuthKind.ApiKeyQuery ? e.Request.Auth.KeyName : null;
            executions.Add(new ExecutionReport
            {
                Index = index,
                Name = mask.Scrub(RedactUrl(e.Request.DisplayName)),
                Method = string.IsNullOrWhiteSpace(e.Request.Method) ? "GET" : e.Request.Method,
                Url = mask.Scrub(RedactUrl(string.IsNullOrEmpty(e.ResolvedUrl) ? e.Request.Url : e.ResolvedUrl, keyName)),
                StatusCode = e.Response.StatusCode,
                ReasonPhrase = e.Response.ReasonPhrase,
                ElapsedMs = Math.Round(e.Response.Elapsed.TotalMilliseconds, 3),
                BodyBytes = e.Response.BodyBytes,
                BodyTruncated = e.Response.BodyTruncated,
                ContentType = e.Response.ContentType,
                Error = mask.Scrub(RedactUrlsIn(e.Response.Error, keyName)),
                Warnings = e.Response.Warnings.Select(mask.Scrub).ToArray(),
                Passed = e.Passed,
                RequestHeaders = RedactHeaders(e.Request.Headers.Where(h => h.Enabled), mask),
                ResponseHeaders = RedactHeaders(e.Response.Headers, mask),
                RedirectChain = e.Response.RedirectChain.Select(u => mask.Scrub(RedactUrl(u, keyName))).ToArray(),
                Assertions = e.Assertions.Select(a => new AssertionReport
                {
                    Name = a.Name,
                    Kind = a.Kind.ToString(),
                    Passed = a.Passed,
                    Detail = mask.Scrub(RedactUrlsIn(a.Detail, keyName))
                }).ToArray(),
                // A capture is a slice of the response body, so it is treated as one: masked
                // by name when the name says credential, otherwise excerpted.
                Captured = e.Captured.ToDictionary(
                    kv => kv.Key,
                    kv => IsSecretName(kv.Key) || mask.IsSecretVariable(kv.Key)
                        ? RedactionPlaceholder
                        : Excerpt(mask.Scrub(kv.Value)),
                    StringComparer.OrdinalIgnoreCase),
                Findings = e.Findings.Select(f => new FindingReport
                {
                    Id = f.Id,
                    Title = f.Title,
                    Severity = f.Severity.ToString(),
                    Owasp = f.Owasp,
                    Detail = mask.Scrub(f.Detail),
                    Recommendation = f.Recommendation,
                    // Evidence is documented as already redacted by the analyzer; beyond
                    // scrubbing declared secret values it is not re-processed here, because
                    // we cannot tell a snippet from a secret.
                    Evidence = mask.Scrub(f.Evidence),
                    Endpoint = mask.Scrub(RedactUrl(f.Endpoint))
                }).ToArray(),
                Tls = e.Response.Tls is null ? null : new TlsReport
                {
                    Protocol = e.Response.Tls.Protocol,
                    CipherAlgorithm = e.Response.Tls.CipherAlgorithm,
                    Subject = e.Response.Tls.Subject,
                    Issuer = e.Response.Tls.Issuer,
                    NotBeforeUtc = Iso(e.Response.Tls.NotBeforeUtc),
                    NotAfterUtc = Iso(e.Response.Tls.NotAfterUtc),
                    Thumbprint = e.Response.Tls.Thumbprint,
                    SignatureAlgorithm = e.Response.Tls.SignatureAlgorithm,
                    KeySizeBits = e.Response.Tls.KeySizeBits,
                    ChainValid = e.Response.Tls.ChainValid,
                    ChainErrors = e.Response.Tls.ChainErrors,
                    SubjectAltNames = e.Response.Tls.SubjectAltNames
                }
            });
        }

        return new RunReport
        {
            Collection = result.CollectionName,
            Environment = result.EnvironmentName,
            StartedUtc = Iso(result.StartedUtc),
            DurationMs = Math.Round(result.Duration.TotalMilliseconds, 3),
            Summary = new SummaryReport
            {
                Total = result.Total,
                Passed = result.Passed,
                Failed = result.Failed,
                AssertionsRun = result.AssertionsRun,
                AssertionsFailed = result.AssertionsFailed,
                Success = result.Success
            },
            Executions = executions
        };
    }

    private static IReadOnlyList<HeaderReport> RedactHeaders(IEnumerable<ApiKeyValue> headers, SecretMask mask) =>
        headers.Select(h => new HeaderReport
        {
            Name = h.Name,
            Value = mask.Scrub(RedactHeaderValue(h.Name, h.Value))
        }).ToArray();

    // ------------------------------------------------------------- redaction

    /// <summary>
    /// True for header or variable names that plausibly carry a credential. The
    /// substring test over-matches on purpose (a header called <c>X-Monkey-Id</c>
    /// contains "key" and will be redacted): a redacted diagnostic is an annoyance,
    /// a leaked token in a CI artifact is an incident.
    /// </summary>
    internal static bool IsSecretName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        string n = name.ToLowerInvariant();
        return n is "authorization" or "proxy-authorization"
            || n.Contains("key", StringComparison.Ordinal)
            || n.Contains("token", StringComparison.Ordinal)
            || n.Contains("secret", StringComparison.Ordinal)
            || n.Contains("password", StringComparison.Ordinal)
            || n.Contains("credential", StringComparison.Ordinal);
    }

    /// <summary>Maximum characters of a captured value any report will show.</summary>
    internal const int MaxCapturedValueChars = 40;

    /// <summary>
    /// A captured value is lifted straight out of a response body, so it is shown only as
    /// a short excerpt. Truncation bounds the damage when a capture grabbed more than the
    /// operator expected; it does not make the excerpt safe on its own.
    /// </summary>
    internal static string Excerpt(string? value)
    {
        string v = value ?? "";
        return v.Length <= MaxCapturedValueChars ? v : v[..MaxCapturedValueChars] + "...[truncated]";
    }

    /// <summary>
    /// Applies <see cref="ApiEnvironment.Secrets"/>, which nothing else can: the name test
    /// in <see cref="IsSecretName"/> only recognises conventionally named credentials, and
    /// a secret's VALUE reaches a report through text no name test can inspect (a resolved
    /// URL, an error string, an assertion detail). Values shorter than
    /// <see cref="MinScrubbableLength"/> are left alone -- substituting a two-character
    /// secret everywhere it appears would corrupt the whole report and hide nothing.
    /// </summary>
    internal sealed class SecretMask
    {
        /// <summary>Below this length a secret value is too common a substring to substitute.</summary>
        internal const int MinScrubbableLength = 6;

        /// <summary>The mask for a report rendered without an environment: names only.</summary>
        internal static readonly SecretMask None = new(null);

        private readonly ApiEnvironment? _environment;
        private readonly string[] _values;

        internal SecretMask(ApiEnvironment? environment)
        {
            _environment = environment;
            _values = environment is null
                ? Array.Empty<string>()
                : environment.Variables
                    .Where(kv => environment.IsSecret(kv.Key) && (kv.Value?.Length ?? 0) >= MinScrubbableLength)
                    // Also as it looks inside an address, where ':' and friends are percent-encoded.
                    .SelectMany(kv => new[] { kv.Value, Uri.EscapeDataString(kv.Value) })
                    .Distinct(StringComparer.Ordinal)
                    // Longest first, then ordinal: a shorter secret that is a substring of a
                    // longer one must not shred the longer one into a half-masked string, and
                    // the tie-break keeps output identical across runs.
                    .OrderByDescending(v => v.Length)
                    .ThenBy(v => v, StringComparer.Ordinal)
                    .ToArray();
        }

        /// <summary>True when the environment declares this variable name secret.</summary>
        internal bool IsSecretVariable(string? name) =>
            _environment is not null && !string.IsNullOrEmpty(name) && _environment.IsSecret(name);

        /// <summary>Replaces every literal occurrence of a declared secret value.</summary>
        internal string Scrub(string? text)
        {
            if (string.IsNullOrEmpty(text) || _values.Length == 0) return text ?? "";
            string s = text;
            foreach (string v in _values) s = s.Replace(v, RedactionPlaceholder, StringComparison.Ordinal);
            return s;
        }
    }

    internal static bool IsCookieHeader(string? name) =>
        string.Equals(name, "Cookie", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, "Set-Cookie", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Redacts a header value while keeping the parts that carry no secret but do carry
    /// security meaning: the auth scheme, and the cookie attributes (HttpOnly, Secure,
    /// SameSite) that the endpoint analyzer and a human reviewer both need to see.
    /// </summary>
    internal static string RedactHeaderValue(string? name, string? value)
    {
        string v = value ?? "";
        if (v.Length == 0) return v;

        if (IsCookieHeader(name))
            return RedactCookie(v, RedactionPlaceholder, string.Equals(name, "Set-Cookie", StringComparison.OrdinalIgnoreCase));
        // These carry addresses, and an address carries OAuth codes, tokens and signatures whatever the header is called.
        if (name?.ToLowerInvariant() is "location" or "content-location" or "referer" or "refresh") return RedactUrl(v);
        if (string.Equals(name, "Link", StringComparison.OrdinalIgnoreCase)) return RedactUrlsIn(v);
        if (!IsSecretName(name)) return v;

        int space = v.IndexOf(' ');
        if (space > 0 && space <= 12 && IsSchemeToken(v.AsSpan(0, space)))
            return v[..space] + " " + RedactionPlaceholder;

        return RedactionPlaceholder;
    }

    private static bool IsSchemeToken(ReadOnlySpan<char> s)
    {
        foreach (char c in s)
            if (!char.IsAsciiLetter(c)) return false;
        return s.Length > 0;
    }

    // Cookie:      a=1; b=2          -> a=[redacted]; b=[redacted]
    // Set-Cookie:  a=1; Path=/; Secure -> a=[redacted]; Path=/; Secure
    /// <summary>
    /// Each cookie's name with <paramref name="placeholder"/> for its value, so a re-imported export still says which cookies
    /// a request needs. A value that is only {{variables}} holds no secret and is kept. Whatever cannot be told apart from a value
    /// is replaced whole: text without "=", a name that is not a cookie name, and everything after a quote that is not closed
    /// where a value ends (a ";" inside quotes must not turn part of a value into a name).
    /// </summary>
    /// <param name="setCookie">
    /// A response's Set-Cookie, whose attributes (Path, Secure, ...) are kept after the first part. An attribute ends at the next
    /// ";" whatever its quotes; one whose quotes do not pair, and every value after it, is replaced.
    /// </param>
    internal static string RedactCookie(string value, string placeholder, bool setCookie)
    {
        var parts = new List<string>();
        bool unclear = false;   // an attribute with a stray quote was passed: what reads as an attribute after it may be a value
        for (int start = 0, end; start < value.Length; start = end + 1)
        {
            end = start;
            while (end < value.Length && value[end] is not (';' or '=')) end++;
            string name = value[start..end].Trim();
            bool first = parts.Count == 0;
            bool attribute = setCookie && !first && IsCookieAttribute(name);
            if (end == value.Length || value[end] == ';')
            {
                if (name.Length > 0) parts.Add(attribute || VariablesOnly.IsMatch(name) ? name : placeholder);
                continue;
            }

            int from = end + 1;
            if (attribute)
            {
                int semicolon = value.IndexOf(';', from);
                end = semicolon < 0 ? value.Length : semicolon;
                string setting = value[from..end].Trim();
                unclear |= !QuotesPair(setting);
                parts.Add(name + "=" + (unclear ? placeholder : setting));
                continue;
            }

            end = CookieValueEnd(value, from);
            string held = value[from..end].Trim();
            if (!CookieName.IsMatch(name) && !VariablesOnly.IsMatch(name)) parts.Add(placeholder);
            else if (VariablesOnly.IsMatch(held)) parts.Add(name + "=" + held);
            // "dG9rZW4=" without a name reads as a name with nothing in it: a request's cookie like that is not shown.
            else if (held.Trim('=').Length == 0) parts.Add(setCookie && first ? name + "=" : placeholder);
            else parts.Add(name + "=" + placeholder);
        }
        return string.Join("; ", parts);
    }

    /// <summary>No quote, or one at each end.</summary>
    private static bool QuotesPair(string text)
    {
        int quotes = text.Count(c => c == '"');
        return quotes == 0 || quotes == 2 && text.StartsWith('"') && text.EndsWith('"');
    }

    /// <summary>Where the value that starts at <paramref name="from"/> ends: the next ";", or the end of the text when its quotes do not add up.</summary>
    private static int CookieValueEnd(string text, int from)
    {
        int i = from;
        while (i < text.Length && text[i] == ' ') i++;
        if (i < text.Length && text[i] == '"')
        {
            for (i++; i < text.Length && text[i] != '"'; i++)
                if (text[i] == '\\') i++;
            if (i >= text.Length) return text.Length;
            for (i++; i < text.Length && text[i] == ' '; i++) { }
            return i >= text.Length || text[i] == ';' ? i : text.Length;
        }
        int semicolon = text.IndexOf(';', from);
        int end = semicolon < 0 ? text.Length : semicolon;
        return text.AsSpan(from, end - from).Contains('"') ? text.Length : end;
    }

    private static readonly Regex CookieName = new(@"^[A-Za-z0-9!#$%&'*+\-.^_`|~\[\]]+$", RegexOptions.CultureInvariant);

    private static readonly Regex VariablesOnly = new(@"^(?:(\{\{[A-Za-z0-9_.$ -]+\}\})+|""(\{\{[A-Za-z0-9_.$ -]+\}\})+"")$",
        RegexOptions.CultureInvariant);

    private static bool IsCookieAttribute(string name) => name.Trim().ToLowerInvariant() switch
    {
        "path" or "domain" or "expires" or "max-age" or "samesite" or "secure" or "httponly" or "priority" or "partitioned" => true,
        _ => false
    };

    /// <summary>
    /// Redacts credentials carried in a URL: the userinfo component and any query
    /// parameter whose name looks like a credential. An api-key-in-query auth kind puts
    /// a live key straight into <see cref="ApiExecution.ResolvedUrl"/>, so this is not a
    /// theoretical concern. Works on the raw string so a URL too broken to parse is
    /// still redacted rather than skipped.
    /// </summary>
    internal static string RedactUrl(string? url, string? keyName = null)
    {
        if (string.IsNullOrEmpty(url)) return "";
        string s = MaskUserInfo(url, RedactionPlaceholder);

        // The fragment is read like a query: the implicit OAuth flow puts the access token there.
        int hash = s.IndexOf('#');
        string fragment = hash < 0 ? "" : "#" + MaskPairs(s[(hash + 1)..], keyName);
        if (hash >= 0) s = s[..hash];

        int q = s.IndexOf('?');
        if (q >= 0) s = s[..(q + 1)] + MaskPairs(s[(q + 1)..], keyName);
        return s + fragment;
    }

    /// <summary>Redacts every address written inside a longer text, such as an error message or a Link header.</summary>
    internal static string RedactUrlsIn(string? text, string? keyName = null) =>
        string.IsNullOrEmpty(text) ? "" : UrlInText.Replace(text, m => RedactUrl(m.Value, keyName));

    private static readonly Regex UrlInText = new(@"(?<=<)[^<>\s]+(?=>)|https?://[^\s'""<>]+",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));

    /// <summary>Masks the password (or the whole login, when it is one token) in front of the host of an address.</summary>
    internal static string MaskUserInfo(string url, string placeholder)
    {
        string s = url;
        int schemeEnd = s.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd >= 0)
        {
            int authorityStart = schemeEnd + 3;
            int authorityEnd = s.IndexOfAny(new[] { '/', '?', '#' }, authorityStart);
            if (authorityEnd < 0) authorityEnd = s.Length;
            string authority = s[authorityStart..authorityEnd];
            int at = authority.LastIndexOf('@');
            if (at > 0)
            {
                string userinfo = authority[..at];
                int colon = userinfo.IndexOf(':');
                // "user:secret@" keeps the user; "secret@" alone (a token used as userinfo)
                // used to pass through untouched. Mask the whole thing when it has no
                // user/password split.
                string masked = colon >= 0 ? userinfo[..colon] + ":" + placeholder : placeholder;
                s = s[..authorityStart] + masked + authority[at..] + s[authorityEnd..];
            }
        }
        return s;
    }

    private static string MaskPairs(string query, string? keyName)
    {
        string[] pairs = query.Split('&');
        for (int i = 0; i < pairs.Length; i++)
        {
            int eq = pairs[i].IndexOf('=');
            if (eq <= 0) continue;
            string name = Uri.UnescapeDataString(pairs[i][..eq]);
            if (IsSecretName(name) || SecretQueryNames.Contains(name.ToLowerInvariant()) ||
                string.Equals(name, keyName, StringComparison.OrdinalIgnoreCase))
                pairs[i] = pairs[i][..eq] + "=" + RedactionPlaceholder;
        }

        return string.Join("&", pairs);
    }

    // -------------------------------------------------------------- escaping

    /// <summary>
    /// Drops characters XML 1.0 cannot encode at all (control characters other than
    /// tab/CR/LF, and unpaired surrogates). <see cref="XElement"/> would throw when
    /// serializing them, which would turn a hostile response header into a crashed
    /// report generator. Valid surrogate pairs are preserved.
    /// </summary>
    internal static string XmlSafe(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var sb = new StringBuilder(value.Length);
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
                {
                    sb.Append(c).Append(value[i + 1]);
                    i++;
                }
                continue;   // lone high surrogate: not representable
            }
            if (char.IsLowSurrogate(c)) continue;
            bool ok = c is '\t' or '\n' or '\r' || (c >= 0x20 && c <= 0xD7FF) || (c >= 0xE000 && c <= 0xFFFD);
            if (ok) sb.Append(c);
        }
        return sb.ToString();
    }

    private static string H(string? value) => WebUtility.HtmlEncode(value ?? "");

    // Markdown cells break on a raw pipe or newline; backslash-escaping the pipe keeps
    // the table intact without mangling the text.
    private static string Md(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value.Replace("\\", "\\\\", StringComparison.Ordinal)
                    .Replace("|", "\\|", StringComparison.Ordinal)
                    .Replace("\r", " ", StringComparison.Ordinal)
                    .Replace("\n", " ", StringComparison.Ordinal);
    }

    private static string Card(string label, string value, string tone) =>
        $"<div class=\"card {H(tone)}\"><div class=\"card-value\">{H(value)}</div><div class=\"card-label\">{H(label)}</div></div>";

    private static string Fit(string? value, int width)
    {
        string s = value ?? "";
        if (s.Length > width) return s[..Math.Max(0, width - 3)] + "...";
        return s.PadRight(width);
    }

    private static string Ms(double milliseconds) =>
        milliseconds >= 1000
            ? (milliseconds / 1000.0).ToString("F2", CultureInfo.InvariantCulture) + " s"
            : milliseconds.ToString("F0", CultureInfo.InvariantCulture) + " ms";

    private static string Seconds(double seconds) => seconds.ToString("F3", CultureInfo.InvariantCulture);

    private static string Iso(DateTime value) =>
        value == default ? "" : value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    private static int SeverityRank(FindingReport f) => f.Severity switch
    {
        nameof(FindingSeverity.Critical) => 4,
        nameof(FindingSeverity.High) => 3,
        nameof(FindingSeverity.Medium) => 2,
        nameof(FindingSeverity.Low) => 1,
        _ => 0
    };

    private const string Css = """
        :root { color-scheme: light dark; }
        body { font-family: Segoe UI, system-ui, sans-serif; margin: 2rem; line-height: 1.45; }
        h1 { font-size: 1.5rem; margin-bottom: .25rem; }
        h2 { font-size: 1.05rem; margin: 1.5rem 0 .25rem; }
        .meta { color: #666; font-size: .85rem; margin-top: 0; }
        .cards { display: flex; gap: .75rem; flex-wrap: wrap; margin: 1rem 0 1.5rem; }
        .card { border: 1px solid #bbb; border-radius: 6px; padding: .6rem 1rem; min-width: 6rem; }
        .card-value { font-size: 1.3rem; font-weight: 600; }
        .card-label { font-size: .75rem; text-transform: uppercase; letter-spacing: .04em; color: #666; }
        table { border-collapse: collapse; width: 100%; font-size: .88rem; }
        th, td { border-bottom: 1px solid #ccc; padding: .35rem .5rem; text-align: left; vertical-align: top; }
        th { font-weight: 600; font-size: .78rem; text-transform: uppercase; letter-spacing: .03em; }
        table.inner { margin: .5rem 0 1rem; font-size: .82rem; }
        td.url { word-break: break-all; max-width: 32rem; }
        .ok { color: #14702f; font-weight: 600; }
        .bad { color: #a11; font-weight: 600; }
        .warn { color: #8a5a00; font-weight: 600; }
        code { font-family: Consolas, monospace; font-size: .85em; }
        section { border-top: 1px solid #ddd; padding-top: .25rem; }
        .foot { margin-top: 2rem; font-size: .78rem; color: #666; }
        @media (prefers-color-scheme: dark) {
          .meta, .card-label, .foot { color: #9aa; }
          .card { border-color: #445; }
          th, td { border-color: #334; }
          section { border-color: #334; }
          .ok { color: #4ec97a; }
          .bad { color: #ff7a7a; }
          .warn { color: #d9a441; }
        }
        """;

    // ------------------------------------------------------------ report model

    /// <summary>
    /// Redacted projection of a run: no request or response bodies, and captured values
    /// reduced to a truncated excerpt. The only thing the renderers see.
    /// </summary>
    internal sealed record RunReport
    {
        public string Collection { get; init; } = "";
        public string Environment { get; init; } = "";
        public string StartedUtc { get; init; } = "";
        public double DurationMs { get; init; }
        public SummaryReport Summary { get; init; } = new();
        public IReadOnlyList<ExecutionReport> Executions { get; init; } = Array.Empty<ExecutionReport>();
    }

    internal sealed record SummaryReport
    {
        public int Total { get; init; }
        public int Passed { get; init; }
        public int Failed { get; init; }
        public int AssertionsRun { get; init; }
        public int AssertionsFailed { get; init; }
        public bool Success { get; init; }
    }

    internal sealed record ExecutionReport
    {
        public int Index { get; init; }
        public string Name { get; init; } = "";
        public string Method { get; init; } = "";
        public string Url { get; init; } = "";
        public int StatusCode { get; init; }
        public string ReasonPhrase { get; init; } = "";
        public double ElapsedMs { get; init; }
        public long BodyBytes { get; init; }
        public bool BodyTruncated { get; init; }
        public string ContentType { get; init; } = "";
        public string Error { get; init; } = "";
        /// <summary>What the client could not do as configured: dropped or refused headers.</summary>
        public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
        public bool Passed { get; init; }
        public IReadOnlyList<HeaderReport> RequestHeaders { get; init; } = Array.Empty<HeaderReport>();
        public IReadOnlyList<HeaderReport> ResponseHeaders { get; init; } = Array.Empty<HeaderReport>();
        public IReadOnlyList<string> RedirectChain { get; init; } = Array.Empty<string>();
        public IReadOnlyList<AssertionReport> Assertions { get; init; } = Array.Empty<AssertionReport>();
        public IReadOnlyDictionary<string, string> Captured { get; init; } = new Dictionary<string, string>();
        public IReadOnlyList<FindingReport> Findings { get; init; } = Array.Empty<FindingReport>();
        public TlsReport? Tls { get; init; }
    }

    internal sealed record HeaderReport
    {
        public string Name { get; init; } = "";
        public string Value { get; init; } = "";
    }

    internal sealed record AssertionReport
    {
        public string Name { get; init; } = "";
        public string Kind { get; init; } = "";
        public bool Passed { get; init; }
        public string Detail { get; init; } = "";
    }

    internal sealed record FindingReport
    {
        public string Id { get; init; } = "";
        public string Title { get; init; } = "";
        public string Severity { get; init; } = "";
        public string Owasp { get; init; } = "";
        public string Detail { get; init; } = "";
        public string Recommendation { get; init; } = "";
        public string Evidence { get; init; } = "";
        public string Endpoint { get; init; } = "";
    }

    internal sealed record TlsReport
    {
        public string Protocol { get; init; } = "";
        public string CipherAlgorithm { get; init; } = "";
        public string Subject { get; init; } = "";
        public string Issuer { get; init; } = "";
        public string NotBeforeUtc { get; init; } = "";
        public string NotAfterUtc { get; init; } = "";
        public string Thumbprint { get; init; } = "";
        public string SignatureAlgorithm { get; init; } = "";
        public int KeySizeBits { get; init; }
        public bool ChainValid { get; init; }
        public IReadOnlyList<string> ChainErrors { get; init; } = Array.Empty<string>();
        public IReadOnlyList<string> SubjectAltNames { get; init; } = Array.Empty<string>();
    }
}
