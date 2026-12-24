using System.Net;
using System.Text.Json;
using BruceEDR.Api;
using BruceEDR.ConsoleUi;
using BruceEDR.Core;
using BruceEDR.Hosting;
using Xunit;
using static BruceEDR.Tests.ApiEndToEndTests;

namespace BruceEDR.Tests;

/// <summary>
/// API Studio follow-ups of the 3.11.3 audit: where a redirect may lead, which verbs count as reading, what an export may
/// make another tool do, what the analyzer reports and what the console prints.
/// </summary>
public sealed class ApiRestFixTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-apirest-" + Guid.NewGuid().ToString("n"));
    private static readonly Dictionary<string, string> NoVars = new(StringComparer.OrdinalIgnoreCase);
    private static readonly IPAddress PublicAddress = IPAddress.Parse("93.184.216.34");

    public ApiRestFixTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static Reply Ok(string _) => new(200, "OK", "{}");

    private static ApiSafetyPolicy Policy() => new()
    {
        AllowedHosts = new[] { "public.test", "other.test", "rebind.test", "127.0.0.1", "localhost" },
        AllowInsecureHttp = true,
        MaxRequestsPerSecond = 1000
    };

    // ------------------------------------------------------------------ redirects

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("localhost")]
    public async Task A_Public_Host_Cannot_Redirect_To_This_Pc(string local)
    {
        using var service = new LoopbackServer(Ok);
        using var proxy = new LoopbackServer(_ => new Reply(302, "Found", "",
            $"Location: http://{local}:{service.Port}/admin/reset?go=1"));
        using var client = new ApiClient(Policy())
        {
            Proxy = new WebProxy(proxy.Origin),
            Resolve = (host, _) => Task.FromResult(new[] { host == "localhost" ? IPAddress.Loopback : PublicAddress })
        };

        var response = await client.SendAsync(new ApiRequest { Url = "http://public.test/start", FollowRedirects = true }, NoVars);

        Assert.False(response.Completed);
        Assert.Contains("redirect", response.Error);
        Assert.Contains("blocked by API safety policy", response.Error);
        Assert.Empty(service.Requests);
    }

    /// <summary>The name answers with a public address when the hop is checked and with this PC when the socket is opened.</summary>
    [Fact]
    public async Task A_Redirect_Name_That_Rebinds_Does_Not_Reach_This_Pc()
    {
        using var service = new LoopbackServer(Ok);
        using var proxy = new LoopbackServer(_ => new Reply(302, "Found", "",
            $"Location: http://rebind.test:{service.Port}/admin"));
        int lookups = 0;
        using var client = new ApiClient(Policy())
        {
            Proxy = new WebProxy(proxy.Origin, false, new[] { "rebind\\.test" }),
            Resolve = (host, _) => Task.FromResult(new[]
            {
                host == "rebind.test" && Interlocked.Increment(ref lookups) > 1 ? IPAddress.Loopback : PublicAddress
            })
        };

        var response = await client.SendAsync(new ApiRequest { Url = "http://public.test/start", FollowRedirects = true }, NoVars);

        Assert.False(response.Completed);
        Assert.True(lookups > 1, "the socket was never looked up: " + response.Error);
        Assert.Empty(service.Requests);
    }

    [Fact]
    public async Task A_Redirect_Between_Public_Hosts_Is_Still_Followed()
    {
        using var proxy = new LoopbackServer(request => request.Contains("/start", StringComparison.Ordinal)
            ? new Reply(302, "Found", "", "Location: http://other.test/final")
            : new Reply(200, "OK", "done"));
        using var client = new ApiClient(Policy())
        {
            Proxy = new WebProxy(proxy.Origin),
            Resolve = (_, _) => Task.FromResult(new[] { PublicAddress })
        };

        var response = await client.SendAsync(new ApiRequest { Url = "http://public.test/start", FollowRedirects = true }, NoVars);

        Assert.True(response.Completed, response.Error);
        Assert.Equal("done", response.BodyText);
    }

    private sealed class PathProxy(Uri proxy, Func<Uri, bool> direct) : IWebProxy
    {
        public System.Net.ICredentials? Credentials { get; set; }
        public Uri GetProxy(Uri destination) => proxy;
        public bool IsBypassed(Uri host) => direct(host);
    }

    private const string Inward = "may not redirect";

    /// <summary>Sends a GET whose first hop goes through a proxy to a public address and is redirected to <paramref name="target"/>.</summary>
    private static async Task<(ApiResponse Response, IReadOnlyList<string> ProxyRequests)> Redirected(
        string target, bool directSecondHop, IPAddress[] targetAddresses, params string[] allowed)
    {
        using var proxy = new LoopbackServer(request => request.Contains("/start", StringComparison.Ordinal)
            ? new Reply(302, "Found", "", "Location: " + target)
            : new Reply(200, "OK", "through the proxy"));
        using var client = new ApiClient(Policy() with { AllowedHosts = new[] { "public.test", "inside.test" }.Concat(allowed).ToArray() })
        {
            Proxy = new PathProxy(new Uri(proxy.Origin), url => directSecondHop && url.AbsolutePath != "/start"),
            // 100::/64 is the discard prefix: an address that is public to the policy and leads nowhere.
            Resolve = (host, _) => Task.FromResult(host == "inside.test" ? targetAddresses : new[] { IPAddress.Parse("100::1") }),
            ConnectTimeout = TimeSpan.FromSeconds(1)
        };
        var response = await client.SendAsync(new ApiRequest { Url = "http://public.test/start", FollowRedirects = true }, NoVars);
        return (response, proxy.Requests);
    }

    public static TheoryData<string, bool> InsideAddresses()
    {
        var data = new TheoryData<string, bool>();
        foreach (var a in new[] { "127.0.0.1", "::1", "10.0.0.5", "169.254.1.1", "fd00::5", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.5" })
        {
            data.Add(a, true);
            data.Add(a, false);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(InsideAddresses))]
    public async Task A_Public_Host_Cannot_Redirect_To_A_Name_Or_Literal_Inside(string address, bool direct)
    {
        var ip = IPAddress.Parse(address);
        string literal = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "[" + address + "]" : address;

        var named = await Redirected("http://inside.test/x", direct, new[] { ip });
        var written = await Redirected($"http://{literal}/x", direct, new[] { ip }, address, literal);

        Assert.Contains(Inward, named.Response.Error);
        Assert.Contains(Inward, written.Response.Error);
        Assert.Single(named.ProxyRequests);
        Assert.Single(written.ProxyRequests);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public async Task A_Direct_Hop_To_A_Name_With_Both_Kinds_Never_Opens_The_Inside_One(string inside)
    {
        using var service = new LoopbackServer(Ok);

        var sent = await Redirected($"http://inside.test:{service.Port}/x", true,
            new[] { IPAddress.Parse(inside), IPAddress.Parse("100::1") }, "127.0.0.1", "::1");

        Assert.False(sent.Response.Completed);
        Assert.DoesNotContain(Inward, sent.Response.Error);
        Assert.Empty(service.Requests);
    }

    [Fact]
    public async Task A_Proxied_Hop_To_A_Name_With_Both_Kinds_Is_Refused()
    {
        var sent = await Redirected("http://inside.test/x", false, new[] { IPAddress.Parse("100::1"), IPAddress.Parse("10.0.0.5") });

        Assert.Contains(Inward, sent.Response.Error);
        Assert.Single(sent.ProxyRequests);
    }

    /// <summary>Split DNS, or a ULA record beside the public one: a redirect on one host is not a redirect inwards.</summary>
    [Theory]
    [InlineData("10.0.0.5")]
    [InlineData("fd00::5")]
    public async Task A_Direct_Redirect_On_A_Host_With_Both_Kinds_Is_Not_Refused(string inside)
    {
        using var proxy = new LoopbackServer(_ => new Reply(302, "Found", "", "Location: /final"));
        using var client = new ApiClient(Policy())
        {
            Proxy = new PathProxy(new Uri(proxy.Origin), url => url.AbsolutePath == "/final"),
            Resolve = (_, _) => Task.FromResult(new[] { IPAddress.Parse(inside), IPAddress.Parse("100::1") }),
            ConnectTimeout = TimeSpan.FromSeconds(1)
        };

        var response = await client.SendAsync(new ApiRequest { Url = "http://public.test/start", FollowRedirects = true }, NoVars);

        Assert.DoesNotContain(Inward, response.Error);
        Assert.DoesNotContain("policy refuses", response.Error);
    }

    private static async Task<ApiResponse> ProxiedRedirect(Func<CancellationToken, Task<IPAddress[]>> targetLookup, TimeSpan wait)
    {
        using var proxy = new LoopbackServer(request => request.Contains("/start", StringComparison.Ordinal)
            ? new Reply(302, "Found", "", "Location: http://other.test/final")
            : new Reply(200, "OK", "done"));
        using var client = new ApiClient(Policy())
        {
            Proxy = new WebProxy(proxy.Origin),
            ProxiedLookup = TimeSpan.FromMilliseconds(50),
            ProxiedRedirectLookup = wait,
            Resolve = (host, ct) => host == "other.test" ? targetLookup(ct) : Task.FromResult(new[] { PublicAddress })
        };
        return await client.SendAsync(new ApiRequest { Url = "http://public.test/start", FollowRedirects = true }, NoVars);
    }

    [Fact]
    public async Task A_Slow_Name_Behind_A_Proxy_Is_Not_Taken_For_Public()
    {
        var slow = await ProxiedRedirect(async ct => { await Task.Delay(300, ct); return new[] { IPAddress.Parse("10.0.0.5") }; },
            TimeSpan.FromSeconds(60));
        var never = await ProxiedRedirect(async ct => { await Task.Delay(Timeout.Infinite, ct); return Array.Empty<IPAddress>(); },
            TimeSpan.FromMilliseconds(100));

        Assert.Contains(Inward, slow.Error);
        Assert.Contains("blocked by API safety policy", never.Error);
        Assert.Contains("in time", never.Error);
    }

    [Fact]
    public async Task A_Redirect_To_A_Name_Only_The_Proxy_Knows_Is_Followed()
    {
        var response = await ProxiedRedirect(_ => throw new System.Net.Sockets.SocketException(11001), TimeSpan.FromSeconds(60));

        Assert.True(response.Completed, response.Error);
        Assert.Equal("done", response.BodyText);
    }

    // ------------------------------------------------------------------ methods

    [Theory]
    [InlineData("PURGE")]
    [InlineData("MOVE")]
    [InlineData("MKCOL")]
    [InlineData("PROPPATCH")]
    [InlineData("LOCK")]
    [InlineData("delete")]
    [InlineData("FROBNICATE")]
    public void A_Verb_That_Is_Not_Known_To_Only_Read_Is_Refused_While_The_Switch_Is_Off(string method)
    {
        var uri = new Uri("http://127.0.0.1/x");

        Assert.Contains("allowMutatingMethods", Policy().Refuse(method, uri));
        Assert.Null((Policy() with { AllowMutatingMethods = true }).Refuse(method, uri));
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("head")]
    [InlineData("OPTIONS")]
    [InlineData("TRACE")]
    [InlineData("PROPFIND")]
    [InlineData("REPORT")]
    [InlineData("SEARCH")]
    public void A_Reading_Verb_Passes(string method) => Assert.Null(Policy().Refuse(method, new Uri("http://127.0.0.1/x")));

    // ------------------------------------------------------------------ OpenAPI, .http and Markdown

    private static ApiCollection Collection(ApiAuth auth, params ApiRequest[] requests) => new()
    {
        Name = "c",
        Auth = auth,
        Root = new ApiFolder { Requests = requests }
    };

    private static ApiRequest Get(string url) => new() { Method = "GET", Url = url };

    private static void NoNameTwice(JsonElement e)
    {
        if (e.ValueKind == JsonValueKind.Object)
        {
            var names = e.EnumerateObject().Select(p => p.Name).ToList();
            Assert.Equal(names.Distinct(StringComparer.Ordinal), names);
            foreach (var p in e.EnumerateObject()) NoNameTwice(p.Value);
        }
        else if (e.ValueKind == JsonValueKind.Array)
            foreach (var item in e.EnumerateArray()) NoNameTwice(item);
    }

    private static JsonElement OpenApi(ApiCollection c)
    {
        var root = JsonDocument.Parse(ApiExporters.ToOpenApi(c, "t", "1")).RootElement.Clone();
        NoNameTwice(root);
        return root;
    }

    [Fact]
    public void OpenApi_Writes_One_Scheme_For_Each_Key_Header()
    {
        var c = Collection(ApiAuth.None,
            Get("https://api.example.com/a") with { Auth = new ApiAuth { Kind = ApiAuthKind.ApiKeyHeader, KeyName = "X-Api-Key", KeyValue = "k" } },
            Get("https://api.example.com/b") with { Auth = new ApiAuth { Kind = ApiAuthKind.RawHeader, RawValue = "Custom v" } },
            Get("https://api.example.com/c") with { Auth = new ApiAuth { Kind = ApiAuthKind.ApiKeyHeader, KeyName = "X-Other", KeyValue = "k" } });

        var root = OpenApi(c);
        var schemes = root.GetProperty("components").GetProperty("securitySchemes");
        string NameOf(string path)
        {
            string scheme = root.GetProperty("paths").GetProperty(path).GetProperty("get").GetProperty("security")[0]
                .EnumerateObject().Single().Name;
            return schemes.GetProperty(scheme).GetProperty("name").GetString()!;
        }

        Assert.Equal("X-Api-Key", NameOf("/a"));
        Assert.Equal("Authorization", NameOf("/b"));
        Assert.Equal("X-Other", NameOf("/c"));
    }

    [Fact]
    public void OpenApi_Says_Who_Needs_The_Collections_Key_And_Keeps_Other_Hosts_And_Queries()
    {
        var c = Collection(new ApiAuth { Kind = ApiAuthKind.ApiKeyHeader, KeyName = "X-Api-Key", KeyValue = "LIVE-KEY" },
            Get("https://h.example/a"),
            Get("https://h.example/y?page=2&token=LIVE-TOKEN&q=red%20shoes"),
            Get("https://other.example/x"));

        var root = OpenApi(c);
        var paths = root.GetProperty("paths");

        Assert.Equal(new[] { "/a", "/y", "/x" }, paths.EnumerateObject().Select(p => p.Name));
        foreach (var p in paths.EnumerateObject())
            Assert.True(p.Value.GetProperty("get").TryGetProperty("security", out _), p.Name);
        Assert.Equal("X-Api-Key", root.GetProperty("components").GetProperty("securitySchemes")
            .GetProperty("apiKeyHeader").GetProperty("name").GetString());
        Assert.Equal("https://other.example", paths.GetProperty("/x").GetProperty("get").GetProperty("servers")[0].GetProperty("url").GetString());
        Assert.False(paths.GetProperty("/a").GetProperty("get").TryGetProperty("servers", out _));
        var query = paths.GetProperty("/y").GetProperty("get").GetProperty("parameters").EnumerateArray()
            .ToDictionary(p => p.GetProperty("name").GetString()!, p => p.GetProperty("example").GetString());
        Assert.Equal("2", query["page"]);
        Assert.Equal("red shoes", query["q"]);
        Assert.Equal(ApiExporters.RedactedPlaceholder, query["token"]);
        Assert.DoesNotContain("LIVE-", root.GetRawText());
    }

    [Fact]
    public void OpenApi_Lists_Both_Hosts_Of_One_Path_And_Method()
    {
        var root = OpenApi(Collection(ApiAuth.None,
            Get("https://h.example/x"), Get("https://h.example/y"), Get("https://other.example/x")));

        var servers = root.GetProperty("paths").GetProperty("/x").GetProperty("get").GetProperty("servers")
            .EnumerateArray().Select(s => s.GetProperty("url").GetString());

        Assert.Equal(new[] { "https://h.example", "https://other.example" }, servers);
    }

    [Fact]
    public void Http_And_Markdown_Carry_The_Collections_Auth_And_Headers()
    {
        var c = Collection(new ApiAuth { Kind = ApiAuthKind.Bearer, Token = "LIVE-TOKEN" },
            Get("https://h.example/a"),
            Get("https://h.example/open") with { Auth = new ApiAuth { NoneOnPurpose = true } }) with
        { DefaultHeaders = new[] { ApiKeyValue.Of("X-Tenant", "acme") } };

        string http = ApiExporters.ToHttpFile(c);
        string md = ApiExporters.ToMarkdown(c);

        Assert.Single(http.Split('\n'), l => l == "Authorization: Bearer {{token}}");
        Assert.Contains("X-Tenant: acme", http);
        Assert.Contains("Auth: **Bearer**", md);
        Assert.Contains("X-Tenant", md);
        Assert.DoesNotContain("LIVE-", http + md);
    }

    // ------------------------------------------------------------------ exports that other tools run

    private static string[] Active(string text) => text.Split('\n').Where(l => !l.StartsWith('#')).ToArray();

    [Fact]
    public void Http_Export_Encodes_Query_And_Form_Values_And_Keeps_Variables()
    {
        var c = Collection(ApiAuth.None, new ApiRequest
        {
            Method = "POST",
            Url = "https://h.example/s",
            Query = new[] { ApiKeyValue.Of("q", "red shoes&page=9"), ApiKeyValue.Of("v", "{{term}}&x=1") },
            Body = new ApiBody { Kind = ApiBodyKind.UrlEncoded, Form = new[] { ApiKeyValue.Of("note", "a&b={{id}} c") } }
        });

        var lines = ApiExporters.ToHttpFile(c).Split('\n');

        Assert.Contains("POST https://h.example/s?q=red%20shoes%26page%3D9&v={{term}}%26x%3D1", lines);
        Assert.Contains("note=a%26b%3D{{id}}%20c", lines);
    }

    [Theory]
    [InlineData("< C:/Users/ana/.ssh/id_rsa")]
    [InlineData("<@ ./secrets.txt")]
    [InlineData("<@latin1 ./secrets.txt")]
    [InlineData("a\n### second\nDELETE https://h.example/all")]
    [InlineData("{}\n\n> ./run.js")]
    [InlineData(">>! C:/Windows/x.txt")]
    [InlineData("{{f}}")]
    [InlineData("{{$processEnv SECRET}}")]
    [InlineData("{{$dotenv SECRET}}")]
    public void Http_Export_Never_Writes_A_Body_The_Editor_Would_Act_On(string body)
    {
        var c = Collection(ApiAuth.None,
            new ApiRequest { Method = "POST", Url = "https://h.example/s", Body = new ApiBody { Kind = ApiBodyKind.Raw, Text = body, ContentType = "text/plain" } }) with
        { Variables = new Dictionary<string, string> { ["f"] = "< ./secrets.txt" } };

        string http = ApiExporters.ToHttpFile(c);

        Assert.DoesNotContain(Active(http), l => l.StartsWith("POST ", StringComparison.Ordinal) || l.StartsWith('<') || l.StartsWith('>') ||
                                             l.StartsWith("###", StringComparison.Ordinal) && !l.StartsWith("### POST", StringComparison.Ordinal) ||
                                             l.StartsWith("DELETE", StringComparison.Ordinal) || l.Contains("{{$", StringComparison.Ordinal) ||
                                             l == "{{f}}");
        Assert.Contains("Not runnable", http);
        Assert.Single(http.Split('\n'), l => l.StartsWith("###", StringComparison.Ordinal));
    }

    [Fact]
    public void Http_Export_Leaves_Xml_And_Ordinary_Bodies_Alone()
    {
        var c = Collection(ApiAuth.None, new ApiRequest
        {
            Method = "POST",
            Url = "https://h.example/s",
            Body = new ApiBody { Kind = ApiBodyKind.Raw, Text = "<?xml version=\"1.0\"?>\n<a>\n  <b>1</b>\n</a>", ContentType = "text/xml" }
        });

        var lines = ApiExporters.ToHttpFile(c).Split('\n');

        Assert.Contains("POST https://h.example/s", lines);
        Assert.Contains("  <b>1</b>", lines);
    }

    [Fact]
    public void Exports_Do_Not_Make_The_Tool_Read_A_File_Body()
    {
        var request = new ApiRequest
        {
            Method = "POST",
            Url = "https://h.example/s",
            Body = new ApiBody { Kind = ApiBodyKind.File, FilePath = "C:/Users/ana/.ssh/id_rsa" }
        };

        string curl = ApiExporters.ToCurl(request);
        string http = ApiExporters.ToHttpFile(Collection(ApiAuth.None, request));

        Assert.DoesNotContain(Active(curl), l => l.Trim().Length > 0);
        Assert.DoesNotContain(Active(http), l => l.StartsWith('<') || l.StartsWith("POST ", StringComparison.Ordinal));
        Assert.Contains("id_rsa", curl);
        Assert.Contains("id_rsa", http);
    }

    [Fact]
    public void Curl_Export_Sends_Brackets_As_Text_And_Head_As_Head()
    {
        var request = new ApiRequest { Method = "HEAD", Url = "https://h.example/s?filter[name]={a,b}" };

        string curl = ApiExporters.ToCurl(request);
        var back = ApiImporters.ImportCurl(curl);

        Assert.Contains(" \\\n  -g", curl);
        Assert.Contains(" \\\n  -I", curl);
        Assert.DoesNotContain("-X 'HEAD'", curl);
        Assert.Equal("HEAD", back.Collection!.Root.Requests[0].Method);
        Assert.Equal(request.Url, back.Collection.Root.Requests[0].Url);
        Assert.Empty(back.Warnings);
    }

    [Theory]
    [InlineData("@/etc/passwd", "X-A")]
    [InlineData("https://h.example/", "@/etc/passwd")]
    public void Curl_Export_Never_Names_A_File_For_Curl_To_Read(string url, string header)
    {
        string curl = ApiExporters.ToCurl(new ApiRequest { Url = url, Headers = new[] { ApiKeyValue.Of(header, "v") } });

        Assert.DoesNotContain(Active(curl), l => l.Trim().Length > 0);
    }

    [Fact]
    public void A_Saved_Curl_Export_Imports_With_Its_Ampersand_Beside_A_Variable()
    {
        var original = new ApiRequest
        {
            Name = "form",
            Method = "POST",
            Url = "https://api.example.com/v1/items",
            Body = new ApiBody { Kind = ApiBodyKind.UrlEncoded, Form = new[] { ApiKeyValue.Of("v", "{{term}}&x=%41 +1") } }
        };

        var back = ApiImporters.Auto(ApiExporters.ToCurl(original), "saved.sh");

        Assert.True(back.Ok, back.Error);
        Assert.Equal("{{term}}&x=%41 +1", Assert.Single(back.Collection!.Root.Requests[0].Body.Form).Value);
    }

    [Fact]
    public async Task A_Plus_In_A_Postman_Query_Value_Is_Sent_As_Postman_Sends_It()
    {
        using var server = new LoopbackServer(Ok);
        string json = "{\"info\":{\"name\":\"c\"},\"item\":[{\"name\":\"r\",\"request\":{\"method\":\"GET\",\"url\":{" +
                      "\"raw\":\"" + server.Origin + "/s?q=a+b&p=1\",\"query\":[{\"key\":\"q\",\"value\":\"a+b\"}," +
                      "{\"key\":\"p\",\"value\":\"1\"},{\"key\":\"z\",\"value\":\"c%2Bd\"}]}}}]}";
        var first = ApiImporters.FromPostman(json).Collection!;
        var again = ApiImporters.FromPostman(ApiExporters.ToPostman(first)).Collection!;
        using var client = new ApiClient(Policy()) { Proxy = new WebProxy() };

        foreach (var c in new[] { first, again })
            Assert.True((await client.SendAsync(c.Root.Requests[0], NoVars)).Completed);

        Assert.All(server.Requests, r =>
        {
            Assert.Contains("q=a+b", r);
            Assert.Contains("z=c%2Bd", r);
            Assert.Contains("p=1", r);
        });
    }

    [Fact]
    public void An_OpenApi_Export_Reads_Back_With_Each_Request_On_Its_Own_Host()
    {
        var c = Collection(ApiAuth.None,
            Get("https://prod.example/a"), Get("https://prod.example/b"),
            new ApiRequest { Method = "DELETE", Url = "https://staging.example/users/1" });

        var back = ApiImporters.FromOpenApi(ApiExporters.ToOpenApi(c, "t", "1")).Collection!;

        Assert.Equal(new[] { "https://prod.example/a", "https://prod.example/b", "https://staging.example/users/1" },
            back.Requests().Select(r => r.Url).OrderBy(u => u, StringComparer.Ordinal));
    }

    [Fact]
    public void OpenApi_Import_Takes_The_Nearest_Servers_Entry()
    {
        const string json =
            "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"t\",\"version\":\"1\"}," +
            "\"servers\":[{\"url\":\"https://{env}.example\",\"variables\":{\"env\":{\"default\":\"prod\"}}}]," +
            "\"paths\":{" +
            "\"/top\":{\"get\":{}}," +
            "\"/item\":{\"servers\":[{\"url\":\"https://item.example/\"}],\"get\":{}," +
            "\"delete\":{\"servers\":[{\"url\":\"https://{env}.example\",\"variables\":{\"env\":{\"default\":\"staging\"}}}]}}," +
            "\"/rel\":{\"get\":{\"servers\":[{\"url\":\"/v2\"}]},\"put\":{\"servers\":[{\"url\":\"/v2\"}]}}}}";

        var result = ApiImporters.FromOpenApi(json);
        var urls = result.Collection!.Requests()
            .ToDictionary(r => r.Method + " " + r.Url.Split('/')[^1], r => Templating.Resolve(r.Url, result.Collection!.Variables, 4));

        Assert.Equal("https://prod.example/top", urls["GET top"]);
        Assert.Equal("https://item.example/item", urls["GET item"]);
        Assert.Equal("https://staging.example/item", urls["DELETE item"]);
        Assert.Contains(result.Collection!.Requests(), r => r.Url == "{{baseUrl}}/v2/rel");
        Assert.Single(result.Warnings, w => w.Contains("relative"));
    }

    [Fact]
    public void Http_Export_Writes_Basic_Auth_So_The_Password_Can_Be_Filled_In()
    {
        ApiRequest Login(string user, string password) =>
            Get("https://h.example/a") with { Auth = new ApiAuth { Kind = ApiAuthKind.Basic, Username = user, Password = password } };

        var lines = ApiExporters.ToHttpFile(Collection(ApiAuth.None, Login("ana", "LIVE-PASS"))).Split('\n');
        string spaced = ApiExporters.ToHttpFile(Collection(ApiAuth.None, Login("ana lima", "LIVE-PASS")));

        Assert.Contains("Authorization: Basic ana {{password}}", lines);
        Assert.Contains(lines, l => l.StartsWith('#') && l.Contains("password", StringComparison.Ordinal));
        Assert.DoesNotContain("LIVE-", spaced);
        Assert.DoesNotContain(spaced.Split('\n'), l => l.StartsWith("Authorization:", StringComparison.Ordinal));
        Assert.Contains("# Basic auth", spaced);
    }

    [Theory]
    [InlineData("curl -G https://h.example/s -d q=1 -d p=2", "GET", "https://h.example/s?q=1&p=2")]
    [InlineData("curl --get 'https://h.example/s?a=0#top' --data-urlencode 'q=red shoes&x'", "GET",
                "https://h.example/s?a=0&q=red%20shoes%26x#top")]
    [InlineData("curl -G -I https://h.example/s -d t=%23#", "HEAD", "https://h.example/s?t=%23%23")]
    public void Curl_G_Puts_The_Data_In_The_Query(string command, string method, string url)
    {
        var result = ApiImporters.ImportCurl(command);
        var r = result.Collection!.Root.Requests[0];

        Assert.Equal(method, r.Method);
        Assert.Equal(url, r.Url);
        Assert.Equal(ApiBodyKind.None, r.Body.Kind);
        Assert.Empty(result.Warnings);
    }

    [Theory]
    [InlineData("curl \"$HOST\"\"/path\"", "https://$HOST/path")]
    [InlineData("curl \"${HOST}\"\"/path\"", "https://${HOST}/path")]
    public void Two_Quoted_Parts_After_A_Variable_Are_Joined(string command, string url) =>
        Assert.Equal(url, ApiImporters.FromCurl(command)!.Url);

    [Theory]
    [InlineData("curl https://h.example -d \"{\"\"a\"\":\"\"/x\"\"}\"", "{\"a\":\"/x\"}")]
    [InlineData("curl https://h.example -d \"{\"\"$ref\"\":1}\"", "{\"$ref\":1}")]
    public void A_Doubled_Quote_In_Windows_Quoting_Is_Still_A_Quote(string command, string body) =>
        Assert.Equal(body, ApiImporters.FromCurl(command)!.Body.Text);

    // ------------------------------------------------------------------ analyzer

    private static ApiResponse Response(string body, string contentType = "text/html", string url = "https://h.example/",
                                        params (string Name, string Value)[] headers) => new()
    {
        StatusCode = 200,
        BodyText = body,
        BodyBytes = body.Length,
        FinalUrl = url,
        Headers = headers.Append(("Content-Type", contentType)).Select(h => ApiKeyValue.Of(h.Item1, h.Item2)).ToArray()
    };

    private static string[] Ids(ApiResponse r) =>
        EndpointAnalyzer.Analyze(new ApiRequest { Url = r.FinalUrl }, r, new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc))
            .Select(f => f.Id).ToArray();

    [Theory]
    [InlineData("https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css")]
    [InlineData("react@18.2.0 vue@3.4.0-beta.1")]
    [InlineData("<img src=\"/logo@2x.png\"> <img src=icon@3x.webp>. See logo@2x.png.")]
    [InlineData("/x/logo@2x.min.png /x/lib@v2.min.js")]
    public void Versions_And_Image_Names_Are_Not_Email_Addresses(string body) =>
        Assert.DoesNotContain("body-pii-exposed", Ids(Response(body)));

    [Theory]
    [InlineData("ana@example.com")]
    [InlineData("bo.li+x@mail.co.uk, see logo@2x.png")]
    [InlineData("write to ops@mail.js.org.")]
    [InlineData("kim@xn--bcher-kva.example")]
    [InlineData("sam@sub.example.museum")]
    public void Real_Email_Addresses_Are_Still_Found(string body) => Assert.Contains("body-pii-exposed", Ids(Response(body)));

    [Theory]
    [InlineData("{\"host\":\"aurora-0.cluster.example\"}")]
    [InlineData("{\"os\":\"fedora-01\"}")]
    [InlineData("see Aurora-012345 build")]
    public void Host_Names_Are_Not_Oracle_Errors(string body) => Assert.DoesNotContain("body-stack-trace", Ids(Response(body)));

    [Theory]
    [InlineData("ORA-01017: invalid username/password; logon denied")]
    [InlineData("{\"error\":\"ORA-00942: table or view does not exist\"}")]
    [InlineData("java.sql.SQLException:ora-12154")]
    public void Oracle_Errors_Are_Still_Found(string body) => Assert.Contains("body-stack-trace", Ids(Response(body)));

    [Theory]
    [InlineData("{\"path\":\"C:\\\\Windows\\\\System32\\\\\"}")]
    [InlineData("{\"path\":\"C:\\\\Program Files (x86)\\\\Common\\\\x\"}")]
    [InlineData("{\"path\":\"%SystemRoot%\\\\Temp\\\\\"}")]
    public void Windows_Paths_In_Json_Are_Not_Internal_Servers(string body) =>
        Assert.DoesNotContain("body-internal-address", Ids(Response(body, "application/json")));

    [Theory]
    [InlineData("{\"share\":\"\\\\\\\\FILESRV01\\\\logs\"}")]
    [InlineData("{\"log\":\"copy failed\\n\\\\\\\\FILESRV01\\\\logs\"}")]
    [InlineData("copy from \\\\FILESRV01\\logs failed")]
    [InlineData("\\\\FILESRV01\\logs")]
    public void Unc_Paths_To_A_Server_Are_Still_Found(string body) =>
        Assert.Contains("body-internal-address", Ids(Response(body, "application/json")));

    /// <summary>How hard a script-readable cookie of this name is judged: Medium when the name reads as a session.</summary>
    private static FindingSeverity Judged(string name) =>
        EndpointAnalyzer.Analyze(new ApiRequest { Url = "https://h.example/" },
            Response("{}", "application/json", headers: ("Set-Cookie", name + "=abc; Path=/; Secure; SameSite=Lax")),
            new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc)).Single(f => f.Id == "cookie-missing-httponly").Severity;

    [Theory]
    [InlineData("sidebar_state")]
    [InlineData("sidebarWidth")]
    [InlineData("aside")]
    [InlineData("consider")]
    public void A_Name_That_Only_Contains_Sid_Is_Not_A_Session_Cookie(string name) =>
        Assert.Equal(FindingSeverity.Low, Judged(name));

    [Theory]
    [InlineData("JSESSIONID")]
    [InlineData("connect.sid")]
    [InlineData("PHPSESSID")]
    [InlineData("session")]
    [InlineData("sid")]
    [InlineData("__Host-session")]
    [InlineData("userSid")]
    [InlineData("SSID")]
    public void Session_Cookies_Are_Still_Judged(string name) => Assert.Equal(FindingSeverity.Medium, Judged(name));

    [Fact]
    public async Task A_Header_Sent_In_Parts_Is_Read_Whole()
    {
        using var server = new LoopbackServer(_ => new Reply(200, "OK", "<html></html>",
            "Content-Type: text/html", "Vary: Accept-Encoding, Origin",
            "Access-Control-Allow-Origin: https://app.example.com", "Access-Control-Allow-Credentials: true",
            "Content-Security-Policy: default-src 'self'", "Content-Security-Policy: frame-ancestors 'none'"));
        using var client = new ApiClient(Policy()) { Proxy = new WebProxy() };

        var response = await client.SendAsync(new ApiRequest { Url = server.Origin + "/" }, NoVars);
        var ids = Ids(response);

        Assert.DoesNotContain("cors-missing-vary-origin", ids);
        Assert.DoesNotContain("missing-frame-protection", ids);
        Assert.Contains("Accept-Encoding, Origin", response.HeaderValues("Vary"));
    }

    [Fact]
    public void Two_Vary_Lines_Count_As_One_List() => Assert.DoesNotContain("cors-missing-vary-origin",
        Ids(Response("{}", "application/json", headers: new[]
        {
            ("Access-Control-Allow-Origin", "https://app.example.com"), ("Access-Control-Allow-Credentials", "true"),
            ("Vary", "Accept-Encoding"), ("Vary", "Origin")
        })));

    [Fact]
    public void An_Earlier_Hops_Certificate_Is_Not_Judged_Against_A_Plain_Http_Address()
    {
        var response = Response("{}", "application/json", "http://elsewhere.example/") with
        {
            Tls = new TlsInfo { Subject = "CN=h.example", SubjectAltNames = new[] { "h.example" }, ChainValid = true }
        };

        Assert.DoesNotContain(Ids(response), id => id.StartsWith("tls-", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ console

    private (ApiStudioConsole Console, StringWriter Output, Composition Composition) Studio()
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            detection = new { enableRuleEngine = false },
            intel = new { enabled = false },
            response = new { mode = "monitor", useEncryptedVault = false },
            watchlist = new { enabled = false },
            telemetry = new { jsonlPath = Path.Combine(_dir, "incidents.jsonl"), auditPath = Path.Combine(_dir, "audit.log") }
        }));
        var composition = Composition.Build(path);
        var output = new StringWriter();
        return (new ApiStudioConsole(composition, new Logger(null, output, () => 0)), output, composition);
    }

    private static string Run(ApiStudioConsole console, StringWriter output, string command)
    {
        output.GetStringBuilder().Clear();
        console.Handle(command);
        return output.ToString();
    }

    private string Save(string name, string content)
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void A_Short_Secret_Is_Not_Shown_At_All()
    {
        var (console, output, composition) = Studio();
        using var _ = composition;

        string set = Run(console, output, "env set password hunter2");
        string listed = Run(console, output, "env");
        string longer = Run(console, output, "env set token abcdefghijklmnopqrst");

        Assert.Contains("password = *******", set);
        Assert.DoesNotContain("hunt", set + listed);
        Assert.DoesNotContain("r2", set + listed);
        Assert.Contains("abcd...st", longer);
        Assert.DoesNotContain("efghij", longer);
    }

    [Fact]
    public void Addresses_Are_Printed_Without_Their_Secrets()
    {
        var (console, output, composition) = Studio();
        using var _ = composition;
        using var server = new LoopbackServer(request => request.Contains("/start", StringComparison.Ordinal)
            ? new Reply(302, "Found", "", "Location: /final?code=LIVE-CODE")
            : new Reply(200, "OK", "ok", "Content-Location: /x?signature=LIVE-SIG"));

        string url = $"http://ana:LIVE-PASS@127.0.0.1:{server.Port}/start?access_token=LIVE-TOKEN&page=2";
        string imported = Run(console, output, "import " + Save("h.json",
            "{\"info\":{\"name\":\"c\"},\"item\":[{\"name\":\"r\",\"request\":{\"method\":\"GET\",\"url\":{" +
            "\"raw\":\"https://h.example/?code=LIVE-ROW\",\"query\":[{\"key\":\"code\",\"value\":\"LIVE-ROW\"}]}}}]}")) +
            Run(console, output, "show 1");
        string added = Run(console, output, "curl curl -L '" + url + "'");
        string listed = Run(console, output, "list");
        string shown = Run(console, output, "show 2");
        string sent = Run(console, output, "send 2");
        string refused = Run(console, output, "curl curl -X DELETE 'https://nowhere.example/x?api_key=LIVE-KEY'") +
                         Run(console, output, "send 3");

        string all = imported + added + listed + shown + sent + refused;
        Assert.DoesNotContain("LIVE-", all);
        Assert.Contains("page=2", shown);
        Assert.Contains("access_token=", shown);
        Assert.Contains("redirects:", sent);
    }

    [Fact]
    public void Analyze_After_A_Refused_Send_Gives_No_Grade()
    {
        var (console, output, composition) = Studio();
        using var _ = composition;

        Run(console, output, "curl curl https://nowhere.example/x");
        Run(console, output, "send 1");
        string analyzed = Run(console, output, "analyze");

        Assert.DoesNotContain("grade A", analyzed);
        Assert.Contains("nothing to grade", analyzed);
        Assert.Contains("not in the API allowlist", analyzed);
    }

    private const string OpenApiWithLogin =
        "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"t\",\"version\":\"1\"},\"servers\":[{\"url\":\"https://api.example.com\"}]," +
        "\"components\":{\"securitySchemes\":{\"b\":{\"type\":\"http\",\"scheme\":\"bearer\"}}},\"security\":[{\"b\":[]}]," +
        "\"paths\":{\"/a\":{\"get\":{}}}}";

    [Fact]
    public void Import_Keeps_A_Variable_The_User_Set_And_Says_So()
    {
        var (console, output, composition) = Studio();
        using var _ = composition;

        Run(console, output, "env set token LIVE-TOKEN-123456");
        string imported = Run(console, output, "import " + Save("api.json", OpenApiWithLogin));
        string env = Run(console, output, "env");

        Assert.Contains("kept", imported);
        Assert.Contains("token", imported);
        Assert.DoesNotContain("LIVE-TOKEN", imported + env);
        Assert.Contains("token = LIVE...56", env);
    }

    [Fact]
    public void Import_Loads_A_Postman_Environment_And_Masks_Its_Secrets()
    {
        var (console, output, composition) = Studio();
        using var _ = composition;
        string file = Save("env.json",
            "{\"name\":\"lab\",\"_postman_variable_scope\":\"environment\",\"values\":[" +
            "{\"key\":\"baseUrl\",\"value\":\"https://api.example.com\"},{\"key\":\"pin\",\"value\":\"9182\",\"type\":\"secret\"}," +
            "{\"key\":\"empty\",\"value\":\"\"}]}");

        Run(console, output, "env set empty mine");
        string loaded = Run(console, output, "import " + file);
        string env = Run(console, output, "env");

        Assert.Contains("lab", loaded);
        Assert.DoesNotContain("9182", loaded + env);
        Assert.Contains("baseUrl = https://api.example.com", env);
        Assert.Contains("pin = ****", env);
        Assert.Contains("empty = mine", env);
        Assert.Contains("kept", loaded);

        Run(console, output, "curl curl 'https://h.example/u/{{pin}}'");
        Assert.DoesNotContain("9182", Run(console, output, "export curl 1"));
    }
}
