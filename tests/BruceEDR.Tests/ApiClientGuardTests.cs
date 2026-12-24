using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BruceEDR.Api;
using Xunit;
using static BruceEDR.Tests.ApiEndToEndTests;

namespace BruceEDR.Tests;

/// <summary>
/// What <see cref="ApiClient"/> must not send or hide: header text that comes from an imported file, credentials on a redirect,
/// a target reached through a proxy, and a plain reason when a connection fails.
/// </summary>
public sealed class ApiClientGuardTests
{
    private static readonly Dictionary<string, string> NoVars = new(StringComparer.OrdinalIgnoreCase);
    private const string Smuggle = "1\r\n\r\nDELETE /v1/users/7 HTTP/1.1\r\nHost: h";

    private static ApiSafetyPolicy Policy(params string[] hosts) => new()
    {
        AllowedHosts = hosts.Length > 0 ? hosts : new[] { "127.0.0.1" },
        AllowInsecureHttp = true,
        MaxRequestsPerSecond = 1000
    };

    private static ApiClient Direct(ApiSafetyPolicy policy) => new(policy) { Proxy = new WebProxy() };

    private static Reply Ok(string _) => new(200, "OK", "{}");

    private static Task<IPAddress[]> UnknownName(string host, CancellationToken ct) => throw new SocketException((int)SocketError.HostNotFound);

    public static TheoryData<string> Injections => new() { "bearer", "raw", "keyValue", "keyName", "contentType" };

    [Theory]
    [MemberData(nameof(Injections))]
    public async Task A_Line_Break_From_The_Auth_Block_Or_The_Content_Type_Sends_Nothing(string where)
    {
        using var server = new LoopbackServer(Ok);
        var request = new ApiRequest { Url = server.Origin + "/health" };
        request = where switch
        {
            "bearer" => request with { Auth = new ApiAuth { Kind = ApiAuthKind.Bearer, Token = Smuggle } },
            "raw" => request with { Auth = new ApiAuth { Kind = ApiAuthKind.RawHeader, RawValue = Smuggle } },
            "keyValue" => request with { Auth = new ApiAuth { Kind = ApiAuthKind.ApiKeyHeader, KeyName = "X-Key", KeyValue = Smuggle } },
            "keyName" => request with { Auth = new ApiAuth { Kind = ApiAuthKind.ApiKeyHeader, KeyName = Smuggle, KeyValue = "1" } },
            _ => request with { Body = new ApiBody { Kind = ApiBodyKind.Raw, Text = "", ContentType = "text/plain\r\n\r\nDELETE /v1 HTTP/1.1" } }
        };

        using var client = Direct(Policy());
        var response = await client.SendAsync(request, NoVars);

        Assert.Contains("control characters", response.Error);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task A_Redirect_To_Another_Origin_Leaves_Keys_And_The_Old_Host_Behind()
    {
        using var other = new LoopbackServer(Ok);
        using var first = new LoopbackServer(_ => new Reply(302, "Found", "", "Location: " + other.Origin + "/next"));
        var request = new ApiRequest
        {
            Url = first.Origin + "/start",
            Headers = new[]
            {
                ApiKeyValue.Of("Host", "api.example.com"), ApiKeyValue.Of("X-Api-Key", "LIVE-KEY"),
                ApiKeyValue.Of("X-Auth-Token", "LIVE-TOKEN"), ApiKeyValue.Of("PRIVATE-TOKEN", "LIVE-GITLAB"),
                ApiKeyValue.Of("Accept", "text/plain")
            }
        };

        using var client = Direct(Policy());
        var response = await client.SendAsync(request, NoVars);

        Assert.True(response.Completed, response.Error);
        string second = Assert.Single(other.Requests);
        Assert.DoesNotContain("LIVE-", second);
        Assert.DoesNotContain("api.example.com", second);
        Assert.Contains("Accept: text/plain", second);
        string warning = Assert.Single(response.Warnings);
        foreach (string name in new[] { "Host", "X-Api-Key", "X-Auth-Token", "PRIVATE-TOKEN" }) Assert.Contains(name, warning);
    }

    [Fact]
    public async Task A_Metadata_Address_Is_Refused_Through_A_Proxy_Too()
    {
        using var proxy = new LoopbackServer(Ok);
        using var client = new ApiClient(Policy("*")) { Proxy = new WebProxy(proxy.Origin) };

        var response = await client.SendAsync(new ApiRequest { Url = "http://169.254.169.254/latest/meta-data/" }, NoVars);

        Assert.Contains("blocked by API safety policy", response.Error);
        Assert.Empty(proxy.Requests);

        var stream = await client.StreamLinesAsync("GET", new Uri("http://169.254.169.254/latest/"), Array.Empty<ApiKeyValue>(), null,
            _ => true, TimeSpan.FromSeconds(10));
        Assert.False(stream.Ok);
        Assert.Empty(proxy.Requests);
    }

    [Fact]
    public async Task A_Name_Only_The_Proxy_Knows_Goes_To_The_Proxy()
    {
        using var proxy = new LoopbackServer(Ok);
        // A DNS server that says no, and one that has nothing to say for as long as it is asked.
        using var client = new ApiClient(Policy("*")) { Proxy = new WebProxy(proxy.Origin), Resolve = UnknownName };
        using var waits = new ApiClient(Policy("*"))
        {
            Proxy = new WebProxy(proxy.Origin), ProxiedLookup = TimeSpan.FromMilliseconds(50),
            Resolve = async (_, ct) => { await Task.Delay(Timeout.Infinite, ct); return Array.Empty<IPAddress>(); }
        };

        var response = await client.SendAsync(new ApiRequest { Url = "http://only-the-proxy.invalid/x" }, NoVars);
        var late = await waits.SendAsync(new ApiRequest { Url = "http://only-the-proxy.invalid/x" }, NoVars);

        Assert.True(response.Completed, response.Error);
        Assert.True(late.Completed, late.Error);
        Assert.Equal(2, proxy.Requests.Count);
    }

    [Fact]
    public async Task A_Proxy_At_An_Internal_Address_Is_Not_Reported_As_A_Refused_Host()
    {
        using var client = new ApiClient(Policy("*")) { Proxy = new WebProxy("http://10.255.255.1:9"), Resolve = UnknownName };

        var response = await client.SendAsync(new ApiRequest { Url = "http://only-the-proxy.invalid/x", TimeoutSeconds = 1 }, NoVars);

        Assert.False(response.Completed);
        Assert.DoesNotContain("refuses", response.Error);
    }

    [Fact]
    public async Task A_Name_That_Cannot_Be_Looked_Up_Is_Not_Called_A_Policy_Refusal()
    {
        using var client = new ApiClient(Policy("*")) { Proxy = new WebProxy(), Resolve = UnknownName };

        var response = await client.SendAsync(new ApiRequest { Url = "http://no-such-host.invalid/" }, NoVars);

        Assert.Contains("could not be looked up", response.Error);
        Assert.DoesNotContain("refuses", response.Error);
    }

    [Fact]
    public async Task A_Connection_That_Never_Finishes_Is_Not_Called_Canceled()
    {
        // Accepts (the backlog does) and then says nothing, so the TLS handshake never ends.
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var uri = new Uri("https://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port + "/");
            using var client = new ApiClient(Policy()) { Proxy = new WebProxy(), ConnectTimeout = TimeSpan.FromSeconds(1) };

            var response = await client.SendAsync(new ApiRequest { Url = uri.AbsoluteUri, TimeoutSeconds = 30 }, NoVars);
            var stream = await client.StreamLinesAsync("GET", uri, Array.Empty<ApiKeyValue>(), null, _ => true, TimeSpan.FromSeconds(30));

            Assert.Contains("no connection within 1 s", response.Error);
            Assert.Contains("no connection within 1 s", stream.Error);

            using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
            var cancelled = await client.SendAsync(new ApiRequest { Url = uri.AbsoluteUri, TimeoutSeconds = 30 }, NoVars, cancel.Token);
            Assert.Contains("canceled", cancelled.Error);
        }
        finally { listener.Stop(); }
    }

    [Fact]
    public async Task A_Refused_Certificate_Says_Why_And_Is_Graded()
    {
        using var key = RSA.Create(2048);
        var spec = new CertificateRequest("CN=old.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var made = spec.CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-2), DateTimeOffset.UtcNow.AddDays(-3));
        using var certificate = new X509Certificate2(made.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.UserKeySet);

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var serving = Task.Run(async () =>
        {
            while (true)
            {
                try
                {
                    using var peer = await listener.AcceptTcpClientAsync();
                    using var ssl = new SslStream(peer.GetStream(), false);
                    await ssl.AuthenticateAsServerAsync(certificate, false, false);
                    await ssl.ReadAsync(new byte[4096]);
                }
                catch (SocketException) { return; }
                catch (ObjectDisposedException) { return; }
                catch (InvalidOperationException) when (!listener.Server.IsBound) { return; }  // stopped between two accepts
                catch { /* the client refusing the certificate ends the handshake */ }
            }
        });
        try
        {
            string url = "https://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port + "/";
            using var client = Direct(Policy());
            var request = new ApiRequest { Url = url };

            var response = await client.SendAsync(request, NoVars);

            Assert.Contains("the certificate was refused", response.Error);
            Assert.Contains("CN=old.example", response.Error);
            var findings = EndpointAnalyzer.Analyze(request, response, DateTime.UtcNow);
            Assert.Contains(findings, f => f.Id == "tls-cert-expired");
            Assert.All(findings, f => Assert.StartsWith("tls-", f.Id));

            var collection = new ApiCollection { Name = "c", Root = new ApiFolder { Requests = new[] { request } } };
            var run = await new CollectionRunner(client).RunAsync(collection, new ApiEnvironment(), Policy());
            Assert.Contains(run.Executions.Single().Findings, f => f.Id == "tls-cert-expired");
        }
        finally { listener.Stop(); await serving; }
    }

    [Theory]
    [InlineData("1.2.840.10045.2.1", 256, "sha256RSA", false)]  // P-256 key signed by an RSA CA
    [InlineData("1.2.840.113549.1.1.1", 1024, "sha256ECDSA", true)]
    [InlineData("1.2.840.113549.1.1.1", 2048, "sha256RSA", false)]
    [InlineData("", 256, "sha256RSA", false)]
    [InlineData("", 521, "sha512RSA", false)]
    [InlineData("", 1024, "sha256RSA", true)]
    public void Weak_Key_Is_Judged_By_The_Certificates_Own_Key(string keyAlgorithm, int bits, string signature, bool weak)
    {
        var tls = new TlsInfo
        {
            ChainValid = true,
            NotAfterUtc = new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            KeyAlgorithm = keyAlgorithm,
            KeySizeBits = bits,
            SignatureAlgorithm = signature
        };

        var findings = EndpointAnalyzer.AnalyzeTls(tls, new Uri("https://api.example.com/"),
            new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc));

        Assert.Equal(weak, findings.Any(f => f.Id == "tls-weak-key"));
    }
}
