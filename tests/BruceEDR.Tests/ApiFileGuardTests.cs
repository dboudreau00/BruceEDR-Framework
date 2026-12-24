using System.Diagnostics;
using System.Text;
using BruceEDR.Api;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// What API Studio does with a collection or document somebody else wrote, and with what it writes out for somebody else to read.
/// </summary>
public sealed class ApiFileGuardTests
{
    private static ApiCollection Col(params ApiRequest[] requests) => new() { Name = "c", Root = new ApiFolder { Requests = requests } };

    [Fact]
    public void A_Path_Parameter_Without_An_Example_Stays_Visible()
    {
        var imported = ApiImporters.FromOpenApi("""
            {"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"https://h.example"}],
             "paths":{"/users/{id}":{"delete":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}]}}}}
            """);

        var request = imported.Collection!.Requests().Single();
        var sent = Templating.Resolve(request, imported.Collection.Variables);

        Assert.Contains("{{id}}", sent.Url);
        Assert.Contains(imported.Warnings, w => w.Contains("api env set") && w.Contains("id"));
    }

    [Fact]
    public void A_Long_Chain_Of_Schemas_Does_Not_Overflow_The_Stack()
    {
        var schemas = new StringBuilder();
        for (int i = 0; i < 1000; i++) schemas.Append($"\"S{i}\":{{\"oneOf\":[{{\"$ref\":\"#/components/schemas/S{i + 1}\"}}]}},");

        var imported = ApiImporters.FromOpenApi(Spec(schemas + "\"S1000\":{\"type\":\"string\"}"));

        Assert.True(imported.Ok, imported.Error);
    }

    [Fact]
    public void A_Small_Document_Cannot_Grow_A_Huge_Example_Body()
    {
        var schemas = new StringBuilder();
        for (int s = 0; s < 4; s++)
        {
            schemas.Append($"\"S{s}\":{{\"type\":\"object\",\"properties\":{{");
            for (int i = 0; i < 30; i++)
                schemas.Append(i > 0 ? "," : "").Append($"\"p{i}\":")
                       .Append(s < 3 ? $"{{\"$ref\":\"#/components/schemas/S{s + 1}\"}}" : "{\"type\":\"string\"}");
            schemas.Append("}},");
        }

        var imported = ApiImporters.FromOpenApi(Spec(schemas + "\"Z\":{}"));

        Assert.InRange(imported.Collection!.Requests().Single().Body.Text.Length, 1, 200_000);
        Assert.Contains(imported.Warnings, w => w.Contains("cut short"));
    }

    private static string Spec(string schemas) =>
        "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"t\",\"version\":\"1\"},\"servers\":[{\"url\":\"https://h.example\"}]," +
        "\"paths\":{\"/a\":{\"post\":{\"requestBody\":{\"content\":{\"application/json\":{\"schema\":" +
        "{\"$ref\":\"#/components/schemas/S0\"}}}}}}},\"components\":{\"schemas\":{" + schemas + "}}}";

    [Fact]
    public void A_Blank_Filled_Postman_Test_Line_Is_Read_Quickly()
    {
        string line = "}" + new string(' ', 40_000) + "x";
        var clock = Stopwatch.StartNew();

        var imported = ApiImporters.FromPostman("{\"info\":{\"name\":\"x\"},\"item\":[{\"name\":\"g\",\"request\":\"https://h.example/\"," +
            "\"event\":[{\"listen\":\"test\",\"script\":{\"exec\":[\"" + line + "\"]}}]}]}");

        Assert.True(imported.Ok, imported.Error);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), clock.Elapsed.ToString());   // about 11 s with a backtracking pattern
    }

    [Fact]
    public async Task No_Auth_On_A_Request_Or_Folder_Is_Not_Replaced_By_The_Collections_Token()
    {
        const string json = """
            {"info":{"name":"c"},"auth":{"type":"bearer","bearer":[{"key":"token","value":"SECRET"}]},"item":[
              {"name":"mine","request":{"method":"GET","url":"https://api.example.com/a"}},
              {"name":"noauth","request":{"method":"GET","url":"https://status.example.com/b","auth":{"type":"noauth"}}},
              {"name":"digest","request":{"method":"GET","url":"https://legacy.example.com/c","auth":{"type":"digest"}}},
              {"name":"open folder","auth":{"type":"noauth"},"item":[
                {"name":"inside","request":{"method":"GET","url":"https://status.example.com/d"}}]},
              {"name":"keyed folder","auth":{"type":"basic","basic":[{"key":"username","value":"u"},{"key":"password","value":"p"}]},"item":[
                {"name":"keyed","request":{"method":"GET","url":"https://api.example.com/e"}}]}
            ]}
            """;
        var imported = ApiImporters.FromPostman(json).Collection!;
        foreach (var collection in new[] { imported, ApiImporters.FromPostman(ApiExporters.ToPostman(imported)).Collection! })
        {
            var sent = new Dictionary<string, string?>();
            var client = new RecordingApiClient(r =>
            {
                sent[r.Name] = r.Auth.AuthorizationHeader();
                return new ApiResponse { StatusCode = 200 };
            });

            await new CollectionRunner(client).RunAsync(collection, new ApiEnvironment(), new ApiSafetyPolicy { AllowedHosts = new[] { "*" } });

            Assert.Equal("Bearer", sent["mine"]!.Split(' ')[0]);
            Assert.Null(sent["noauth"]);
            Assert.Null(sent["digest"]);
            Assert.Null(sent["inside"]);
            Assert.StartsWith("Basic", sent["keyed"]);
        }
    }

    [Fact]
    public void No_Export_Carries_The_Password_From_An_Address()
    {
        var request = new ApiRequest { Name = "r", Url = "https://alice:s3cret@h.example/a?limit=1" };
        var collection = Col(request);

        foreach (string export in new[]
                 {
                     ApiExporters.ToCurl(request), ApiExporters.ToPostman(collection), ApiExporters.ToOpenApi(collection, "t", "1"),
                     ApiExporters.ToHttpFile(collection), ApiExporters.ToMarkdown(collection)
                 })
        {
            Assert.DoesNotContain("s3cret", export);
            Assert.Contains("h.example", export);
        }
        Assert.DoesNotContain("alice", ApiExporters.ToOpenApi(collection, "t", "1"));
    }

    [Fact]
    public void Curl_Export_Leaves_Secret_Variables_As_Placeholders()
    {
        var vars = new Dictionary<string, string> { ["botToken"] = "LIVE-TOKEN", ["password"] = "LIVE-PASSWORD", ["id"] = "42" };

        string curl = ApiExporters.ToCurl(new ApiRequest
        {
            Method = "POST",
            Url = "https://api.example.com/bot{{botToken}}/u/{{id}}",
            Body = ApiBody.Json("{\"p\":\"{{password}}\"}")
        }, vars);

        Assert.DoesNotContain("LIVE-", curl);
        Assert.Contains("bot{{botToken}}/u/42", curl);
        Assert.Contains("{{password}}", curl);
    }

    [Fact]
    public void Reports_Mask_Keys_In_Paths_Queries_Redirects_And_Errors()
    {
        var request = new ApiRequest
        {
            Name = "r",
            Url = "https://api.example.com/data",
            Auth = new ApiAuth { Kind = ApiAuthKind.ApiKeyQuery, KeyName = "appid", KeyValue = "f00dfacef00d" }
        };
        var run = new ApiRunResult
        {
            Executions = new[]
            {
                new ApiExecution
                {
                    Request = request,
                    ResolvedUrl = "https://api.example.com/botLIVE%3ABOT/getMe?appid=f00dfacef00d&X-Amz-Signature=SIGVALUE#access_token=FRAGVALUE",
                    Response = new ApiResponse
                    {
                        StatusCode = 302,
                        Error = "redirect to 'https://other.example/cb?code=ERRVALUE' refused",
                        Headers = new[]
                        {
                            ApiKeyValue.Of("Location", "/cb?code=LOCVALUE#access_token=LOCTOKEN"),
                            ApiKeyValue.Of("Link", "<https://api.example.com/p?token=LINKVALUE>; rel=\"next\""),
                            ApiKeyValue.Of("Refresh", "0; url=/x?sig=REFVALUE")
                        }
                    }
                }
            }
        };
        var environment = new ApiEnvironment
        {
            Variables = new Dictionary<string, string> { ["botToken"] = "LIVE:BOT" },
            Secrets = new[] { "botToken" }
        };

        foreach (string report in new[]
                 {
                     ApiReports.ToJson(run, environment), ApiReports.ToJUnitXml(run, environment), ApiReports.ToMarkdown(run, environment),
                     ApiReports.ToHtml(run, environment), ApiReports.ToConsoleText(run, environment)
                 })
        {
            foreach (string secret in new[]
                     {
                         "LIVE%3ABOT", "f00dfacef00d", "SIGVALUE", "FRAGVALUE", "ERRVALUE", "LOCVALUE", "LOCTOKEN", "LINKVALUE", "REFVALUE"
                     })
                Assert.DoesNotContain(secret, report);
        }
    }
}
