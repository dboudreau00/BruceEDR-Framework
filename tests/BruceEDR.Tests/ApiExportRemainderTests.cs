using BruceEDR.Api;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What the exporters write for a multipart body in a .http file and for a Cookie header once its values are taken out.</summary>
public sealed class ApiExportRemainderTests
{
    private static ApiCollection Of(ApiRequest request, Dictionary<string, string>? variables = null) => new()
    {
        Name = "c",
        Root = new ApiFolder { Requests = new[] { request } },
        Variables = variables ?? new Dictionary<string, string>(),
    };

    private static ApiRequest Form(params ApiKeyValue[] fields) => new()
    {
        Method = "POST",
        Url = "https://h.example/f",
        Headers = new[] { ApiKeyValue.Of("Content-Type", "multipart/form-data") },
        Body = new ApiBody { Kind = ApiBodyKind.Multipart, Form = fields },
    };

    private static string[] Request(string http)
    {
        var lines = http.Split('\n');
        return lines.Skip(Array.FindIndex(lines, l => l.StartsWith("###", StringComparison.Ordinal)) + 1).ToArray();
    }

    [Fact]
    public void A_Multipart_Body_Is_Written_As_Parts_With_Their_Own_Boundary()
    {
        string http = ApiExporters.ToHttpFile(Of(Form(ApiKeyValue.Of("title", "two\nlines"), ApiKeyValue.Of("password", "hunter" + "2-value"),
            new ApiKeyValue { Name = "off", Value = "not sent", Enabled = false })));

        Assert.Equal(new[]
        {
            "POST https://h.example/f",
            "Content-Type: multipart/form-data; boundary=BruceEDRFormBoundary",
            "",
            "--BruceEDRFormBoundary",
            "Content-Disposition: form-data; name=\"title\"",
            "",
            "two",
            "lines",
            "--BruceEDRFormBoundary",
            "Content-Disposition: form-data; name=\"password\"",
            "",
            "REDACTED",
            "--BruceEDRFormBoundary--",
        }, Request(http).TakeWhile((l, i) => i < 13));
    }

    [Theory]
    [InlineData("x\n--BruceEDRFormBoundary--\ny")]
    [InlineData("{{edge}}")]
    public void A_Value_That_Holds_The_Boundary_Cannot_End_Its_Part(string value)
    {
        string http = ApiExporters.ToHttpFile(Of(Form(ApiKeyValue.Of("a", value)), new() { ["edge"] = "--BruceEDRFormBoundary--" }));

        Assert.Contains("boundary=BruceEDRFormBoundary1\n", http);
        Assert.Contains("\n--BruceEDRFormBoundary1--\n", http);
    }

    [Theory]
    [InlineData("a\n### next\nGET https://evil.example/")]
    [InlineData("a\n< C:/Users/x/secret.txt")]
    [InlineData("a\n<@ ./secret.txt")]
    public void A_Value_A_Client_Would_Act_On_Comments_The_Request_Out(string value)
    {
        string http = ApiExporters.ToHttpFile(Of(Form(ApiKeyValue.Of("a", value))));

        Assert.All(Request(http), l => Assert.True(l.Length == 0 || l.StartsWith('#'), l));
    }

    [Fact]
    public void A_Form_That_Uploads_A_File_Stays_Commented_And_Says_How_To_Add_It()
    {
        var imported = ApiImporters.ImportCurl("curl https://h.example/f -F note=hi -F doc=@C:/private/plan.docx").Collection!;

        string http = ApiExporters.ToHttpFile(imported);

        Assert.All(Request(http), l => Assert.True(l.Length == 0 || l.StartsWith('#'), l));
        Assert.Contains("this request uploads a file", http);
        Assert.Contains("name=\"doc\"; filename=\"your-file\"", http);
        Assert.Contains("# Content-Disposition: form-data; name=\"note\"", http);
        Assert.DoesNotContain("plan.docx", http);
    }

    [Theory]
    [InlineData("sid=S1cret; theme=S2cret", "sid=REDACTED; theme=REDACTED")]
    [InlineData("SESSIONID={{apiKey}}", "SESSIONID={{apiKey}}")]
    [InlineData("a={{x}}; b=Bearer {{x}}", "a={{x}}; b=REDACTED")]
    [InlineData("S3cret", "REDACTED")]
    [InlineData("a=1; S3cret", "a=REDACTED; REDACTED")]
    [InlineData("dG9rZW4=", "REDACTED")]
    [InlineData("a=\"x;y=S3cret\"; b=2", "a=REDACTED; b=REDACTED")]
    [InlineData("a=\"x;y=S3cret", "a=REDACTED")]
    [InlineData("a=x\";y=S3cret", "a=REDACTED")]
    [InlineData("a=\"q\\\";y=S3cret\"", "a=REDACTED")]
    [InlineData("secure=S3cret; path=S4cret", "secure=REDACTED; path=REDACTED")]
    [InlineData("to ken=S3cret", "REDACTED")]
    public void A_Cookie_Header_Keeps_Names_And_Never_A_Value(string header, string expected)
    {
        var request = new ApiRequest { Url = "https://h.example/", Headers = new[] { ApiKeyValue.Of("Cookie", header) } };
        var collection = Of(request);

        Assert.Contains("Cookie: " + expected + "\n", ApiExporters.ToHttpFile(collection));
        Assert.Contains("Cookie: " + expected, ApiExporters.ToCurl(request, new Dictionary<string, string> { ["apiKey"] = "S5cret", ["x"] = "S6cret" })
            .Replace("\'", "'"));
        foreach (string export in new[] { ApiExporters.ToPostman(collection), ApiExporters.ToMarkdown(collection), ApiExporters.ToOpenApi(collection, "t", "1") })
        {
            Assert.DoesNotContain("S3cret", export);
            Assert.DoesNotContain("S4cret", export);
        }
        using var postman = System.Text.Json.JsonDocument.Parse(ApiExporters.ToPostman(collection));
        Assert.Equal(expected, postman.RootElement.GetProperty("item")[0].GetProperty("request").GetProperty("header")[0].GetProperty("value").GetString());
    }

    [Theory]
    [InlineData("\"servers\":[{\"url\":\"https://a.example\"}],", "", false)]        // every operation has its own
    [InlineData("", "\"servers\":[{\"url\":\"https://a.example\"}],", false)]        // every path has its own
    [InlineData("", "", true)]
    [InlineData("\"servers\":[{\"url\":\"/v1\"}],", "", true)]                        // relative, on the operation
    public void An_OpenApi_Document_Warns_Of_A_Missing_Server_Only_When_A_Request_Needs_One(string onOperation, string onPath, bool needed)
    {
        string document = "{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"t\",\"version\":\"1\"},\"paths\":{\"/a\":{" + onPath +
                          "\"get\":{" + onOperation + "\"responses\":{}}}}}";

        var result = ApiImporters.FromOpenApi(document);

        Assert.True(result.Ok, result.Error);
        Assert.Equal(needed, result.Collection!.Variables.ContainsKey("baseUrl"));
        Assert.Equal(needed, result.Warnings.Any(w => w.Contains("baseUrl")));
    }

    [Fact]
    public void One_Operation_Without_Its_Own_Server_Still_Gets_The_Warning()
    {
        var result = ApiImporters.FromOpenApi(
            """{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"servers":[{"url":"https://a.example"}]},"post":{}}}}""");

        Assert.Contains(result.Warnings, w => w.Contains("no 'servers' entry"));
        Assert.Contains(result.Collection!.Root.Folders[0].Requests, r => r.Url == "{{baseUrl}}/a");
    }

    [Theory]
    [InlineData("curl \"https://$HOST\"\"/path\"", "https://$HOST/path")]                                     // a variable in capitals
    [InlineData("curl \"https://${host}\"\"/path\"", "https://${host}/path")]
    [InlineData("curl \"https://$HOST\"\":8080/p\"", "https://$HOST:8080/p")]
    [InlineData("curl \"https://h.example/\"\"path\" -H 'Accept: x'", "https://h.example/path")]            // single quotes
    [InlineData("curl \"https://h.example/\"\"path\" \\\n  -s", "https://h.example/path")]                        // a backslash joins lines
    public void Quoted_Parts_Side_By_Side_Are_Joined_In_A_Bash_Command(string command, string url) =>
        Assert.Equal(url, ApiImporters.FromCurl(command)!.Url);

    [Theory]
    [InlineData("curl https://h.example -d \"$filter eq \"\"x\"\"\"", "$filter eq \"x\"")]                  // OData, not a shell variable
    [InlineData("curl https://h.example -H \"X: $HOME\" -d \"{\"\"a\"\":1}\"", "{\"a\":1}")]                  // doubled quotes around JSON names
    [InlineData("curl https://h.example ^\n -d \"say \"\"hi\"\" $USER\"", "say \"hi\" $USER")]                  // ^ joins lines
    public void A_Doubled_Quote_Stays_A_Quote_In_A_Windows_Command(string command, string body) =>
        Assert.Equal(body, ApiImporters.FromCurl(command)!.Body.Text);

    [Theory]
    [InlineData("a=1; Path=\"/; b=S3cret", "a=R; Path=R; b=R")]
    [InlineData("a=1; Path=\"/; Secure=S3cret; HttpOnly", "a=R; Path=R; Secure=R; HttpOnly")]
    [InlineData("a=1; Domain=x\"; b=S3cret", "a=R; Domain=R; b=R")]
    [InlineData("a=1; Path=\"/a;b=S3cret\"", "a=R; Path=R; b=R")]
    [InlineData("a=1; Path=\"/p\"; Secure", "a=R; Path=\"/p\"; Secure")]
    public void A_Set_Cookie_Attribute_Ends_At_The_Next_Semicolon(string header, string expected) =>
        Assert.Equal(expected.Replace("=R", "=" + ApiReports.RedactionPlaceholder), ApiReports.RedactHeaderValue("Set-Cookie", header));

    [Fact]
    public void No_Export_Prints_The_Value_Of_A_Variable_That_A_Credential_Uses()
    {
        var variables = new Dictionary<string, string>
        {
            ["sid"] = "v1-S3cret", ["who"] = "v2-S3cret", ["outer"] = "{{inner}}", ["inner"] = "v3-S3cret", ["q"] = "v4-S3cret",
            ["f"] = "v5-S3cret", ["j"] = "v6-S3cret", ["d"] = "v7-S3cret", ["host"] = "shown.example",
        };
        var request = new ApiRequest
        {
            Method = "POST",
            Url = "https://{{host}}/{{sid}}?access_token={{q}}",
            Headers = new[] { ApiKeyValue.Of("Cookie", "sid={{sid}}"), ApiKeyValue.Of("X-Api-Key", "{{outer}}"), ApiKeyValue.Of("X-Trace", "{{sid}}") },
            Auth = new ApiAuth { Kind = ApiAuthKind.Bearer, Token = "{{who}}" },
            Body = ApiBody.Json("{ \"client_secret\": \"{{j}}\", \"n\": 1 }"),
        };
        var form = new ApiRequest
        {
            Url = "https://{{host}}/f", Method = "POST",
            Body = new ApiBody { Kind = ApiBodyKind.UrlEncoded, Form = new[] { ApiKeyValue.Of("password", "{{f}}") } },
        };
        var collection = new ApiCollection
        {
            Name = "c",
            Root = new ApiFolder { Requests = new[] { request, form } },
            DefaultHeaders = new[] { ApiKeyValue.Of("Authorization", "Token {{d}}") },
            Variables = variables,
        };

        string http = ApiExporters.ToHttpFile(collection);
        foreach (string export in new[] { http, ApiExporters.ToPostman(collection), ApiExporters.ToMarkdown(collection),
                     ApiExporters.ToOpenApi(collection, "t", "1"), ApiExporters.ToCurl(request, variables) })
            Assert.DoesNotContain("S3cret", export);
        Assert.Contains("@sid = REDACTED\n", http);
        Assert.Contains("@inner = REDACTED\n", http);
        Assert.Contains("@outer = {{inner}}\n", http);
        Assert.Contains("@host = shown.example\n", http);
        Assert.Contains("shown.example", ApiExporters.ToCurl(request, variables));
    }

    [Theory]
    [InlineData("# Title\ntext")]
    [InlineData("a\n  // b")]
    public void A_Body_With_Lines_A_Client_Would_Drop_Comments_The_Request_Out(string body)
    {
        var request = new ApiRequest { Method = "POST", Url = "https://h.example/", Body = new ApiBody { Kind = ApiBodyKind.Raw, Text = body } };

        string http = ApiExporters.ToHttpFile(Of(request));

        Assert.All(Request(http), l => Assert.True(l.Length == 0 || l.StartsWith('#'), l));
        Assert.Contains("begin with # or //", http);
    }

    [Fact]
    public void A_Swagger_Or_OpenApi_File_Field_Is_Marked_As_A_File()
    {
        foreach (string document in new[]
        {
            """{"swagger":"2.0","info":{"title":"t","version":"1"},"host":"h.example","paths":{"/u":{"post":{"parameters":[{"in":"formData","name":"doc","type":"file"},{"in":"formData","name":"note","type":"string"}]}}}}""",
            """{"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"https://h.example"}],"paths":{"/u":{"post":{"requestBody":{"content":{"multipart/form-data":{"schema":{"type":"object","properties":{"doc":{"type":"string","format":"binary"},"note":{"type":"string"}}}}}}}}}}""",
        })
        {
            var collection = ApiImporters.FromOpenApi(document).Collection!;
            var body = collection.Requests().Single().Body;

            Assert.Equal(ApiBodyKind.Multipart, body.Kind);
            Assert.False(body.Form.Single(f => f.Name == "doc").Enabled);
            Assert.Contains("this request uploads a file", ApiExporters.ToHttpFile(collection));
        }
    }

    [Fact]
    public void A_Reports_Set_Cookie_Keeps_Its_Attributes_And_A_Cookie_Without_A_Name_Is_Hidden()
    {
        Assert.Equal("sid=; Max-Age=0; Secure", ApiReports.RedactHeaderValue("Set-Cookie", "sid=; Max-Age=0; Secure"));
        Assert.Equal(ApiReports.RedactionPlaceholder + "; Path=/", ApiReports.RedactHeaderValue("Set-Cookie", "S3cret; Path=/"));
        Assert.Equal("secure=" + ApiReports.RedactionPlaceholder, ApiReports.RedactHeaderValue("Cookie", "secure=S3cret"));
    }
}
