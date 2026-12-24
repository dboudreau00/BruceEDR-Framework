using System.Text;
using BruceEDR.Api;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>What an imported curl, Postman, HAR or OpenAPI document really sends, compared with what it recorded.</summary>
public sealed class ApiImportFidelityTests
{
    private static (ApiRequest Request, IReadOnlyList<string> Warnings) Curl(string command)
    {
        var result = ApiImporters.Auto(command, "curl");
        Assert.True(result.Ok, result.Error);
        return (result.Collection!.Requests().Single(), result.Warnings);
    }

    private static string Wire(ApiRequest r)
    {
        Assert.True(ApiClient.TryBuildBody(r, "BOUND", out var payload, out _, out var error), error);
        return payload is null ? "" : Encoding.UTF8.GetString(payload);
    }

    private static string Address(ApiRequest r)
    {
        Assert.True(ApiClient.TryBuildRequestUri(r, out var uri, out var error), error);
        return uri!.AbsoluteUri;
    }

    private static string Header(ApiRequest r, string name) =>
        r.Headers.Single(h => string.Equals(h.Name, name, StringComparison.OrdinalIgnoreCase)).Value;

    // ------------------------------------------------------------ curl: quoting

    [Fact]
    public void Chrome_Cmd_Copy_Gives_The_Recorded_Address_And_Headers()
    {
        var (r, warnings) = Curl("""
            curl ^"https://api.example.com/v1/items?id=7^&x=a^%^20b^" ^
              -H ^"accept: application/json^" ^
              -H ^"sec-ch-ua: ^\^"Chromium^\^";v=^\^"130^\^"^"
            """);

        Assert.Equal("https://api.example.com/v1/items?id=7&x=a%20b", r.Url);
        Assert.Equal("application/json", Header(r, "accept"));
        Assert.Equal("\"Chromium\";v=\"130\"", Header(r, "sec-ch-ua"));
        Assert.Empty(warnings);
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void Chrome_Cmd_Copy_Gives_The_Recorded_Body(string eol)
    {
        string command = """
            curl ^"https://api.example.com/v1/items^" ^
              -H ^"content-type: application/json^" ^
              --data-raw ^"^{^\^"name^\^":^\^"a ^^ b^\^",^\^"p^\^":^\^"100^%^\^",^\^"t^\^":^\^"x^\^\ny^\^"^}^"
            """.ReplaceLineEndings(eol);

        Assert.Equal("{\"name\":\"a ^ b\",\"p\":\"100%\",\"t\":\"x\\ny\"}", Curl(command).Request.Body.Text);
    }

    [Fact]
    public void A_Line_Break_Inside_A_Cmd_Value_Is_Kept()
    {
        var r = Curl("curl ^\"https://api.example.com/x^\" -H ^\"content-type: text/plain^\" --data-raw ^\"one^\n\ntwo^\"").Request;

        Assert.Equal("one\ntwo", r.Body.Text);
    }

    [Fact]
    public void A_Cmd_Copy_Of_A_Multipart_Post_Keeps_Its_Line_Ends()
    {
        var r = Curl("curl ^\"https://api.example.com/x^\" -H ^\"content-type: multipart/form-data; boundary=b1^\" " +
                     "--data-raw ^\"--b1^\n\nx^\n\n--b1--^\"").Request;

        Assert.Equal("--b1\r\nx\r\n--b1--", r.Body.Text);
    }

    [Fact]
    public void A_Har_Secret_That_Cannot_Be_Redacted_Is_Named_In_A_Warning()
    {
        var (r, warnings) = Har("", "{\"mimeType\":\"multipart/form-data; boundary=w\",\"text\":" +
            "\"--w\\r\\nContent-Disposition: form-data; name=\\\"password\\\"\\r\\n\\r\\nx\\r\\n--w--\\r\\n\"}");

        Assert.Equal(ApiBodyKind.Raw, r.Body.Kind);
        Assert.Contains(warnings, w => w.Contains("do not redact"));
    }

    [Fact]
    public void A_Postman_Path_Variable_Is_Found_When_The_Query_Holds_An_Address()
    {
        var result = ApiImporters.FromPostman(PostmanUrlDocument(
            "{\"raw\":\"{{host}}/:id?to=https://x.example\",\"variable\":[{\"key\":\"id\",\"value\":\"7\"}]}"));

        Assert.Equal("{{host}}/7?to=https://x.example", result.Collection!.Requests().Single().Url);
    }

    [Fact]
    public void Doubled_Quotes_In_A_Windows_Command_Are_One_Quote()
    {
        var r = Curl("curl \"https://api.example.com/v1/items\" -H \"content-type: application/json\" " +
                     "--data-binary \"{\"\"name\"\":\"\"x\"\",\"\"empty\"\":\"\"\"\"}\" --compressed").Request;

        Assert.Equal("{\"name\":\"x\",\"empty\":\"\"}", r.Body.Text);
        Assert.Equal("https://api.example.com/v1/items", r.Url);
    }

    [Fact]
    public void Bash_Dollar_Quoting_Is_Read()
    {
        var r = Curl("""curl 'https://api.example.com/v1/items' -H 'content-type: application/json' """ +
                     """--data-raw $'{"text":"It\'s done\u0021","two":"a\nb","back":"c\\d"}'""").Request;

        Assert.Equal("{\"text\":\"It's done!\",\"two\":\"a\nb\",\"back\":\"c\\d\"}", r.Body.Text);
    }

    [Fact]
    public void Curl_Glob_Escapes_Are_Removed_From_The_Address()
    {
        var r = Curl("""curl 'https://api.example.com/v1/items?f\[0\]=a&g=\{b\}'""").Request;

        Assert.Equal("https://api.example.com/v1/items?f[0]=a&g={b}", r.Url);
    }

    // ------------------------------------------------------------ curl: options

    [Theory]
    [InlineData("curl -sX POST https://api.example.com/v1/items", "POST")]
    [InlineData("curl -sSLo out.bin https://api.example.com/v1/items", "GET")]
    [InlineData("curl -fsSLo out.bin https://api.example.com/v1/items", "GET")]
    [InlineData("curl --proto '=https' -sS -D - https://api.example.com/v1/items", "GET")]
    [InlineData("curl --retry-delay 2 --noproxy '*' --max-redirs 3 -C - -z yesterday https://api.example.com/v1/items", "GET")]
    public void An_Option_Value_Is_Not_Taken_For_The_Address(string command, string method)
    {
        var r = Curl(command).Request;

        Assert.Equal("https://api.example.com/v1/items", r.Url);
        Assert.Equal(method, r.Method);
    }

    [Fact]
    public void An_Exported_Multipart_Request_Reads_Back()
    {
        var original = new ApiRequest
        {
            Name = "upload",
            Method = "POST",
            Url = "https://api.example.com/v1/items",
            Body = new ApiBody
            {
                Kind = ApiBodyKind.Multipart,
                Form = new[] { ApiKeyValue.Of("who", "@ana"), ApiKeyValue.Of("note", "<b>it's</b>; type=x") }
            }
        };

        var back = ApiImporters.FromCurl(ApiExporters.ToCurl(original))!;

        Assert.Equal(original.Url, back.Url);
        Assert.Equal("POST", back.Method);
        Assert.Equal(Wire(original), Wire(back));
    }

    [Fact]
    public void An_Exported_Form_With_A_Plus_And_A_Variable_Reads_Back()
    {
        var original = new ApiRequest
        {
            Name = "form",
            Method = "POST",
            Url = "https://api.example.com/v1/items",
            Body = new ApiBody
            {
                Kind = ApiBodyKind.UrlEncoded,
                Form = new[] { ApiKeyValue.Of("q", "red+shoes and more"), ApiKeyValue.Of("v", "{{term}}+1") }
            }
        };

        var back = ApiImporters.FromCurl(ApiExporters.ToCurl(original))!;

        Assert.Equal(original.Body.Form.Select(f => f.Value), back.Body.Form.Select(f => f.Value));
    }

    // ------------------------------------------------------------ curl: data

    [Fact]
    public void A_Plus_In_Form_Data_Is_A_Blank()
    {
        var r = Curl("curl https://api.example.com/x --data-raw 'q=red+shoes&page=1&p=%2B'").Request;

        Assert.Equal("q=red%20shoes&page=1&p=%2B", Wire(r));
    }

    [Theory]
    [InlineData("-d")]
    [InlineData("--data")]
    [InlineData("--data-ascii")]
    [InlineData("--data-binary")]
    [InlineData("--json")]
    public void Data_From_A_File_Is_A_File_Body_With_A_Warning(string flag)
    {
        var (r, warnings) = Curl($"curl https://api.example.com/x {flag} @payload.json");

        Assert.Equal(ApiBodyKind.File, r.Body.Kind);
        Assert.Equal("payload.json", r.Body.FilePath);
        Assert.Equal("POST", r.Method);
        Assert.Contains(warnings, w => w.Contains("fileBodyRoot"));
    }

    [Theory]
    [InlineData("-d @payload.json -d a=1")]
    [InlineData("-d a=1 --data-binary @-")]
    [InlineData("-d a=1 --data-urlencode body@payload.json")]
    public void A_File_Part_Among_Other_Data_Is_Left_Out_With_A_Warning(string options)
    {
        var (r, warnings) = Curl("curl https://api.example.com/x " + options);

        Assert.Equal("a=1", Wire(r));
        Assert.Contains(warnings, w => w.Contains("file"));
    }

    [Fact]
    public void Data_Raw_Never_Means_A_File()
    {
        var r = Curl("curl https://api.example.com/x --data-raw 'who=@ana'").Request;

        Assert.Equal("who=%40ana", Wire(r));
    }

    [Theory]
    [InlineData("-F 'file=@report.pdf;type=application/pdf' -F a=1")]
    [InlineData("-F 'file=<notes.txt' -F a=1")]
    public void A_Form_File_Is_A_Disabled_Field_With_A_Warning(string options)
    {
        var (r, warnings) = Curl("curl https://api.example.com/x " + options);

        var file = r.Body.Form.Single(f => f.Name == "file");
        Assert.False(file.Enabled);
        Assert.Equal("", file.Value);
        Assert.DoesNotContain("name=\"file\"", Wire(r));
        Assert.Contains(warnings, w => w.Contains("file") && w.Contains("not"));
    }

    [Fact]
    public void Data_Urlencode_Encodes_Like_Curl()
    {
        var r = Curl("curl https://api.example.com/x --data-urlencode 'q=a&b +c' -d z=1").Request;

        Assert.Equal("q=a%26b%20%2Bc&z=1", Wire(r));
    }

    [Theory]
    [InlineData("-b cookies.txt")]
    [InlineData("-H @headers.txt")]
    [InlineData("-K options.txt")]
    public void An_Option_That_Names_A_File_Warns_And_Sends_Nothing_From_It(string option)
    {
        var (r, warnings) = Curl("curl https://api.example.com/x " + option);

        Assert.Empty(r.Headers);
        Assert.NotEmpty(warnings);
    }

    [Fact]
    public void A_Login_In_The_Address_Becomes_Basic_Auth()
    {
        string secret = "s3c" + "ret";
        var (r, warnings) = Curl($"curl https://alice:{secret}%40x@api.example.com/x");

        Assert.Equal("https://api.example.com/x", r.Url);
        Assert.Equal(ApiAuthKind.Basic, r.Auth.Kind);
        Assert.Equal("alice", r.Auth.Username);
        Assert.Equal(secret + "@x", r.Auth.Password);
        Assert.NotEmpty(warnings);
        Assert.DoesNotContain(warnings, w => w.Contains(secret));
    }

    [Fact]
    public void A_Curl_Warning_Never_Repeats_A_Value()
    {
        string secret = "LIVE-" + "abc";
        var (_, warnings) = Curl($"curl https://api.example.com/x?k={secret} https://api.example.com/y -H 'Bearer {secret}' -F '{secret}'");

        Assert.NotEmpty(warnings);
        Assert.DoesNotContain(warnings, w => w.Contains(secret));
    }

    // ------------------------------------------------------------------ postman

    [Fact]
    public void A_Postman_File_Field_Is_Not_Sent_As_Text()
    {
        var result = ApiImporters.FromPostman("""
            {"info":{"name":"p"},"item":[{"name":"upload","request":{"method":"POST","url":"https://api.example.com/u",
              "body":{"mode":"formdata","formdata":[
                {"key":"doc","type":"file","src":"/C:/data/payroll.xlsx"},{"key":"a","value":"1","type":"text"}]}}}]}
            """);

        var r = result.Collection!.Requests().Single();
        var doc = r.Body.Form.Single(f => f.Name == "doc");
        Assert.False(doc.Enabled);
        Assert.Equal("", doc.Value);
        Assert.DoesNotContain("payroll", Wire(r));
        Assert.Contains(result.Warnings, w => w.Contains("upload") && w.Contains("doc"));
    }

    private static string PostmanUrlDocument(string url) =>
        "{\"info\":{\"name\":\"p\"},\"item\":[{\"name\":\"r\",\"request\":{\"method\":\"GET\",\"url\":" + url + "}}]}";

    [Fact]
    public void Postman_Path_Variables_And_Encoded_Query_Values_Are_Sent_As_Recorded()
    {
        var result = ApiImporters.FromPostman(PostmanUrlDocument("""
            {"raw":"https://api.example.com:8443/users/:id/orders?redirect=https%3A%2F%2Fapp.example.com%2Fcb&q=a%2520b&v={{x}}%20",
             "query":[{"key":"redirect","value":"https%3A%2F%2Fapp.example.com%2Fcb"},{"key":"q","value":"a%2520b"},
                      {"key":"v","value":"{{x}}%20"}],
             "variable":[{"key":"id","value":"42"}]}
            """));

        var r = result.Collection!.Requests().Single();
        Assert.Equal("https://api.example.com:8443/users/42/orders", r.Url);
        Assert.Equal("{{x}}%20", r.Query.Single(q => q.Name == "v").Value);
        Assert.StartsWith("https://api.example.com:8443/users/42/orders?redirect=https%3A%2F%2Fapp.example.com%2Fcb&q=a%2520b&",
                          Address(r));
        Assert.Empty(result.Warnings);

        var back = ApiImporters.FromPostman(ApiExporters.ToPostman(result.Collection!)).Collection!.Requests().Single();
        Assert.Equal(r.Url, back.Url);
        Assert.Equal(r.Query.Select(q => q.Value), back.Query.Select(q => q.Value));
    }

    [Fact]
    public void Encoded_Braces_In_A_Postman_Query_Do_Not_Become_A_Variable()
    {
        var result = ApiImporters.FromPostman(PostmanUrlDocument(
            "{\"raw\":\"https://x.example/\",\"query\":[{\"key\":\"a\",\"value\":\"%7B%7Btoken%7D%7D\"}]}"));

        Assert.DoesNotContain("{{", result.Collection!.Requests().Single().Query.Single().Value);
        Assert.NotEmpty(result.Warnings);
    }

    [Theory]
    [InlineData("\"https://api.example.com/users/:id\"")]
    [InlineData("{\"raw\":\"https://api.example.com/users/:id\",\"variable\":[{\"key\":\"id\",\"value\":\"\"}]}")]
    [InlineData("{\"host\":[\"{{host}}\"],\"path\":[\"users\",\":id\"]}")]
    public void A_Postman_Path_Variable_Without_A_Value_Becomes_A_Variable(string url)
    {
        var result = ApiImporters.FromPostman(PostmanUrlDocument(url));

        Assert.EndsWith("/users/{{id}}", result.Collection!.Requests().Single().Url);
        Assert.Contains(result.Warnings, w => w.Contains("'r'") && w.Contains("id"));
    }

    // ---------------------------------------------------------------------- har

    private static (ApiRequest Request, IReadOnlyList<string> Warnings) Har(string headers, string postData = "null")
    {
        var result = ApiImporters.FromHar(
            "{\"log\":{\"entries\":[{\"request\":{\"method\":\"POST\",\"url\":\"https://api.example.com/f\",\"headers\":[" +
            headers + "],\"postData\":" + postData + "}}]}}");
        Assert.True(result.Ok, result.Error);
        return (result.Collection!.Requests().Single(), result.Warnings);
    }

    [Fact]
    public void A_Har_Form_Post_Sends_The_Recorded_Text()
    {
        var (r, _) = Har(
            """
            {"name":"content-type","value":"application/x-www-form-urlencoded"},{"name":"content-length","value":"40"},
            {"name":"accept-encoding","value":"gzip, deflate, br, zstd"},{"name":"Host","value":"api.example.com"},
            {"name":"connection","value":"keep-alive"},{"name":"transfer-encoding","value":"chunked"},
            {"name":"accept","value":"*/*"}
            """,
            """
            {"mimeType":"application/x-www-form-urlencoded","text":"email=ana%40example.com&note=hello+world",
             "params":[{"name":"email","value":"ana%40example.com"},{"name":"note","value":"hello+world"}]}
            """);

        Assert.Equal("email=ana%40example.com&note=hello+world", Wire(r));
        Assert.Equal(new[] { "content-type", "accept" }, r.Headers.Select(h => h.Name));
    }

    [Fact]
    public void A_Har_Upload_Keeps_The_Recorded_Body_And_Boundary()
    {
        const string body = "------Wk1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhi\r\n------Wk1--\r\n";
        var (r, warnings) = Har(
            "",
            "{\"mimeType\":\"multipart/form-data; boundary=----Wk1\",\"params\":[{\"name\":\"f\",\"fileName\":\"a.txt\"}],\"text\":" +
            System.Text.Json.JsonSerializer.Serialize(body) + "}");

        Assert.Equal(body, Wire(r));
        Assert.Equal("multipart/form-data; boundary=----Wk1", r.Body.EffectiveContentType());
        Assert.NotEmpty(warnings);
    }

    [Fact]
    public void A_Har_Login_Form_Is_Still_Redacted_On_Export()
    {
        string secret = "hunter2" + "hunter2";
        var (r, _) = Har("", "{\"mimeType\":\"application/x-www-form-urlencoded\",\"text\":\"user=ana&password=" + secret + "\"}");

        Assert.Equal("user=ana&password=" + secret, Wire(r));
        Assert.DoesNotContain(secret, ApiExporters.ToCurl(r));
    }

    [Fact]
    public void A_Har_Upload_Known_Only_By_Its_Parameters_Sends_No_Empty_File()
    {
        var (r, warnings) = Har(
            "{\"name\":\"content-type\",\"value\":\"multipart/form-data; boundary=----Wk1\"}",
            "{\"mimeType\":\"multipart/form-data\",\"params\":[{\"name\":\"f\",\"fileName\":\"a.txt\"},{\"name\":\"a\",\"value\":\"1\"}]}");

        Assert.False(r.Body.Form.Single(f => f.Name == "f").Enabled);
        Assert.Empty(r.Headers);
        Assert.Contains(warnings, w => w.Contains("file"));
    }

    [Fact]
    public void A_Har_With_Only_A_Session_Cookie_Warns_That_It_Is_Sensitive()
    {
        Assert.Contains(Har("{\"name\":\"cookie\",\"value\":\"sid=abc\"}").Warnings, w => w.Contains("sensitive"));
        Assert.Empty(Har("{\"name\":\"accept\",\"value\":\"*/*\"}").Warnings);
    }

    // ------------------------------------------------------------------ openapi

    private static ImportResult OpenApi(string rest)
    {
        var result = ApiImporters.FromOpenApi("{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"t\"}," + rest + "}");
        Assert.True(result.Ok, result.Error);
        return result;
    }

    private const string OnePath = "\"paths\":{\"/pet\":{\"get\":{}}}";

    [Theory]
    [InlineData("/api/v3", "{{baseUrl}}/api/v3/pet")]
    [InlineData("/", "{{baseUrl}}/pet")]
    [InlineData("v1/", "{{baseUrl}}/v1/pet")]
    public void A_Relative_Server_Gets_A_Base_Url_Variable(string server, string url)
    {
        var result = OpenApi("\"servers\":[{\"url\":\"" + server + "\"}]," + OnePath);

        Assert.Equal(url, result.Collection!.Requests().Single().Url);
        Assert.True(result.Collection!.Variables.ContainsKey("baseUrl"));
        Assert.Contains(result.Warnings, w => w.Contains("baseUrl"));
    }

    [Theory]
    [InlineData("https://api.example.com/v3", "https://api.example.com/v3/pet")]
    [InlineData("{protocol}://{host}", "{{protocol}}://{{host}}/pet")]
    public void An_Absolute_Or_Variable_Server_Is_Kept(string server, string url)
    {
        var result = OpenApi("\"servers\":[{\"url\":\"" + server + "\"}]," + OnePath);

        Assert.Equal(url, result.Collection!.Requests().Single().Url);
        Assert.DoesNotContain(result.Warnings, w => w.Contains("baseUrl"));
    }

    private const string Server = "\"servers\":[{\"url\":\"https://api.example.com\"}],";

    [Fact]
    public void Reserved_Header_Parameters_Are_Ignored()
    {
        var result = OpenApi(Server + """
            "components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}},"security":[{"b":[]}],
            "paths":{"/x":{"get":{"parameters":[{"name":"Authorization","in":"header","required":true},
              {"name":"Accept","in":"header","required":true},{"name":"content-type","in":"header","required":true},
              {"name":"X-Trace","in":"header","required":true}]}}}
            """);

        var r = result.Collection!.Requests().Single();
        Assert.Equal(new[] { "X-Trace" }, r.Headers.Select(h => h.Name));
        Assert.Equal(ApiAuthKind.Bearer, r.Auth.Kind);
    }

    [Fact]
    public void A_Cookie_Api_Key_Is_Sent_As_A_Cookie()
    {
        var result = OpenApi(Server + """
            "components":{"securitySchemes":{"c":{"type":"apiKey","in":"cookie","name":"SESSIONID"}}},"security":[{"c":[]}],
            "paths":{"/x":{"get":{}}}
            """);

        var r = result.Collection!.Requests().Single();
        Assert.Equal("SESSIONID={{apiKey}}", Header(r, "Cookie"));
        Assert.Equal(ApiAuthKind.None, r.Auth.Kind);
        Assert.True(result.Collection!.Variables.ContainsKey("apiKey"));
    }

    [Fact]
    public void Two_Schemes_Required_Together_Warn()
    {
        var result = OpenApi(Server + """
            "components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"},"k":{"type":"apiKey","in":"header","name":"X-Key"}}},
            "security":[{"b":[],"k":[]}],"paths":{"/x":{"get":{}}}
            """);

        Assert.Equal(ApiAuthKind.Bearer, result.Collection!.Requests().Single().Auth.Kind);
        Assert.Contains(result.Warnings, w => w.Contains("/x") && w.Contains("'k'"));
    }

    [Theory]
    [InlineData("token")]
    [InlineData("username")]
    [InlineData("password")]
    [InlineData("apiKey")]
    public void A_Path_Parameter_Does_Not_Share_A_Credential_Variable(string name)
    {
        var result = OpenApi(Server + "\"paths\":{\"/reset/{" + name + "}\":{\"get\":{\"parameters\":[{\"name\":\"" + name +
                             "\",\"in\":\"path\",\"required\":true,\"example\":\"e1\"}]}}}");

        var r = result.Collection!.Requests().Single();
        Assert.Equal("https://api.example.com/reset/{{path_" + name + "}}", r.Url);
        Assert.Equal("e1", result.Collection!.Variables["path_" + name]);
        Assert.Contains(result.Warnings, w => w.Contains("path_" + name));
    }
}
