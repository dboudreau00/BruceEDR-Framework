using System.Security.Cryptography;
using System.Text;
using BruceEDR.Api;
using BruceEDR.Configuration;
using BruceEDR.Core;
using BruceEDR.Detection;
using BruceEDR.Response;
using BruceEDR.Security;
using BruceEDR.Security.Samples;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Sample lookup and submission (integrations.samples). No test calls a real service: every request goes to a fake
/// transport behind the <see cref="IApiClient"/> seam, which answers what the test says and keeps what was sent. The
/// files uploaded are harmless text in a temp folder, and the key is an invented string.
/// </summary>
public sealed class SampleSubmissionTests : IDisposable
{
    private const string Key = "fake-test-key-not-real-0123456789-abcdefghij-0123456789";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-samples-" + Guid.NewGuid().ToString("N"));
    private readonly List<IDisposable> _cleanup = new();

    public SampleSubmissionTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var d in _cleanup) { try { d.Dispose(); } catch { } }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private static string Sha(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private string File(string name, string text = "harmless program stand-in")
    {
        string path = Path.Combine(_dir, name);
        System.IO.File.WriteAllText(path, text);
        return path;
    }

    private static ApiResponse Json(int status, string body) => new() { StatusCode = status, BodyText = body, BodyBytes = body.Length };

    private static string FileJson(int malicious, int suspicious = 0, int undetected = 60, int harmless = 0, string label = "trojan.example",
        string family = "example", long firstSeen = 1592134853)
        => "{\"data\":{\"id\":\"x\",\"type\":\"file\",\"attributes\":{" +
           $"\"last_analysis_stats\":{{\"malicious\":{malicious},\"suspicious\":{suspicious},\"undetected\":{undetected},\"harmless\":{harmless},\"timeout\":2,\"failure\":1,\"type-unsupported\":3}}," +
           $"\"popular_threat_classification\":{{\"suggested_threat_label\":\"{label}\",\"popular_threat_name\":[{{\"value\":\"{family}\",\"count\":9}},{{\"value\":\"other\",\"count\":2}}]}}," +
           $"\"first_submission_date\":{firstSeen}" + "}}}";

    private static string AnalysisJson(string status, int malicious = 0, int undetected = 0)
        => "{\"data\":{\"id\":\"an-1\",\"type\":\"analysis\",\"attributes\":{" +
           $"\"status\":\"{status}\",\"stats\":{{\"malicious\":{malicious},\"suspicious\":0,\"undetected\":{undetected},\"harmless\":0}}" + "}}}";

    private static string ErrorJson(string code, string message)
        => "{\"error\":{\"code\":\"" + code + "\",\"message\":\"" + message + "\"}}";

    /// <summary>A sample service on fakes: the transport, the clock, the waits, the key and the engine are the test's.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Bridge_Json_Upload_Requires_Both_Consent_And_Unchanged_Content(bool confirmed)
    {
        var rig = new Rig();
        rig.Config.VirusTotal.AllowUpload = true;
        string file = Path.GetTempFileName();
        try
        {
            System.IO.File.WriteAllText(file, "harmless fixture");
            var output = new StringWriter();
            int code = BruceEDR.Hosting.SamplesCommandLine.Submit(rig.Samples, rig.Config, SampleService.VirusTotal,
                file, confirmed, output, TextReader.Null, json: true, confirmedHash: confirmed ? new string('0', 64) : null);
            Assert.Equal(2, code);
            using var reply = System.Text.Json.JsonDocument.Parse(output.ToString());
            Assert.Equal("refused", reply.RootElement.GetProperty("state").GetString());
            Assert.Contains(confirmed ? "changed" : "confirmation", reply.RootElement.GetProperty("message").GetString());
            Assert.Empty(rig.Api.Requests);
            Assert.DoesNotContain(Key, output.ToString());
        }
        finally { System.IO.File.Delete(file); rig.Samples.Dispose(); }
    }

    private sealed class Rig
    {
        public SamplesConfig Config = new() { VirusTotal = new VirusTotalConfig { Enabled = true } };
        public Func<ApiRequest, ApiResponse> Answer = _ => Json(404, """{"error":{"code":"NotFoundError","message":"not found"}}""");
        public (string? Key, string? Problem) KeyAnswer = (Key, null);
        public DateTime Now = new(2026, 12, 13, 12, 0, 0, DateTimeKind.Utc);
        public readonly List<TimeSpan> Waits = new();
        public readonly List<BruceEvent> Events = new();
        public readonly List<string> Said = new();
        public readonly List<(int Pid, long Generation, string Source, string Label, int Points)> Reported = new();
        public readonly RecordingApiClient Api;
        public readonly SampleSubmission Samples;
        public int KeyReads;

        public Rig()
        {
            Api = new RecordingApiClient(r => Answer(r));
            Samples = new SampleSubmission(new SampleSubmissionOptions
            {
                Config = () => Config,
                Emit = e => { lock (Events) Events.Add(e); },
                ReportDetection = (subject, source, label, points) => Reported.Add((subject.Pid, subject.Generation, source, label, points)),
                Api = Api,
                Key = (_, _) => { KeyReads++; return KeyAnswer; },
                Now = () => Now,
                Delay = (t, _) => { Waits.Add(t); Now += t; return Task.CompletedTask; },
                Background = false,
            });
        }

        public SampleReport Lookup(SampleSubject subject) => Samples.LookupAsync(SampleService.VirusTotal, subject, "the test", Said.Add).GetAwaiter().GetResult();
        public SampleReport Submit(SampleSubject subject, SampleService service = SampleService.VirusTotal)
            => Samples.SubmitAsync(service, subject, "the test", Said.Add).GetAwaiter().GetResult();
    }

    private Rig NewRig()
    {
        var rig = new Rig();
        _cleanup.Add(rig.Samples);
        return rig;
    }

    private static SampleSubject Subject(string sha, int pid = 700400) => new()
    {
        Sha256 = sha, Pid = pid, Generation = 7, ProcessName = "sample.exe", IncidentId = "INC-" + pid, Score = 30,
    };

    private static void AssertNoKey(Rig rig, SampleReport? report = null)
    {
        foreach (var e in rig.Events)
        {
            Assert.DoesNotContain(Key, e.Message);
            Assert.DoesNotContain(Key, string.Join(" ", e.Reasons));
        }
        foreach (var s in rig.Said) Assert.DoesNotContain(Key, s);
        if (report is not null)
        {
            Assert.DoesNotContain(Key, report.Summary());
            Assert.DoesNotContain(Key, report.Detail);
            Assert.DoesNotContain(Key, report.Label);
        }
    }

    // ------------------------------------------------------------------ lookup

    [Fact]
    public void A_Found_Hash_Above_The_Threshold_Is_Recorded_On_The_Incident_And_Adds_Points_Once()
    {
        var rig = NewRig();
        string sha = Sha("found");
        rig.Answer = _ => Json(200, FileJson(malicious: 12, suspicious: 2, undetected: 56));

        var report = rig.Lookup(Subject(sha));

        // Only the hash went out: one GET to the file report, the key in its header and nowhere else.
        var sent = Assert.Single(rig.Api.Requests);
        Assert.Equal("GET", sent.Method);
        Assert.Equal("https://www.virustotal.com/api/v3/files/" + sha.ToLowerInvariant(), sent.Url);
        Assert.Contains(sent.Headers, h => h.Name == "x-apikey" && h.Value == Key);
        Assert.False(sent.FollowRedirects);
        Assert.Equal(ApiBodyKind.None, sent.Body.Kind);

        Assert.Equal(SampleOutcome.Detected, report.Outcome);
        Assert.Equal(12, report.Malicious);
        Assert.Equal(70, report.Answered);   // malicious + suspicious + undetected + harmless; timeouts and failures are not answers
        Assert.Equal("trojan.example", report.Label);
        Assert.Equal(new[] { "example", "other" }, report.Families);
        Assert.Equal(new DateTime(2020, 6, 14, 11, 40, 53, DateTimeKind.Utc), report.FirstSeenUtc);
        Assert.Equal(40, report.PointsAdded);

        var (pid, gen, source, label, points) = Assert.Single(rig.Reported);
        Assert.Equal((700400, 7L, 40), (pid, gen, points));
        Assert.Equal("VirusTotal (12 of 70 engines)", source);
        Assert.Equal("trojan.example", label);

        var e = Assert.Single(rig.Events);
        Assert.Equal(SampleSubmission.LookupTrigger, e.Trigger);
        Assert.Equal("INC-700400", e.IncidentId);
        Assert.Equal(sha, e.Sha256);
        Assert.Contains("DETECTED", e.Message);
        Assert.Contains("12 of 70 engines flag it as malicious", e.Message);
        Assert.Contains("40 points are added", e.Message);
        Assert.Contains("Started by: the test", e.Message);
        Assert.Contains("https://www.virustotal.com/gui/file/" + sha.ToLowerInvariant(), e.Message);
        AssertNoKey(rig, report);
    }

    [Fact]
    public void A_Hash_VirusTotal_Has_Never_Seen_Is_Unknown_Not_Clean_And_Changes_No_Score()
    {
        var rig = NewRig();
        var report = rig.Lookup(Subject(Sha("unknown")));

        Assert.Equal(SampleOutcome.Unknown, report.Outcome);
        Assert.Contains("unknown, not clean", report.Summary());
        Assert.Empty(rig.Reported);
        var e = Assert.Single(rig.Events);
        Assert.Contains("unknown, not clean", e.Message);
        Assert.Contains("The score is unchanged", e.Message);
    }

    [Fact]
    public void Fewer_Engines_Than_The_Threshold_Add_Nothing_And_Never_Take_Anything_Away()
    {
        var rig = NewRig();
        rig.Config.VirusTotal.DetectedMinEngines = 5;
        rig.Answer = _ => Json(200, FileJson(malicious: 4));

        var report = rig.Lookup(Subject(Sha("few")));

        Assert.Equal(SampleOutcome.NotFlagged, report.Outcome);
        Assert.Equal(0, report.PointsAdded);
        Assert.Empty(rig.Reported);
        Assert.Contains("not proof that it is harmless", report.Summary());

        // A clean answer (0 engines) is not a reason to lower anything either: nothing is reported to the engine at all.
        rig.Answer = _ => Json(200, FileJson(malicious: 0));
        rig.Lookup(Subject(Sha("clean")));
        Assert.Empty(rig.Reported);

        // detectedScore 0 records the detection and adds nothing.
        rig.Config.VirusTotal.DetectedScore = 0;
        rig.Answer = _ => Json(200, FileJson(malicious: 30));
        var zero = rig.Lookup(Subject(Sha("zero")));
        Assert.Equal(SampleOutcome.Detected, zero.Outcome);
        Assert.Empty(rig.Reported);
        Assert.Contains("detectedScore is 0", rig.Events.Last().Message);
    }

    [Fact]
    public void A_Bare_Hash_Lookup_With_No_Process_Adds_No_Points()
    {
        var rig = NewRig();
        rig.Answer = _ => Json(200, FileJson(malicious: 50));
        var report = rig.Lookup(new SampleSubject { Sha256 = Sha("bare") });
        Assert.Equal(SampleOutcome.Detected, report.Outcome);
        Assert.Empty(rig.Reported);
        Assert.DoesNotContain("points", rig.Events.Single().Message);
    }

    [Fact]
    public void The_Minute_Limit_Makes_A_Lookup_Wait_And_Says_So_And_The_Day_Limit_Drops_It_Unsent()
    {
        var rig = NewRig();
        rig.Config.VirusTotal.MinutelyLimit = 2;
        rig.Config.VirusTotal.DailyLimit = 3;

        rig.Lookup(Subject(Sha("a")));
        rig.Lookup(Subject(Sha("b")));
        Assert.Empty(rig.Waits);
        rig.Lookup(Subject(Sha("c")));                      // the third in one minute waits for the first slot to free up
        Assert.Equal(TimeSpan.FromMinutes(1), Assert.Single(rig.Waits));
        Assert.Contains(rig.Said, s => s.Contains("Waiting 60 s for a free slot") && s.Contains("2 VirusTotal requests a minute"));
        Assert.Equal(3, rig.Api.Requests.Count);
        Assert.Equal(3, rig.Samples.UsedToday(SampleService.VirusTotal));

        var dropped = rig.Lookup(Subject(Sha("d")));         // the fourth in one day is not sent at all
        Assert.Equal(SampleOutcome.Refused, dropped.Outcome);
        Assert.Contains("limit of 3 requests a day", dropped.Detail);
        Assert.Equal(3, rig.Api.Requests.Count);
        Assert.Contains("Not sent to VirusTotal", rig.Events.Last().Message);

        // A new UTC day starts the count again.
        rig.Now = rig.Now.Date.AddDays(1).AddMinutes(1);
        Assert.Equal(0, rig.Samples.UsedToday(SampleService.VirusTotal));
        rig.Lookup(Subject(Sha("e")));
        Assert.Equal(4, rig.Api.Requests.Count);
    }

    [Theory]
    [InlineData(429, "QuotaExceededError", "quota is used up")]
    [InlineData(500, "TransientError", "server error")]
    [InlineData(401, "WrongCredentialsError", "did not accept the API key")]
    public void A_Service_Error_Is_A_Failure_In_Plain_Words_Not_A_Clean_Answer(int status, string code, string words)
    {
        var rig = NewRig();
        rig.Answer = _ => Json(status, ErrorJson(code, "something"));

        var report = rig.Lookup(Subject(Sha("err" + status)));

        Assert.Equal(SampleOutcome.Failed, report.Outcome);
        Assert.Contains(words, report.Detail);
        Assert.Contains(code, report.Detail);
        Assert.Empty(rig.Reported);
        Assert.Contains("did not give an answer", rig.Events.Single().Message);
    }

    [Fact]
    public void A_Transport_Failure_Is_Reported_And_Nothing_Throws()
    {
        var rig = NewRig();
        rig.Answer = _ => new ApiResponse { Error = "timed out after 30s" };
        var report = rig.Lookup(Subject(Sha("timeout")));
        Assert.Equal(SampleOutcome.Failed, report.Outcome);
        Assert.Contains("timed out", report.Detail);
    }

    [Fact]
    public void The_Key_Never_Reaches_An_Event_A_Message_Or_An_Error_Even_When_The_Service_Echoes_It()
    {
        var rig = NewRig();
        rig.Answer = _ => Json(401, ErrorJson("WrongCredentialsError", "Wrong API key " + Key));
        var failed = rig.Lookup(Subject(Sha("echo")));
        Assert.Contains("[key]", failed.Detail);
        AssertNoKey(rig, failed);

        rig.Answer = _ => new ApiResponse { Error = "request failed: x-apikey " + Key + " refused" };
        var transport = rig.Lookup(Subject(Sha("echo2")));
        AssertNoKey(rig, transport);

        // A label the service sends back with the key inside is scrubbed before it is recorded or scored.
        rig.Answer = _ => Json(200, FileJson(malicious: 9, label: "trojan." + Key));
        var labelled = rig.Lookup(Subject(Sha("echo3")));
        AssertNoKey(rig, labelled);
        Assert.DoesNotContain(rig.Reported, r => r.Label.Contains(Key));
    }

    [Fact]
    public void A_Disabled_Service_Sends_Nothing_Reads_No_Key_And_Queues_No_Verdict_Lookup()
    {
        var rig = NewRig();
        rig.Config.VirusTotal.Enabled = false;
        rig.Config.VirusTotal.LookupOnVerdict = true;
        rig.Config.VirusTotal.AllowUpload = true;

        var lookup = rig.Lookup(Subject(Sha("off")));
        Assert.Equal(SampleOutcome.Refused, lookup.Outcome);
        Assert.Contains("switched off", lookup.Detail);

        string path = File("off.exe");
        var upload = rig.Submit(new SampleSubject { Sha256 = Sha("harmless program stand-in"), FilePath = path });
        Assert.Equal(SampleOutcome.Refused, upload.Outcome);

        Assert.False(rig.Samples.OnVerdict(Snap(700410, path)));
        Assert.Equal(0, rig.Samples.Pending);
        Assert.Empty(rig.Api.Requests);
        Assert.Equal(0, rig.KeyReads);
        Assert.Equal((SampleServiceState.Off, ""), rig.Samples.State(SampleService.VirusTotal));
    }

    [Fact]
    public void A_Service_Without_A_Usable_Key_Sends_Nothing_And_Says_Why()
    {
        var rig = NewRig();
        rig.KeyAnswer = (null, "the VirusTotal key file C:\\x is not private (it can be read by BUILTIN\\Users)");
        var report = rig.Lookup(Subject(Sha("nokey")));
        Assert.Equal(SampleOutcome.Refused, report.Outcome);
        Assert.Contains("not private", report.Detail);
        Assert.Contains("Nothing was sent", report.Detail);
        Assert.Empty(rig.Api.Requests);
        Assert.Equal(SampleServiceState.NoKey, rig.Samples.State(SampleService.VirusTotal).State);
    }

    [Fact]
    public void A_Key_File_A_Standard_User_Can_Read_Stops_The_Service()
    {
        string keyFile = File("virustotal.key", Key + "\r\n");
        var cfg = new SamplesConfig { VirusTotal = new VirusTotalConfig { Enabled = true, KeyFile = keyFile } };

        string? key = SampleKeys.Read(SampleService.VirusTotal, cfg, out string? problem, fileRisk: _ => "it can be read by BUILTIN\\Users");
        Assert.Null(key);
        Assert.Contains("is not private (it can be read by BUILTIN\\Users)", problem);
        Assert.Contains("--set-virustotal-key", problem);
        Assert.DoesNotContain(Key, problem);

        var state = SampleSubmission.StateOf(SampleService.VirusTotal, cfg,
            (s, c) => (SampleKeys.Read(s, c, out var p, fileRisk: _ => "it can be read by BUILTIN\\Users"), p));
        Assert.Equal(SampleServiceState.NoKey, state.State);

        // The same file, private: the key is read, without the line end a text editor adds.
        Assert.Equal(Key, SampleKeys.Read(SampleService.VirusTotal, cfg, out problem, fileRisk: _ => null));
        Assert.Null(problem);
    }

    [Fact]
    public void A_Key_From_The_Environment_Is_Read_By_Name_And_A_Missing_One_Is_Said()
    {
        var cfg = new SamplesConfig { VirusTotal = new VirusTotalConfig { Enabled = true, KeyEnv = "BRUCE_TEST_VT_KEY" } };
        Assert.Equal(Key, SampleKeys.Read(SampleService.VirusTotal, cfg, out _, environment: n => n == "BRUCE_TEST_VT_KEY" ? Key : null));
        Assert.Null(SampleKeys.Read(SampleService.VirusTotal, cfg, out string? problem, environment: _ => null));
        Assert.Contains("BRUCE_TEST_VT_KEY", problem);
        Assert.Null(SampleKeys.Read(SampleService.VirusTotal, cfg, out problem, environment: _ => "two words"));
        Assert.DoesNotContain("two words", problem);
    }

    // ------------------------------------------------------------------ upload

    [Fact]
    public void Uploads_Are_Refused_While_AllowUpload_Is_Off_Before_The_File_Is_Read()
    {
        var rig = NewRig();
        string path = Path.Combine(_dir, "never-created.exe");   // never read: the refusal comes first
        var report = rig.Submit(new SampleSubject { Sha256 = Sha("x"), FilePath = path });

        Assert.Equal(SampleOutcome.Refused, report.Outcome);
        Assert.Contains("allowUpload is false", report.Detail);
        Assert.Empty(rig.Api.Requests);
        Assert.Equal(0, rig.KeyReads);
        Assert.Equal(SampleSubmission.UploadTrigger, rig.Events.Single().Trigger);
    }

    [Fact]
    public void An_Upload_Sends_The_Confirmed_Bytes_Then_Polls_The_Analysis_Within_The_Limits_Until_It_Completes()
    {
        var rig = NewRig();
        rig.Config.VirusTotal.AllowUpload = true;
        string text = "harmless program stand-in for an upload";
        string path = File("upload.exe", text);
        string sha = Sha(text);
        int polls = 0;
        rig.Answer = r => r.Method switch
        {
            "POST" => Json(200, """{"data":{"type":"analysis","id":"an-1"}}"""),
            _ when r.Url.Contains("/analyses/") => Json(200, ++polls < 3 ? AnalysisJson(polls == 1 ? "queued" : "in-progress") : AnalysisJson("completed", 7, 60)),
            _ => Json(200, FileJson(malicious: 7, undetected: 60, label: "trojan.upload")),
        };

        var report = rig.Submit(Subject(sha) with { FilePath = path });

        var requests = rig.Api.Requests;
        var post = requests[0];
        Assert.Equal("POST", post.Method);
        Assert.Equal("https://www.virustotal.com/api/v3/files", post.Url);
        Assert.Equal(ApiBodyKind.Multipart, post.Body.Kind);
        Assert.Equal("file", post.Body.FilePart!.FieldName);
        Assert.Equal("upload.exe", post.Body.FilePart.FileName);
        Assert.Equal(Encoding.UTF8.GetBytes(text), post.Body.FilePart.Content);
        Assert.Equal(3, requests.Count(r => r.Url == "https://www.virustotal.com/api/v3/analyses/an-1"));
        Assert.Equal("https://www.virustotal.com/api/v3/files/" + sha.ToLowerInvariant(), requests.Last().Url);
        Assert.All(rig.Waits, w => Assert.True(w >= TimeSpan.FromSeconds(20)));   // polls are spaced, never a tight loop

        Assert.True(report.Uploaded);
        Assert.Equal(SampleOutcome.Detected, report.Outcome);
        Assert.Equal("trojan.upload", report.Label);
        Assert.Equal(40, Assert.Single(rig.Reported).Points);
        var e = Assert.Single(rig.Events);
        Assert.Equal(SampleSubmission.UploadTrigger, e.Trigger);
        Assert.Contains("VirusTotal upload of " + path, e.Message);
        AssertNoKey(rig, report);
    }

    [Fact]
    public void An_Analysis_That_Does_Not_Finish_In_Time_Is_Reported_As_Not_Finished_With_The_Link()
    {
        var rig = NewRig();
        rig.Config.VirusTotal.AllowUpload = true;
        string path = File("slow.exe");
        rig.Answer = r => r.Method == "POST" ? Json(200, """{"data":{"type":"analysis","id":"an-2"}}""") : Json(200, AnalysisJson("queued"));

        var report = rig.Submit(new SampleSubject { Sha256 = Sha("harmless program stand-in"), FilePath = path });

        Assert.Equal(SampleOutcome.Pending, report.Outcome);
        Assert.True(report.Uploaded);
        Assert.Contains("still queued after 5 minutes", report.Detail);
        Assert.StartsWith("https://www.virustotal.com/gui/file/", report.Link);
        Assert.Empty(rig.Reported);
    }

    [Fact]
    public void A_File_Over_The_Size_Cap_Is_Not_Sent()
    {
        var rig = NewRig();
        rig.Config.VirusTotal.AllowUpload = true;
        rig.Config.VirusTotal.MaxUploadBytes = 10;
        string text = "more than ten bytes of harmless text";
        string path = File("big.exe", text);

        var report = rig.Submit(new SampleSubject { Sha256 = Sha(text), FilePath = path });

        Assert.Equal(SampleOutcome.Refused, report.Outcome);
        Assert.Contains("larger than maxUploadBytes", report.Detail);
        Assert.Empty(rig.Api.Requests);
    }

    [Fact]
    public void A_File_That_Changed_After_It_Was_Confirmed_Is_Not_Sent()
    {
        var rig = NewRig();
        rig.Config.VirusTotal.AllowUpload = true;
        string path = File("changed.exe", "what the person saw");
        string confirmed = Sha("what the person saw");
        System.IO.File.WriteAllText(path, "something else now");

        var report = rig.Submit(new SampleSubject { Sha256 = confirmed, FilePath = path });

        Assert.Equal(SampleOutcome.Refused, report.Outcome);
        Assert.Contains("changed after it was confirmed", report.Detail);
        Assert.Empty(rig.Api.Requests);
    }

    [Fact]
    public void UnpacMe_Is_Never_Reached_In_This_Version()
    {
        var rig = NewRig();
        rig.Config.UnpacMe = new UnpacMeConfig { Enabled = true, AllowUpload = true };
        var report = rig.Submit(new SampleSubject { Sha256 = Sha("harmless program stand-in"), FilePath = File("u.exe") }, SampleService.UnpacMe);
        Assert.Equal(SampleOutcome.Refused, report.Outcome);
        Assert.Contains("not available in this version", report.Detail);
        Assert.Empty(rig.Api.Requests);
        Assert.Equal(SampleServiceState.NotAvailable, rig.Samples.State(SampleService.UnpacMe).State);
    }

    [Fact]
    public void The_Multipart_Body_Carries_The_File_Bytes_Unchanged_Between_The_Text_Parts()
    {
        byte[] content = { 0x4D, 0x5A, 0x00, 0xFF, 0x0D, 0x0A, 0x80 };
        var request = VirusTotalApi.Upload("a\"b.exe", content, Key);
        Assert.True(ApiClient.TryBuildBody(request, "BOUNDARY", out var payload, out var contentType, out var error), error);
        Assert.Equal("multipart/form-data; boundary=BOUNDARY", contentType);
        string head = "--BOUNDARY\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a_b.exe\"\r\nContent-Type: application/octet-stream\r\n\r\n";
        byte[] expected = Encoding.UTF8.GetBytes(head).Concat(content).Concat(Encoding.UTF8.GetBytes("\r\n--BOUNDARY--\r\n")).ToArray();
        Assert.Equal(expected, payload);
    }

    [Fact]
    public void The_VirusTotal_Policy_Allows_Its_Host_Over_Https_Only()
    {
        var policy = VirusTotalApi.Policy;
        Assert.Null(policy.Refuse("GET", new Uri("https://www.virustotal.com/api/v3/files/x")));
        Assert.Null(policy.Refuse("POST", new Uri("https://www.virustotal.com/api/v3/files")));
        Assert.NotNull(policy.Refuse("GET", new Uri("http://www.virustotal.com/api/v3/files/x")));
        Assert.NotNull(policy.Refuse("GET", new Uri("https://virustotal.com.example.net/api/v3/files/x")));
        Assert.NotNull(policy.Refuse("GET", new Uri("https://api.unpac.me/api/v1/private/upload")));
        Assert.Throws<ArgumentException>(() => VirusTotalApi.Analysis("../files/x", Key));
    }

    // ------------------------------------------------------------------ verdicts

    private static ProfileSnapshot Snap(int pid, string image, long generation = 1) => new()
    {
        Pid = pid, ProcessName = "sample.exe", ImagePath = image, Score = 55, Trusted = false, Contained = false,
        SuspendedByAnalyst = false, Terminated = false, Reasons = Array.Empty<string>(), StagedArchives = Array.Empty<string>(),
        FirstSeenUtc = DateTime.UtcNow, LastUpdatedUtc = DateTime.UtcNow, Generation = generation, IncidentId = "INC-" + pid
    };

    [Fact]
    public void A_Verdict_Lookup_Runs_Once_Per_Process_And_Once_Per_File_Content()
    {
        var rig = NewRig();
        rig.Config.VirusTotal.LookupOnVerdict = true;
        rig.Answer = _ => Json(200, FileJson(malicious: 0));
        string path = File("verdict.exe");

        Assert.True(rig.Samples.OnVerdict(Snap(700420, path)));
        Assert.False(rig.Samples.OnVerdict(Snap(700420, path)));      // the same process again
        Assert.True(rig.Samples.OnVerdict(Snap(700421, path)));       // another process, same file
        rig.Samples.RunPending();

        Assert.Single(rig.Api.Requests);                              // the second answer came from the first
        Assert.Equal(2, rig.Events.Count);
        Assert.All(rig.Events, e => Assert.Contains("automatically on a verdict", e.Message));
        Assert.Contains("earlier lookup of the same file content", rig.Events[1].Message);
    }

    // ------------------------------------------------------------------ through the real host

    private sealed class CaptureSink : IEventSink
    {
        private readonly List<BruceEvent> _events = new();
        public void Emit(BruceEvent e) { lock (_events) _events.Add(e); }
        public BruceEvent[] All() { lock (_events) return _events.ToArray(); }
        public void Dispose() { }
    }

    private sealed class NullScanner : IMemoryScanner
    {
        public IReadOnlyList<string> Scan(int pid) => Array.Empty<string>();
    }

    private static bool WaitFor(Func<bool> condition, int millis = 8000)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < millis)
        {
            if (condition()) return true;
            Thread.Sleep(10);
        }
        return condition();
    }

    private static Signal Start(int pid, string image) => new()
    {
        Kind = SignalKind.ProcessStart, Pid = pid, ProcessName = "powershell.exe", ImagePath = image, CommandLine = "-enc AAA -nop -w hidden"
    };

    private (BruceHost Host, CaptureSink Sink, int Earned) Host(SamplesConfig config, Func<ApiRequest, ApiResponse> answer, string image)
    {
        var probe = new DetectionEngine(new EngineOptions { WarnThreshold = 1000, QuarantineThreshold = 2000 }, _ => false);
        probe.Ingest(Start(1, image));
        int earned = probe.SnapshotOne(1)!.Score;
        Assert.True(earned > 0, "the start signal used here no longer scores; pick another");

        var sink = new CaptureSink();
        var log = new Logger(sink);
        var response = new ResponseManager(log, new AuthenticodeVerifier(new AllowlistConfig()));
        var engine = new DetectionEngine(new EngineOptions { WarnThreshold = earned, QuarantineThreshold = earned + 40, TrustDiscount = 0 }, _ => false);
        var host = new BruceHost(engine, response, new NullScanner(), log, new BruceHostOptions
        {
            StartMonitors = false, EnableExtendedMonitors = false, MonitorOnly = true,
        });
        _cleanup.Add(host);
        var samples = new SampleSubmission(new SampleSubmissionOptions
        {
            Config = () => config,
            Emit = log.Action,
            ReportDetection = (subject, source, label, points) => host.ReportAntivirusDetection(subject.Pid, subject.ProcessStartUtc!.Value.Ticks, source, label, points),
            Api = new RecordingApiClient(answer),
            Key = (_, _) => (Key, null),
        });
        _cleanup.Add(samples);
        host.VerdictObserver = s => samples.OnVerdict(s);
        host.Start();
        return (host, sink, earned);
    }

    [Fact]
    public void Through_The_Host_A_Detection_At_The_Threshold_Lifts_The_Verdict_And_Below_It_Changes_No_Score()
    {
        var config = new SamplesConfig { VirusTotal = new VirusTotalConfig { Enabled = true, LookupOnVerdict = true, DetectedMinEngines = 3, DetectedScore = 40 } };
        string image = File("powershell.exe");

        var (host, sink, earned) = Host(config, _ => Json(200, FileJson(malicious: 3)), image);
        host.Submit(Start(700500, image));
        Assert.True(WaitFor(() => sink.All().Any(e => e.Trigger == SampleSubmission.LookupTrigger && e.Pid == 700500)), "no lookup event");
        Assert.True(WaitFor(() => sink.All().Any(e => e.Level == "QUARANTINE" && e.Pid == 700500)), "the detection did not lift the verdict");
        var profile = host.ListProfiles(onlyContained: false).Single(p => p.Pid == 700500);
        Assert.Equal(earned + 40, profile.Score);
        var reason = Assert.Single(profile.ReasonLog, r => r.RuleId == "builtin-av-second-opinion");
        Assert.Contains("VirusTotal (3 of 63 engines)", reason.Text);
        Assert.DoesNotContain(sink.All(), e => e.Message.Contains(Key));

        var (host2, sink2, earned2) = Host(config, _ => Json(200, FileJson(malicious: 2)), image);
        host2.Submit(Start(700501, image));
        Assert.True(WaitFor(() => sink2.All().Any(e => e.Trigger == SampleSubmission.LookupTrigger && e.Pid == 700501)), "no lookup event");
        Thread.Sleep(200);
        var quiet = host2.ListProfiles(onlyContained: false).Single(p => p.Pid == 700501);
        Assert.Equal(earned2, quiet.Score);
        Assert.DoesNotContain(quiet.ReasonLog, r => r.Points < 0);
        Assert.DoesNotContain(sink2.All(), e => e.Level == "QUARANTINE");
    }
}
