using System.Security.Cryptography;
using System.Text;
using BruceEDR.Api;
using BruceEDR.Configuration;
using BruceEDR.Hosting;
using BruceEDR.Security.Samples;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The settings, the commands and the doctor check of sample lookup and submission. Nothing here reaches a service: the
/// commands are run against a sample service whose transport is a fake, and the doctor check against a fake key reader.
/// </summary>
public sealed class SampleSettingsTests : IDisposable
{
    private const string Key = "fake-test-key-not-real-0123456789-abcdefghij-0123456789";
    private const string HexKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-samplecfg-" + Guid.NewGuid().ToString("N"));

    public SampleSettingsTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private BruceConfig Load(string json)
    {
        string path = Path.Combine(_dir, "bruce.config.json");
        File.WriteAllText(path, json);
        return ConfigLoader.Load(path);
    }

    // ------------------------------------------------------------------ config

    [Fact]
    public void Both_Services_And_Every_Part_Are_Off_By_Default()
    {
        var c = new BruceConfig();
        c.ClampAndValidate();
        var s = c.Integrations.Samples;
        Assert.False(s.VirusTotal.Enabled);
        Assert.False(s.VirusTotal.LookupOnVerdict);
        Assert.False(s.VirusTotal.AllowUpload);
        Assert.False(s.UnpacMe.Enabled);
        Assert.False(s.UnpacMe.AllowUpload);
        Assert.Equal((3, 40, 32L * 1024 * 1024, 4, 500),
            (s.VirusTotal.DetectedMinEngines, s.VirusTotal.DetectedScore, s.VirusTotal.MaxUploadBytes, s.VirusTotal.MinutelyLimit, s.VirusTotal.DailyLimit));

        var shipped = ConfigLoader.Load(TeachingFixtures.RepoFile("bruce.config.json"));
        Assert.False(shipped.Integrations.Samples.VirusTotal.Enabled);
        Assert.False(shipped.Integrations.Samples.UnpacMe.Enabled);
        Assert.DoesNotContain(shipped.Issues, i => i.Message.Contains("integrations.samples"));
    }

    [Fact]
    public void A_Key_Written_In_The_Config_Is_An_Error_And_Is_Not_Used()
    {
        var c = Load($$"""
        { "integrations": { "samples": {
            "virusTotal": { "enabled": true, "keyEnv": "{{HexKey}}", "apiKey": "{{HexKey}}" },
            "unpacMe": { "keyFile": "{{HexKey}}", "token": "abc" } } } }
        """);
        var vt = c.Integrations.Samples.VirusTotal;
        Assert.Equal("", vt.KeyEnv);
        Assert.Equal("", c.Integrations.Samples.UnpacMe.KeyFile);
        var errors = c.Issues.Where(i => i.IsError).Select(i => i.Message).ToList();
        Assert.Contains(errors, m => m.Contains("'integrations.samples.virusTotal.keyEnv' holds what looks like an API key"));
        Assert.Contains(errors, m => m.Contains("'integrations.samples.unpacMe.keyFile' holds what looks like an API key"));
        Assert.Contains(errors, m => m.Contains("'integrations.samples.virusTotal.apiKey' looks like it holds an API key"));
        Assert.Contains(errors, m => m.Contains("'integrations.samples.unpacMe.token' looks like it holds an API key"));
        Assert.All(errors.Where(m => m.Contains("integrations.samples")), m => Assert.DoesNotContain(HexKey, m));
    }

    [Fact]
    public void A_Variable_Name_A_Path_And_A_Network_Path_Are_Told_Apart()
    {
        var c = Load("""
        { "integrations": { "samples": {
            "virusTotal": { "keyEnv": "BRUCE_VT_KEY", "keyFile": "C:\\ProgramData\\BruceEDR\\lab-vt.key" },
            "unpacMe": { "keyEnv": "NOT A NAME", "keyFile": "\\\\server\\share\\unpacme.key" } } } }
        """);
        Assert.Equal("BRUCE_VT_KEY", c.Integrations.Samples.VirusTotal.KeyEnv);
        Assert.Equal(@"C:\ProgramData\BruceEDR\lab-vt.key", c.Integrations.Samples.VirusTotal.KeyFile);
        Assert.Contains(c.Issues, i => !i.IsError && i.Message.Contains("'integrations.samples.virusTotal.keyFile' and 'keyEnv' are both set; the file is used"));
        Assert.Equal("", c.Integrations.Samples.UnpacMe.KeyEnv);
        Assert.Equal("", c.Integrations.Samples.UnpacMe.KeyFile);
        Assert.Contains(c.Issues, i => i.IsError && i.Message.Contains("unpacMe.keyEnv' is not the name of an environment variable"));
        Assert.Contains(c.Issues, i => i.IsError && i.Message.Contains("unpacMe.keyFile' is a network or device path"));
    }

    [Fact]
    public void Limits_Are_Clamped_And_Said_And_An_Unknown_Setting_Is_Named()
    {
        var c = Load("""
        { "integrations": { "samples": {
            "virusTotal": { "detectedMinEngines": 0, "detectedScore": 500, "maxUploadBytes": 99999999999, "minutelyLimit": -1, "dailyLimit": 0, "lookupOnVerdik": true },
            "unpacMe": { "enabled": true } } } }
        """);
        var vt = c.Integrations.Samples.VirusTotal;
        Assert.Equal((1, 100, 32L * 1024 * 1024, 1, 1), (vt.DetectedMinEngines, vt.DetectedScore, vt.MaxUploadBytes, vt.MinutelyLimit, vt.DailyLimit));
        Assert.Contains(c.Issues, i => i.IsError && i.Message.Contains("'integrations.samples.virusTotal.maxUploadBytes' is 99999999999"));
        Assert.Contains(c.Issues, i => i.Message.Contains("integrations.samples.virusTotal.lookupOnVerdik"));
        Assert.Contains(c.Issues, i => i.Message.Contains("does not send anything to UnpacMe yet"));
    }

    [Theory]
    [InlineData(HexKey, true)]
    [InlineData("BRUCEEDR_VIRUSTOTAL_API_KEY_FOR_THE_LAB_VM", false)]
    [InlineData(@"C:\ProgramData\BruceEDR\virustotal.key", false)]
    [InlineData("", false)]
    public void What_Looks_Like_A_Key(string value, bool key) => Assert.Equal(key, SampleSettings.LooksLikeKey(value));

    // ------------------------------------------------------------------ the command line

    [Fact]
    public void The_Commands_Are_Known_To_The_Command_Line()
    {
        Assert.Equal(LaunchMode.SetVirusTotalKey, LaunchModes.Resolve(new[] { "--set-virustotal-key" }, false));
        Assert.Equal(LaunchMode.SetUnpacMeKey, LaunchModes.Resolve(new[] { "--set-unpacme-key" }, false));
        Assert.Equal(LaunchMode.Lookup, LaunchModes.Resolve(new[] { "--lookup", HexKey }, false));
        Assert.Equal(LaunchMode.Submit, LaunchModes.Resolve(new[] { "--submit", "a.exe", "--service", "virustotal", "--yes" }, false));
        Assert.Equal("virustotal", LaunchModes.Value(new[] { "--submit", "a.exe", "--service", "virustotal" }, "--service"));
        Assert.Contains("--lookup <file|sha256>", LaunchModes.Problem(new[] { "--lookup" }));
        Assert.Contains("--submit <file>", LaunchModes.Problem(new[] { "--submit" }));
        Assert.Contains("cannot be used together", LaunchModes.Problem(new[] { "--lookup", "x", "--submit", "y" }));
    }

    private sealed class Rig : IDisposable
    {
        public readonly SamplesConfig Config = new() { VirusTotal = new VirusTotalConfig { Enabled = true } };
        public readonly RecordingApiClient Api;
        public readonly SampleSubmission Samples;
        public readonly List<Telemetry.BruceEvent> Events = new();

        public Rig(Func<ApiRequest, ApiResponse> answer)
        {
            Api = new RecordingApiClient(answer);
            Samples = new SampleSubmission(new SampleSubmissionOptions
            {
                Config = () => Config, Emit = Events.Add, Api = Api, Key = (_, _) => (Key, null), Background = false,
                Delay = (_, _) => Task.CompletedTask,
            });
        }

        public void Dispose() => Samples.Dispose();
    }

    private static ApiResponse Json(int status, string body) => new() { StatusCode = status, BodyText = body };

    [Fact]
    public void Submit_Refuses_While_Uploads_Are_Not_Allowed_And_Reads_No_File()
    {
        using var rig = new Rig(_ => Json(500, ""));
        var output = new StringWriter();
        int exit = SamplesCommandLine.Submit(rig.Samples, rig.Config, SampleService.VirusTotal, Path.Combine(_dir, "missing.exe"), yes: true,
            output, new StringReader(""));
        Assert.Equal(SamplesCommandLine.ExitNotSent, exit);
        Assert.Contains("allowUpload is false", output.ToString());
        Assert.Empty(rig.Api.Requests);
    }

    [Fact]
    public void Submit_Shows_The_File_Its_Size_Hash_Service_And_What_Is_Shared_And_A_No_Sends_Nothing()
    {
        using var rig = new Rig(_ => Json(500, ""));
        rig.Config.VirusTotal.AllowUpload = true;
        string text = "harmless program stand-in";
        string path = Path.Combine(_dir, "pick.exe");
        File.WriteAllText(path, text);
        string sha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

        var output = new StringWriter();
        int exit = SamplesCommandLine.Submit(rig.Samples, rig.Config, SampleService.VirusTotal, path, yes: false, output, new StringReader("no\n"));

        string shown = output.ToString();
        Assert.Equal(SamplesCommandLine.ExitNotSent, exit);
        Assert.Contains("Upload this file to VirusTotal?", shown);
        Assert.Contains("pick.exe", shown);
        Assert.Contains($"{text.Length} bytes", shown);
        Assert.Contains(sha, shown);
        Assert.Contains("www.virustotal.com", shown);
        Assert.Contains("can never be taken back", shown);
        Assert.Contains("Never upload documents, mail", shown);
        Assert.Contains("Cancelled. Nothing was sent.", shown);
        Assert.Empty(rig.Api.Requests);
        Assert.Empty(rig.Events);
    }

    [Fact]
    public void Submit_With_Yes_Uploads_And_Prints_The_Result()
    {
        using var rig = new Rig(r => r.Method == "POST"
            ? Json(200, "{\"data\":{\"type\":\"analysis\",\"id\":\"an-9\"}}")
            : r.Url.Contains("/analyses/")
                ? Json(200, "{\"data\":{\"attributes\":{\"status\":\"completed\",\"stats\":{\"malicious\":0,\"undetected\":50}}}}")
                : Json(404, ""));
        rig.Config.VirusTotal.AllowUpload = true;
        string path = Path.Combine(_dir, "yes.exe");
        File.WriteAllText(path, "harmless program stand-in");

        var output = new StringWriter();
        int exit = SamplesCommandLine.Submit(rig.Samples, rig.Config, SampleService.VirusTotal, path, yes: true, output, new StringReader(""));

        Assert.Equal(SamplesCommandLine.ExitNothingFound, exit);
        Assert.Equal("POST", rig.Api.Requests[0].Method);
        Assert.Contains("0 of 50 engines flag it as malicious", output.ToString());
        Assert.Contains("--submit --yes", Assert.Single(rig.Events).Message);
        Assert.DoesNotContain(Key, output.ToString());
    }

    [Fact]
    public void Lookup_Takes_A_Hash_Or_A_File_And_Sends_Only_The_Hash()
    {
        using var rig = new Rig(_ => Json(404, ""));
        var output = new StringWriter();
        Assert.Equal(SamplesCommandLine.ExitNothingFound, SamplesCommandLine.Lookup(rig.Samples, SampleService.VirusTotal, HexKey, output));
        Assert.Contains("Only the hash is sent", output.ToString());
        Assert.Contains("unknown, not clean", output.ToString());

        string path = Path.Combine(_dir, "look.exe");
        File.WriteAllText(path, "harmless program stand-in");
        Assert.Equal(SamplesCommandLine.ExitNothingFound, SamplesCommandLine.Lookup(rig.Samples, SampleService.VirusTotal, path, new StringWriter()));
        Assert.All(rig.Api.Requests, r => Assert.Equal(ApiBodyKind.None, r.Body.Kind));
        Assert.Equal(SamplesCommandLine.ExitNotSent, SamplesCommandLine.Lookup(rig.Samples, SampleService.VirusTotal, "not-a-hash-or-file", new StringWriter()));
        Assert.Equal(2, rig.Api.Requests.Count);
    }

    // ------------------------------------------------------------------ the doctor

    private static List<DoctorFinding> Doctor(SamplesConfig samples, (string? Key, string? Problem) key)
    {
        var config = new BruceConfig();
        config.ClampAndValidate();
        config.Integrations.Samples = samples;
        var context = new BruceEDR.AvBridgeExe.AvBridgeDoctorContext { ConfigPath = "x", Config = config, System = null! };
        return new BruceEDR.AvBridgeExe.SamplesCheck((_, _) => key).Run(context).ToList();
    }

    [Fact]
    public void The_Doctor_Says_Off_Ready_No_Key_And_Warns_When_Files_Can_Leave_The_PC()
    {
        var off = Doctor(new SamplesConfig(), (Key, null));
        Assert.All(off, f => Assert.Equal(DoctorLevel.Ok, f.Level));
        Assert.Contains(off, f => f.Text.Contains("VirusTotal is off"));

        var noKey = Doctor(new SamplesConfig { VirusTotal = new VirusTotalConfig { Enabled = true } }, (null, "no VirusTotal key is set"));
        var problem = Assert.Single(noKey, f => f.Level == DoctorLevel.Problem);
        Assert.Contains("--set-virustotal-key", problem.Fix);

        var ready = Doctor(new SamplesConfig { VirusTotal = new VirusTotalConfig { Enabled = true, AllowUpload = true } }, (Key, null));
        Assert.Contains(ready, f => f.Level == DoctorLevel.Ok && f.Text.Contains("VirusTotal is on and its API key can be read"));
        Assert.Contains(ready, f => f.Level == DoctorLevel.Warning && f.Text.Contains("allowUpload is true"));
        Assert.All(ready, f => Assert.DoesNotContain(Key, f.Text + f.Fix));

        var unpac = Doctor(new SamplesConfig { UnpacMe = new UnpacMeConfig { Enabled = true } }, (Key, null));
        Assert.Contains(unpac, f => f.Level == DoctorLevel.Info && f.Text.Contains("UnpacMe is switched on, but this version does not reach it"));
        Assert.Contains(unpac, f => f.Fix?.Contains("clear the configuration warning") == true);
    }
}
