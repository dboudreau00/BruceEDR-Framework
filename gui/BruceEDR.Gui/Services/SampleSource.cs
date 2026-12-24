using BruceEDR.Configuration;
using BruceEDR.Companions;
using System.IO;
using System.Text.Json;
using BruceEDR.Gui.ViewModels;
using BruceEDR.Hosting;
using BruceEDR.Security.Samples;
using BruceEDR.Security.Scan;

namespace BruceEDR.Gui.Services;

internal static class BridgeCommand
{
    internal static bool Installed => CompanionPassThrough.Find(CompanionNames.AvBridge, AppContext.BaseDirectory) != null;

    internal static T Run<T>(string config, params string[] arguments)
    {
        using var output = new StringWriter();
        var args = arguments.Concat(new[] { "--config", config, "--json" }).ToArray();
        CompanionPassThrough.Run(CompanionNames.AvBridge, args, output, TextReader.Null);
        try
        {
            return JsonSerializer.Deserialize<T>(output.ToString(), new JsonSerializerOptions(JsonSerializerDefaults.Web))
                ?? throw new InvalidOperationException("The antivirus bridge returned no result.");
        }
        catch (JsonException)
        {
            throw new InvalidOperationException("No usable response from the antivirus bridge. Check the AvBridge installation and permissions.");
        }
    }
}

internal sealed class SampleSource : ISampleSource
{
    private readonly Func<Composition?> _engine;

    private readonly string _config;
    public SampleSource(string config, Func<Composition?> engine) => (_config, _engine) = (config, engine);

    public SamplesConfig? Config() => BridgeCommand.Installed && _engine() is { } engine ? engine.Config.Integrations.Samples : null;

    public string WhyNoConfig => _engine() is not null && !BridgeCommand.Installed
        ? CompanionWords.BridgeMissing("Sample lookup") : ISampleSource.NoEngine;

    public (string Sha256, long Bytes)? Inspect(string path, long maxBytes)
    {
        if (ScanFiles.Problem(path, maxBytes, out long length) is not null) return null;
        string? sha = ScanFiles.Sha256(path, maxBytes);
        return sha is null ? null : (sha, length);
    }

    public Task<SampleReport> LookupAsync(SampleSubject subject, Action<string> say)
        => Task.Run(() => Request(subject, "--lookup", subject.Sha256));

    public Task<SampleReport> SubmitAsync(SampleService service, SampleSubject subject, Action<string> say)
        => service != SampleService.VirusTotal ? throw new InvalidOperationException("Service unavailable.")
         : Task.Run(() => Request(subject, "--submit", subject.FilePath, "--service", "virustotal", "--yes",
             "--confirmed-sha256", subject.Sha256));

    private SampleReport Request(SampleSubject subject, params string[] args)
    {
        if (_engine() is null) throw new InvalidOperationException("No engine runs in this app.");
        var r = BridgeCommand.Run<JsonElement>(_config, args);
        string Text(string name) => r.GetProperty(name).GetString() ?? "";
        if (!Enum.TryParse<SampleOutcome>(Text("state").Replace("-", ""), true, out var outcome))
            throw new InvalidOperationException("Unknown reply from the antivirus bridge.");
        return new SampleReport
        {
            Service = SampleService.VirusTotal, Sha256 = subject.Sha256, Outcome = outcome,
            Malicious = r.GetProperty("detections").GetInt32(), Suspicious = r.GetProperty("suspicious").GetInt32(),
            Answered = r.GetProperty("engines").GetInt32(), Label = Text("label"), Link = Text("link"),
            Detail = Text("message"), Uploaded = r.GetProperty("uploaded").GetBoolean(),
            PointsAdded = r.GetProperty("pointsAdded").GetInt32()
        };
    }
}
