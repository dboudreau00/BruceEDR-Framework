using BruceEDR.Api;
using BruceEDR.Assistant;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>3.11.2 hotfix: digest redaction, curl export, request body path and bounded stream reads.</summary>
public sealed class Hotfix3112GuiTests : IDisposable
{
    private readonly List<string> _dirs = new();

    public void Dispose()
    {
        foreach (var d in _dirs) { try { Directory.Delete(d, recursive: true); } catch { } }
    }

    private string TempDir()
    {
        string d = Path.Combine(Path.GetTempPath(), "bruce-3112-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        _dirs.Add(d);
        return d;
    }

    [Fact]
    public void A_secret_that_appears_twice_is_redacted_both_times()
    {
        string key = "AKIA" + "Q7R2TZ5WX9KD3LMN";
        string redacted = IncidentDigest.Redact($"set AWS_ACCESS_KEY_ID={key} && echo {key} > out.txt", true);
        Assert.DoesNotContain(key, redacted);
        Assert.Equal(2, System.Text.RegularExpressions.Regex.Matches(redacted, @"\[secret removed\]").Count);
    }

    [Fact]
    public void Curl_export_uses_url_and_form_string_and_masks_a_secret_named_query_value()
    {
        var request = new ApiRequest
        {
            Name = "q",
            Method = "POST",
            Url = "https://api.example.com/v1/items?id=7&api_key=hunter2hunter2",
            Body = new ApiBody
            {
                Kind = ApiBodyKind.Multipart,
                Form = new[] { ApiKeyValue.Of("note", "@/etc/passwd") }
            }
        };

        string curl = ApiExporters.ToCurl(request);

        Assert.Contains("--url ", curl, StringComparison.Ordinal);
        Assert.Contains("--form-string ", curl, StringComparison.Ordinal);
        Assert.DoesNotContain(" -F ", curl, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2hunter2", curl, StringComparison.Ordinal);
        Assert.Contains("id=7", curl, StringComparison.Ordinal);
    }

    [Fact]
    public void A_drive_relative_body_path_is_rejected_and_a_valid_one_returns_the_resolved_path()
    {
        string root = TempDir();
        File.WriteAllBytes(Path.Combine(root, "payload.bin"), new byte[] { 1 });

        string? drive = ApiClient.ValidateBodyFilePath(@"C:payload.bin", root, out string none);
        Assert.NotNull(drive);
        Assert.Equal("", none);
        Assert.NotNull(ApiClient.ValidateBodyFilePath(@"\payload.bin", root, out _));

        Assert.Null(ApiClient.ValidateBodyFilePath("payload.bin", root, out string resolved));
        Assert.Equal(Path.GetFullPath(Path.Combine(root, "payload.bin")), resolved);

        // The body is read from the resolved path, not from the relative text.
        var request = new ApiRequest { Body = new ApiBody { Kind = ApiBodyKind.File, FilePath = "payload.bin" } };
        var policy = new ApiSafetyPolicy { FileBodyRoot = root };
        Assert.True(ApiClient.TryBuildBody(request, "b", policy, out var payload, out _, out string error), error);
        Assert.Equal(new byte[] { 1 }, payload);
    }

    [Fact]
    public async Task The_bounded_stream_stops_at_the_cap_and_says_so()
    {
        var data = new byte[100];
        using var over = new ApiClient.BoundedReadStream(new MemoryStream(data), 40);
        var buf = new byte[64];
        int total = 0, n;
        while ((n = await over.ReadAsync(buf.AsMemory())) > 0) total += n;
        Assert.Equal(40, total);
        Assert.True(over.Exceeded);

        using var exact = new ApiClient.BoundedReadStream(new MemoryStream(data, 0, 40), 40);
        total = 0;
        while ((n = exact.Read(buf, 0, buf.Length)) > 0) total += n;
        Assert.Equal(40, total);
        Assert.False(exact.Exceeded);
    }
}
