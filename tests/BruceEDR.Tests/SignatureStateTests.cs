using BruceEDR.Security;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The signature check has to agree with Windows, and has to tell "nobody signed this" from "this could not be
/// verified". 3.4.6 passed WTD_SAFER_FLAG to WinVerifyTrust, which rejected the chain of every ESET binary on a PC
/// where Windows reports them valid, and the baseline scan then listed the user's antivirus as "unsigned".
/// Everything here only reads files; nothing is run.
/// </summary>
public sealed class SignatureStateTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-sig-" + Guid.NewGuid().ToString("N"));

    public SignatureStateTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void WinVerifyTrust_is_asked_the_way_Windows_asks_it_without_the_Software_Restriction_Policy_flag()
    {
        const uint SaferFlag = 0x100, RevocationCheckNone = 0x10;
        Assert.Equal(RevocationCheckNone, AuthenticodeVerifier.ProviderFlags(checkRevocation: false));
        Assert.Equal(0u, AuthenticodeVerifier.ProviderFlags(checkRevocation: true) & SaferFlag);
    }

    [Fact]
    public void A_file_that_is_not_there_could_not_be_verified_and_is_not_called_unsigned()
    {
        string gone = Path.Combine(_dir, "gone.exe");
        Assert.Equal((SignatureState.Unverified, (string?)null), AuthenticodeVerifier.Inspect(gone));
        var standing = ImageStanding.Of(0, gone);
        Assert.False(standing.Signed);
        Assert.Equal("signature could not be verified", standing.Describe());
    }

    [Fact]
    public void A_file_nobody_signed_is_unsigned()
    {
        string text = Path.Combine(_dir, "notes.txt");
        File.WriteAllText(text, "not a program");
        Assert.Equal((SignatureState.NotSigned, (string?)null), AuthenticodeVerifier.Inspect(text));

        // The test assembly is a program nobody signed.
        string self = Path.Combine(AppContext.BaseDirectory, "BruceEDR.Tests.dll");
        Assert.Equal(SignatureState.NotSigned, AuthenticodeVerifier.Inspect(self).State);
    }

    [Fact]
    public void A_signed_file_whose_bytes_were_changed_is_unverified_not_unsigned()
    {
        // The .NET host running these tests is signed by Microsoft; a copy with one byte changed still carries that
        // signature, and it no longer matches.
        string? host = Environment.ProcessPath;
        if (host is null || AuthenticodeVerifier.Inspect(host).State != SignatureState.Signed) return;

        string copy = Path.Combine(_dir, "tampered.exe");
        var bytes = File.ReadAllBytes(host);
        bytes[bytes.Length / 3] ^= 0xFF;
        File.WriteAllBytes(copy, bytes);

        var (state, publisher) = AuthenticodeVerifier.Inspect(copy);
        Assert.Equal(SignatureState.Unverified, state);
        Assert.Null(publisher);
        Assert.Null(AuthenticodeVerifier.PublisherOf(copy));
    }

    [Fact]
    public void The_antivirus_on_this_PC_verifies_as_Windows_says_it_does()
    {
        // Read-only, against what is installed here: every ESET binary that Windows reports validly signed was
        // "unsigned" to 3.4.6. On a machine without ESET there is nothing to compare.
        const string Eset = @"C:\Program Files\ESET\ESET Security";
        if (!Directory.Exists(Eset)) return;
        var wrong = Directory.GetFiles(Eset, "*.exe")
            .Select(f => (File: Path.GetFileName(f), Result: AuthenticodeVerifier.Inspect(f)))
            .Where(r => r.Result.State != SignatureState.Signed || r.Result.Publisher?.StartsWith("ESET", StringComparison.OrdinalIgnoreCase) != true)
            .Select(r => $"{r.File}: {r.Result.State} {r.Result.Publisher}")
            .ToArray();
        Assert.True(wrong.Length == 0, string.Join("; ", wrong));
    }

    [Fact]
    public void A_check_that_failed_is_shown_differently_from_no_signature()
    {
        var failed = new BaselineEntry { ProcessName = "ecls.exe", DisplayName = "ESET", ImagePath = @"C:\Program Files\ESET\ecls.exe", SignatureUnverified = true };
        var none = new BaselineEntry { ProcessName = "tool.exe", DisplayName = "Tool", ImagePath = @"C:\Tools\tool.exe" };
        Assert.Equal("signature could not be verified", failed.SignatureSummary);
        Assert.Equal("unsigned", none.SignatureSummary);

        Assert.Equal("signature could not be verified", new ImageStanding(false, "", true, false, @"C:\x.exe", SignatureUnverified: true).Describe());
        Assert.Equal("unsigned", new ImageStanding(false, "", true, false, @"C:\x.exe").Describe());
    }
}
