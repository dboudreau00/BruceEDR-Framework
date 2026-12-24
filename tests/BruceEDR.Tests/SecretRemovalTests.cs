using BruceEDR;
using BruceEDR.Assistant;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>Passwords, tokens and user names must not leave the PC in a command line or in a reason that quotes one.</summary>
public sealed class SecretRemovalTests
{
    [Theory]
    [InlineData(@"net use Z: \\srv01\hr Summer2026! /user:CORP\alice.jones")]
    [InlineData(@"net user alice Summer2026! /add")]
    [InlineData(@"cmdkey /generic:TERMSRV/srv01 /user:alice /pass:Summer2026!")]
    [InlineData(@"psexec \\srv01 -u CORP\alice -p Summer2026! cmd")]
    [InlineData(@"curl -u alice:Summer2026! https://intranet.example/x")]
    [InlineData(@"mysql -u root -pSummer2026!")]
    [InlineData(@"sqlcmd -S srv01 -U sa -P Summer2026!")]
    [InlineData(@"schtasks /create /tn x /tr a.exe /ru alice /rp Summer2026!")]
    [InlineData(@"tool.exe --password Summer2026!")]
    [InlineData(@"tool.exe --password=Summer2026!")]
    [InlineData(@"tool.exe --token 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822c")]
    [InlineData(@"aws configure set aws_secret_access_key wJalrXUtnFEMI/K7MDENG/bPxRfiCYzRt9Qm2LkV")]
    [InlineData(@"powershell ConvertTo-SecureString 'Summer2026!' -AsPlainText -Force")]
    public void A_Password_On_A_Command_Line_Is_Removed(string line)
    {
        string redacted = IncidentDigest.Redact(line, true);

        foreach (string secret in new[] { "Summer2026!", "9f86d081884c", "wJalrXUtnFEMI" }) Assert.DoesNotContain(secret, redacted);
        Assert.Contains("[secret removed]", redacted);
        Assert.DoesNotContain("alice.jones", redacted);
        Assert.DoesNotContain(@"CORP\alice", redacted);
    }

    [Theory]
    [InlineData("git push -u origin main")]
    [InlineData("mkdir -p /tmp/build")]
    [InlineData("netstat -ano -p tcp")]
    [InlineData("ssh -p 2222 host.example")]
    [InlineData("sort -u names.txt")]
    [InlineData("docker run -u 1000:1000 alpine")]
    [InlineData("docker login -u ci --password-stdin")]
    [InlineData("curl -u ci https://intranet.example/x")]
    [InlineData("msiexec /passive /i setup.msi")]
    [InlineData("tool.exe --password --verbose")]
    [InlineData("tool.exe --token %API_TOKEN% --pwd $pw")]
    [InlineData("powershell ConvertTo-SecureString $env:PW -AsPlainText -Force")]
    [InlineData("net user alice /add")]
    [InlineData("net user alice /domain")]
    [InlineData(@"net use Z: \\srv01\hr /persistent:yes")]
    [InlineData("schtasks /create /tn x /tr a.exe /ru SYSTEM")]
    [InlineData(@"reg query HKLM\SYSTEM\CurrentControlSet\Control /v PassThrough")]
    public void An_Ordinary_Command_Line_Stays_As_It_Is(string line) => Assert.Equal(line, IncidentDigest.Redact(line, true));

    [Theory]
    [InlineData(@"""C:\Users\John Smith\AppData\Local\Temp\a.exe"" --run", @"""C:\Users\<user>\AppData\Local\Temp\a.exe"" --run")]
    [InlineData(@"C:\Users\John Smith\Desktop\a.exe", @"C:\Users\<user>\Desktop\a.exe")]
    public void A_Profile_Name_With_A_Space_Is_Removed_Whole(string line, string expected) =>
        Assert.Equal(expected, IncidentDigest.Redact(line, true));

    [Theory]
    [InlineData(0)]    // the token is quoted whole
    [InlineData(20)]   // the token is cut by the engine's 80 character quote
    [InlineData(1)]   // and by the limit on the reason as a whole
    public void A_Reason_That_Quotes_The_Command_Line_Carries_No_Secret(int padding)
    {
        const string token = "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a";
        string command = $"curl {new string('a', padding)} -H \"Authorization: Bearer {token}\" http://203.0.113.9/up";
        string quoted = command.Length <= 80 ? command : command[..80] + "...";
        string reason = $"[+40] Command line fetching a URL with a bare IP address [processName=curl.exe; commandLine={quoted}] {{T1105}}";
        if (padding == 1) reason = reason[..(reason.IndexOf("ghp_", StringComparison.Ordinal) is var at and >= 0 ? at + 12 : reason.Length)] + "...";

        string shown = IncidentDigest.Reason(reason, command);

        Assert.DoesNotContain("ghp_", shown);
        Assert.StartsWith("[+40] Command line fetching a URL with a bare IP address [processName=curl.exe; commandLine=curl ", shown);
    }

    [Fact]
    public void A_Reason_Keeps_File_Paths_Whole_And_Loses_A_Typed_Password()
    {
        const string path = @"[+40] Credential store read [filePath=C:\Users\bob\AppData\Local\Login Data]";
        Assert.Equal(path, IncidentDigest.Reason(path, "a.exe"));

        const string command = @"net use Z: \\srv01\hr Summer2026!";
        Assert.DoesNotContain("Summer2026", IncidentDigest.Reason($"[+10] Share mapped [commandLine={command}]", command));
    }
}
