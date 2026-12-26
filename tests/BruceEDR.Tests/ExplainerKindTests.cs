using BruceEDR.Assistant;
using BruceEDR.Detection;
using BruceEDR.Intel;
using Xunit;
using Kind = BruceEDR.Assistant.PretrainedTriageHarness.StepKind;

namespace BruceEDR.Tests;

/// <summary>
/// The built-in explainer picks fixed sentences by the kind of evidence, so the kind has to be right for every detection the product
/// ships. A new rule fails here until somebody has decided which sentences are true of it.
/// </summary>
public sealed class ExplainerKindTests
{
    private static readonly Dictionary<string, Kind> Expected = new()
    {
        ["lolbin-office-parent"] = Kind.Execution, ["lolbin-browser-parent"] = Kind.Execution,
        ["powershell-encoded-command"] = Kind.Execution, ["powershell-stealth-flags"] = Kind.Execution,
        ["powershell-download-cradle"] = Kind.Execution, ["certutil-remote-download"] = Kind.Execution,
        ["certutil-base64-decode"] = Kind.Execution, ["bitsadmin-transfer"] = Kind.Execution, ["mshta-remote-payload"] = Kind.Execution,
        ["regsvr32-remote-scriptlet"] = Kind.Execution, ["rundll32-suspicious-invocation"] = Kind.Execution,
        ["rundll32-no-export-argument"] = Kind.Execution, ["msbuild-from-user-writable-path"] = Kind.Execution,
        ["wmic-process-call-create"] = Kind.Execution, ["amsi-obfuscation-markers"] = Kind.Script, ["amsi-bypass-attempt"] = Kind.Protection,
        ["amsi-inmemory-execution-apis"] = Kind.Script, ["recovery-shadow-copies-deleted"] = Kind.Recovery,
        ["recovery-backup-catalog-deleted"] = Kind.Recovery, ["recovery-boot-repair-disabled"] = Kind.Recovery,
        ["uac-bypass-auto-elevate-hijack"] = Kind.Other, ["wmic-remote-xsl-script"] = Kind.Execution,
        ["certutil-arguments-on-a-renamed-program"] = Kind.Execution, ["system-process-name-masquerade"] = Kind.Other,

        ["browser-login-data-access"] = Kind.CredentialStore, ["browser-cookie-store-access"] = Kind.CredentialStore,
        ["firefox-credential-store-access"] = Kind.CredentialStore, ["chromium-local-state-key-access"] = Kind.CredentialStore,
        ["dpapi-master-key-access"] = Kind.CredentialStore, ["crypto-wallet-file-access"] = Kind.CredentialStore,
        ["lsass-handle-with-vm-read"] = Kind.Lsass, ["lsass-handle-with-write-or-inject"] = Kind.Lsass,
        ["registry-hive-dump-to-file"] = Kind.AccountStore, ["ntds-database-access"] = Kind.AccountStore,
        ["credential-file-on-disk"] = Kind.CredentialStore, ["credential-enumeration-utility"] = Kind.Other,
        ["keylogging-api-in-script"] = Kind.Script, ["chat-app-token-store-access"] = Kind.CredentialStore,
        ["browser-debugging-on-real-profile"] = Kind.Other, ["browser-debugging-from-user-folder"] = Kind.Other,

        ["run-key-write"] = Kind.Persistence, ["run-key-write-from-lolbin"] = Kind.Persistence, ["startup-folder-drop"] = Kind.Persistence,
        ["service-imagepath-write"] = Kind.Persistence, ["service-create-from-command-line"] = Kind.Persistence,
        ["ifeo-debugger-write"] = Kind.Persistence, ["scheduled-task-create-from-lolbin"] = Kind.Persistence,
        ["scheduled-task-xml-drop"] = Kind.Persistence, ["winlogon-hook-write"] = Kind.Persistence, ["appinit-dll-write"] = Kind.Persistence,
        ["com-hijack-user-hive"] = Kind.Persistence, ["system-dll-loaded-from-user-writable-folder"] = Kind.Other,
        ["wmi-event-subscription-persistence"] = Kind.Persistence, ["bits-job-notify-command"] = Kind.Persistence,
        ["defender-exclusion-added"] = Kind.Protection,

        ["dns-dynamic-dns-provider"] = Kind.Dns, ["dns-long-random-label"] = Kind.Dns, ["dns-consonant-run-dga"] = Kind.Dns,
        ["lolbin-nonstandard-port"] = Kind.NetworkContact, ["c2-framework-default-port"] = Kind.NetworkContact,
        ["tor-onion-resolution"] = Kind.Dns, ["paste-service-contact"] = Kind.NetworkContact, ["webhook-messaging-c2"] = Kind.NetworkExfil,
        ["named-pipe-c2-default"] = Kind.Other, ["named-pipe-remote-exec-service"] = Kind.Other, ["remote-access-tool-launched"] = Kind.Other,
        ["url-with-bare-ip-literal"] = Kind.NetworkContact, ["download-utility-to-user-writable-path"] = Kind.Other,

        ["archive-staged-in-temp"] = Kind.ArchiveStage, ["password-protected-archive-created"] = Kind.ArchiveStage,
        ["archive-utility-over-user-data"] = Kind.ArchiveStage, ["powershell-compress-collected-data"] = Kind.ArchiveStage,
        ["anonymous-file-drop-service"] = Kind.NetworkExfil, ["cloud-storage-upload-from-script"] = Kind.NetworkExfil,
        ["rclone-style-bulk-transfer"] = Kind.NetworkExfil, ["http-post-file-upload-from-lolbin"] = Kind.NetworkExfil,
        ["exfil-over-ftp-from-script-host"] = Kind.NetworkExfil, ["exfil-over-smtp-from-script-host"] = Kind.NetworkExfil,
        ["dns-hex-chunk-exfiltration"] = Kind.Dns, ["webdav-unc-egress"] = Kind.NetworkExfil,
        ["screen-and-clipboard-capture"] = Kind.Script, ["bulk-document-copy-to-staging"] = Kind.Other
    };

    private static IncidentStep Step(string title, IEnumerable<string> techniques, string values = "") => new()
    {
        Number = 1, Title = title, Points = 40, ScoreAfter = 40, Evidence = new[] { "+40 " + title + values },
        Techniques = techniques.ToArray(),
        Stage = techniques.Select(t => AttackCatalog.Lookup(t).Tactic).FirstOrDefault(t => t != "Unknown") ?? "Other"
    };

    [Fact]
    public void Every_shipped_rule_has_the_sentences_of_its_own_family()
    {
        var wrong = new List<string>();
        Assert.True(TeachingFixtures.ShippedRules().Rules.Count >= Expected.Count, "the shipped packs were not all loaded");
        foreach (var rule in TeachingFixtures.ShippedRules().Rules)
        {
            if (!Expected.TryGetValue(rule.Id, out var want)) { wrong.Add($"{rule.Id}: no expected kind"); continue; }
            // The values a reason quotes are the program's own words and must not change the answer.
            var step = Step(rule.Title, rule.Techniques, " [commandLine=x.exe lsass credential beacon dns archive command; path=outbound to]");
            var got = PretrainedTriageHarness.Classify(step);
            if (got != want) wrong.Add($"{rule.Id}: {got}, expected {want}");
        }
        Assert.True(wrong.Count == 0, string.Join(Environment.NewLine, wrong));
    }

    [Theory]
    [InlineData("Renamed or replaced 40 of the user's documents in 20 s", "T1486", "Ransom")]
    [InlineData("Renamed the user's documents within 40 s of vssadmin switching off Windows recovery (shadow copies, backups or boot repair)",
                "T1486,T1490", "Ransom")]
    [InlineData("Opened LSASS with memory-access rights (mask 0x1410)", "T1003.001", "Lsass")]
    [InlineData("DNS name 'x.example' has the shape of DNS tunnelling", "T1071.004,T1572", "Dns")]
    [InlineData("Outbound to 203.0.113.7:443 shortly after staging an archive of what it collected (collect, stage, send)", "T1041,T1567",
                "NetworkExfil")]
    [InlineData("Outbound to 203.0.113.7:443 from a flagged process", "T1071.001", "NetworkContact")]
    [InlineData("Created a named pipe matching a known C2 default: x", "T1071,T1021", "Other")]
    [InlineData("Modified a security policy key: x", "T1562.001", "Protection")]
    [InlineData("Wrote an autostart registry key: x", "T1547.001", "Persistence")]
    public void The_engine_s_own_reasons_have_the_right_kind(string reason, string techniques, string kind)
        => Assert.Equal(kind, PretrainedTriageHarness.Classify(Step(reason, techniques.Split(','))).ToString());

    [Theory]
    [InlineData("teacher")]
    [InlineData("soc")]
    [InlineData("network")]
    [InlineData("executive")]
    [InlineData("mom")]
    public void A_ransomware_detection_is_explained_as_one_and_not_as_password_theft(string persona)
    {
        var c = new IncidentCase
        {
            Key = "k", ProcessName = "locker.exe", Pid = 1, State = "Would contain", Score = 80, PeakScore = 80, ContainAt = 70, MonitorOnly = true,
            Steps = new[] { Step("Renamed or replaced 40 of the user's documents in 20 s", new[] { "T1486" }) }
        };

        var n = Narration.Parse(PretrainedTriageHarness.Render(c, Personas.Get(persona)));

        Assert.Contains("ransomware", n.Headline, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("renamed", n.Impact, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("backups", string.Join(" ", n.Next));
        Assert.DoesNotContain("password", n.Headline + n.Impact + string.Join(" ", n.Next), StringComparison.OrdinalIgnoreCase);
    }
}
