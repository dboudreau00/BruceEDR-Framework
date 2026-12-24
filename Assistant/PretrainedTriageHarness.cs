using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using BruceEDR.Detection;
using BruceEDR.Intel;

namespace BruceEDR.Assistant;

/// <summary>
/// Deterministic offline explainer implementing <see cref="ITriageGenerator"/>: fixed text templates
/// picked by the kind of evidence in each step. Nothing is trained, and the class name is historical.
/// Applies the exact persona rubrics (<see cref="Personas.Instructions(Persona)"/>) locally so
/// offline lab VMs, smoke tests, and air-gapped analysts get persona-authentic explanations
/// ("Teacher", "Mom", "SOC analyst", "Network security engineer", "Executive") with zero API key.
/// </summary>
public sealed class PretrainedTriageHarness : ITriageGenerator
{
    private static readonly Regex PointsPrefix = new(@"^[+-]?\d+\s+", RegexOptions.CultureInvariant);

    public Task<TriageResult> GenerateAsync(TriageRequest request, Action<string> onText, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(onText);

        if (ct.IsCancellationRequested)
            return Task.FromCanceled<TriageResult>(ct);

        string text = Render(request.Incident, request.Persona, request.Redact);
        foreach (string line in text.Split('\n'))
        {
            ct.ThrowIfCancellationRequested();
            onText(line + "\n");
        }

        string trimmed = text.TrimEnd('\n');
        return Task.FromResult(new TriageResult(trimmed, Refused: false, StopReason: "pretrained", Error: ""));
    }

    public static string Render(IncidentCase c, Persona persona, bool redact = true)
    {
        string id = persona.Id;
        var sb = new StringBuilder(1024);

        sb.Append("HEADLINE: ").AppendLine(BuildHeadline(c, id, redact));
        foreach (var step in c.Steps)
        {
            sb.Append(CultureInfo.InvariantCulture, $"STEP {step.Number}: ")
              .AppendLine(BuildStep(c, step, id, redact));
        }
        sb.Append("IMPACT: ").AppendLine(BuildImpact(c, id, redact));
        foreach (string next in BuildNext(c, id, redact))
        {
            sb.Append("NEXT: ").AppendLine(next);
        }
        return sb.ToString().TrimEnd();
    }

    private enum StepKind
    {
        Execution,
        Script,
        Lsass,
        CredentialStore,
        KernelRefusal,
        CrossProcess,
        ArchiveStage,
        Persistence,
        NetworkExfil,
        Beacon,
        Dns,
        StaticOrMemory,
        TrustDiscount,
        Other
    }

    private static StepKind Classify(IncidentStep step)
    {
        // A trust line that took nothing off has no negative points, so a step of that line alone is known by its words.
        if (step.Points < 0 || (step.Points == 0 && step.Title.StartsWith(IncidentCase.TrustLine, StringComparison.Ordinal))) return StepKind.TrustDiscount;
        string joined = (step.Title + " " + string.Join(" ", step.Evidence)).ToLowerInvariant();
        var techs = step.Techniques;

        if (joined.Contains("kernel refused")) return StepKind.KernelRefusal;
        if (joined.Contains("lsass") || techs.Any(t => t.StartsWith("T1003", StringComparison.OrdinalIgnoreCase)))
            return StepKind.Lsass;
        if (joined.Contains("credential") || joined.Contains("login data") || joined.Contains("cookies") ||
            joined.Contains("local state") || joined.Contains("wallet") || joined.Contains("leveldb") ||
            techs.Any(t => t.StartsWith("T1555", StringComparison.OrdinalIgnoreCase) || t.StartsWith("T1539", StringComparison.OrdinalIgnoreCase)))
            return StepKind.CredentialStore;
        // A beacon is many connections at a steady rhythm, which is not the same lesson as one upload.
        if (joined.Contains("median cadence") || joined.Contains("check-in") || joined.Contains("beacon"))
            return StepKind.Beacon;
        // The engine words its exfil reason "Outbound to <endpoint> shortly after staging an archive",
        // so it names an archive too. The connection is what the step is about: ask this before the
        // archive test below, or the step that sends the data out is explained as the one that packed it.
        if (joined.Contains("outbound to") ||
            techs.Any(t => t.StartsWith("T1041", StringComparison.OrdinalIgnoreCase) || t.StartsWith("T1567", StringComparison.OrdinalIgnoreCase) || t.StartsWith("T1048", StringComparison.OrdinalIgnoreCase)))
            return StepKind.NetworkExfil;
        if (joined.Contains("archive") || joined.Contains("staging") || joined.Contains("compress") ||
            techs.Any(t => t.StartsWith("T1560", StringComparison.OrdinalIgnoreCase) || t.StartsWith("T1074", StringComparison.OrdinalIgnoreCase)))
            return StepKind.ArchiveStage;
        if (joined.Contains("outbound") || joined.Contains("beacon") || joined.Contains("upload") ||
            joined.Contains("exfil") || joined.Contains("ftp") || joined.Contains("smtp") ||
            techs.Any(t => t.StartsWith("T1041", StringComparison.OrdinalIgnoreCase) || t.StartsWith("T1567", StringComparison.OrdinalIgnoreCase) || t.StartsWith("T1048", StringComparison.OrdinalIgnoreCase)))
            return StepKind.NetworkExfil;
        if (joined.Contains("dns") || joined.Contains("domain") || joined.Contains("dga") ||
            techs.Any(t => t.StartsWith("T1568", StringComparison.OrdinalIgnoreCase) || t.Equals("T1071.004", StringComparison.OrdinalIgnoreCase)))
            return StepKind.Dns;
        if (joined.Contains("autostart") || joined.Contains("run key") || joined.Contains("startup") ||
            joined.Contains("scheduled task") || joined.Contains("tasks") || joined.Contains("service") ||
            joined.Contains("ifeo") || joined.Contains("clsid") || joined.Contains("winlogon") ||
            string.Equals(step.Stage, "Persistence", StringComparison.OrdinalIgnoreCase))
            return StepKind.Persistence;
        if (joined.Contains("amsi") || joined.Contains("script") || joined.Contains("obfuscated"))
            return StepKind.Script;
        if (joined.Contains("injection-capable") || joined.Contains("opened pid") ||
            techs.Any(t => t.StartsWith("T1055", StringComparison.OrdinalIgnoreCase)))
            return StepKind.CrossProcess;
        if (joined.Contains("memory ioc") || joined.Contains("pe ") || joined.Contains("packer") || joined.Contains("hash"))
            return StepKind.StaticOrMemory;
        if (string.Equals(step.Stage, "Execution", StringComparison.OrdinalIgnoreCase) ||
            joined.Contains("spawned") || joined.Contains("command") || joined.Contains("lolbin") || joined.Contains("powershell"))
            return StepKind.Execution;

        return StepKind.Other;
    }

    /// <summary>
    /// What is odd about the DNS name a step is about. Dynamic DNS (a provider that lets anyone point a free name at an
    /// address they control) and a generated name (a program inventing names to find its server) are different things,
    /// and the pack's own descriptions keep them apart, so the explainer must too. A step can carry more than one.
    /// </summary>
    [Flags]
    private enum DnsFlavour { None = 0, Dynamic = 1, Generated = 2, Tunnel = 4 }

    private static DnsFlavour DnsFlavourOf(IncidentStep step)
    {
        string t = (step.Title + " " + string.Join(" ", step.Evidence)).ToLowerInvariant();
        var f = DnsFlavour.None;
        if (t.Contains("dynamic-dns") || t.Contains("dynamic dns")) f |= DnsFlavour.Dynamic;
        if (t.Contains("algorithmically generated") || t.Contains("consonant run") || t.Contains("long single label")) f |= DnsFlavour.Generated;
        // "dynamic-DNS or tunnelling provider" is the title of the dynamic-DNS rule, so the word alone proves nothing.
        if (t.Contains("shape of dns tunnelling") || t.Contains("long hex chunk")) f |= DnsFlavour.Tunnel;
        return f;
    }

    private static string DnsLesson(DnsFlavour f)
    {
        var parts = new List<string>(3);
        if (f.HasFlag(DnsFlavour.Dynamic))
            parts.Add("Dynamic DNS is a service that points a free, easy-to-change name at whatever address the owner chooses, so an attacker can move their server and keep the same name. Home labs and developers use it too, so check who owns the name and whether this computer has looked it up before.");
        if (f.HasFlag(DnsFlavour.Generated))
            parts.Add("A name that looks generated is how some malware finds its server when fixed addresses get blocked (a domain generation algorithm, or DGA). Real cloud and CDN names can look random too, so one hit is a lead, not proof.");
        if (f.HasFlag(DnsFlavour.Tunnel))
            parts.Add("A long, encoded-looking label can be data hidden inside a DNS name (DNS tunnelling), because DNS is rarely blocked.");
        return parts.Count > 0
            ? string.Join(" ", parts)
            : "Check whether this computer has looked the name up before and who owns it; command-and-control servers often sit behind names nothing else on the machine uses.";
    }

    private static string FriendlyAppName(string processName)
    {
        string lower = (processName ?? "").Trim().ToLowerInvariant();
        return lower switch
        {
            "powershell.exe" or "pwsh.exe" or "cmd.exe" => "a built-in Windows command tool",
            "wscript.exe" or "cscript.exe" or "mshta.exe" => "a Windows script helper",
            "rundll32.exe" or "regsvr32.exe" => "a Windows system helper",
            "notepad.exe" => "the Notepad text app",
            "winword.exe" => "a Word document",
            "excel.exe" => "an Excel spreadsheet",
            _ => "an unfamiliar program"
        };
    }

    private static string CleanField(string? value, bool redact)
    {
        string raw = IncidentDigest.Redact(value ?? "", redact);
        if (raw.Length == 0) return raw;
        var buf = new char[raw.Length];
        for (int i = 0; i < raw.Length; i++)
            buf[i] = char.IsControl(raw[i]) ? ' ' : raw[i];
        return new string(buf).Trim();
    }

    private static string BuildHeadline(IncidentCase c, string personaId, bool redact)
    {
        bool hasCreds = c.Steps.Any(s => Classify(s) is StepKind.CredentialStore or StepKind.Lsass or StepKind.KernelRefusal);
        bool hasExfil = c.RemoteEndpoints.Count > 0 || c.Steps.Any(s => Classify(s) == StepKind.NetworkExfil);
        bool hasStage = c.StagedArchives.Count > 0 || c.Steps.Any(s => Classify(s) == StepKind.ArchiveStage);
        bool hasPersist = c.Steps.Any(s => Classify(s) == StepKind.Persistence);
        string proc = string.IsNullOrWhiteSpace(c.ProcessName) ? "Suspicious process" : CleanField(c.ProcessName, redact);

        return personaId switch
        {
            "mom" => hasCreds && hasExfil
                ? "A sneaky program reached for saved passwords and tried sending them out"
                : hasCreds
                    ? "A suspicious program tried peeking into saved sign-in details"
                    : hasPersist
                        ? "A program tried hiding a startup shortcut so it could return later"
                        : "BruceEDR spotted a program acting in an unsafe, unusual way",

            "executive" => hasCreds && (hasExfil || hasStage)
                ? "Automated credential theft and data staging detected on endpoint"
                : hasCreds
                    ? "Unauthorized credential access attempt detected on endpoint"
                    : hasPersist
                        ? "Unauthorized system persistence attempt detected on endpoint"
                        : $"Suspicious endpoint activity flagged on {proc}",

            "network" => hasExfil
                ? $"{proc} triggered outbound egress alerts after host-side staging"
                : c.Domains.Count > 0
                    ? $"{proc} generated suspicious DNS resolution activity during alert"
                    : $"{proc} triggered host-local threat detections with no recorded egress",

            "soc" => hasCreds && hasExfil
                ? $"{proc} executed credential access and outbound exfiltration chain ({c.State})"
                : hasCreds
                    ? $"{proc} attempted credential harvesting reaching score {c.Score} ({c.State})"
                    : $"{proc} escalated to {c.State} at score {c.Score} across {c.Steps.Count} step(s)",

            _ => hasCreds && (hasStage || hasExfil)
                ? $"{proc} chained suspicious execution, credential access, and data staging"
                : $"{proc} triggered {c.Steps.Count} correlated security signal(s) on Windows"
        };
    }

    private static string BuildStep(IncidentCase c, IncidentStep step, string personaId, bool redact)
    {
        var kind = Classify(step);
        string rawSummary = CleanEvidence(step, redact);
        string techList = step.Techniques.Count > 0
            ? string.Join(", ", step.Techniques.Take(4))
            : "behavioral heuristic";
        string firstTechName = step.Techniques.Count > 0
            ? AttackCatalog.Lookup(step.Techniques[0]).Name
            : step.Stage;

        return personaId switch
        {
            "mom" => BuildMomStep(c, kind),
            "executive" => BuildExecutiveStep(kind, step),
            "network" => BuildNetworkStep(c, step, kind, rawSummary, redact),
            "soc" => BuildSocStep(c, step, techList, rawSummary, redact),
            _ => BuildTeacherStep(c, step, kind, firstTechName, rawSummary),
        };
    }

    private static string BuildMomStep(IncidentCase c, StepKind kind)
    {
        string app = FriendlyAppName(c.ProcessName);
        return kind switch
        {
            StepKind.Execution =>
                $"First, {app} started running hidden instructions in the background without asking you.",
            StepKind.Script =>
                "It used scrambled wording to hide what it was doing, much like writing a note in secret code.",
            StepKind.Lsass =>
                "Next, it tried reaching into Windows's own sign-in memory, like trying to copy the master key while the front door is unlocked.",
            StepKind.CredentialStore =>
                "It opened the private drawer where web browsers or chat apps keep saved passwords and sign-in cookies.",
            StepKind.KernelRefusal =>
                "It tried opening your saved password drawer, but BruceEDR's guard at the door blocked its hand before anything could be read.",
            StepKind.CrossProcess =>
                "It tried reaching inside another running program to hide behind a familiar name.",
            StepKind.ArchiveStage =>
                "Then it packed files into a temporary bundle, like stuffing copies of paperwork into a mailing envelope by the door.",
            StepKind.Persistence =>
                "It tried leaving a hidden spare key in Windows startup settings so it could wake back up after a restart.",
            StepKind.NetworkExfil =>
                c.StagedArchives.Count > 0
                    ? "After that, it tried connecting over the internet to hand that bundle off to an outside server."
                    : "After that, it tried connecting over the internet to an outside server.",
            StepKind.Beacon =>
                "It kept calling the same outside address again and again at a steady beat, like checking a mailbox for instructions.",
            StepKind.Dns =>
                "It looked up an unusual internet address to find out where its outside controller was waiting.",
            StepKind.StaticOrMemory =>
                "BruceEDR inspected the program closely and noticed hidden tools commonly used by password-stealing software.",
            StepKind.TrustDiscount =>
                "BruceEDR noted that the program itself carried a real publisher signature, so it weighed all the actions carefully before deciding.",
            _ =>
                $"The program took another unusual step that raised BruceEDR's concern level further."
        };
    }

    private static string BuildTeacherStep(IncidentCase c, IncidentStep step, StepKind kind, string firstTechName, string rawSummary)
    {
        string delta = step.Points >= 0 ? $"+{step.Points}" : step.Points.ToString(CultureInfo.InvariantCulture);
        return kind switch
        {
            StepKind.Execution =>
                $"The process launched with suspicious execution traits ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Attackers use built-in shells like PowerShell (Windows's automation command tool) so they do not have to drop a brand-new program first.",
            StepKind.Script =>
                $"Windows's script scanner surfaced concealed or downloader script code ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Obfuscation scrambles text to slip past simple keyword checks, which is why BruceEDR inspects the decoded script behavior.",
            StepKind.Lsass =>
                $"The process opened LSASS (the Windows security service that holds active sign-in secrets in memory), adding {delta} points (total {step.ScoreAfter}). Attackers read LSASS to steal active account credentials without knowing the user's password.",
            StepKind.CredentialStore =>
                $"The process accessed a saved credential or token file ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Only the browser or app that owns that store should read it; another program opening it is a classic infostealer clue.",
            StepKind.KernelRefusal =>
                $"BruceEDR's kernel driver intercepted and refused access to a guarded credential store ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Even though the read failed, the attempt proves the process tried to harvest saved secrets.",
            StepKind.ArchiveStage =>
                $"The process created a compressed archive in a writable staging folder ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Attackers bundle stolen files into one zip in Temp so they can upload everything in a single quick connection.",
            StepKind.Persistence =>
                $"The process modified a startup or service registration ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Persistence (planting a hook that runs automatically at boot or sign-in) lets malware survive a reboot.",
            StepKind.NetworkExfil =>
                $"The process opened an outbound network connection ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). " +
                (step.Evidence.Any(e => e.Contains("staging an archive", StringComparison.OrdinalIgnoreCase))
                    ? $"It came shortly after an archive was staged, which is the collect, stage, exfiltrate pattern: this connection is the moment the data could leave ({firstTechName})."
                    : $"Notice how BruceEDR connects earlier local clues with outbound traffic to spot data exfiltration ({firstTechName})."),
            StepKind.Beacon =>
                $"The process kept contacting the same address at a steady rhythm ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Malware \"beacons\" like this to ask its operator for orders, and a little random delay (jitter) is meant to hide the rhythm. Update checkers and telemetry agents look the same, so check who owns the destination and whether this program should be talking to it.",
            StepKind.Dns =>
                $"The process looked up an unusual domain name ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). {DnsLesson(DnsFlavourOf(step))}",
            StepKind.TrustDiscount when step.Points == 0 =>
                $"The executable is signed by a publisher on your trusted-publisher list, but a signature does not excuse what the rules found, so nothing came off the score (still {step.ScoreAfter}). A valid signature lowers noise on benign tools without excusing high-scoring attack chains.",
            StepKind.TrustDiscount =>
                $"BruceEDR applied a trust offset ({delta} points, score now {step.ScoreAfter}) because the executable is signed by a publisher on your trusted-publisher list. A valid signature lowers noise on benign tools without excusing high-scoring attack chains.",
            _ =>
                $"BruceEDR recorded {firstTechName} evidence ({rawSummary}), changing the risk score by {delta} to {step.ScoreAfter}. Correlating each step in sequence helps separate real multi-stage attacks from isolated admin activity."
        };
    }

    private static string BuildSocStep(IncidentCase c, IncidentStep step, string techList, string rawSummary, bool redact)
    {
        string proc = CleanField(c.ProcessName, redact);
        string lineage = c.Lineage.Count > 1 ? CleanField(string.Join(" > ", c.Lineage), redact) : $"{proc} (pid {c.Pid})";
        string delta = step.Points >= 0 ? $"+{step.Points}" : step.Points.ToString(CultureInfo.InvariantCulture);
        return $"[{step.Stage} | {techList}] {proc} (pid {c.Pid}, chain: {lineage}) scored {delta} -> {step.ScoreAfter}/{c.ContainAt}: {rawSummary}.";
    }

    private static string BuildNetworkStep(IncidentCase c, IncidentStep step, StepKind kind, string rawSummary, bool redact)
    {
        return kind switch
        {
            StepKind.NetworkExfil =>
                $"Outbound transport activity recorded ({rawSummary}), pushing score to {step.ScoreAfter}; correlate destination IP:port against firewall/proxy session logs and byte-volume spikes.",
            StepKind.Beacon =>
                $"Periodic connections to one destination ({rawSummary}), score {step.ScoreAfter}; look for the same interval and byte sizes in proxy or NetFlow logs, and check the destination's owner and age before blocking it, because update checkers keep the same rhythm.",
            StepKind.Dns when DnsFlavourOf(step).HasFlag(DnsFlavour.Dynamic) =>
                $"Lookup of a dynamic-DNS name ({rawSummary}), score {step.ScoreAfter}; check who owns the provider zone, how old the record is and its TTL, and whether any other host resolved the name.",
            StepKind.Dns =>
                $"DNS resolution anomaly observed ({rawSummary}), score {step.ScoreAfter}; inspect recursive resolver logs for NXDOMAIN bursts, TXT/hex labels, or low-TTL answers.",
            StepKind.ArchiveStage =>
                $"Host-local archive staging ({rawSummary}) raised score to {step.ScoreAfter}; no wire traffic in this step itself, but it typically precedes outbound HTTP POST, TLS, or cloud-storage egress.",
            _ => c.RemoteEndpoints.Count == 0 && c.Domains.Count == 0
                ? $"Host-local telemetry ({step.Stage}: {rawSummary}) moved score to {step.ScoreAfter}; zero network endpoints or DNS queries were recorded on this incident."
                : $"Host-side precursor ({step.Stage}: {rawSummary}) moved score to {step.ScoreAfter} alongside recorded endpoint/DNS activity ({ SummarizeNet(c, redact) })."
        };
    }

    private static string BuildExecutiveStep(StepKind kind, IncidentStep step)
    {
        return kind switch
        {
            StepKind.Execution or StepKind.Script =>
                "An automated command tool ran concealed instructions that normal office workflows do not use.",
            StepKind.Lsass or StepKind.CredentialStore =>
                "The program attempted to access stored employee sign-ins or browser session tokens.",
            StepKind.KernelRefusal =>
                "BruceEDR's kernel guard blocked an unauthorized attempt to read protected credential files.",
            StepKind.ArchiveStage =>
                "The program packaged local data into a temporary archive to prepare it for transfer.",
            StepKind.Persistence =>
                "The program attempted to register itself to restart automatically on the workstation.",
            StepKind.NetworkExfil or StepKind.Dns =>
                "The program initiated external network communication consistent with sending data off-host.",
            StepKind.Beacon =>
                "The program repeatedly contacted the same outside address on a regular schedule, which is how remote-control software checks in for instructions.",
            StepKind.TrustDiscount =>
                "BruceEDR verified vendor code-signing credentials while continuing to evaluate behavioral risk.",
            _ =>
                $"Endpoint monitoring logged an elevated risk indicator during {step.Stage.ToLowerInvariant()} activity."
        };
    }

    private static string BuildImpact(IncidentCase c, string personaId, bool redact)
    {
        bool hasCreds = c.Steps.Any(s => Classify(s) is StepKind.CredentialStore or StepKind.Lsass);
        bool kernelBlockedOnly = !hasCreds && c.Steps.Any(s => Classify(s) == StepKind.KernelRefusal);
        bool hasExfil = c.RemoteEndpoints.Count > 0 || c.Steps.Any(s => Classify(s) == StepKind.NetworkExfil);
        string proc = CleanField(c.ProcessName, redact);

        if (c.IsReplay)
        {
            return personaId switch
            {
                "mom" => "Nothing on your real computer was touched. This was a safe practice recording showing how BruceEDR spots password thieves.",
                "executive" => "No live company assets were exposed because this alert came from a controlled training replay rather than live workstation activity.",
                "network" => "Training replay only (no live packet egress occurred on this host); in a live incident the simulated chain risks credential and archive exfiltration.",
                "soc" => $"Replay simulation ({CleanField(c.Source, redact)}): zero live host exposure; simulated chain reached score {c.Score} ({c.State}) demonstrating credential/exfil detection.",
                _ => "Because this is a training replay, no real files or accounts were harmed, though in real life this pattern puts saved sign-ins and staged data at risk."
            };
        }

        // Ended, suspended or released: who did it matters more than the mode, and none of it is automatic containment.
        if (IncidentDigest.Outcome(c) is { Length: > 0 } outcome)
        {
            string sentence = char.ToUpperInvariant(outcome[0]) + outcome[1..] + ".";
            return personaId switch
            {
                "mom" => $"{sentence} Anything it reached before that may have been seen, so keep an eye on your saved accounts.",
                "executive" => $"{sentence} What {proc} reached before that (score {c.Score}/{c.ContainAt}) still needs review.",
                "network" => $"{sentence} " + (hasExfil
                    ? "It had contacted external endpoints, so that earlier traffic warrants proxy review."
                    : "No external network egress was recorded."),
                "soc" => $"Posture '{c.State}' (score {c.Score}, peak {c.PeakScore}, threshold {c.ContainAt}): {outcome}.",
                _ => $"{sentence} Any saved credentials or staged files it touched before then may have been exposed."
            };
        }

        bool notContained = string.Equals(c.State, "Not contained", StringComparison.OrdinalIgnoreCase);
        bool wouldNotContain = string.Equals(c.State, "Would not contain", StringComparison.OrdinalIgnoreCase);

        if (notContained || wouldNotContain)
        {
            string modeNote = wouldNotContain
                ? "monitor-only mode did not stop it, and enforce mode would not have suspended it either"
                : "the verdict was recorded, but automatic containment did not stop the process";
            return personaId switch
            {
                "mom" => "BruceEDR spotted this warning, but it did NOT stop or freeze the program, so it is still running unless you or IT close it.",
                "executive" => $"The threat was not automatically stopped ({modeNote}), leaving workstation credentials and files potentially exposed until reviewed.",
                "network" => hasExfil
                    ? $"Process {proc} was not contained ({modeNote}) while contacting {c.RemoteEndpoints.Count} external endpoint(s); active data-egress risk remains."
                    : $"Process {proc} was not contained ({modeNote}); no external network egress was recorded yet, but the process remained active.",
                "soc" => $"'{c.State}' (score {c.Score}/{c.ContainAt}): {modeNote}. {proc} (pid {c.Pid}) kept running; treat touched credentials as exposed.",
                _ => $"BruceEDR raised this alert, but the process was NOT stopped ({modeNote}), so any credentials or files it touched may be exposed."
            };
        }

        if (c.MonitorOnly || string.Equals(c.State, "Would contain", StringComparison.OrdinalIgnoreCase))
        {
            return personaId switch
            {
                "mom" => "BruceEDR was in watch-only mode so it did not freeze the program, meaning saved passwords or personal files could be at risk until checked.",
                "executive" => "Because the sensor is running in monitor-only mode, the activity was logged but not automatically blocked, leaving workstation credentials potentially exposed.",
                "network" => hasExfil
                    ? $"Monitor-only mode left {proc} unblocked while contacting {c.RemoteEndpoints.Count} external endpoint(s), creating active data-egress risk."
                    : "Monitor-only mode logged host-local threat activity without blocking the process, though no external network egress was recorded.",
                "soc" => $"Monitor mode ('{c.State}', score {c.Score}/{c.ContainAt}): containment was skipped, so {proc} (pid {c.Pid}) ran unrestrained and any touched credentials must be treated as exposed.",
                _ => "Because BruceEDR was in monitor-only mode, it alerted without stopping the process, so any saved credentials or staged files touched in these steps may have been exposed."
            };
        }

        bool contained = string.Equals(c.State, "Contained", StringComparison.OrdinalIgnoreCase);

        return personaId switch
        {
            "mom" => contained
                ? (kernelBlockedOnly
                    ? "BruceEDR blocked the password drawer and froze the program right away, keeping your saved accounts safe."
                    : "BruceEDR froze and cut off the program as soon as the danger score crossed its safety line, limiting what could leave your computer.")
                : "BruceEDR flagged early warning signs on this program before it crossed the full freeze threshold, so keeping an eye on saved accounts is wise.",
            "executive" => contained
                ? $"BruceEDR automatically contained {proc} at score {c.Score}, halting further workstation activity and limiting potential credential or data exposure."
                : $"BruceEDR raised an early warning on {proc} (score {c.Score}/{c.ContainAt}); no automatic containment has fired yet.",
            "network" => hasExfil
                ? $"Process reached {c.State} after contacting {SummarizeNet(c, redact)}; outbound firewall block applies upon containment, but prior packets before threshold crossing warrant proxy review."
                : $"Process reached {c.State} at score {c.Score} with zero recorded external IP connections or DNS lookups.",
            "soc" => $"Posture '{c.State}' (score {c.Score}, peak {c.PeakScore}, threshold {c.ContainAt}): {(hasCreds ? "credential stores were touched prior to containment" : "suspicious execution/persistence observed")} on pid {c.Pid}.",
            _ => contained
                ? $"Saved credentials or staged files were targeted, and BruceEDR contained {proc} once its cumulative score ({c.Score}) crossed the {c.ContainAt}-point threshold."
                : $"The activity raised {proc} to a warning score of {c.Score}/{c.ContainAt}, signaling suspicious behavior that merits verification before exposure grows."
        };
    }

    private static IReadOnlyList<string> BuildNext(IncidentCase c, string personaId, bool redact)
    {
        if (c.IsReplay)
        {
            // A replay is a lesson, so NEXT says what an analyst would check, and what a harmless program doing the
            // same thing would look like. It never advises a mode: the set-up screen owns that choice.
            bool replayCreds = c.Steps.Any(s => Classify(s) is StepKind.CredentialStore or StepKind.Lsass);
            bool replayExfil = c.RemoteEndpoints.Count > 0 || c.Steps.Any(s => Classify(s) == StepKind.NetworkExfil);
            bool replayPersist = c.Steps.Any(s => Classify(s) == StepKind.Persistence);
            string chain = c.Lineage.Count > 1 ? IncidentDigest.Redact(string.Join(" > ", c.Lineage), redact) : "";
            bool encoded = c.CommandLine.Contains("-enc", StringComparison.OrdinalIgnoreCase);

            return personaId switch
            {
                "mom" => new[]
                {
                    "No password resets are needed because this was only a practice recording.",
                    "If this ever happened for real, close the program that started it, change your important passwords from a different device, and ask someone you trust in IT to look at the computer."
                },
                "executive" => new[]
                {
                    "Use this replay scenario in tabletop reviews to validate SOC escalation and password-reset readiness.",
                    "Agree in advance who may suspend a workstation when an alert like this appears, because a tool that only watches will not do it for them."
                },
                "network" => new[]
                {
                    "Verify egress firewall and DNS logging visibility for the ports and domains demonstrated in this training trace.",
                    "Work out how you would tell the connection in this trace from an ordinary upload to a cloud service: destination owner, first time seen from this host, and how soon it followed the staging."
                },
                "soc" => new[]
                {
                    "Compare step scores against the contain score, and check whether a rule-pack exclusion or a trusted-publisher discount would have changed this verdict.",
                    "Practise the pivots from this trace: process tree and command line first, then the staged file, the destination and any autostart entry, and write down what would confirm it and what would clear it."
                },
                _ => new[]
                {
                    (chain.Length > 0 ? $"Check how it started ({chain}) and what it was told to do. " : "Check how it started and what it was told to do. ") +
                        (encoded ? "Decode the -enc payload before judging it: it is base64 text you can read." : "Read the full command line before judging it."),
                    replayCreds
                        ? "Ask what a false positive would look like: a backup tool or a password manager also reads browser credential files, so check the parent process and who signed the program before you call it an attack."
                        : replayExfil
                            ? "Check the destination: who owns it, whether this computer has contacted it before, and whether the connection followed a staged archive within seconds."
                            : replayPersist
                                ? "Check the autostart entry: which file does it start, who wrote it, and is the program a known updater?"
                                : "Read each reason under the score and ask what an ordinary program doing the same thing would look like."
                }
            };
        }

        bool hasCreds = c.Steps.Any(s => Classify(s) is StepKind.CredentialStore or StepKind.Lsass);
        bool hasNet = c.RemoteEndpoints.Count > 0 || c.Domains.Count > 0;
        bool gone = c.State is "Terminated" or "Ended";
        bool released = c.State == "Released";
        bool notStopped = c.State is not ("Terminated" or "Ended" or "Suspended" or "Released") && c.MonitorOnly
            || string.Equals(c.State, "Not contained", StringComparison.OrdinalIgnoreCase)
            || string.Equals(c.State, "Would not contain", StringComparison.OrdinalIgnoreCase);
        string proc = CleanField(c.ProcessName, redact);
        string endpoints = c.RemoteEndpoints.Count > 0 ? CleanField(string.Join(", ", c.RemoteEndpoints.Take(3)), redact) : "";
        string domains = c.Domains.Count > 0 ? CleanField(string.Join(", ", c.Domains.Take(3)), redact) : "";

        return personaId switch
        {
            "mom" => new[]
            {
                hasCreds
                    ? "Change your important browser or account passwords from a clean device and turn on two-step sign-in codes."
                    : "Ask someone you trust in IT or support to look over this program before letting it run again.",
                gone ? "The program is no longer running. Do not start it again until someone you trust has looked at it."
                : released ? "The program was released, so it may be running. Close it if you did not start it yourself."
                : notStopped
                    ? "BruceEDR did not freeze this program, so it may still be running. Ask someone you trust to check it now, and close it if you did not start it yourself."
                    : "Leave the frozen program as it is until support confirms whether it should be removed."
            },
            "executive" => new[]
            {
                hasCreds
                    ? "Direct IT security to rotate affected user sessions and enforce MFA re-authentication for the workstation owner."
                    : "Have IT security validate whether the flagged application belongs to an approved business workflow.",
                released ? "Confirm who released the program and why, because it may be running."
                : notStopped
                    ? "Confirm who is reviewing and stopping this running program, because automatic containment did not freeze it."
                    : "Confirm any staged temporary files or startup entries left before containment have been removed."
            },
            "network" => new[]
            {
                hasNet
                    ? $"Pivot in firewall, proxy, and DNS logs on {(endpoints.Length > 0 ? endpoints : domains)} to check whether any other hosts communicated with the same infrastructure."
                    : "Confirm in perimeter NetFlow and DNS logs that no unmonitored child process established outbound traffic around the incident window.",
                hasNet
                    ? "Block confirmed malicious destination IPs or domains at the egress proxy/DNS sinkhole and inspect bytes sent prior to containment."
                    : "Keep host egress monitoring active in case a secondary loader attempts delayed C2 callback."
            },
            "soc" => new[]
            {
                $"Verify process tree and binary provenance for {proc} (pid {c.Pid}){(gone ? "; it is no longer running, so work from the file and the logs"
                    : released ? " and decide whether to suspend or end it again, since it was released"
                    : notStopped ? " and decide whether to suspend or terminate it manually, since automatic containment did not stop it"
                    : " before ending it or releasing it")}.",
                hasCreds
                    ? "Revoke browser session cookies/OAuth tokens, rotate exposed credentials, and remove any staged archives in Temp."
                    : "Inspect persistence locations (Run keys, Startup folders, Scheduled Tasks, Services) and hunt process/command-line IOCs across the fleet.",
                hasNet
                    ? $"Hunt across SIEM/proxy telemetry for connections or DNS lookups matching {(endpoints.Length > 0 ? endpoints : domains)}."
                    : "Review full command line and parent process ancestry to rule out sanctioned admin automation."
            },
            _ => new[]
            {
                $"Inspect the parent chain ({(c.Lineage.Count > 1 ? CleanField(string.Join(" > ", c.Lineage), redact) : proc)}) to verify whether you or an approved installer started this program.",
                hasCreds
                    ? "Reset passwords and active browser sessions if this activity was unexpected, since credential files were accessed."
                    : "Check any temporary archives or startup entries mentioned in the steps and remove them if unauthorized."
            }
        };
    }

    private static string CleanEvidence(IncidentStep step, bool redact)
    {
        string raw = step.Evidence.Count > 0
            ? string.Join("; ", step.Evidence.Take(2).Select(e => PointsPrefix.Replace(e, "")))
            : step.Title;
        raw = IncidentDigest.Redact(raw, redact);
        var buf = new char[raw.Length];
        for (int i = 0; i < raw.Length; i++)
            buf[i] = char.IsControl(raw[i]) ? ' ' : raw[i];
        string clean = new string(buf).Trim();
        return clean.Length <= 180 ? clean : clean[..177] + "...";
    }

    private static string SummarizeNet(IncidentCase c, bool redact)
    {
        if (c.RemoteEndpoints.Count > 0 && c.Domains.Count > 0)
            return $"{CleanField(c.RemoteEndpoints[0], redact)} / {CleanField(c.Domains[0], redact)}";
        if (c.RemoteEndpoints.Count > 0)
            return CleanField(c.RemoteEndpoints[0], redact);
        if (c.Domains.Count > 0)
            return CleanField(c.Domains[0], redact);
        return "none recorded";
    }
}
