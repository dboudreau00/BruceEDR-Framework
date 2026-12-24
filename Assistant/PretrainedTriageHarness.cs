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

    internal enum StepKind
    {
        Execution,
        Script,
        Lsass,
        CredentialStore,
        KernelRefusal,
        AccountStore,
        Recovery,
        Ransom,
        Protection,
        NetworkContact,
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

    // A rule's reason ends in the values it matched, "[commandLine=...]": text a program chose, which must not pick the lesson.
    private static readonly Regex MatchedValues = new(@"\s\[[A-Za-z]+=.*$", RegexOptions.CultureInvariant | RegexOptions.Singleline);
    private static readonly Regex InTheFile = new(@"\b(memory ioc|pe|packer|packed|hash)\b", RegexOptions.CultureInvariant);
    private static readonly Regex DnsWords = new(@"\bdns\b|\bresolved\b|\bresolve a\b", RegexOptions.CultureInvariant);

    private static readonly string[] ScriptWords =
        { "amsi", "script body", "script content", "script references", "script combines", "script capturing", "obfuscated script" };

    private static readonly string[] PersistenceWords =
    {
        "autostart", "run key", "startup folder", "scheduled task", "task definition", "service imagepath", "service image path",
        "service created", "image file execution", "ifeo", "com server", "winlogon", "appinit", "wmi event subscription", "notification command"
    };

    /// <summary>
    /// What a step is about, from the words of its reasons (without the values they quote) and its ATT&amp;CK ids. Each kind has one
    /// sentence per reader, so a step must only be given a kind whose sentences are true of it; when none fits it is <see cref="StepKind.Other"/>,
    /// which says what was seen and claims nothing more.
    /// </summary>
    internal static StepKind Classify(IncidentStep step)
    {
        // A trust line that took nothing off has no negative points, so a step of that line alone is known by its words.
        if (step.Points < 0 || (step.Points == 0 && step.Title.StartsWith(IncidentCase.TrustLine, StringComparison.Ordinal))) return StepKind.TrustDiscount;
        string words = string.Join(" ", step.Evidence.Prepend(step.Title).Select(e => MatchedValues.Replace(e, ""))).ToLowerInvariant();

        bool Says(params string[] any) => any.Any(w => words.Contains(w, StringComparison.Ordinal));
        bool Tagged(params string[] ids) => step.Techniques.Any(t => ids.Any(id => t.StartsWith(id, StringComparison.OrdinalIgnoreCase)));
        bool TaggedExactly(string id) => step.Techniques.Contains(id, StringComparer.OrdinalIgnoreCase);

        if (Says("kernel refused")) return StepKind.KernelRefusal;
        if (Tagged("T1486")) return StepKind.Ransom;
        if (Tagged("T1490")) return StepKind.Recovery;
        // T1562 alone also marks ways of hiding a task; .001 is the security tools themselves.
        if (TaggedExactly("T1562.001")) return StepKind.Protection;
        if (Says("lsass") || TaggedExactly("T1003.001")) return StepKind.Lsass;
        if (Tagged("T1003")) return StepKind.AccountStore;
        // Running a tool that lists saved sign-ins is not the same as reading a store.
        if (Says("enumeration utility")) return StepKind.Other;
        if (Says("credential", "login data", "cookies", "cookie store", "local state", "wallet", "leveldb", "password database", "master key",
                 "token store", "logins database") || Tagged("T1555", "T1539"))
            return StepKind.CredentialStore;
        // A beacon is many connections at a steady rhythm, which is not the same lesson as one upload.
        if (Says("median cadence", "check-in", "beacon", "polling on a schedule")) return StepKind.Beacon;
        // Before the exfiltration ids: a DNS rule can carry one, and a lookup is not a connection.
        if (DnsWords.IsMatch(words) || Tagged("T1568") || TaggedExactly("T1071.004")) return StepKind.Dns;
        if (Says(ScriptWords)) return StepKind.Script;
        // The engine words its exfil reason "Outbound to <endpoint> shortly after staging an archive", so it names an archive too.
        // The connection is what the step is about: ask this before the archive test below.
        if (Says("shortly after staging") || Tagged("T1041", "T1567", "T1048")) return StepKind.NetworkExfil;
        if (Says("archive", "compress") || Tagged("T1560")) return StepKind.ArchiveStage;
        if (Says(PersistenceWords) || Tagged("T1547", "T1546", "T1053")) return StepKind.Persistence;
        if (!Says("named pipe") && (Says("outbound", "contact with", "fetching a url", "webhook") || Tagged("T1071", "T1571", "T1095", "T1102")))
            return StepKind.NetworkContact;
        if (Says("injection-capable", "opened pid")) return StepKind.CrossProcess;
        if (InTheFile.IsMatch(words)) return StepKind.StaticOrMemory;
        if (string.Equals(step.Stage, "Execution", StringComparison.OrdinalIgnoreCase) ||
            Says("spawned", "command", "lolbin", "powershell", "certutil", "bitsadmin", "mshta", "regsvr32", "rundll32", "msbuild", "wmic"))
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

    private static bool Has(IncidentCase c, StepKind kind) => c.Steps.Any(s => Classify(s) == kind);

    private static string BuildHeadline(IncidentCase c, string personaId, bool redact)
    {
        bool hasCreds = c.Steps.Any(s => Classify(s) is StepKind.CredentialStore or StepKind.Lsass or StepKind.AccountStore or StepKind.KernelRefusal);
        bool hasExfil = c.Steps.Any(s => Classify(s) == StepKind.NetworkExfil);
        bool hasEgress = c.RemoteEndpoints.Count > 0 || hasExfil;
        bool hasStage = c.StagedArchives.Count > 0 || c.Steps.Any(s => Classify(s) == StepKind.ArchiveStage);
        bool hasPersist = c.Steps.Any(s => Classify(s) == StepKind.Persistence);
        string proc = string.IsNullOrWhiteSpace(c.ProcessName) ? "Suspicious process" : CleanField(c.ProcessName, redact);

        if (Has(c, StepKind.Ransom))
            return personaId switch
            {
                "mom" => "A program renamed many of your files at once, as ransomware does",
                "executive" => "Many documents were renamed at once, the pattern of ransomware",
                _ => $"{proc} renamed many documents in a short time, as ransomware does"
            };
        if (Has(c, StepKind.Recovery) && !hasCreds)
            return personaId switch
            {
                "mom" => "A program removed or switched off a way to get files back",
                "executive" => "A way to recover files or Windows was removed or switched off",
                _ => $"{proc} removed or switched off a way to recover files or Windows"
            };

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

            "network" => hasEgress
                ? hasStage ? $"{proc} staged files and used the network" : $"{proc} raised an alert and used the network"
                : c.Domains.Count > 0
                    ? $"{proc} generated suspicious DNS resolution activity during alert"
                    : $"{proc} triggered host-local threat detections with no recorded egress",

            "soc" => hasCreds && hasExfil
                ? $"{proc} executed credential access and outbound exfiltration chain ({c.State})"
                : hasCreds
                    ? $"{proc} attempted credential harvesting reaching score {c.Score} ({c.State})"
                    : $"{proc} escalated to {c.State} at score {c.Score} across {c.Steps.Count} step(s)",

            _ => hasCreds && hasStage
                ? $"{proc} chained suspicious execution, credential access, and data staging"
                : hasCreds && hasEgress
                ? $"{proc} reached saved sign-ins or account secrets and used the network"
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
                $"{char.ToUpperInvariant(app[0]) + app[1..]} ran instructions of a kind that harmful programs often use.",
            StepKind.Script =>
                "It ran a script, a list of instructions, that does something BruceEDR watches for because harmful programs do it too.",
            StepKind.Lsass =>
                "It tried reaching into Windows's own sign-in memory, like trying to copy the master key while the front door is unlocked.",
            StepKind.AccountStore =>
                "It reached for the file where Windows keeps the secrets of the accounts on this computer.",
            StepKind.Recovery =>
                "It removed or switched off one of the ways to get your files or Windows back, like throwing away the spare copies.",
            StepKind.Ransom =>
                "Many of your documents were renamed or replaced in a very short time, which is what happens while ransomware locks files.",
            StepKind.Protection =>
                "It touched the settings or inner workings of Windows's own protection, like fiddling with the lock on the door.",
            StepKind.NetworkContact =>
                "It reached out, or was told to reach out, to another computer over the network.",
            StepKind.CredentialStore =>
                "It opened the private drawer where web browsers or chat apps keep saved passwords and sign-in cookies.",
            StepKind.KernelRefusal =>
                "It tried opening your saved password drawer, but BruceEDR's guard at the door blocked its hand before anything could be read.",
            StepKind.CrossProcess =>
                "It tried reaching inside another running program to hide behind a familiar name.",
            StepKind.ArchiveStage =>
                "It packed files into a bundle, or started a tool to do so, like stuffing copies of paperwork into an envelope by the door.",
            StepKind.Persistence =>
                "It set something up to start by itself later, like leaving a spare key under the mat.",
            StepKind.NetworkExfil =>
                c.StagedArchives.Count > 0
                    ? "It tried connecting over the internet, a way the bundle could be handed to someone else."
                    : "It tried connecting over the internet to send something out.",
            StepKind.Beacon =>
                "It kept calling the same outside address again and again at a steady beat, like checking a mailbox for instructions.",
            StepKind.Dns =>
                "It looked up an unusual internet name, of a kind that attackers also use.",
            StepKind.StaticOrMemory =>
                "BruceEDR looked inside the program and found signs that harmful software often has.",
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
                $"The process started a program or command in a way a rule watches for ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Attackers often use tools Windows already has, so they do not have to bring a new program.",
            StepKind.Script =>
                $"Windows's script scanner (AMSI) showed the text of a script that a rule matched ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). The scanner sees a script as it runs, so BruceEDR can judge what it does and not only how it was started.",
            StepKind.Lsass =>
                $"The process opened LSASS (the Windows security service that holds active sign-in secrets in memory), adding {delta} points (total {step.ScoreAfter}). Attackers read LSASS to steal active account credentials without knowing the user's password.",
            StepKind.AccountStore =>
                $"The process touched where Windows keeps account secrets ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). The SAM, SECURITY and SYSTEM registry hives, and NTDS.dit on a domain controller, hold what is needed to recover password hashes (scrambled forms of passwords).",
            StepKind.Recovery =>
                $"The process removed or switched off a way back ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Shadow copies, the backup catalog and boot repair are how files or Windows are restored, and ransomware takes them away so that paying looks like the only choice.",
            StepKind.Ransom =>
                $"Many of the user's documents were renamed or replaced in a short time ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). That is what ransomware (software that locks files and asks for money) does while it encrypts.",
            StepKind.Protection =>
                $"The step touches Windows's own protection ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Attackers change security settings, or reach into the script scanner, so that what they run next is not checked.",
            StepKind.NetworkContact =>
                $"The step is about contact with something over the network ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). A connection or an address alone does not show what was sent; check who owns the destination and whether this program normally talks to it.",
            StepKind.CredentialStore =>
                $"The process accessed a saved credential or token file ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Only the browser or app that owns that store should read it; another program opening it is a classic infostealer clue.",
            StepKind.KernelRefusal =>
                $"BruceEDR's kernel driver intercepted and refused access to a guarded credential store ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Even though the read failed, the attempt proves the process tried to harvest saved secrets.",
            StepKind.ArchiveStage =>
                $"The process made, or was told to make, a compressed archive ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Attackers bundle what they collect into one file so they can send everything in a single quick connection.",
            StepKind.Persistence =>
                $"The process set up something that starts by itself ({rawSummary}), adding {delta} points (total {step.ScoreAfter}). Persistence (a hook that runs automatically, for example at boot or sign-in) lets malware survive a restart.",
            StepKind.NetworkExfil =>
                (step.Evidence.Any(e => e.Contains("Outbound", StringComparison.OrdinalIgnoreCase))
                    ? $"The process opened an outbound network connection ({rawSummary})"
                    : $"The step is about sending data out over the network ({rawSummary})") +
                $", adding {delta} points (total {step.ScoreAfter}). " +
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
            StepKind.NetworkContact =>
                $"Network contact ({rawSummary}), score {step.ScoreAfter}; check the destination's owner and age, and what else on the network has talked to it.",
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
                "A built-in tool or a script ran in a way that ordinary office work rarely needs.",
            StepKind.AccountStore =>
                "The program touched the store that holds this computer's account secrets.",
            StepKind.Recovery =>
                "A way to recover files or Windows was removed or switched off, which raises the cost of any attack that follows.",
            StepKind.Ransom =>
                "Many business documents were renamed or replaced at once, the pattern of ransomware.",
            StepKind.Protection =>
                "The program touched the settings or inner workings of Windows's own security protection.",
            StepKind.NetworkContact =>
                "The program reached out, or was told to reach out, to another system over the network.",
            StepKind.Lsass or StepKind.CredentialStore =>
                "The program attempted to access stored employee sign-ins or browser session tokens.",
            StepKind.KernelRefusal =>
                "BruceEDR's kernel guard blocked an unauthorized attempt to read protected credential files.",
            StepKind.ArchiveStage =>
                "The program packed local data into an archive, a common step before data is copied out.",
            StepKind.Persistence =>
                "The program attempted to register itself to restart automatically on the workstation.",
            StepKind.NetworkExfil =>
                "The program initiated external network communication consistent with sending data off-host.",
            StepKind.Dns =>
                "The program looked up an unusual internet name, which can be how it finds an outside server.",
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
        bool hasCreds = c.Steps.Any(s => Classify(s) is StepKind.CredentialStore or StepKind.Lsass or StepKind.AccountStore);
        bool ransom = Has(c, StepKind.Ransom), recovery = Has(c, StepKind.Recovery);
        bool kernelBlockedOnly = !hasCreds && c.Steps.Any(s => Classify(s) == StepKind.KernelRefusal);
        bool hasExfil = c.RemoteEndpoints.Count > 0 || c.Steps.Any(s => Classify(s) == StepKind.NetworkExfil);
        string proc = CleanField(c.ProcessName, redact);

        if (c.IsReplay)
        {
            return personaId switch
            {
                "mom" => "Nothing on your real computer was touched. This was a safe practice recording showing how BruceEDR spots harmful behaviour.",
                "executive" => "No live company assets were exposed because this alert came from a controlled training replay rather than live workstation activity.",
                "network" => "Training replay only (no live packet egress occurred on this host); " +
                             (hasCreds || hasExfil ? "in a live incident the simulated chain risks credential and archive exfiltration."
                                                   : "nothing in it was sent over the network for real."),
                "soc" => $"Replay simulation ({CleanField(c.Source, redact)}): zero live host exposure; simulated chain reached score {c.Score} ({c.State}).",
                _ => "Because this is a training replay, no real files or accounts were harmed, though in real life " +
                     (ransom || recovery ? "this pattern puts documents and the ways to restore them at risk."
                      : hasCreds ? "this pattern puts saved sign-ins and staged data at risk." : "this behaviour would need checking.")
            };
        }

        if (ransom || recovery)
        {
            string happened = IncidentDigest.Outcome(c) is { Length: > 0 } done ? char.ToUpperInvariant(done[0]) + done[1..] + "."
                : c.State == "Contained" ? "BruceEDR contained the program."
                : "The program was not stopped.";
            return $"{happened} " + (ransom ? "Documents it renamed may no longer open, and others may be at risk."
                                            : "A way to restore files or Windows may be gone.");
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

        bool hasCreds = c.Steps.Any(s => Classify(s) is StepKind.CredentialStore or StepKind.Lsass or StepKind.AccountStore);
        bool hasNet = c.RemoteEndpoints.Count > 0 || c.Domains.Count > 0;
        bool gone = c.State is "Terminated" or "Ended";
        bool released = c.State == "Released";
        bool notStopped = c.State is not ("Terminated" or "Ended" or "Suspended" or "Released") && c.MonitorOnly
            || string.Equals(c.State, "Not contained", StringComparison.OrdinalIgnoreCase)
            || string.Equals(c.State, "Would not contain", StringComparison.OrdinalIgnoreCase);
        string proc = CleanField(c.ProcessName, redact);
        string endpoints = c.RemoteEndpoints.Count > 0 ? CleanField(string.Join(", ", c.RemoteEndpoints.Take(3)), redact) : "";
        string domains = c.Domains.Count > 0 ? CleanField(string.Join(", ", c.Domains.Take(3)), redact) : "";

        if (Has(c, StepKind.Ransom))
            return new[]
            {
                "Disconnect this computer from the network, and keep the renamed files and any note as they are.",
                "Check that your backups are whole, and restore from them only after the program that did this has been dealt with."
            };
        if (Has(c, StepKind.Recovery))
            return new[]
            {
                "Find out who ran this and why: removing shadow copies, backups or boot repair is rare in normal use.",
                "Check that your backups are still whole, and switch back on what was switched off."
            };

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
