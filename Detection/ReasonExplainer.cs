namespace BruceEDR.Detection;

/// <summary>
/// One scored reason together with the words that explain the check behind it: why the behaviour is suspicious and
/// what a harmless program doing the same thing looks like. This is what a learner reads under "why it flagged".
/// </summary>
public sealed record ReasonDetail
{
    public int Points { get; init; }
    /// <summary>The reason as the engine worded it, with the values it saw.</summary>
    public string Text { get; init; } = "";
    /// <summary>Id of the rule or heuristic that scored it. Empty for an entry that predates rule ids.</summary>
    public string RuleId { get; init; } = "";
    /// <summary><c>rule</c> (a JSON pack rule), <c>built-in</c> (a heuristic compiled into the engine), <c>feed</c>, <c>watchlist</c>, or empty.</summary>
    public string Source { get; init; } = "";
    /// <summary>The rule's one-line title, or empty when the check has none.</summary>
    public string Title { get; init; } = "";
    /// <summary>Why this behaviour is suspicious and what an analyst should check next. Empty when the check is not known.</summary>
    public string Description { get; init; } = "";
    /// <summary>What an ordinary, harmless program doing the same thing looks like.</summary>
    public IReadOnlyList<string> FalsePositives { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Techniques { get; init; } = Array.Empty<string>();

    public string PointsText => Points >= 0 ? "+" + Points : Points.ToString(System.Globalization.CultureInfo.InvariantCulture);
    public bool HasExplanation => Description.Length > 0 || FalsePositives.Count > 0;
}

/// <summary>
/// Looks up the explanation behind each <see cref="Core.ReasonEntry"/>. A pack rule carries its own description and
/// false-positive notes in its JSON; the checks compiled into the engine (the "builtin-*" ids) do not, so their text
/// lives here. Nothing here changes what scores: it only reads.
/// </summary>
public sealed class ReasonExplainer
{
    private readonly Dictionary<string, DetectionRule> _rules;

    public ReasonExplainer(RuleSet? rules)
    {
        _rules = new Dictionary<string, DetectionRule>(StringComparer.OrdinalIgnoreCase);
        if (rules is null) return;
        foreach (var r in rules.Rules)
            _rules.TryAdd(r.Id, r);
    }

    public ReasonDetail Explain(Core.ReasonEntry e)
    {
        ArgumentNullException.ThrowIfNull(e);
        return Explain(e.RuleId, e.Points, e.Text, e.Techniques);
    }

    public IReadOnlyList<ReasonDetail> Explain(IEnumerable<Core.ReasonEntry> log) => log.Select(Explain).ToArray();

    public ReasonDetail Explain(string ruleId, int points, string text, IReadOnlyList<string> techniques)
    {
        ruleId ??= "";
        var plain = new ReasonDetail { Points = points, Text = text ?? "", RuleId = ruleId, Techniques = techniques };

        if (ruleId.Length == 0) return plain;

        if (_rules.TryGetValue(ruleId, out var rule))
            return plain with
            {
                Source = "rule",
                Title = rule.Title,
                Description = rule.Description,
                FalsePositives = rule.FalsePositives,
            };

        if (BuiltinRuleText.For(ruleId) is { } known)
            return plain with
            {
                Source = ruleId.StartsWith("intel-", StringComparison.Ordinal) ? "feed" : "built-in",
                Title = known.Title,
                Description = known.Description,
                FalsePositives = known.FalsePositives,
            };

        if (ruleId.StartsWith("watchlist:", StringComparison.Ordinal))
            return plain with
            {
                Source = "watchlist",
                Title = "Your watchlist entry",
                Description = "This reason comes from an entry you wrote on the Watchlist tab, so the match, the action and the note are yours. " +
                              "An entry that contains on sight (spelled \"quarantine\" in the config file) forces a contain verdict whatever the score; " +
                              "an allow entry stops this program being scored at all.",
                FalsePositives = new[] { "An entry that is broader than you meant, such as a name pattern that also matches software you rely on." },
            };

        // A rule that was loaded when the reason was scored but is not now (the pack was edited or removed).
        return plain with { Source = "rule" };
    }
}

/// <summary>
/// The teaching text for the checks compiled into the detection engine. Each entry says, in plain words, why the
/// behaviour is suspicious and what a harmless program doing the same thing looks like, in the same shape the JSON rules use.
/// A test fails when the engine gains a check that has no entry here.
/// </summary>
public static class BuiltinRuleText
{
    public sealed record Entry(string Title, string Description, IReadOnlyList<string> FalsePositives);

    public static Entry? For(string ruleId)
        => ruleId is not null && Table.TryGetValue(ruleId, out var e) ? e : null;

    public static IReadOnlyCollection<string> Ids => Table.Keys;

    private static Entry E(string title, string description, params string[] falsePositives) => new(title, description, falsePositives);

    private static readonly Dictionary<string, Entry> Table = new(StringComparer.OrdinalIgnoreCase)
    {
        ["builtin-unusual-parent"] = E(
            "Script or system tool started by an unusual parent",
            "A Windows built-in tool that attackers borrow (PowerShell, cmd, wscript, mshta, rundll32 and a few more, often called LOLBins) was started by a program that has no everyday reason to start one: an Office app, a PDF reader or a web browser. A malicious document or page uses this hop to run its payload. Check what the parent had open and read the child's command line.",
            "Macros and add-ins that your own organisation wrote can start a shell from Office, and a browser can start cmd.exe for an installer or a download helper. A parent and a command line you recognise are the usual explanation."),

        ["builtin-cmdline-ioc"] = E(
            "Command line contains a known indicator",
            "The command line holds a fragment that attacker tooling uses a lot: -enc (an encoded command), -nop (skip the profile), -w hidden (no window), a download call, or -executionpolicy bypass. One fragment is weak evidence on its own; it is the company it keeps that matters. Decode anything encoded before you judge it.",
            "Switches are matched as whole words, so -NoProfile, which administrators and build jobs type, does not match; only the short -nop does. A deployment tool may send encoded commands on purpose."),

        ["builtin-rat-module"] = E(
            "Remote-control module loaded",
            "A DLL whose name matches a well-known remote-access tool (vnc, remcos, quasar, asyncrat, njrat, meterpreter) was loaded into the process. The name is the strongest single clue in this check and also the easiest for an attacker to change.",
            "Genuine VNC servers and remote-support products load modules with vnc in the name, and so does a security researcher's lab. A VNC product signed and installed where only administrators write is not scored for its own modules; a malware family's module name (hidden VNC, Remcos, Quasar and the rest) always is."),

        ["builtin-credential-store"] = E(
            "Touched a credential or secret store",
            "A program that does not own the store opened a file where a browser, chat app or wallet keeps saved passwords, cookies or keys (Login Data, Local State, logins.json, key4.db and similar). Only the owning program has a reason to read it. Check the parent process and who signed the program. Counted at most once per file per process.",
            "Backup tools, browser-profile migration tools, password-manager importers and antivirus scans read these files for a living."),

        ["builtin-own-profile"] = E(
            "Reads what looks like its own browser profile",
            "The program is not signed by a browser vendor, but it is installed in the folder of the product the profile is named after, or its command line names a profile folder (--user-data-dir) below its own folder or in Temp. An unsigned Chromium build looks like this. Reading only that profile warns and never contains the program. What a browser does all day adds its own points and does not change that: names it looks up, connections, polling, a document in Temp, a packed program file. As soon as it reads another program's store, makes an archive in Temp, adds itself to the autostart, asks for Telegram's bot service or an .onion name, matches an indicator feed, or is scored for anything else, everything it read counts in full.",
            "Chromium itself, ungoogled-chromium and portable builds. If you installed it, stop the rule credential-stores for this program and its profile folder. If you did not, look at who put the file there: anybody can make a folder called Chromium."),

        ["builtin-short-name-flood"] = E(
            "Many short file names at once",
            "Windows keeps a second, short name for many files, such as LOGIND~1 for Login Data. The rules know the long names, so BruceEDR looks the long name up. This program opened so many different short names in one moment that not all of them could be looked up. That can hide the one open that matters. Look at what else the program did.",
            "An old installer or a tool that walks a folder by short names. On its own this stays below the warn score."),

        ["builtin-archive-staged"] = E(
            "Archive created in a staging folder",
            "A .zip, .7z, .rar, .tar, .gz or .cab file was created in a folder malware likes to stage in (Temp, ProgramData, Public). Attackers gather what they took into one archive so that it leaves in a single connection. Look at what is inside and what happened next. It counts once per process however many archives are made (each one is still kept for the vault), and a signed program that is not a shell, script engine or proxy program scores half.",
            "Developers zip release folders in Temp, installers unpack cabinets there, and browsers download archives there."),

        ["builtin-collect-then-stage"] = E(
            "Archive staged soon after reading secrets",
            "The same process touched a credential store and then, within the correlation window, staged an archive. Reading secrets and then packing something up are the collect and stage steps of the chain, close together in time.",
            "A backup or migration tool that reads a profile and then zips it does exactly this. Check whether the program is one you run."),

        ["builtin-archive-correlation"] = E(
            "Archive staged near flagged activity",
            "An archive appeared while a process was already flagged, and the monitor could not say which process made it, so the engine charged the flagged process that was most recently active (one archive has one author). That is a guess about authorship: check who really created the file before you rely on it. It counts once per process, it never takes a process to contain, and the archive is not moved to the vault for it.",
            "An unrelated program that happened to write an archive at the same moment takes the blame."),

        ["builtin-exfil-chain"] = E(
            "Outbound connection soon after staging an archive",
            "The process connected to an outside address within the correlation window after it staged an archive, and it had collected something first: it read a credential or secret store, or another check found it gathering data. That is the last step of collect, stage, exfiltrate: the moment stolen data can leave. It is why the order of events matters more than any single event. An installer or a download that unpacks an archive and then connects collected nothing, so it is not counted.",
            "A user uploading a file they just zipped, or a backup tool, looks identical. Check the destination: who owns it, whether this computer has used it before, and how much was sent."),

        ["builtin-flagged-egress"] = E(
            "Outbound connection from an already flagged process",
            "A process that already had enough points to be flagged opened a connection to a new outside address. A flagged process that talks to the internet matters more than a quiet one. It is counted once per address and for a few addresses only, so a busy program cannot pile up points by browsing.",
            "A program flagged for a harmless reason still has ordinary reasons to use the network."),

        ["builtin-kernel-refusal"] = E(
            "Kernel driver refused access to a credential store",
            "BruceEDR's driver (a file-system minifilter) stopped the process from opening a guarded store. Nothing was read, but the attempt shows what the process was after, so it scores a little less than a successful read. It needs the optional kernel driver, which is not part of the release.",
            "A program installed for one user (a chat app, a wallet) can be refused its own store until it is exempted with detection.kernelExemptStores."),

        ["builtin-mass-rename"] = E(
            "Renamed many of the user's documents at once",
            "One program renamed, or replaced with a copy under a new name, many documents in the user's folders within a minute, and either gave them an extension no document type uses (.locked, .enc) or left the same note in their folders. That is what ransomware does while it encrypts. By the time this fires the first documents are already gone: isolate the machine, stop the program, and look for what it did before (shadow copies deleted, a Defender exclusion).",
            "A user encrypting their own files with a file-encryption tool, or a tool that bulk renames documents to a new extension on purpose. Backups to .bak, safe saves, the Recycle Bin, photo organisers and downloads are not counted."),

        ["builtin-ransomware-chain"] = E(
            "Renamed documents after Windows recovery was switched off",
            "The program that renamed the user's documents, or a program it started, also deleted the shadow copies, the backup catalog or switched off boot repair (the commands named in the reason) shortly before or after. Taking away the way back and then encrypting is the ransomware pattern, so together they reach the contain score although each alone only warns.",
            "An administrator clearing old backups and then running a bulk rename to a new extension from the same script."),

        ["builtin-run-key"] = E(
            "Wrote an autostart registry key",
            "A value was written to a Run key or the Startup folder setting, so the program starts again at sign-in. Persistence is how an attack survives a reboot. Look at the value's data: the file it starts, where that file lives and who wrote the value. A signed program that is not a shell, script engine or proxy program scores 25 for it, anything else 40; a shell or reg.exe writing it is the stronger pack rule.",
            "Installers and updaters write Run keys all the time. What makes it interesting is who wrote it (a script host rather than an installer) and what it starts."),

        ["builtin-ifeo"] = E(
            "Wrote an Image File Execution Options hook",
            "A debugger value was set for an executable under Image File Execution Options, so Windows starts the attacker's program whenever the target runs. The same key can stop a security tool from starting at all.",
            "Developers use it to attach a debugger, and some accessibility tools set it. It is rare on a normal workstation."),

        ["builtin-service-persistence"] = E(
            "Created or repointed a service image path",
            "A Windows service's ImagePath was written, so a program of the writer's choice runs at boot, often as SYSTEM. Check the path it now points at, and whether that folder is one a standard user can write to.",
            "Installing or updating any service does this."),

        ["builtin-impair-defenses"] = E(
            "Modified a security policy key",
            "A registry key that controls Windows Defender or system policies was changed. Attackers switch protections off before the noisy part of an attack.",
            "Administrators and management tools change these keys on purpose, and so do installers of other security products."),

        ["builtin-dyndns"] = E(
            "Looked up a dynamic-DNS name",
            "The program resolved a name under a dynamic-DNS provider: a service that points a free name at an address its owner can change at will, so an attacker can move the server and keep the name. This is not a generated name (that is a DGA, a different check).",
            "Home labs, developers and some remote-support setups genuinely use these providers."),

        ["builtin-dga"] = E(
            "Looked up a name that looks generated",
            "The name looks algorithmically generated. A domain generation algorithm (DGA) invents many names so that blocking one does nothing. The number in brackets says how generated it looked.",
            "Content-delivery and cloud host names are often long and random-looking, so one hit is a lead, not a verdict."),

        ["builtin-dns-tunnel"] = E(
            "Name has the shape of DNS tunnelling",
            "A very long or encoded-looking label can carry data out inside DNS queries, which are rarely blocked.",
            "Some security products and content networks use encoded labels for ordinary lookups."),

        ["builtin-lsass-access"] = E(
            "Opened LSASS with memory-access rights",
            "LSASS is the Windows process that holds sign-in secrets in memory. Opening it with rights that let you read its memory is how credential dumpers work. The mask in brackets is the set of rights that were asked for.",
            "Security software and some Windows components read LSASS for a living. BruceEDR lets a verified Windows component off, not a program that only shares its name."),

        ["builtin-cross-process-access"] = E(
            "Opened another process with injection-capable rights",
            "The program opened a different process with rights that let it write code or data into it, which is how process injection starts. Counted once per target and for a few targets only.",
            "Debuggers, overlays, game anti-cheat and security tools do this. A program setting up its own helper processes is not scored: copies of its own file, or a child it started whose file its own publisher signed, unless another program has opened that child with the same rights."),

        ["builtin-obfuscated-script"] = E(
            "Obfuscated script content seen by AMSI",
            "The Windows anti-malware scan interface (AMSI) handed over a script body that looks deliberately scrambled. Obfuscation hides intent from simple keyword checks, so read the decoded script, not the wrapper.",
            "Some commercial installers and minified scripts look scrambled."),

        ["builtin-script-download"] = E(
            "Script downloads from the network",
            "The script text calls a download function (DownloadString, Invoke-WebRequest, Net.WebClient or Start-BitsTransfer). It does not say that what was fetched was run; a script that downloads and runs in one go has a rule of its own. Check where it downloads from.",
            "Administrators' scripts and package managers download things all the time."),

        ["builtin-c2-pipe"] = E(
            "Named pipe matches a known command-and-control default",
            "A named pipe's name matches a default of a well-known post-exploitation framework. Operators rename these, so it only catches the lazy case. The live agent has no pipe monitor yet, so this fires in replay and in tests, not on a running host.",
            "Some legitimate software uses pipe names such as mojo_shared or interprocess."),

        ["builtin-beacon"] = E(
            "Regular check-in pattern to one address",
            "Connections to one address came at a steady rhythm. Software that checks in for orders (a beacon) does this, and a little random delay (jitter) is added to hide it, so the check measures the median gap and how much the gaps vary rather than asking for equal gaps. A wide random delay, or a beacon slower than the observation window, defeats it. It counts once per process, and who runs the poller decides the points: nothing for a Windows component or a signed program installed where only administrators write, 15 for a signed program in a folder users can write, the full score for anything else and always for a shell, script engine or proxy program. Every address that keeps the rhythm stays marked on the network map.",
            "Update checkers, mail clients and telemetry agents poll on a schedule and look the same. Correlate with the program's path and signer and with who owns the destination."),

        ["builtin-pe-packed"] = E(
            "Program file looks packed",
            "The program file has sections or randomness typical of a packer, which compresses or encrypts code so that scanners cannot read it. Malware is packed far more often than ordinary software, but commercial software is packed too.",
            "Commercial and game software is often packed or protected. Signed programs installed where only administrators write are not scored for it."),

        ["builtin-pe-imports"] = E(
            "Program imports an injection or credential-access API set",
            "The file imports a group of Windows functions that process-injection and credential-theft tools need. This is read from the file, not from anything the program did, so it is a weak clue on its own.",
            "Debuggers, security tools and some game and accessibility software import the same functions."),

        ["builtin-memory-ioc"] = E(
            "Suspicious strings in the process's memory",
            "A scan of the process's memory found strings that stealers and keyloggers carry (for example \"select * from logins\" or \"encrypted_key\"), or three of the common words at once. For a shell or script engine such as PowerShell it has to be a stealer-specific string: its memory holds whatever text it handled, so common words never score for it, and only the specific strings add to the points.",
            "Any program that handles text can hold these words, for example a tool reading this documentation or a chat client. A stealer-specific string, or three common ones at once, is what scores. A script that reads a browser profile holds the profile's own strings in memory, so a script reading one for a good reason can show the specific ones."),

        ["builtin-av-second-opinion"] = E(
            "The installed antivirus detects the program file",
            "BruceEDR asked the antivirus on this machine about the process's program file (through AMSI, Microsoft Defender's command line tool or a scanner you configured) and it called the file malicious. The points come from integrations.scan.detectedScore and are added once per process. A clean answer never takes points away.",
            "Antivirus products flag some administration, remote-access and security-testing tools, and heuristic names (ending in !ml, for example) are wrong more often than named families. Read the threat name and check the file's hash."),

        ["builtin-trust-discount"] = E(
            "Signed by a trusted publisher",
            "The program's signature verifies and its publisher is on your trusted-publisher list, so the engine takes points off. The discount is applied when the verdict is decided and does not excuse a chain that scores far above the contain score.",
            "This is not a detection. A signature shows who built a program, not that nothing bad happened inside it, and signed programs can be abused."),

        ["intel-domain"] = E(
            "Domain on an indicator feed",
            "The name matched an entry in a feed you loaded into intel/feeds. A feed is only as good as its source, so read the label shown with the match.",
            "Feeds contain stale or over-broad entries; shared hosting names are the usual cause."),

        ["intel-ip"] = E(
            "Address on an indicator feed",
            "The remote address matched an entry in a feed you loaded into intel/feeds. Addresses change hands, so check how recent the entry is.",
            "A shared or recycled address can be listed for someone else's earlier use."),

        ["intel-hash"] = E(
            "File hash on an indicator feed",
            "The SHA-256 or MD5 of the program's file matched an entry in a feed you loaded. A hash match is the strongest kind of indicator because it names the exact file.",
            "A tool listed by name in a feed for research or red-team use can match a copy a colleague is running on purpose."),

        ["intel-url"] = E(
            "URL part on an indicator feed",
            "The program's command line or a script it ran contains a url: entry of a feed you loaded into intel/feeds. The text is compared, not the network traffic.",
            "A short entry can also be part of an ordinary address, and a script that lists bad addresses in order to block them contains them too."),
    };
}
