# Glossary

Plain words for the terms BruceEDR uses, and where you meet each one. The first section is the one
to read first: six everyday words that used to mean several things, and the one meaning each has
in the app and in these documents. How the pieces fit together is in
[ARCHITECTURE.md](ARCHITECTURE.md).

## Six words with one meaning each

| Word | Here it means | Where you still see another spelling |
| --- | --- | --- |
| **quarantine** | Moving a file into the encrypted **vault** so it cannot run. Nothing else. The playbook action is `QuarantineFiles` (it moves a process's staged archives), and the console has `vault list`, `vault restore`. | The engine's verdict is named `Quarantine` in the code, `[QUARANTINE]` in the console and the log, `QUARANTINE` in `incidents.jsonl` and to a SIEM, `quarantineThreshold` in the config, and the watchlist action is spelled `quarantine` in the config file. None of those moves a file. The app and these documents say **contain verdict**, **contain score** and **contain on sight**. |
| **contain** | To limit a running process once its score has reached the **contain score**: suspend it, cut its network access, vault its staged files, or end it. A **contain verdict** is the engine's decision that the score got there. It is a decision, not an action: in monitor mode nothing is done and the app says "would contain", or "would not contain" when enforce mode would not suspend the process either (the guard would refuse it, or the playbook would only log it or block its network). A process counts as **contained** only when it was actually suspended or ended; in enforce mode a verdict the playbook only logged, or the guard refused, reads "not contained". | `Contained`, `Would contain` and `Not contained` in the state column, and `Would not contain` in monitor mode for a verdict enforce mode would not answer with a suspend; "contain at score" on the set-up screen. |
| **triage** | Deciding what an alert is and what to do about it, which is what a SOC analyst does and what the **Incident triage** screen helps you practise: it replays a detection step by step and explains each step. | The console command `triage N` and the playbook action `CollectTriage` collect a **forensic package** (a zip of evidence about one process). The word is only the command's name. |
| **profile** | A **monitoring profile**: Aggressive or Neutral, chosen on the set-up screen. It sets the warn and contain scores and whether a program reading a folder named after itself is flagged. | The code type `ThreatProfile` and the control API route `/profiles` are the engine's record of one process. These documents call that the **process record**. |
| **trusted** | A program is trusted when it is signed by a **publisher on your trusted-publisher list** (Settings, Trusted publishers; `allowlist.publishers` or a pinned thumbprint) and the signature verifies. It earns a score discount, and the playbook's "not from a trusted publisher" rules skip it. See also **signed**, **allowed** and **safe process**, which are different things. | The program list on the set-up screen has an **Allowed (never scored)** button: it marks that one program **allowed** (a watchlist `allow` entry), not its publisher trusted. The config section `allowlist` is the trusted-publisher list. |
| **covered** | A technique is covered when **at least one loaded rule cites its ATT&CK id**. It does not mean the technique is detected, or that the rule works against a real attack. | The Coverage screen's coloured cells and its percentage. |

The next four are easy to confuse with **trusted**:

| Word | Means | Where |
| --- | --- | --- |
| **signed** | The program's file carries an Authenticode signature that verifies. Any publisher counts. | The Signature line on the Dashboard. |
| **allowed** | This exact file is never scored and stays off the list: it is a blind spot you chose. Made by the Dashboard's **Allow** button or a watchlist `allow` entry, by full path (with its publisher, for a folder a standard user can write) or SHA-256. Never for a script host such as PowerShell. | Watchlist and exceptions page. |
| **exception** | One rule stops counting for one program, and every other rule keeps watching it. Narrower than allowing it. Made by **Stop one rule for this program** or a `detection.exceptions` entry; a script host also needs the program that starts it or a part of its command line. The entry `credential-stores` stops every rule about stored passwords and cookies for one program, only below one folder. | Watchlist and exceptions page. |
| **reviewed** | You marked a detection a false positive: the row leaves the list and the incident is tagged, and no rule changes. It comes back if the process does something new. | The incident library. |
| **safe process** | A program that containment never suspends, blocks or ends, listed by full path in `safe-processes\*.json`. The entry counts only while Windows runs it under a service account. It is still scored and its verdicts are still recorded. | `safe-processes/README.md`. |
| **watchlist** | Your own detections by identity: name a process, path, SHA-256 or command-line fragment and choose **contain on sight**, warn, score or allow. | Watchlist tab. |

## The pipeline, in order

| Word | Means | Where |
| --- | --- | --- |
| **signal** | One thing that happened, in a fixed shape (a process started, a file was created, a DNS name was looked up). Monitors produce them and a replay trace is a file of them. | `Core/Models.cs`, replay files. |
| **event** | A line in the Live events feed: a verdict, an action, or an error. Not the same as a signal. | Live events. |
| **reason** | One observation that added or removed points, with the rule that scored it. | WHY IT FLAGGED. |
| **score** | The running total of a process's reasons. A suspicion, not a conviction. | Dashboard, Process map. |
| **verdict** | The engine's decision after a signal: allow, warn, or the contain verdict. | Log lines, Live events. |
| **trigger** | What made the engine decide again: the kind of signal (`ProcessStart`), or `Watchlist`. `(incident update)` after it means more evidence for a process that already had a contain verdict. | After `::` in a log line. |
| **incident** | Everything known about one flagged process: an id, its reasons, its verdict and what was done. Incident triage keeps a saved copy of each. | `BR-...` ids, Incident triage. |
| **detection** | What the engine concluded about a process; the thing listed in Incident triage. | Incident triage. |
| **action** | Something done to a process or the machine because of a verdict. | ACTION rows in Live events. |
| **playbook** | The ordered rules that turn a verdict into actions. | `response.playbookPath`. |
| **posture** | The engine's settings that decide how readily it flags: warn score, contain score, trust discount and correlation window. | Settings; `detection` in the config. |
| **monitor mode** | Detect, score and log what would have been done, and do nothing. | Set-up screen. |
| **enforce mode** | Run the playbook by itself. Use it in a virtual machine. | Set-up screen. |
| **pid** | A process id: a number Windows gives a running process and takes back when it exits, then gives to a later process. It names a process only while it runs, so a pid in a log needs a time beside it. | Everywhere. |

## Scout terms

Scout is explained in [SCOUT.md](SCOUT.md).

| Term | Means | Where you meet it |
| --- | --- | --- |
| **Scout** | The part of the agent that watches process starts for exact program names you list and runs a schedule of steps when one starts. It has its own switch, separate from monitor and enforce mode. | Scout tab, `scout` in the config. |
| **tripwire** | A rule that fires on a name alone. Anyone can rename a program to set it off, so every step must be safe to run at any moment. | `docs/SCOUT.md`. |
| **armed, dry run** | An armed rule's steps run for real. A dry run logs the steps that would run and runs none. A rule runs at the lower of its own mode and `scout.mode`. | Scout tab, status bar. |
| **host-level step** | A Scout step that acts on the whole machine or on people (log off, block a name, isolate, cut the network, lock USB, run a command, power off). It needs `scout.allowHostActions` and counts against the hourly cap. | Scout tab, warning-coloured blocks. |
| **cooldown, hourly cap** | The two limits on a name anyone can trigger: within the cooldown a repeat match only acts on its own process; beyond the hourly cap a run's host-level steps only show what they would do. | `scout.cooldownSeconds`, `scout.maxHostActionRunsPerHour`. |
| **lockdown, unlock password** | A lockdown is the machine state after Scout made reversible changes (an adapter disabled, USB storage blocked): recorded first, shown on every screen, undone by the unlock password. The password is consent, not a wall against an administrator. | Red banner, `--scout-unlock`. |
| **drift** | A lockdown change someone undid by hand. Scout puts it back, at most five times an hour per change. | Lockdown banner. |
| **custom commands, RunCommand** | A Scout step that runs your own program or script with the agent's full rights (SYSTEM under the service). Off by default, and only after a typed acknowledgement. | Red CUSTOM COMMANDS chip, `--scout-ack-commands`. |
| **boot loop breaker** | Scout's hold on a rule that powered the machine off at too many boots in a row: its PowerOff becomes a dry run until you re-arm it. | Red banner, `--scout-rearm`. |

## Security terms

| Term | Means | Where you meet it |
| --- | --- | --- |
| **AMSI** | The Windows Antimalware Scan Interface: Windows hands a script to it before running it, so BruceEDR can read the decoded text, up to the first 16,384 characters of each script (Windows passes on no more). | "AMSI surfaced obfuscated script content". |
| **altitude** | A number Microsoft assigns a file-system filter driver that fixes its place in the stack of drivers. A production driver needs one. | `kernel/BruceFilter/README.md`. |
| **ATT&CK, tactic, technique** | MITRE's public catalogue of attacker behaviour. A tactic is a goal (Credential Access); a technique is a way of reaching it (`T1555.003`, browser credentials); a sub-technique has a dot. | Technique chips, Coverage. |
| **Authenticode** | Windows' code-signing format. BruceEDR checks that the chain is valid before it trusts a publisher. | Settings, Dashboard Signature. |
| **beacon** | A program checking in with its operator at a steady rhythm. BruceEDR looks at the median gap and how much the gaps vary (the median absolute deviation, or MAD) rather than for equal gaps, because beacons add random delay (jitter). Update checkers do the same. | API surface, "only beaconing". |
| **C2** | Command and control: the channel an attacker uses to give a compromised machine orders. | Reasons about DNS and connections. |
| **catalog signing** | How most Windows built-in programs are signed: the signature is in a separate catalog file, not in the program. BruceEDR verifies them through the catalog. | Signature line. |
| **CEF, ECS, OCSF** | Three formats for sending events to a SIEM (ArcSight's, Elastic's and the Open Cybersecurity Schema Framework). | `telemetry.format`. |
| **DGA** | Domain generation algorithm: malware that invents many names so that blocking one does nothing. Not the same as dynamic DNS. | "likely algorithmically generated domain". |
| **dynamic DNS** | A service that points a free name at an address its owner can change, so a server can move and keep its name. Used by hobbyists and attackers alike. | "Resolved a dynamic-DNS host". |
| **DPAPI** | The Windows data-protection API that wraps secrets such as a browser's encryption key to your account. | Credential-store reasons. |
| **EDR** | Endpoint detection and response: software on a computer that watches what programs do, scores it, and can respond. | Everywhere. |
| **ELAM, PPL** | Early-launch anti-malware drivers and protected-process-light status: how a security product keeps an attacker from killing it. Needs Microsoft's approval, which this project does not have. | README, "External gates". |
| **ETW** | Event Tracing for Windows: the built-in stream of what the system does (processes, files, network, DNS). The main source of signals. | "Monitors: ETW(...)". |
| **exfil** | Exfiltration: getting stolen data out of the machine. | Reasons, rule names. |
| **false positive** | An alert on something harmless. Every rule says what its own look like. | WHAT A FALSE POSITIVE LOOKS LIKE. |
| **forensic package** | A zip of evidence about one process, collected before anything destructive is done to it. | `triage N`. |
| **HMAC hash chain** | How the audit log detects tampering: each record's keyed hash covers the one before it, so an edit, a reorder or a deleted record breaks the chain. The chain runs on across the rolled-over files (`audit.1.log` and on), so a missing file breaks it too. The key sits beside the log, so it does not stop an attacker with the same rights. | `audit`. |
| **IOC** | Indicator of compromise: a known-bad hash, domain, address or string. | `intel/feeds`, "Command-line IOC". |
| **lineage** | Who started whom: the parent chain of a process. | LINEAGE, Process map. |
| **LOLBin** | A legitimate Windows program that attackers borrow (PowerShell, certutil, mshta...). Living off the land. | "LOLBin launched by an Office application". |
| **LSASS** | The Windows process that keeps sign-in secrets in memory. Dumping its memory is how credentials are stolen. | LSASS reasons. |
| **melt** | A program that deletes itself after it runs. | File map, orange files. |
| **minifilter** | A small driver that sits in the file-system path and can refuse access. BruceEDR's is lab-only. | `kernel/BruceFilter/`. |
| **PE, entropy, imphash** | The Windows program file format; how random its bytes look (packed or encrypted code is high); a hash of the functions it imports. | "Image looks packed". |
| **persistence, Run key** | Anything that makes a program start again after a restart. A Run key is a registry entry that starts a program at sign-in. | Reasons about autostart. |
| **replay, scenario, trace** | A recorded or hand-written sequence of signals played through the real engine on a simulated clock. | Set-up screen, `Replay/scenarios/`. |
| **SIEM** | Security information and event management: the central place a company's logs go. | `telemetry.syslog`, `webhook`. |
| **SOC** | Security operations centre: the team that watches alerts, decides what they are, and responds. | Everywhere. |
| **staging** | Gathering what was stolen into one place (often one archive in Temp) before sending it out. | "archive in a staging folder". |
| **TA** | Threat actor: the attacker. | README. |
| **telemetry** | The stream of observations a sensor sends: here, signals, and the logs the agent writes. | Everywhere. |
| **thumbprint pinning** | Trusting one exact certificate (by its SHA-1 fingerprint) instead of a publisher name, so a look-alike name cannot inherit trust. | Settings, Pinned thumbprints. |
| **vault** | The AES-256-GCM encrypted store that quarantine moves files into. | `vault` console command. |
| **WHQL, attestation signing** | Microsoft's driver signing programmes. A driver needs one to load on a normal machine; the lab driver uses a test certificate. | README, "External gates". |
| **WMI** | Windows Management Instrumentation: a management interface. BruceEDR uses it as a fallback process monitor, and attackers use it to run things. | Monitors line. |
| **YARA** | A language for describing patterns in files and memory. Off by default; the built-in scanner is used. | Settings, "Use YARA memory scanning". |
