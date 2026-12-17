<div align="center">

<img src="docs/bruce.png" alt="BruceEDR" width="120" />

# BruceEDR

Behavioural Risk Under Correlated Evidence

Behavioural Rules, Unified Containment, Evidence

**An open, hackable Windows EDR framework — behavioural detection, ATT&CK-mapped JSON rules,
encrypted containment, SIEM-native telemetry, and a built-in API inspector for the endpoints
your machine actually talks to.**

[![License: MIT](https://img.shields.io/badge/License-MIT-3FA9B8.svg)](LICENSE)
[![.NET 8](https://img.shields.io/badge/.NET-8.0-512BD4.svg)](https://dotnet.microsoft.com/)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0E1621.svg)](#)
[![Tests](https://img.shields.io/badge/tests-5700%20passing-3FA9B8.svg)](#verifying-a-build)


Integrate it into whatever you want, partially or in full, credit or none, as long as it ruins a TA's day.

</div>

## What this is, and where it is safe to run

BruceEDR is built so people can **learn from it, adapt it, and learn how an EDR and a SOC work**:
read a small, commented engine, replay recorded attacks, watch every score being added up, and write
your own rules. It is a hardened **prototype for learning**. It does **not** replace Windows Defender
or a commercial EDR, so keep Defender on. Its detection content has not been run against live
malware, it watches one machine at a time, and it cannot see below what Windows event tracing (ETW)
reports.

| Where | What it does | Safe to run on |
| --- | --- | --- |
| **Replay** (the set-up screen's "Replay a recorded attack", or `BruceEDR.exe --selftest`) | Plays a recorded attack through the real engine. No monitor starts, nothing on this machine is read or touched, and the process ids are made up. | **Any Windows PC.** The desktop app still asks for administrator rights because its manifest requires them; replay does not use them. `--selftest` needs none. |
| **Monitor mode** (the default) | Watches this machine for real, scores what it sees and shows what it *would* have done. It takes no action on its own; buttons you press yourself (Suspend, End process) still work. It runs elevated, and the runs it saves hold command lines and paths. | **A PC you own and can restart**, after you have tried replay. |
| **Enforce mode** and the **kernel driver** | Enforce suspends, firewall-blocks, vaults files and can end processes by itself, and a wrong guess can freeze software you need. The driver refuses file access inside Windows and is signed with a lab certificate only. | **A disposable VM with a snapshot**, never a machine you care about. |

**New here? Replay first, then follow [`docs/FIRST_HOUR.md`](docs/FIRST_HOUR.md):** four replays, and at
each one what the attacker does, which signal fires and why, what an analyst would check next and what
a false positive of the same signal looks like. (The app's set-up screen has a button that opens the
same guides.)

**Then practise.** [`docs/EDUCATION.md`](docs/EDUCATION.md): ten demo incidents played on a clock (the
app's Exercises page, or `BruceEDR.exe --exercise`), with a report, a grade and a certificate.
[`docs/DETECTION_LAB.md`](docs/DETECTION_LAB.md): replay real Sysmon and Windows event recordings
against the rule packs and Sigma rules (the app's Detection lab page), and turn a detection into a test.

A few everyday words (contain, quarantine, trusted, triage, profile, covered) have exactly one meaning
here, and [`docs/GLOSSARY.md`](docs/GLOSSARY.md) says which. How a single event becomes a score, a
verdict and an action is walked through in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Works with your antivirus and your SIEM

BruceEDR is not an antivirus and does not try to be your SIEM. It is built to sit beside the ones you
have, and every place it meets another product is on one page: [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md).

- **Beside your antivirus.** It lists the antivirus products Windows knows about
  (`BruceEDR.exe --security-products`), never suspends, blocks or quarantines another security product
  (a vendor list you can extend), and reads Microsoft Defender's own detections into the same event
  stream and the score of the process involved. It never adds an exclusion or changes a setting of
  another product. See [`docs/AV_COEXISTENCE.md`](docs/AV_COEXISTENCE.md).
- **A second opinion from it.** When a process reaches a verdict, its program file is scanned through
  **AMSI** (whichever product is registered), **Microsoft Defender**'s command line tool, or a command
  line scanner you configure (ClamAV and others), and the answer is written on the incident. A
  detection adds points; a clean scan never removes any. `BruceEDR.exe --scan <file>` asks by hand.
  Nothing is uploaded and no file is changed. See [`docs/AV_SCANNING.md`](docs/AV_SCANNING.md).
- **Into your SIEM.** Every event goes to a file, and on request to syslog (UDP, TCP or TLS) or an
  HTTPS webhook, in native JSON, Elastic Common Schema, OCSF or CEF. Ready-made content for Splunk,
  Elastic, Microsoft Sentinel and Wazuh is in [`integrations/siem`](integrations/siem/README.md), and
  `BruceEDR.exe --test-outputs` sends one marked test event and says what came back. See
  [`docs/SIEM.md`](docs/SIEM.md).
- **From your own automation.** A local, token-protected REST API, off by default and read-only by
  default, with Prometheus metrics. See [`docs/CONTROL_API.md`](docs/CONTROL_API.md).

What was tested, plainly: only Microsoft Defender on Windows 11 was exercised on a live machine, and the
SIEM recipes and content were written from each product's documentation and not run against a live
instance. The pages above say so where it matters.

<div align="center">
<img src="docs/dashboard.png" alt="BruceEDR dashboard: a replayed credential-theft chain with its score, lineage, command line and ATT&CK techniques" width="880" />
</div>

<div align="center">
<img src="docs/incident-triage.gif" alt="Incident triage: a replayed infostealer plays back on a mind map while Gemini explains each step, first for a teacher, then for Mom" width="880" />
<br />
<sub><b>Incident triage</b>: any detection, played back step by step and explained in plain English for the reader you pick</sub>
</div>

<div align="center">

<table>
<tr>
<td width="50%"><img src="docs/process-map.png" alt="Process map: a replayed dropper chain as an outline, the flagged payload lit up, with its command line and the reasons it scored" /></td>
<td width="50%"><img src="docs/file-map.png" alt="File map: files grouped by what happened, two programs that deleted themselves after they ran shown in orange" /></td>
</tr>
<tr>
<td align="center"><b>Process map</b>: who started what, scored, with a slider back through time</td>
<td align="center"><b>File map</b>: what was made, renamed and deleted, and the programs that melted</td>
</tr>
<tr>
<td width="50%"><img src="docs/network-map.png" alt="Network map: observed destinations plotted offline, hover-linked to the destination list" /></td>
<td width="50%"><img src="docs/coverage.png" alt="Coverage: every catalogued ATT&CK technique, coloured by what the rules cover and what this host has shown" /></td>
</tr>
<tr>
<td align="center"><b>Network map</b>: where this host is talking, resolved entirely offline</td>
<td align="center"><b>Coverage</b>: which ATT&amp;CK techniques the rules cite, and which they do not</td>
</tr>
<tr>
<td width="50%"><img src="docs/watchlist.png" alt="Watchlist: operator-authored detections that contain on sight" /></td>
<td width="50%" valign="middle"><b>Replay a recorded attack.</b> The set-up screen plays a shipped trace through the real engine in about twenty seconds, with no monitors running and every action switched off, so the whole app can be seen working before anything on the machine is watched.</td>
</tr>
<tr>
<td align="center"><b>Watchlist</b>: your own detections, armed without a restart</td>
<td></td>
</tr>
</table>

</div>

---

BruceEDR watches processes through ETW kernel and user-mode sessions, scores the classic
**collect → archive → exfil** chain alongside persistence, credential access, C2 beaconing and
DNS abuse, and contains what crosses the line — **suspend-first**, then an injection-safe
firewall block and an **encrypted quarantine vault**, with optional host isolation and forensic
triage collection.

It ships a **console**, a **WPF desktop app**, a **Windows Service** with a mutual watchdog, a
**localhost REST control plane**, and **API Studio**, a Postman-style request workbench wired
directly to the endpoint inventory the agent builds from observed traffic. The repository also holds
the source of a **kernel minifilter** (a C file-system driver). It is built separately, is not in the
MSI or the release zip, and has been tested in lab VMs only (see [Kernel minifilter](#kernel-minifilter)).

## Honest scope -- no "trust me bro"

Where a technique is evadable, the code says so in a comment. That is deliberate — a security
tool that overstates itself is worse than one that admits its edges.

## What's here

| Area | What it does |
| --- | --- |
| **Monitoring** | ETW kernel session (process / image / file / TCP, IPv4 **and IPv6**) plus separate user-mode sessions for **DNS**, **AMSI script content**, **registry**, and **cross-process handle access**. WMI fallback and a `FileSystemWatcher` for archive staging. |
| **Detection** | Single-owner (actor) state machine — one thread mutates all profile state, so there are no data races. Correlates exfil chains, LOLBin parent/child, command-line IOCs, and in-memory strings, with **score decay** so a long-lived process cannot trip on accumulated noise. |
| **Rules** | **72 shipped JSON rules** across 5 packs, each carrying MITRE ATT&CK technique ids. Hot-reloadable, community-authorable, no C# required. See [`rules/detection/README.md`](rules/detection/README.md). |
| **ATT&CK** | Every alert carries technique ids; `attack` in the console and the **Coverage** tab render rule coverage against what the host has actually exhibited. **71 techniques across 8 tactics** covered by the default packs. |
| **Analytics** | C2 **beacon detection** (median interval + MAD jitter, not naive equality), **DGA and DNS-tunnel scoring**, and full **process lineage** with PID-reuse and cycle safety. |
| **Watchlist** | Your own detections without writing a rule: name a **process, path, SHA-256 or command line** and *contain on sight*, warn, score, or **allow** a program you trust. A contain entry deliberately **overrides a trusted signature**, and is refused against protected Windows processes so a typo cannot bugcheck the host. Hot-reloaded. |
| **Scout** | Exact-name tripwires with their own switch, off by default: when a program you name starts, run an ordered schedule of steps, dry run first. See [Scout](#scout). |
| **Integrations** | Runs beside the antivirus you have, asks it for a second opinion, reads Microsoft Defender's detections, and sends everything to your SIEM. See [Works with your antivirus and your SIEM](#works-with-your-antivirus-and-your-siem) and the map in [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md). |
| **Intel** | Drop hash / domain / IP / CIDR / URL indicator feeds into `intel/feeds/`; matching is hash-set based, so a million-entry feed costs the same per event as ten. |
| **File analysis** | Dependency-free PE reader: sections, entropy, imphash, packer indicators, suspicious imports, SHA-256 — bounds-checked at every offset, because it gets pointed at hostile files. |
| **Trust** | Full **Authenticode** verification (`WinVerifyTrust` chain validation + thumbprint pinning); programs signed by a publisher on your trusted-publisher list get a scoring discount. Trust is only granted on a cryptographically valid chain. |
| **Response** | Suspend-first containment that refuses Windows' own processes and the programs on **safe-process lists**, injection-safe outbound firewall block, **AES-256-GCM encrypted quarantine vault** with restore and integrity verification, **config-driven playbooks**, **host isolation** with an allowlist, and **forensic triage packages**. |
| **Telemetry** | JSONL, syslog (RFC 5424) and HTTP webhook sinks in **native, Elastic Common Schema, OCSF 1.1 or CEF** — so an existing SIEM ingests it without a custom parser. Plus a **keyed (HMAC-SHA256) hash-chained audit log** with a head-anchor and verifier, and **Prometheus metrics**. |
| **API Studio** | Import Postman v2.1 / OpenAPI 3 / Swagger 2 / HAR / curl, or generate a collection from the endpoints this host was **observed** using. Send, assert, chain captures, and grade responses for TLS, security headers, CORS, cookie flags, leaked secrets and PII. Export to Postman / OpenAPI / `.http` / curl / Markdown; report to JSON / JUnit / HTML. |
| **Control plane** | Localhost-only REST API (`/status`, `/profiles`, `/surface`, `/metrics`, `/rules`, `/attack`, `/events`) with bearer auth, off by default, read-only by default. With `allowActions`, `POST /actions/{suspend,resume,kill}/{pid}?generation=N` acts on a process; pass the `generation` that `/profiles` gave, and the action is refused if that pid now belongs to another process. |
| **Replay** | Hand-write a JSON-Lines signal trace (or capture one with your own collector, see the [scenario guide](Replay/scenarios/README.md)) and replay it through a real engine on a simulated clock: deterministic detection tests in milliseconds, no malware required. Sysmon, Windows event log and Security-Datasets recordings replay the same way, with Sigma rules beside the packs: see [`docs/DETECTION_LAB.md`](docs/DETECTION_LAB.md). |
| **Incident triage** | Every detection is kept in a library and can be played back as a scene on a mind map, step by step, with each step explained in plain English for the reader you pick (Teacher, SOC analyst, Network security engineer, Executive, Mom). The library, the playback and a built-in explainer (fixed text templates, no model and no key) work offline. For a model-written explanation, add a Claude, Gemini, Grok or OpenAI key at the bottom of Settings; answers are cached per detection and reader. |
| **Process map and file map** | Two mind maps of a run. The process map shows who started what, with anything flagged lit up and a time slider that grows the tree back from the start. The file map shows what was made, run, renamed and deleted, and finds the programs that **delete themselves after they run** (a melt) and shows them dripping. Both lay out as an outline, a left-to-right flow or a radial map; click a node for its command line, its history and who touched it. |
| **Insights and earlier runs** | Activity over time, a heatmap, process lifetimes, top processes, what became of the files and where connections went. Every run is saved when monitoring stops, and every screen can switch to a saved run, a recorded scenario or a file from another machine. |
| **Network map** | Plots every observed destination on a world map, grouped by country, hover-linked to the endpoint list, with **plaintext HTTP called out**. Geolocation is **fully offline** — an EDR that asked a third party where an address is would tell them what you are investigating. |
| **Front-ends** | Console analyst REPL, and a WPF GUI with **incident triage**, **process map**, **file map**, dashboard, live event feed, **insights**, **API surface**, **network map**, **watchlist**, **ATT&CK coverage**, a **detection lab**, timed **exercises** and settings — plus tray monitoring, CSV/JSON export and one-click incident reports. |

## Core and optional services in 3.9

The core runs monitoring, detection, response and replay. The desktop app works without any companions.

| Feature | Windows service | What it adds |
| --- | --- | --- |
| Scout | `BruceEDRScout` | Watches process starts independently. Some actions need the core. Unlock Scout before removing it. |
| Forwarder | `BruceEDRForwarder` | Sends syslog and webhook events, including Splunk HEC. |
| AvBridge | `BruceEDRAvBridge` | Antivirus scans, Defender events and optional VirusTotal access. |

Companions use the local named pipe `\\.\pipe\BruceEDR.Companions`. The optional control API can stay off.
Keep the existing sections in `bruce.config.json`. No migration is needed. The Forwarder reloads a new secret
within a few seconds after `--set-webhook-secret` without a restart.

The installer defaults to Core on new PCs and selects all three companions on upgrade from 3.8.
The ZIP keeps a shared runtime in `companions\`. See [companion installation](docs/COMPANIONS.md).

## Quick start

### Install

Grab `BruceEDR-v<version>-win-x64.msi` from the
[latest release](https://github.com/dboudreau00/BruceEDR-Framework/releases/latest) and run it.
It installs to `C:\Program Files\BruceEDR` and adds a **BruceEDR** shortcut to the Start Menu
and the desktop. A core-only install starts no monitoring service. Selected companions install as services. The app opens on a **set-up screen** (response mode,
trusted publishers, a monitoring profile and its scores) and only goes live when you press **Start monitoring**; **Stop
monitoring** in the status bar takes it back to set-up, and offers to resume anything BruceEDR
suspended. **Replay a recorded attack** on the same screen runs a shipped trace through the real
engine with no monitors and every action off, which is the safe way to see the app working.

**Step one after installing: ask the doctor.** From an administrator prompt:

```
"C:\Program Files\BruceEDR\BruceEDR.exe" --doctor
```

It checks the PC without starting or changing anything: administrator rights, Windows version, the
config and who can change it, folders, the service and its watchdog, room for the event tracing
sessions, the optional driver, the antivirus Windows reports, the security vendor list, companion status, the control API,
Scout and disk space. Every finding comes with its fix. Exit code 0 is ready, 1 is ready with
warnings, 2 is not ready.

- **Monitor mode is the default.** Detections are scored, logged and shown with what BruceEDR
  *would* have done, and no process is suspended, firewall-blocked, vaulted or ended
  automatically. Switch to **Enforce** (set-up screen or Settings) in a VM, and only once monitor
  mode looks right there. Developer and gaming PCs run plenty of software that is unsigned, or
  signed by a publisher you have not marked trusted, and it can score high. For a program you
  trust, select it on the Dashboard and press **Allow**.
- **Two monitoring profiles.** **Aggressive** flags anything unusual, including an unsigned program reading its
  own cookies or settings (warn at 40, contain at 70); its scores are the ones BruceEDR always used, and it is what
  an existing config that names no profile keeps. A new install starts on **Neutral**, which does not flag a program for reading a folder named
  after itself, which every Electron app does, and wants a little more evidence before listing a
  process (warn at 50, contain at 80). Pick one on the set-up screen; the scores stay editable.
- **Set up again** on the set-up screen puts the mode, profile, scores and trusted publishers back to
  a fresh install's and scans again, without uninstalling. The config is copied to a dated backup
  first, and your telemetry, Assistant, API and watchlist rules are left alone.
- The installer never installs the Windows service on a fresh install. Uninstalling removes every
  firewall block BruceEDR added (and the service, if you installed it), and leaves your config, logs
  and quarantine vault in the install folder.
- Upgrades keep `bruce.config.json`. Everything else the installer put there is replaced, so
  edits to the shipped rule packs or feeds are reset (files you added are kept). Put your own
  rules in a separate pack file. The same holds when you install the MSI over a copy that came from
  the zip: the shipped rule packs, safe-process lists and scenarios are replaced by name (Windows
  Installer alone would keep an older one that had been modified), and the old framework-dependent
  files (`BruceEDR.dll`, `*.deps.json`, `*.runtimeconfig.json`) are removed. The old runtime DLLs of
  an earlier layout are left in place; delete the folder (keeping `bruce.config.json`) first if you
  want them gone.
- Prefer a zip? `BruceEDR-v<version>-win-x64.zip` has the same files: run `BruceEDR.Gui.exe`.
  Double-clicking `BruceEDR.exe` opens the desktop app too; it never starts monitoring by itself.
  Replay works from wherever you unzip it. **Start monitoring** does not work from Downloads or the
  Desktop: BruceEDR refuses a `bruce.config.json` that a standard user can change, because whoever
  can change it can switch the agent off. Copy the unzipped folder to `C:\Program Files\BruceEDR`
  from an administrator prompt (copy, not move, so the files take that folder's permissions) and
  run it from there. The MSI does this for you.
- **Something not working later?** Run `BruceEDR.exe --doctor` again: it is read-only and safe while
  BruceEDR is running. `BruceEDR.exe --security-products` shows the antivirus it sees,
  `BruceEDR.exe --scan <file>` asks that antivirus about one file, and `BruceEDR.exe --test-outputs`
  proves events reach your SIEM.

### Build from source

**Requirements:** Windows 10/11 x64, [.NET 8 SDK](https://dotnet.microsoft.com/download), and
**Administrator** rights at run time (ETW, process access, quarantine).

```bash
# Build everything
dotnet build BruceEDR.sln -c Release

# Validate rules + replay every detection scenario -- no admin needed
dotnet run --project BruceEDR.csproj -c Release -- --selftest

# WPF desktop app (opens on the set-up screen)
dotnet run --project gui/BruceEDR.Gui -c Release

# Is this PC, and this folder, ready to monitor? Read-only, with a fix per finding
dotnet run --project BruceEDR.csproj -c Release -- --doctor

# Console agent, live in this terminal (elevated). From a build folder that a standard user can
# change this is refused, with the reason: copy the build output to an admin-only folder first
# (GETTING_STARTED.md, section 5)
dotnet run --project BruceEDR.csproj -c Release -- --console

# Release zip + MSI into artifacts/ (version from Directory.Build.props)
./publish-release.ps1
```

New here? [`GETTING_STARTED.md`](GETTING_STARTED.md) has step-by-step Visual Studio instructions
plus a safe detection-simulation script.

Optional YARA engine (adds the dnYara dependency; the default build uses the builtin scanner):

```bash
dotnet build BruceEDR.csproj -c Release -p:EnableYara=true
```

### Run as a Windows Service

The service runs as SYSTEM, so `--install` refuses any folder a standard user can write to.
Install the MSI first (or copy a release under `C:\Program Files\BruceEDR`), then, as
Administrator:

```bash
"C:\Program Files\BruceEDR\BruceEDR.exe" --install      # install + start the service (+ watchdog task)
"C:\Program Files\BruceEDR\BruceEDR.exe" --uninstall    # stop + remove
```

The service runs whatever `response.mode` the config says, so it is monitor-only unless you
chose enforce. Upgrading or uninstalling with the MSI removes the service first, so none of its
files is in use when it is replaced. An upgrade of an install that had the service then puts it
back, with its watchdog task, from the new files and starts it on your config, so the PC stays
monitored; the finish page says so. Check with `sc query BruceEDR`. An uninstall leaves it removed.
While the service runs the app's own Start is refused (one engine per PC), and the set-up screen
says so. To use the app instead, stop the watchdog and then the service
(`schtasks /End /TN BruceEDRWatchdog`, then `sc stop BruceEDR`, as Administrator): the watchdog starts
a stopped service again within about 30 seconds. Once the app (or a console agent) is monitoring, a
watchdog that is still running leaves the service alone, and starts it again when that engine stops.

### Firewall rules and suspended processes outlive the agent

An enforce-mode containment adds an outbound Windows Firewall block keyed to the process's
image path, and it stays after BruceEDR exits. So does a suspended process: it stays frozen.
Releasing the process (`resume` in the console, **Release** in the app) removes its block and
lets it run. To remove every rule BruceEDR ever created, lift host isolation if BruceEDR applied
it, and resume every process BruceEDR suspended:

```bash
BruceEDR.exe --cleanup      # as Administrator
```

**Settings > Clean up** in the app does the same two steps. `--cleanup` resumes only
what BruceEDR recorded as suspended by itself (same process id and same start time), never a
process something else froze, and makes no changes while monitoring is active.
Use the Dashboard for individual releases or stop monitoring before cleanup. The uninstaller runs the same clean-up.
Settings previews up to five saved process names and IDs. A record may refer to a program that has exited.
Cleanup checks identity again, and skips interrupted releases whose remaining suspension count is unknown.
Check those cases manually before resuming anything. Starting at 512 records, the Dashboard warns about
the volume and retains the records. If command-line cleanup fails, check the Application log for
BruceEDR event 1001. Logging is best effort, and the installer can still complete removal.

## Analyst console

```
list [all]     show contained (or all flagged) processes
info N         full reason breakdown for entry N
tree N         process ancestry for entry N
resume N       un-suspend entry N (release a false positive)
suspend N      re-suspend entry N
kill N         terminate entry N (asks for confirmation)
stats          engine / queue counters
metrics        Prometheus exposition of the same counters
reload         re-read bruce.config.json (including rules and intel feeds)
audit          verify the tamper-evident audit log

attack         MITRE ATT&CK coverage vs. what has been observed
rules [id]     list loaded detection rules, or show one in detail
intel          indicator-feed status
surface [pid]  endpoints this host has been seen talking to
api ...        API Studio (see below)

vault ...      list | restore <id> <path> | verify <id> | purge <id>
isolate on|off cut this host off the network except the config allowlist
triage N       collect a forensic package for entry N
replay <file>  replay a detection scenario against a throwaway engine
```

## API Studio

Most API clients start from a spec you already have. BruceEDR can start from **what the
machine is actually doing**:

```
bruce> surface                       # every endpoint observed, with beacon scoring
bruce> api surface                   # turn those endpoints into a collection
bruce> api send 3                    # send it, then grade the response
bruce> api run                       # run the whole collection with assertions
bruce> api report html out/api.html
```

Or bring your own:

```
bruce> api import ./openapi.json     # Postman v2.1 / OpenAPI 3 / Swagger 2 / HAR all auto-detected
bruce> api env set token abc123
bruce> api export curl 2
```

Grading is **passive**. It draws conclusions only from a response you already requested against
your own endpoint — it never crafts attack payloads, brute-forces, enumerates objects, or tries
to bypass anything. Findings map to the OWASP API Security Top 10 where one genuinely applies.

**API Studio is locked down by default.** Nothing can be sent until you allowlist a host in
`bruce.config.json`; POST/PUT/PATCH/DELETE and plain `http://` are refused unless you turn them
on, requests are rate-limited, and responses are size-capped. An EDR that shipped an
unrestricted HTTP client reachable from its console would be a liability, not a feature.

```jsonc
"api": {
  "studio": {
    "allowedHosts": [ "localhost", "127.0.0.1" ],
    "allowMutatingMethods": false,
    "allowInsecureHttp": false,
    "maxRequestsPerSecond": 5.0
  }
}
```

## Writing detections

Detection rules are JSON. No C#, no rebuild. The shipped packs score deleting the volume shadow
copies, which ransomware does before it encrypts anything. This one flags the quieter way to get rid
of them, shrinking the storage they live in, which no shipped rule looks at:

```json
{
  "id": "shadow-storage-shrunk",
  "title": "Shadow copy storage resized from the command line",
  "description": "vssadmin was told to resize the storage of the volume shadow copies. Shrinking it makes Windows delete the copies that no longer fit, which ransomware does so that files cannot be restored.",
  "severity": "high",
  "score": 50,
  "techniques": ["T1490"],
  "kinds": ["ProcessStart"],
  "detection": [{
    "all": [
      { "field": "processName", "op": "in", "values": ["vssadmin.exe"] },
      { "field": "commandLine", "op": "regex", "value": "(?i)resize\\s+shadowstorage" }
    ]
  }],
  "falsePositives": ["An administrator giving the shadow copies more room, or less room on a disk that is filling up."]
}
```

[`docs/FIRST_RULE.md`](docs/FIRST_RULE.md) writes this rule with you, proves with a replay that **it**
is the rule that fired (a rule whose behaviour a shipped rule already covers can pass every test
without ever having run), adds a harmless look-alike that must not fire, and shows your own
description and false-positive notes in the app.

Drop it in the `rules/detection/` folder **beside the program that will run it** (an installed copy:
`C:\Program Files\BruceEDR\rules\detection`; a source build: the copy the build made under `bin\`,
not the one in the repository) and type `reload` in the console. The desktop app has no `reload`
command: it reads the rules again each time you press Start monitoring or replay a scenario (and
when `bruce.config.json` is saved). A negative `score` writes an allowlist rule instead. The full
schema, every operator and field, and the contribution guide are in
[`rules/detection/README.md`](rules/detection/README.md).

### Or just name the thing

Rules describe *behaviour*. When you already know the *identity* of what you are hunting, the
**Watchlist** tab (or `watchlist` in `bruce.config.json`) is faster:

```jsonc
"watchlist": {
  "enabled": true,
  "entries": [
    { "match": "name",    "value": "mimikatz", "action": "quarantine", "note": "red-team tooling" },
    { "match": "hash",    "value": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "action": "quarantine", "note": "IOC from IR-2451" },
    { "match": "cmdline", "value": "-enc",     "action": "score", "score": 25 },
    { "match": "path",    "value": "\\appdata\\local\\temp\\", "action": "warn" },
    { "match": "path",    "value": "C:\\Program Files\\Monitor\\monitor.exe", "action": "allow" }
  ]
}
```

Match on **name**, **path**, **hash** or **cmdline** (names and paths take `*`/`?` globs); act
with **quarantine** (the config's name for *contain on sight*: it contains the process, it does not
move a file into the vault), **warn**, **score** or **allow**. Two properties make it more than a
blocklist:

- **A `quarantine` entry outranks a valid Authenticode signature.** If you named the binary by
  hand, "but it's signed" is not a defence — that is the entire point of naming it.
- **It cannot be aimed at Windows itself.** An entry resolving to `lsass.exe`, `csrss.exe`,
  `services.exe`, `svchost.exe` and friends is still *reported*, but containment is refused, so
  a mistyped rule cannot take down the host it is defending.

An **allow** entry is the opposite: the program is never scored and stays off the list. It has
to name one exact file, a full path with no wildcards or a SHA-256, because any program can
call itself `chrome.exe`. The Dashboard's **Allow** button writes one for the selected process:
by path when only administrators can write to its folder, otherwise by the hash of the file as
it is now.

Entries are validated individually (a pattern matching everything is rejected outright) and
**hot-reloaded** — saving arms them in about a second, no restart.

**Test detections without malware.** `Replay/scenarios/*.jsonl` are signal traces replayed
through a real engine on a simulated clock. Four ship by default, and one of them,
`benign-developer-day.jsonl`, exists purely to prove the rules *don't* fire on ordinary work.
That false-positive guard matters as much as the malicious ones.

## Scout

Scout is a set of exact-name tripwires with a switch of its own. A rule names programs
(`mimikatz.exe`, a remote-control tool you do not use); when one starts, Scout runs the rule's steps
in order: notify, suspend, collect evidence, dump memory, end, block the name from starting again,
isolate the host, cut the network, lock USB storage, power a VM off, or run a program of your own.
An armed rule acts even while the rest of BruceEDR only monitors, which is why it is separate.

**Scout is off by default** (`"mode": "off"`, no rules). This is the smallest useful rule: a pure
alert that changes nothing on the machine, in dry run, which reports what it would do:

```json
"scout": {
  "mode": "dryrun",
  "rules": [
    {
      "id": "remote-tool-alert",
      "note": "Someone started a remote-control tool we do not use",
      "mode": "dryrun",
      "names": ["anydesk.exe"],
      "steps": [
        { "id": "s1", "action": "Notify", "afterSeconds": 0 },
        { "id": "s2", "action": "Log", "afterSeconds": 0, "message": "AnyDesk started; we do not use it here" }
      ]
    }
  ]
}
```

`BruceEDR.exe --scout-test remote-tool-alert` prints the steps and their times and executes nothing.
A rule only acts once both `scout.mode` and the rule's own `mode` say `armed`. Steps that act on the
whole machine (isolate, cut the network, lock USB storage, power off) also need
`scout.allowHostActions`; the ones that can be undone hold the machine in a lockdown until an unlock
password is entered; and running your own program needs a further switch and a typed
acknowledgement. A name is all Scout matches: a renamed copy walks past it, so it complements the
behavioural rules and does not replace them.
[`docs/SCOUT.md`](docs/SCOUT.md) has every action, the guards, and how to undo a lockdown.

## Verifying a build

```powershell
./tools/verify.ps1
```

Builds the solution, runs the full xUnit suite, validates every rule pack, and replays every
detection scenario. As of this commit:

- **5,700 tests passing**, 0 skipped
- **0 build warnings**
- 80 pack rules and 3 example Sigma rules loaded
- 32/32 replay scenarios passing: 23 education incidents, 5 rule challenge replays and 4 others

The suite is hermetic: no network, no admin, no real malware. API Studio's HTTP path is proven
end-to-end against a loopback socket server (query encoding, auth, redirect chains, body
truncation, chained token captures, secret redaction) rather than only against mocks.

## Configuration — `bruce.config.json`

Thresholds, the trusted-publisher list (`allowlist`: publishers + pinned thumbprints), detection rules path, score decay,
beaconing, intel feeds, response mode, playbook and vault, telemetry format and sinks, the
control API, API Studio safety policy, and service/heartbeat settings. Editing the file
**hot-reloads** posture, `response.mode`, the trusted-publisher list, detection rules and indicator feeds live;
a malformed edit keeps the last-good config. Scan-engine, telemetry-format and control-API
changes take effect on restart.

`response.mode` is `monitor` (the default: detect and log, never act on its own) or `enforce`
(run the playbook). Anything other than an explicit `enforce` is treated as monitor.

## Security model & honest limitations

- **Audit log integrity.** Records form a keyed HMAC-SHA256 hash chain with a head-anchor, so
  edits, reordering, interior deletion, and **tail truncation/emptying** are all detectable. The
  key lives on disk next to the log — this defeats an attacker who only has a copy of the log or
  can't read the key, so **protect the audit directory with an admin-only ACL**. It does *not*
  defeat a same-privilege attacker who can read the key. For proof against an equal-privilege
  adversary, forward every event off-box to an append-only SIEM (the `syslog`/`webhook` sinks)
  and reconcile against that remote head.
- **The quarantine vault has the same shape of caveat.** AES-256-GCM at rest stops a quarantined
  payload from being re-executed or re-detected as live, and the key sits beside the data — so it
  defeats accident and opportunism, not an attacker who already owns the host at your privilege.
- **Authenticode revocation is off by default.** `allowlist.checkRevocation: false` skips
  CRL/OCSP during `WinVerifyTrust`. Fine for offline labs; for anything beyond a lab set it `true`,
  or pin signer thumbprints and set `allowSubjectMatch: false` so a renamed subject cannot
  inherit trust.
- **`kernelBlocking: true` refuses guarded stores to everything not trusted for them.** Each
  store's owner is trusted only where an administrator installed it, so per-user installs
  (Discord, Exodus, a per-user Chrome) lose their own stores unless exempted, and helpers such
  as backup agents need adding. Trust is by image path; the driver's process guard keeps other
  programs from writing into a running trusted browser, but not one that starts the browser
  itself. The driver has been tested in lab VMs only and is signed with a lab certificate;
  production needs a Microsoft-signed build. See the driver README.
- **Host isolation can lock you out.** `isolate` blocks all traffic except
  `response.isolationAllowlist`. If that list is empty you will lose any remote session.
  The console makes you confirm. Playbooks require a second explicit opt-in
  (`response.allowPlaybookIsolation: true`); without it, `IsolateHost` is logged and
  skipped. Never enable that flag until the allowlist includes every path you use to
  administer the host (and prefer a jump host / out-of-band console).
- **Beacon detection is evadable.** An attacker who randomises the sleep interval widely defeats
  the jitter test, and a beacon slower than the observation window is invisible. It is one signal
  among many, not a verdict.
- **DGA scoring has real false positives** on CDN and cloud hostnames. It scores; it does not
  convict.
- **Ransomware is seen by what it renames, not by what it writes.** The built-in mass-rename check
  scores a program that renames, or replaces with a copy, ten of the user's documents in a minute
  (under a user folder, outside AppData) and either gives them an extension no document type has or
  leaves the same note in their folders. The shipped rules score vssadmin, wmic, wbadmin, bcdedit and
  PowerShell removing shadow copies, the backup catalog or boot repair; with the mass rename by the
  same program, or the one that started it, that reaches the contain score. A live rename event names
  only the old file, a program that encrypts a document in place and keeps its name is not seen, and
  documents on other drives or shares are not counted. When the check fires the first documents are
  already lost: the recovery commands before it are the warning to act on. The thresholds are
  `detection.massRenameMinFiles`, `massRenameWindowSeconds`, `ransomNoteMinFolders` and
  `recoveryInhibitedWindowSeconds`.
- **The network map shows allocation geography, not packet geography.** It resolves the country
  an address block is *registered* to, from offline RIR data at `/16` resolution — so CDNs,
  anycast and hosting resellers land in the wrong place, and IPv6 is not mapped at all. Never
  attribute from a marker. See [`intel/geo/README.md`](intel/geo/README.md).
- **A watchlist `quarantine` entry is a loaded gun by design.** It contains on sight and ignores
  a valid signature, so a careless entry will suspend software you rely on. Protected Windows
  processes are refused outright, but nothing protects you from watchlisting your own EDR agent,
  your backup client, or your VPN.
- **The neutral profile's own-folder exemption is by name.** A program named after a folder under
  AppData or ProgramData is not flagged for reading it; a stealer that names itself after the folder
  it reads is excused for that folder, which is its own. A program reading a browser's or another
  app's folder is still flagged under both profiles.
- **A watchlist `allow` entry is a blind spot by design.** Nothing the allowed program does is
  scored. An entry by path covers whatever file is at that path, so the Watchlist tab warns when
  a standard user could write there; an entry by hash stops matching when the file changes.
- **Archive quarantine for ETW-detected files.** ETW reports `\Device\HarddiskVolumeN\...` paths
  that `System.IO` can't open directly, so the move-to-vault step no-ops for those (it fails
  safe; suspend + firewall containment still apply). Archives caught by the `FileSystemWatcher`
  use drive-letter paths and quarantine correctly.
- **Incident triage sends incident data to the provider you chose.** Nothing leaves the machine
  until a key is saved and an answer is asked for. Redaction (on by default) removes user names,
  the machine name, recognised secrets and long encoded blobs, but it is pattern-based: a
  command line can still carry a host name, a share path or a customer string. Don't add a key
  on machines where that matters. The key is DPAPI-encrypted for your Windows account, so anything
  running as you can decrypt it. The explanation is a model's reading of the evidence and can be
  wrong; the log lines beside it are the record.
- **The extended ETW monitors are best-effort.** Registry names from the kernel provider can be
  partial, and the Kernel-Audit-API-Calls schema is undocumented and version-dependent — so each
  monitor degrades to a no-op rather than throwing, and the rules match substrings accordingly.

### External gates

- **Tamper protection via PPL/ELAM** requires being an approved anti-malware vendor with an ELAM
  driver attestation-signed by Microsoft. The watchdog + service recovery raise the bar, but an
  admin attacker can still kill both.
- **Production driver signing** needs attestation/WHQL or EV signing via the Partner Center plus
  a Microsoft-assigned altitude. The driver builds and passes its checks with `build.ps1`;
  loading it takes a test-signed lab.

## Kernel minifilter

See [`kernel/BruceFilter/README.md`](kernel/BruceFilter/README.md) for what the driver decides,
building it with `build.ps1` (WDK NuGet packages, no WDK install), and the VM lab
([`kernel/BruceFilter/lab`](kernel/BruceFilter/lab/README.md)) that signs, loads and tests it.
The agent's service connects through `MinifilterClient`, pushes the guarded stores and the
programs trusted for them, and logs every refusal the driver reports. While blocking is on, the
driver also keeps other programs from writing into a trusted program, copying its handles or
hijacking its threads ([process guard](kernel/BruceFilter/docs/process-guard.md)). If the driver
isn't installed, kernel enforcement is simply unavailable and user-mode detection continues.

## Repository layout

```
BruceEDR.sln              Console + GUI + Tests (VS2022, x64)
├─ Program.cs, BruceEDR.csproj    console front-end + core library
├─ Core/                               the host (queues and owner thread), signals, scores, process tree
├─ Monitoring/                         ETW kernel, DNS, AMSI, registry, process-access, WMI
├─ Detection/                          scoring actor, JSON rule engine, ATT&CK, beacons, DGA
├─ Response/                           containment, encrypted vault, playbooks, isolation, triage
├─ Activity/                           the model behind the process map, file map and Insights
├─ Assistant/                          incident triage: the explanation prompt and the offline explainer
├─ Driver/                             the agent's side of the kernel minifilter
├─ Analysis/ intel/                    PE + entropy analysis, indicator feeds, secret scanning
├─ Api/                                API Studio + observed surface + control plane
├─ Memory/ Security/ Telemetry/        scanners, Authenticode, ECS/OCSF/CEF sinks + audit
├─ Hosting/ Configuration/ Native/     composition, service/watchdog, config, P/Invoke
├─ Replay/                             offline trace format, harness, and scenarios
├─ ConsoleUi/                          analyst REPL + API Studio console
├─ gui/BruceEDR.Gui/              WPF app (dashboard/events/surface/map/watchlist/coverage)
├─ kernel/BruceFilter/                C file-system minifilter (built with the WDK)
├─ rules/detection/                    JSON detection rule packs (+ authoring guide)
├─ docs/                               glossary, architecture, integrations, SIEM and API guides, screenshots
├─ integrations/                       security vendor list; SIEM content for Splunk, Elastic, Sentinel, Wazuh
├─ safe-processes/                     programs containment leaves alone, by full path
├─ intel/feeds/                        drop your indicator feeds here
├─ intel/geo/                          offline IP->country + world outline for the map
├─ installer/                          WiX 5 MSI (Package.wxs); publish-release.ps1 builds it
├─ tools/verify.ps1                    build + test + rules + replay in one command
├─ tools/build-geo.py                  regenerates intel/geo from public-domain sources
└─ tests/BruceEDR.Tests/          xUnit suite
```

## Contributing

The highest-leverage contributions need no C# at all:

1. **A detection rule** plus a replay scenario that proves it fires (assert it with `rule:<id>`, so
   the scenario cannot pass on some other rule's points), and, ideally, an addition to
   `benign-developer-day.jsonl` proving it doesn't fire on ordinary work.
2. **A false positive you hit in the real world**, as a scenario. Those are worth more than new
   detections.
3. **An indicator feed adapter** or a telemetry schema for a SIEM we don't emit yet.

Run `./tools/verify.ps1` before opening a PR. If you are adding a detection, say honestly in
`falsePositives` what it will misfire on; a rule claiming none has usually not been run on a real
fleet.

## License

[MIT](LICENSE) © elemosecurity
