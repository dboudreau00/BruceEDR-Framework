<div align="center">

<img src="docs/bruce.png" alt="BruceEDR logo: a violet shield with a B" width="120" />

# BruceEDR

**An open-source Windows EDR framework built so you can learn how an EDR and a SOC work: read the engine, replay
recorded attacks, work incidents against the clock and write your own detections.**

[![License: MIT](https://img.shields.io/badge/License-MIT-8B7CF6.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-3.11.5-8B7CF6.svg)](CHANGELOG.md)
[![.NET 8](https://img.shields.io/badge/.NET-8.0-512BD4.svg)](https://dotnet.microsoft.com/)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-1B1A2E.svg)](#install)
[![Tests](https://img.shields.io/badge/tests-8202%20passing-3FA9B8.svg)](#verifying-a-build)
[![Build warnings](https://img.shields.io/badge/build%20warnings-0-3FA9B8.svg)](#verifying-a-build)
[![Rules](https://img.shields.io/badge/rules-82%20%2B%203%20Sigma-3FA9B8.svg)](#writing-detections)
[![Replays](https://img.shields.io/badge/replay%20scenarios-32-3FA9B8.svg)](#verifying-a-build)

Integrate it into whatever you want, partially or in full, credit or none, as long as it ruins a TA's day.

</div>

<div align="center">
<img src="docs/screenshots/dashboard.png" alt="BruceEDR Dashboard during a replay of education incident 18: four summary cards, an activity chart and the process verdicts table, with the sidebar grouped into Monitor, Investigate, Network, Learn and Configure" width="880" />
<br />
<sub><b>Dashboard</b> during a replay of education incident 18, the whole kill chain. The header shows Replay, Monitor only and Scout: off.</sub>
</div>

## What this is, and where it is safe to run

BruceEDR is a hardened **prototype for learning**. It watches processes through Windows event tracing (ETW),
scores behaviour with JSON rules mapped to MITRE ATT&CK, and shows every point of every score. It is **not an
antivirus** and does **not** replace Windows Defender or a commercial EDR, so keep Defender on. Its detection
content has not been run against live malware, it watches one machine at a time, and it cannot see below what
ETW reports.

| Where | What it does | Safe to run on |
| --- | --- | --- |
| **Replay** (the set-up screen's "Replay a recorded attack", the Learn pages, or `BruceEDR.exe --selftest`) | Plays a recorded attack through the real engine. No monitor starts, nothing on this machine is read or touched, and the process ids are made up. | **Any Windows PC.** The desktop app still asks for administrator rights because its manifest requires them; replay does not use them. `--selftest` needs none. |
| **Monitor mode** (the default) | Watches this machine for real, scores what it sees and shows what it *would* have done. It takes no action on its own; buttons you press yourself (Suspend, End process) still work. It runs elevated, and the runs it saves hold command lines and paths. | **A test VM, or a spare PC you own and can restart**, after you have tried replay. Not the PC you work on. |
| **Enforce mode** and the **kernel driver** | Enforce suspends, firewall-blocks, vaults files and can end processes by itself, and a wrong guess can freeze software you need. The driver refuses file access inside Windows and is signed with a lab certificate only. | **A disposable VM with a snapshot**, never a machine you care about. |

<img src="docs/mascot.png" align="right" width="140" alt="Bruce, the BruceEDR mascot: a white floating robot with smiling violet eyes and the shield logo on his chest" />

**New here? Bruce says: replay first, then follow [`docs/FIRST_HOUR.md`](docs/FIRST_HOUR.md):** four replays, and at each
one what the attacker does, which signal fires and why, what an analyst would check next and what a false
positive of the same signal looks like. Then open **Learn** (below). A few everyday words (contain, quarantine,
trusted, triage, profile, covered) have exactly one meaning here, and [`docs/GLOSSARY.md`](docs/GLOSSARY.md) says
which. How one event becomes a score, a verdict and an action is walked through in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

<br clear="right" />

## What you get

One desktop app with a sidebar in five groups (Monitor, Investigate, Network, Learn, Configure), a header that
shows where you are and the real monitoring state, and a page finder on `Ctrl+K`. Below 1080 DIP of window
width the sidebar folds to an icon column. Every screenshot here is a replay on a test machine.

<table>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/incident-triage.png" alt="Incident triage: a list of replayed detections with their scores on the left, one detection's reasons, points and ATT&CK tactic on the right" /><br /><sub><b>Incident triage</b>: a library of the last 100 detections, with the reasons behind each point and a scene to play back step by step.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/process-map.png" alt="Process map in the Flow layout: winword.exe starts powershell.exe, which starts cmd.exe processes; flagged processes are outlined" /><br /><sub><b>Process map</b>: who started what, with flagged processes lit up and a slider back through time.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/file-map.png" alt="File map grouped by what happened: documents renamed with a .locked extension by the replayed ransomware step" /><br /><sub><b>File map</b>: what was made, run, renamed and deleted. Here, the documents a replayed encryptor renamed.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/insights.png" alt="Insights, Activity tab: a stacked bar chart of events per second by kind, with Top processes and What became of the files below" /><br /><sub><b>Insights</b>: the same run as charts: activity, heatmap, process lifetimes, top processes, files and network.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/network-map.png" alt="Network map: a world map with one region plotted and its Destinations list" /><br /><sub><b>Network map</b>: destinations by the country an address block is registered to, resolved offline. Shown with the benign developer day replay, so one region is plotted; the attack replays use documentation addresses, which do not plot.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/coverage.png" alt="Detection coverage: summary cards for rules, techniques covered, techniques seen in the replay and indicators, above a technique matrix by tactic" /><br /><sub><b>Coverage</b>: the ATT&amp;CK techniques your rules cite, against what the replay showed.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/watchlist.png" alt="Watchlist: custom detections, a name match set to quarantine and a command line match set to score, switched off, with a Review before arming notice" /><br /><sub><b>Watchlist</b>: your own detections by name, path, hash or command line, armed without a restart.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/settings.png" alt="Settings, Response section: the enforce mode switch off with a Monitor only tag, a notice that Scout has a separate mode, and the Clean up button" /><br /><sub><b>Settings</b>: monitor mode until you switch it, and Clean up to undo what BruceEDR left behind.</sub></td>
</tr>
</table>

## Learn

Open **Learn** in the sidebar (`Ctrl+Shift+H`). Four modules, from a first alert to writing detections:

| Module | For | Lessons | Incidents | Also |
| --- | --- | --- | --- | --- |
| Beginner | Someone who has never worked an alert | 5 | 6 | Two false-positive controls |
| Intermediate | Someone who reads alerts and needs judgement | 5 | 6 | |
| Advanced | Someone for whom the obvious answer is often wrong | 4 | 5 | |
| Mastery | An analyst who has finished the others | 4 | 6 | Five rule-writing challenges |

That is **18 lessons** with three check questions each (a pass is 2 of 3), **23 incidents** played as timed
exercises with a report and a grade, a PDF **certificate** for each module, and **5 rule challenges** that the
engine grades out of 100 (the pass mark is 70). Your progress is kept on this PC only, in one small file with no
name, account, host name or path in it. Everything is a replay: no malware, and nothing on the PC is changed.

<table>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/learn-home.png" alt="Learn page: progress in lessons, incidents and rule challenges, a What to do next notice, and the module cards" /><br /><sub><b>Learn</b>: the four modules, your progress and what to do next.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/lesson.png" alt="A lesson's check questions after answering: each chosen answer marked Your answer, right, with a Why explanation below it" /><br /><sub><b>A lesson</b>: check questions, each with why the other answers mislead.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/screenshots/exercises.png" alt="Exercises page: Full exercise or Single incident, a module picker with Starter set, Beginner, Intermediate, Advanced and Mastery, and playback speeds from 1x to 100x" /><br /><sub><b>Exercises</b>: play a whole module against the clock, or practise one incident.</sub></td>
<td width="50%" valign="top"><img src="docs/screenshots/rule-challenge.png" alt="Rule challenge rc-01 graded out of 100 and marked Passed, with each graded part and its result" /><br /><sub><b>Rule challenge rc-01</b>, graded. This is the revealed reference rule, checked to show how grading works; your own rule is graded the same way.</sub></td>
</tr>
</table>

From a terminal in the BruceEDR folder:

```powershell
.\BruceEDR.exe --exercise --module beginner                # a module's incidents in order, one grade, a module certificate
.\BruceEDR.exe --lessons                                    # list the lessons
.\BruceEDR.exe --lessons b2-reading-an-alert-and-a-score --answers 1,0,2   # grade your answers to one lesson
.\BruceEDR.exe --progress                                   # your progress in plain words, and what to do next
.\BruceEDR.exe --rule-challenge rc-01                       # a Mastery challenge: the brief
.\BruceEDR.exe --rule-challenge rc-01 --rule my-rule.json   # grade your rule out of 100
```

`--exercise` with no module plays the ten-incident starter set, as before. Hints, `--reveal`, the grading parts,
every incident and the answer key are in [`docs/EDUCATION.md`](docs/EDUCATION.md).

## Detection lab

Replay real Windows telemetry through the same engine: a saved `.evtx` log, Sysmon or Security events exported as
XML, or the JSON lines that OTRF Security-Datasets (formerly "Mordor") ship, `.zip` included. Pick a recording and a
rule set (the rule packs, the Sigma rules in `rules\sigma`, both or neither) on the **Detection lab** page
(`Ctrl+Shift+L`), and read which rules fired on which process and what was missed. **Save as a regression
scenario** turns the run into a test; `BruceEDR.exe --convert-replay` does the same from a terminal, and
`BruceEDR.exe --sigma-report <folder>` says which Sigma rules load and why the others are left out.

<div align="center">
<img src="docs/screenshots/detection-lab.png" alt="Detection lab after replaying infostealer-chain.jsonl with the rule packs and Sigma rules: a Replay complete banner, the recording's description and the rule set summary" width="720" />
<br />
<sub><b>Detection lab</b> after a replay of the shipped infostealer chain with the rule packs and the Sigma rules.</sub>
</div>

How to record an attack in a VM, the formats, what becomes a signal and what Sigma translates:
[`docs/DETECTION_LAB.md`](docs/DETECTION_LAB.md).

## Works with your antivirus and your SIEM

BruceEDR is not an antivirus and does not try to be your SIEM. It is built to sit beside the ones you
have, and every place it meets another product is on one page: [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md).

- **Beside your antivirus.** It lists the antivirus products Windows knows about
  (`BruceEDR.exe --security-products`), never suspends, blocks or quarantines another security product
  (a vendor list you can extend), and reads Microsoft Defender's own detections into the same event
  stream and the score of the process involved, through the **AvBridge** companion the installer
  selects by default. It never adds an exclusion or changes a setting of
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

## What's here

| Area | What it does |
| --- | --- |
| **Monitoring** | ETW kernel session (process, image, file, TCP over IPv4 and IPv6) plus user-mode sessions for DNS, AMSI script content, registry and cross-process handle access. |
| **Detection** | One owner thread holds all process state, so there are no data races. Exfil chains, LOLBin parent and child, command-line indicators, C2 beaconing, DGA and DNS tunnelling, with score decay so a long-lived process does not trip on old noise. |
| **Rules** | **82 JSON rules in 5 packs** plus **3 example Sigma rules**, each citing ATT&CK technique ids. No C# needed. See [Writing detections](#writing-detections). |
| **Ransomware** | A built-in mass-rename check, and rules for deleting shadow copies, the backup catalog or boot repair. Together they reach the contain score. Limits are under [Security model](#security-model--honest-limitations). |
| **Watchlist and exceptions** | Name a process, path, SHA-256 or command line and contain it on sight, warn, score, or allow it; or stop one rule for one program and keep every other rule watching it. See [Or just name the thing](#or-just-name-the-thing). |
| **Response** | Suspend first, then an outbound firewall block and an AES-256-GCM encrypted quarantine vault, with config-driven playbooks, host isolation and forensic triage packages. Monitor mode by default. |
| **Incident triage** | A library of the last 100 detections (practice replays make room before live ones do), each played back as a scene, explained for the reader you pick (Teacher, SOC analyst, Network security engineer, Executive, Mom). The built-in explainer uses fixed text and works offline; a hosted language model is optional and needs your own key in Settings. |
| **Maps and Insights** | Process map, file map (including programs that delete themselves after they run), Insights charts and a network map resolved offline. Every run is saved when monitoring stops and can be opened again. |
| **Learn** | Four modules, 18 lessons, 23 timed incidents, module certificates and 5 graded rule challenges. See [Learn](#learn). |
| **Detection lab** | Replay `.evtx`, Sysmon XML and Security-Datasets recordings against the packs and Sigma rules. See [Detection lab](#detection-lab). |
| **Scout** | Exact-name tripwires with their own switch, off by default. See [Scout](#scout). |
| **API Studio** | A request workbench in the console that starts from the endpoints this host was observed using. It sends nothing until you allowlist a host. See [`GETTING_STARTED.md`](GETTING_STARTED.md). |
| **Telemetry and audit** | JSONL, syslog and webhook sinks in native, ECS, OCSF 1.1 or CEF, a keyed hash-chained audit log, and Prometheus metrics. |
| **Front-ends** | The desktop app, a console analyst REPL, a Windows Service with a watchdog, and the local control API. |

## Core and companions

The core runs monitoring, detection, response and replay. The desktop app works without any companions.

| Companion | Windows service | What it adds |
| --- | --- | --- |
| Scout | `BruceEDRScout` | Watches process starts independently. Some actions need the core. Unlock Scout before removing it. |
| Forwarder | `BruceEDRForwarder` | Sends syslog and webhook events, including Splunk HEC. |
| AvBridge | `BruceEDRAvBridge` | Antivirus scans, Defender events and optional VirusTotal access. |

Companions talk to the core over the local named pipe `\\.\pipe\BruceEDR.Companions`; the control API can stay
off. On a new PC the installer selects Core and the antivirus bridge, and on an upgrade from 3.8 all three companions. See
[`docs/COMPANIONS.md`](docs/COMPANIONS.md).

## Quick start

### Install

Download `BruceEDR-v<version>-win-x64.msi` from the
[latest release](https://github.com/dboudreau00/BruceEDR-Framework/releases/latest), only from there. The MSI and
the programs in it are **not code-signed**, so Windows SmartScreen may warn that the publisher is unknown. That is
expected for this project; do not take it as a reason to run a copy from anywhere else.

<div align="center">
<img src="docs/screenshots/installer-welcome.png" alt="The BruceEDR Setup Wizard welcome panel with the shield logo" width="420" />
</div>

It installs to `C:\Program Files\BruceEDR` and adds a **BruceEDR** shortcut to the Start Menu and the desktop. The
installer selects the core and the **AvBridge** companion (Microsoft Defender's detections and the antivirus second
opinion); **Scout** and the **Forwarder** are optional. Companions install as services. Monitoring itself starts from
the app, or as a service you install from the app or with `--install`.

**Step one after installing: ask the doctor.** From an administrator prompt:

```
"C:\Program Files\BruceEDR\BruceEDR.exe" --doctor
```

It checks the PC without starting or changing anything: administrator rights, Windows version, the config and who
can change it, folders, the service and its watchdog, room for the event tracing sessions, the optional driver,
the antivirus Windows reports, the security vendor list, companion status, the control API, Scout and disk space.
Every finding comes with its fix. Exit code 0 is ready, 1 is ready with warnings, 2 is not ready.

- Upgrades keep `bruce.config.json`. Everything else the installer put there is replaced, so edits to the shipped
  rule packs or feeds are reset (files you added are kept); put your own rules in a separate pack file. The same
  holds when you install the MSI over a copy that came from the zip:
  the shipped rule packs, safe-process lists and scenarios are replaced by name.
- Prefer a zip? `BruceEDR-v<version>-win-x64.zip` has the same files: run `BruceEDR.Gui.exe`. Replay works from
  wherever you unzip it. **Start monitoring** does not work from Downloads or the Desktop: BruceEDR refuses a
  `bruce.config.json` that a standard user can change, because whoever can change it can switch the agent off.
  Copy the folder to `C:\Program Files\BruceEDR` from an administrator prompt (copy, not move) and run it from
  there. The MSI does this for you.
- Uninstalling closes the desktop app, removes every firewall block BruceEDR added (and the service, if you installed it), and leaves your
  config, logs and quarantine vault in the install folder, and your app data in `%LOCALAPPDATA%\BruceEDR` and
  `%ProgramData%\BruceEDR`. To remove those too, run `BruceEDR.exe --purge` from an administrator prompt before
  you uninstall, with monitoring and the companion services stopped (it names what still runs and how to stop it):
  it lists what it will delete and asks first, keeps the config, and leaves the vault unless you add `--include-vault`.

### First run

<div align="center">
<img src="docs/screenshots/setup.png" alt="Set up BruceEDR: a notice that the service is already monitoring this PC, a Start with observation panel, the Monitor only and Enforce response modes, and the Replay a recorded attack list" width="720" />
<br />
<sub><b>Set up BruceEDR</b>: start with observation, choose Monitor only or Enforce, or replay a recorded attack. This shot shows the notice the app gives when the service is already monitoring.</sub>
</div>

The app opens on the **set-up screen** and only goes live when you press **Start monitoring**. While the BruceEDR
service already monitors the PC, it opens on the **Dashboard** instead.

1. **Replay a recorded attack** on the same screen. It runs a shipped trace through the real engine with no
   monitors and every action off, in about twenty seconds.
2. Follow [`docs/FIRST_HOUR.md`](docs/FIRST_HOUR.md), then open **Learn**.
3. Only then, in a test VM, press **Start monitoring**. **Monitor mode is the default**: detections are scored,
   logged and shown with what BruceEDR *would* have done, and no process is suspended, firewall-blocked, vaulted
   or ended automatically. Switch to **Enforce** only in a VM, and only once monitor mode looks right there.

- **Two monitoring profiles.** A new install starts on **Neutral** (warn at 50, contain at 80), which does not flag
  a program for reading a folder named after itself, as every Electron app does. **Aggressive** (warn at 40,
  contain at 70) flags anything unusual; it is what an existing config that names no profile keeps.
- Developer and gaming PCs run plenty of unsigned software, and it can score high. For a program you trust, select
  it on the Dashboard and press **Allow** (also on the row's right-click menu). For a script host such as PowerShell,
  Allow is refused, because it would cover every script; use **Stop one rule for this program**, which turns off one
  rule for that program, narrowed to what starts it, and keeps every other rule watching. A signed program in a folder you
  can write is allowed by its path and publisher, so its updates stay allowed; an unsigned one there by the SHA-256 of its file.
  A program whose folder carries a version number (Discord, Slack) needs allowing again after an update. An unsigned program over
  1 GB in such a folder cannot be allowed, because BruceEDR does not hash files that large. **Mark reviewed (false positive)**
  takes a row off the list without changing any rule. Everything you allow or except is listed, and can be undone,
  on the **Watchlist and exceptions** page.
- **Set up again** puts the mode, profile, scores and trusted publishers back to a fresh install's, after copying
  the config to a dated backup. Your telemetry, Assistant, API and watchlist settings are left alone.
- **Something not working later?** Run `BruceEDR.exe --doctor` again: it is read-only and safe while BruceEDR is
  running. `BruceEDR.exe --security-products` shows the antivirus it sees, `BruceEDR.exe --scan <file>` asks that
  antivirus about one file, and `BruceEDR.exe --test-outputs` proves events reach your SIEM.

### Build from source

**Requirements:** Windows 10/11 x64, [.NET 8 SDK](https://dotnet.microsoft.com/download), and
**Administrator** rights at run time (ETW, process access, quarantine).

```bash
dotnet build BruceEDR.sln -c Release                              # build everything
dotnet run --project BruceEDR.csproj -c Release -- --selftest     # rules + every replay, no admin needed
dotnet run --project gui/BruceEDR.Gui -c Release                  # the desktop app (opens on set-up)
dotnet run --project BruceEDR.csproj -c Release -- --doctor       # is this PC ready to monitor? read-only
./publish-release.ps1                                             # release zip + MSI into artifacts/
```

[`GETTING_STARTED.md`](GETTING_STARTED.md) has step-by-step Visual Studio instructions, the console agent and its
commands, API Studio, the optional YARA engine and a safe detection-simulation script.

### Run as a Windows Service

The service runs as SYSTEM, so `--install` refuses any folder a standard user can write to. Install the MSI first,
then, as Administrator:

```bash
"C:\Program Files\BruceEDR\BruceEDR.exe" --install      # install + start the service (+ watchdog task)
"C:\Program Files\BruceEDR\BruceEDR.exe" --uninstall    # stop + remove
```

The service runs whatever `response.mode` the config says, so it is monitor-only unless you chose enforce.
Upgrading or uninstalling with the MSI removes the service first. An upgrade of an install that had the service then puts it
back, with its watchdog task, from the new files and starts it on your config; the finish page asks you to check that it monitors again. A service installed with
`--install --config <path>` is put back on that file. An older version noted no such path, so after an upgrade from one, run that
command once more; `--install` without `--config` then keeps the path the service is registered with. An upgrade that fails
or that you cancel is undone: the old version, its services and the watchdog come back. A cancelled uninstall puts the service
back as it was: on its own config, and stopped only if you had stopped it together with its watchdog. If the app was monitoring
instead, the uninstall has closed it, so the service is started. A service that ran from another folder (a copy from the
zip) is replaced by the installed one, on the config it had; if that installation fails or you cancel it, the service goes back to
its own folder as it was, unless a standard user can change that folder (event 1002 then says what to do). Windows starts a service that crashed or could not start
again after 5 seconds, then 30 seconds, then every 5 minutes. An `--install` that fails leaves a note in the Application log
(source BruceEDR, event 1002), which says whether the service itself is affected or only its watchdog task. While the
service runs, the app opens on the Dashboard, its own Start is refused (one engine per PC) and the set-up screen says
so. The app then follows
the service instead: its detections fill the Dashboard and Live events and raise notifications, and Allow, Stop one
rule and Mark reviewed work as usual (Suspend, Release and End belong to the service). **Monitor even when this app is
closed**, on the set-up screen and in Settings, installs the service from the app. To run the engine in the app
instead, stop the watchdog and then the service (`schtasks /End /TN BruceEDRWatchdog`, then `sc stop BruceEDR`, as
Administrator).

### Firewall rules and suspended processes outlive the agent

An enforce-mode containment adds an outbound Windows Firewall block keyed to the process's image path, and it stays
after BruceEDR exits. An installed, signed program gets no block when its process could be frozen, because the block
would cut it off for every user of the PC. A suspended process stays frozen as well. **Release** in the app (or
`resume` in the console) removes its block and lets it run, and says so when another contained process of the same
program still keeps it offline. To remove every rule BruceEDR created, lift host isolation if BruceEDR
applied it, and resume every process BruceEDR suspended:

```bash
BruceEDR.exe --cleanup      # as Administrator
```

**Settings > Clean up** in the app does the same. It resumes only what BruceEDR recorded as suspended by itself
(same process id and same start time), never a process something else froze, and makes no changes while
monitoring is active. The uninstaller runs the same clean-up.

## Writing detections

Detection rules are JSON: no C#, no rebuild. Each names the event kinds it reads, the conditions on fields such as
`processName` and `commandLine`, a score, ATT&CK technique ids and honest `falsePositives` notes.
[`docs/FIRST_RULE.md`](docs/FIRST_RULE.md) writes one with you, proves with a replay that **it** is the rule that
fired (a rule whose behaviour a shipped rule already covers can pass every test without ever having run), adds a
harmless look-alike that must not fire, and shows your notes in the app. The full schema, every operator and
field, and the contribution guide are in [`rules/detection/README.md`](rules/detection/README.md). Sigma rules go
in `rules\sigma`; see [`docs/DETECTION_LAB.md`](docs/DETECTION_LAB.md).

Drop a rule file in the `rules/detection/` folder **beside the program that will run it** (an installed copy:
`C:\Program Files\BruceEDR\rules\detection`) and type `reload` in the console. The desktop app reads the rules again
each time you press Start monitoring or replay a scenario.

**Test detections without malware.** `Replay/scenarios/*.jsonl` are signal traces replayed through a real engine on
a simulated clock. One of them, `benign-developer-day.jsonl`, exists to prove the rules *don't* fire on ordinary
work, and that matters as much as the malicious ones. See the [scenario guide](Replay/scenarios/README.md).

### Or just name the thing

Rules describe *behaviour*. When you already know the *identity* of what you are hunting, the **Watchlist** page
(or `watchlist` in `bruce.config.json`) is faster:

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

Match on **name**, **path**, **hash** or **cmdline** (names and paths take `*` and `?` globs); act with
**quarantine** (the config's name for *contain on sight*: it contains the process, it does not move a file into
the vault; in monitor mode, the default, it is only reported as *would contain*), **warn**, **score** or **allow**.

- **A `quarantine` entry outranks a valid Authenticode signature.** If you named the binary by hand, "but it's
  signed" is not a defence.
- **It cannot be aimed at Windows itself.** An entry resolving to `lsass.exe`, `csrss.exe`, `services.exe`,
  `svchost.exe` and the like is still *reported*, but containment is refused.
- **An `allow` entry** must name one exact file, a full path with no wildcards or a SHA-256, because any program
  can call itself `chrome.exe`. A path entry may add `"signer"`: the file must then carry a valid signature from
  that publisher, which keeps a per-user program allowed across its updates. An `allow` for a script host or
  interpreter (PowerShell, cmd, Python, rundll32 and the like) is refused.
- **An exception** (`detection.exceptions`) stops one rule, by the id its reasons show, for one program, and every
  other rule keeps watching it: `{ "rule": "builtin-beacon", "path": "C:\\Program Files\\Vendor\\agent.exe" }`.
  A program in a folder a standard user can write also needs its `signer` or `sha256`, and a script host also needs
  its `parent` program or a `commandLineContains` part. A parent in a folder a standard user can write also needs its
  `parentSigner`. An entry that names too little is skipped, and the log says why.
- **This program, this folder.** An unsigned browser (Chromium itself, ungoogled-chromium, a portable build) is warned
  about when it reads its own saved passwords and cookies: nobody signed it, so BruceEDR cannot tell who it is. Reading
  only its own profile never contains it. Ordinary browsing (names, connections, polling, a document in Temp) adds its own
  points and does not change that; another program's store, an archive in Temp, an autostart entry, Telegram's bot
  service, an .onion name or anything else that scores makes the whole profile count. To make it quiet, use the rule `credential-stores` with a `folder`:
  `{ "rule": "credential-stores", "path": "D:\\Tools\\Chromium\\chrome.exe", "sha256": "...", "folder":
  "C:\\Users\\alex\\AppData\\Local\\Chromium\\User Data" }`. It covers the built-in check and every pack rule about
  stored credentials, for files below that folder only. A script host is refused, and so is a folder that many programs
  share, such as `AppData\Local`.
- **A path** may use `/` or `\`, and variables that are the same for every user (`%ProgramFiles%`, `%SystemRoot%`,
  `%ProgramData%`). A per-user one (`%TEMP%`, `%LOCALAPPDATA%`) is refused: write the full path.

Entries are validated one by one (a pattern matching everything is rejected) and hot-reloaded: saving arms them in
about a second.

## Scout

Scout is a set of exact-name tripwires with a switch of its own. A rule names programs (`mimikatz.exe`, a
remote-control tool you do not use); when one starts, Scout runs the rule's steps in order: notify, suspend,
collect evidence, dump memory, end, block the name from starting again, isolate the host, cut the network, lock
USB storage, power a VM off, or run a program of your own. An armed rule acts even while the rest of BruceEDR
only monitors, which is why it is separate.

**Scout is off by default** (`"mode": "off"`, no rules). This is the smallest useful rule: a pure alert that
changes nothing on the machine, in dry run, which reports what it would do:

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

`BruceEDR.exe --scout-test remote-tool-alert` prints the steps and their times and executes nothing. A rule only
acts once both `scout.mode` and the rule's own `mode` say `armed`. Steps that act on the whole machine also need
`scout.allowHostActions`, the ones that can be undone hold the machine in a lockdown until an unlock password is
entered, and running your own program needs a further switch and a typed acknowledgement. A name is all Scout
matches: a renamed copy walks past it. [`docs/SCOUT.md`](docs/SCOUT.md) has every action, the guards, and how to
undo a lockdown.

<div align="center">
<img src="docs/screenshots/scout.png" alt="Scout page with Scout mode Off, host-level steps and custom commands switched off, and no rules" width="720" />
<br />
<sub><b>Scout</b> as it ships: off, no rules, host-level steps and custom commands switched off.</sub>
</div>

## Verifying a build

```powershell
./tools/verify.ps1
```

Builds the solution, runs the full xUnit suite, validates every rule pack, and replays every detection scenario.
As of this commit:

- **8,202 tests passing**, 0 skipped
- **0 build warnings**
- 80 pack rules and 3 example Sigma rules loaded
- 32/32 replay scenarios passing: 23 education incidents, 5 rule challenge replays and 4 others

The suite is hermetic: no network, no admin, no real malware.

## Configuration

Everything lives in `bruce.config.json`: thresholds, the trusted-publisher list, the rules path, score decay,
beaconing, intel feeds, response mode, playbook and vault, telemetry, the control API, API Studio's safety policy
and the service settings. Editing the file **hot-reloads** posture, `response.mode`, the trusted-publisher list,
detection rules and indicator feeds; a malformed edit keeps the last good config. `response.mode` is `monitor`
(the default) or `enforce`; anything other than an explicit `enforce` is treated as monitor. The keys are
described in [`GETTING_STARTED.md`](GETTING_STARTED.md), section 10.

## Security model & honest limitations

Where a technique is evadable, the code says so in a comment. A security tool that overstates itself is worse than
one that admits its edges.

- **Audit log integrity.** Records form a keyed HMAC-SHA256 hash chain with a head-anchor, so edits, reordering,
  interior deletion and tail truncation are detectable. The key lives on disk next to the log; BruceEDR makes
  both readable for SYSTEM and administrators only. It does *not* defeat a same-privilege attacker who can read the key;
  for that, forward every event off the machine to an append-only SIEM and reconcile against that remote head.
- **An elevated program keeps the environment of the user who started it.** BruceEDR's programs switch .NET startup hooks
  off, but the .NET profiler variables (`CORECLR_ENABLE_PROFILING`) cannot be switched off by a program: code that already runs
  as you can set them and wait for you to open the desktop app as administrator. The services are not affected.
- **The quarantine vault has the same shape of caveat.** AES-256-GCM at rest stops a quarantined payload from
  being run again or detected again as live, and the key sits beside the data: it defeats accident and
  opportunism, not an attacker who already owns the host at your privilege.
- **Authenticode revocation is off by default.** `allowlist.checkRevocation: false` skips CRL and OCSP. Fine for
  offline labs; beyond a lab set it `true`, or pin signer thumbprints and set `allowSubjectMatch: false`.
- **`kernelBlocking: true` refuses guarded stores to everything not trusted for them.** Per-user installs (Discord,
  a per-user Chrome) lose their own stores unless exempted, and helpers such as backup agents need adding. The
  driver has been tested in lab VMs only and is signed with a lab certificate. See the driver README.
- **Host isolation can lock you out, and it is no seal.** `isolate` blocks the traffic no allow rule covers, except to
  `response.isolationAllowlist`. Programs with an allow rule of their own and connections already open keep their
  network. It is refused while the list is empty, and where Group Policy ignores local firewall rules. Playbooks need
  a second opt-in (`response.allowPlaybookIsolation`).
- **Beacon detection is evadable** by a widely randomised sleep, and a beacon slower than the observation window is
  invisible. **DGA scoring has real false positives** on CDN and cloud hostnames. Both score; neither convicts.
- **Ransomware is seen by what it renames, not by what it writes.** The mass-rename check scores a program that
  renames, or replaces with a copy, ten of the user's documents in a minute (under a user folder, outside AppData)
  and gives them an extension no document type has or leaves the same note in their folders. The shipped rules
  score vssadmin, wmic, wbadmin, bcdedit and PowerShell removing shadow copies, the backup catalog or boot repair;
  with the mass rename by the same program, or the one that started it, that reaches the contain score. A program
  that encrypts a document in place and keeps its name is not seen, and documents on other drives or shares are
  not counted. When the check fires the first documents are already lost: the recovery commands before it are the
  warning to act on. The thresholds are `detection.massRenameMinFiles`, `massRenameWindowSeconds`,
  `ransomNoteMinFolders` and `recoveryInhibitedWindowSeconds`.
- **The network map shows allocation geography, not packet geography.** It resolves the country an address block
  is *registered* to, from offline data at `/16` resolution, so CDNs, anycast and hosting resellers land in the
  wrong place and IPv6 is not mapped. Never attribute from a marker. See [`intel/geo/README.md`](intel/geo/README.md).
- **A watchlist `quarantine` entry is a loaded gun by design**, and **an `allow` entry is a blind spot by design.**
  Nothing protects you from watchlisting your own backup client or VPN, and nothing an allowed program does is
  scored.
- **The neutral profile's own-folder exemption is by name.** A stealer that names itself after the folder it reads
  is excused for that folder. A program reading a browser's or another app's folder is still flagged.
- **Files on a volume without a drive letter.** Windows reports them under `\Device\HarddiskVolumeN\...`, which BruceEDR
  cannot open, so such a program is not hashed or scanned and its archives are not moved to the vault (behaviour rules,
  suspend and firewall containment still apply). A USB stick or disc image that gets a letter is followed within seconds.
- **A false positive can move a file.** In enforce mode the archive a flagged program staged is moved into the vault.
  `BruceEDR.exe --vault restore <id>` puts it back.
- **Incident triage sends incident data to the provider you chose**, and only once a key is saved and an answer is
  asked for. Redaction (on by default) is pattern-based, so a command line can still carry a host name, a share
  path, or a password typed as a bare argument that no switch or program name marks. The key is DPAPI-encrypted for
  your Windows account. The explanation can be wrong; the log lines beside it are the record.
- **The extended ETW monitors are best-effort.** Registry names from the kernel provider can be partial and the
  Kernel-Audit-API-Calls schema is undocumented, so each monitor degrades to a no-op rather than failing.

### External gates

- **Tamper protection via PPL/ELAM** requires being an approved anti-malware vendor with an ELAM driver
  attestation-signed by Microsoft. The watchdog and service recovery raise the bar, but an admin attacker can
  still kill both.
- **Production driver signing** needs attestation/WHQL or EV signing through the Partner Center plus a
  Microsoft-assigned altitude. The driver builds with `build.ps1`; loading it takes a test-signed lab.

## Kernel minifilter

The repository holds the source of a C file-system minifilter. It is built separately, is not in the MSI or the
release zip, and has been tested in lab VMs only. See [`kernel/BruceFilter/README.md`](kernel/BruceFilter/README.md)
for what it decides and how to build it, and the [VM lab](kernel/BruceFilter/lab/README.md) that signs, loads and
tests it. Without the driver, kernel enforcement is unavailable and user-mode detection continues.

## Documents

| Document | Read it for |
| --- | --- |
| [`GETTING_STARTED.md`](GETTING_STARTED.md) | Building in Visual Studio, the console agent, configuration, troubleshooting |
| [`docs/FIRST_HOUR.md`](docs/FIRST_HOUR.md) | A guided first hour with four replays |
| [`docs/GLOSSARY.md`](docs/GLOSSARY.md) | One meaning for each word BruceEDR uses |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | How an event becomes a score, a verdict and an action |
| [`docs/EDUCATION.md`](docs/EDUCATION.md) | The four modules, lessons, timed incidents, certificates and rule challenges |
| [`docs/FIRST_RULE.md`](docs/FIRST_RULE.md) | Writing and proving your first detection rule |
| [`docs/DETECTION_LAB.md`](docs/DETECTION_LAB.md) | Replaying Sysmon, EVTX and Security-Datasets recordings, and Sigma rules |
| [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) | Every point where BruceEDR meets another product |
| [`docs/AV_COEXISTENCE.md`](docs/AV_COEXISTENCE.md), [`docs/AV_SCANNING.md`](docs/AV_SCANNING.md) | Running beside an antivirus, and asking it for a second opinion |
| [`docs/SAMPLE_SUBMISSION.md`](docs/SAMPLE_SUBMISSION.md) | VirusTotal lookup and sample submission |
| [`docs/SIEM.md`](docs/SIEM.md), [`integrations/siem`](integrations/siem/README.md) | Sending events to a SIEM, with content for Splunk, Elastic, Sentinel and Wazuh |
| [`docs/CONTROL_API.md`](docs/CONTROL_API.md) | The local REST API |
| [`docs/COMPANIONS.md`](docs/COMPANIONS.md) | Scout, Forwarder and AvBridge as separate services |
| [`docs/SCOUT.md`](docs/SCOUT.md) | Scout's actions, guards and lockdown |
| [`docs/TRIAGE_PERSONA_INSTRUCTIONS.md`](docs/TRIAGE_PERSONA_INSTRUCTIONS.md) | The incident triage readers and the offline explainer |
| [`rules/detection/README.md`](rules/detection/README.md) | The rule schema, operators and fields |
| [`Replay/scenarios/README.md`](Replay/scenarios/README.md) | The replay scenario format and expectations |
| [`CHANGELOG.md`](CHANGELOG.md) | What changed in each release |

## Repository layout

```
BruceEDR.sln             console + desktop app + tests (VS2022, x64)
Program.cs, Core/        console front-end, the host, signals, scores, process tree
Monitoring/              ETW kernel, DNS, AMSI, registry, process access, WMI
Detection/               scoring, JSON and Sigma rule engines, ATT&CK, beacons, DGA
Response/                containment, encrypted vault, playbooks, isolation, triage
Education/               modules, lessons, exercises, grading, certificates, rule challenges
Replay/                  trace format, harness, scenarios, education and challenge replays
Activity/ Assistant/     process map, file map and Insights model; incident triage
Companions/ Scout/       the Forwarder, AvBridge and Scout companions
gui/BruceEDR.Gui/        WPF desktop app
kernel/BruceFilter/      C file-system minifilter (built with the WDK)
rules/                   detection rule packs and example Sigma rules
docs/                    guides and screenshots
installer/               WiX MSI; publish-release.ps1 builds it
tools/verify.ps1         build + test + rules + replay in one command
tests/BruceEDR.Tests/    xUnit suite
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
